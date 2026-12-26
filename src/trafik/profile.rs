//! Profilerna: vilka strömmar ett kontor, en skola eller ett hem har, och
//! vilka av ritningens enheter som är klienter och servrar.

use std::collections::{HashMap, VecDeque};

use crate::model::{Node, NodeId, NodeKind, Topology};

use super::{Intensity, Kind, Profile, Stream, dns_port, source_ok, web_port};

/// Antalet steg i ritningen från `from` till varje enhet.
fn distances(t: &Topology, from: NodeId) -> HashMap<NodeId, usize> {
    let mut d = HashMap::from([(from, 0)]);
    let mut queue = VecDeque::from([from]);
    while let Some(n) = queue.pop_front() {
        let next = d[&n] + 1;
        for l in t.links_of(n) {
            let o = l.other(n);
            d.entry(o).or_insert_with(|| {
                queue.push_back(o);
                next
            });
        }
    }
    d
}

/// Den längst bort av `candidates` som går att nå från `from`, så att trafiken
/// går genom så mycket av nätet som möjligt.
fn farthest(t: &Topology, from: NodeId, candidates: &[NodeId]) -> Option<NodeId> {
    let d = distances(t, from);
    candidates
        .iter()
        .filter(|c| **c != from)
        .filter_map(|c| Some((*c, *d.get(c)?)))
        .max_by_key(|(c, d)| (*d, std::cmp::Reverse(*c)))
        .map(|(c, _)| c)
}

/// (slag, antal) vid normal intensitet.
fn mix(p: Profile) -> &'static [(Kind, usize)] {
    match p {
        Profile::Kontor | Profile::Eget => &[
            (Kind::Samtal, 2),
            (Kind::Webb, 2),
            (Kind::Nedladdning, 1),
            (Kind::Sakerhetskopia, 1),
            (Kind::Dns, 1),
        ],
        Profile::Skola => &[
            (Kind::Webb, 3),
            (Kind::Video, 2),
            (Kind::Nedladdning, 1),
            (Kind::Dns, 1),
        ],
        Profile::Hemma => &[
            (Kind::Video, 2),
            (Kind::Samtal, 1),
            (Kind::Webb, 1),
            (Kind::Nedladdning, 1),
            (Kind::Dns, 1),
        ],
    }
}

fn count(kind: Kind, n: usize, i: Intensity) -> usize {
    match (kind, i) {
        (Kind::Dns, _) => n,
        (_, Intensity::Lag) => n.div_ceil(2),
        (_, Intensity::Normal) => n,
        (_, Intensity::Hog) => n + 1,
    }
}

/// Takten för en profilström (0 = slagets standard).
fn kbit(kind: Kind, i: Intensity) -> u32 {
    let pick = |lag, normal, hog| match i {
        Intensity::Lag => lag,
        Intensity::Normal => normal,
        Intensity::Hog => hog,
    };
    match kind {
        Kind::Video => pick(2_000, 4_000, 8_000),
        Kind::Nedladdning => pick(10_000, 50_000, 100_000),
        Kind::Sakerhetskopia => pick(5_000, 20_000, 50_000),
        _ => 0,
    }
}

/// Profilens strömmar för ritningen `t`. Deterministiskt: samma ritning ger
/// samma strömmar.
pub fn generate(t: &Topology, profile: Profile, intensity: Intensity) -> Result<Vec<Stream>, String> {
    let endpoint = |n: &&Node| source_ok(n) && n.kind != NodeKind::Router;
    let ends: Vec<&Node> = t.nodes.iter().filter(endpoint).collect();
    let serving = |n: &Node| !n.ns.services.is_empty();
    let mut clients: Vec<NodeId> = ends.iter().filter(|n| !serving(n)).map(|n| n.id).collect();
    let mut servers: Vec<NodeId> = ends.iter().filter(|n| serving(n)).map(|n| n.id).collect();
    if clients.is_empty() {
        clients = ends.iter().map(|n| n.id).collect();
    }
    // Utan tjänster får den enhet som ligger längst bort vara server.
    if servers.is_empty()
        && clients.len() > 1
        && let Some(s) = farthest(t, clients[0], &clients)
    {
        clients.retain(|c| *c != s);
        servers.push(s);
    }
    if clients.is_empty() || (servers.is_empty() && clients.len() < 2) {
        return Err("Ritningen behöver minst två datorer, värdar eller containrar för trafiken.".into());
    }
    let web: Vec<NodeId> = servers
        .iter()
        .copied()
        .filter(|id| t.node(*id).is_some_and(|n| web_port(n).is_some()))
        .collect();
    // DNS får gärna vara en VM eller en routers egen server.
    let dns: Vec<NodeId> = t
        .nodes
        .iter()
        .filter(|n| dns_port(n).is_some() && (n.netns().is_some() || n.kind == NodeKind::Vm))
        .map(|n| n.id)
        .collect();

    let mut out = Vec::new();
    let mut turn = 0usize;
    for &(kind, n) in mix(profile) {
        for number in 1..=count(kind, n, intensity) {
            let from = clients[turn % clients.len()];
            let others: Vec<NodeId> = clients.iter().chain(&servers).copied().collect();
            let to = match kind {
                Kind::Samtal => farthest(t, from, &others),
                Kind::Webb => farthest(t, from, &web).or_else(|| farthest(t, from, &servers)),
                Kind::Dns => farthest(t, from, &dns),
                _ => farthest(t, from, &servers),
            };
            let Some(to) = to.or_else(|| (kind != Kind::Dns).then(|| farthest(t, from, &others)).flatten())
            else {
                continue;
            };
            let mut s = Stream::new(format!("{} {number}", kind.label()), kind, from, to);
            s.kbit = kbit(kind, intensity);
            out.push(s);
            turn += 1;
        }
    }
    Ok(out)
}
