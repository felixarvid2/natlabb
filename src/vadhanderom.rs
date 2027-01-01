//! "Vad händer om?": vad som slutar fungera om kablar, enheter eller gränssnitt
//! försvinner, utan att bygga något.
//!
//! Vägspårningen ([`crate::pathtrace`]) körs på ritningen och på en kopia utan
//! delarna. Den räknar om VRRP-master och OSPF-, IS-IS-, RIP- och BGP-rutter
//! för kopian, går andra vägen i ett bond eller till en annan switch och väljer
//! nästa internetlänk när den egna försvinner. Det den inte räknar med står i
//! [`Impact::notes`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde::Serialize;

use crate::i18n::{tr, trf, trl};
use crate::labbtest::{self, Status};
use crate::model::{Link, LinkId, NodeId, NodeKind, ServiceKind, Topology};
use crate::pathtrace::{Outcome, Trace, Tracer};
use crate::wan::policy::Flow;

/// Fler par än så provas inte; då räcker några enheter per nät.
const MAX_PAIRS: usize = 3000;

/// En del som tas bort.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Item {
    Cable(LinkId),
    Node(NodeId),
    /// Ett VLAN-subgränssnitt på en nod: (nod, kabel, VLAN).
    Sub(NodeId, LinkId, u16),
}

fn name(t: &Topology, n: NodeId) -> String {
    t.node(n).map(|n| n.name.clone()).unwrap_or_default()
}

/// Gränssnittets namn på nodens ände av kabeln.
fn port(t: &Topology, l: &Link, node: NodeId) -> String {
    l.ends_for(node)
        .map(|(me, peer)| {
            t.placement(me, peer)
                .map_or_else(|| me.iface.name.clone(), |p| p.ifname)
        })
        .unwrap_or_default()
}

/// `kabeln pc1 eth0 - sw1 v-pc1`, `r1` eller `r1 eth0.10`.
pub fn label(t: &Topology, i: Item) -> String {
    match i {
        Item::Node(n) => name(t, n),
        Item::Cable(l) => match t.link(l) {
            Some(l) => {
                let end = |n: NodeId| {
                    let p = port(t, l, n);
                    if p.is_empty() {
                        name(t, n)
                    } else {
                        format!("{} {p}", name(t, n))
                    }
                };
                trf(format!("kabeln {} - {}", end(l.a.node), end(l.b.node)))
            }
            None => String::new(),
        },
        Item::Sub(n, l, v) => {
            let p = t.link(l).map_or_else(String::new, |l| port(t, l, n));
            format!("{} {p}.{v}", name(t, n))
        }
    }
}

/// Alla kablar och enheter som går att ta bort.
pub fn choices(t: &Topology) -> Vec<Item> {
    let mut out: Vec<Item> = t.links.iter().map(|l| Item::Cable(l.id)).collect();
    out.extend(t.nodes.iter().map(|n| Item::Node(n.id)));
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            out.extend(ep.iface.vlans.iter().map(|s| Item::Sub(ep.node, l.id, s.vid)));
        }
    }
    out
}

/// Tolkar `--utan`: en enhet (`r1`), ett gränssnitt (`r1 eth0`, `r1:eth0.10`)
/// eller en kabel (`r1-sw1`).
pub fn parse(t: &Topology, s: &str) -> Result<Item, String> {
    let s = s.trim();
    let missing = || {
        trf(format!(
            "Det finns ingen enhet, kabel eller gränssnitt som heter \"{s}\"."
        ))
    };
    if let Some(n) = t.nodes.iter().find(|n| n.name == s) {
        return Ok(Item::Node(n.id));
    }
    if let Some((node, iface)) = s.split_once([' ', ':']) {
        let n = t
            .nodes
            .iter()
            .find(|n| n.name == node.trim())
            .ok_or_else(missing)?;
        let iface = iface.trim();
        let (base, vid) = match iface.rsplit_once('.') {
            Some((b, v)) => (b, v.parse::<u16>().ok()),
            None => (iface, None),
        };
        for l in t.links_of(n.id) {
            if port(t, l, n.id) == iface {
                return Ok(Item::Cable(l.id));
            }
            if let Some(v) = vid
                && port(t, l, n.id) == base
                && l.ends_for(n.id)
                    .is_some_and(|(me, _)| me.iface.vlans.iter().any(|x| x.vid == v))
            {
                return Ok(Item::Sub(n.id, l.id, v));
            }
        }
        return Err(missing());
    }
    // `a-b`: namnen kan innehålla bindestreck.
    let hits: Vec<LinkId> = t
        .links
        .iter()
        .filter(|l| {
            let (a, b) = (name(t, l.a.node), name(t, l.b.node));
            s == format!("{a}-{b}") || s == format!("{b}-{a}")
        })
        .map(|l| l.id)
        .collect();
    match hits.as_slice() {
        [one] => Ok(Item::Cable(*one)),
        [] => Err(missing()),
        _ => Err(trf(format!(
            "Det finns flera kablar mellan {s}. Ange porten, t.ex. \"sw1 eth1\"."
        ))),
    }
}

/// Delen som `--fel` i feltestet, när det går.
pub fn fault_spec(t: &Topology, i: Item) -> Option<String> {
    match i {
        Item::Cable(l) => {
            let l = t.link(l)?;
            Some(format!("kabel {}:{}", name(t, l.a.node), port(t, l, l.a.node)))
        }
        Item::Node(n) => {
            let node = t.node(n)?;
            if node.kind.is_switch() {
                Some(format!("switch {}", node.name))
            } else if node.kind == NodeKind::Router {
                Some(format!("router {}", node.name))
            } else {
                None
            }
        }
        Item::Sub(..) => None,
    }
}

/// Ritningen utan delarna. En kabel i ett bond stängs bara av så länge andra
/// kablar i det finns kvar.
pub fn without(t: &Topology, items: &[Item]) -> Topology {
    let mut dead_nodes: BTreeSet<NodeId> = BTreeSet::new();
    let mut dead_links: BTreeSet<LinkId> = BTreeSet::new();
    let mut out = t.clone();
    for i in items {
        match *i {
            Item::Node(n) => {
                dead_nodes.insert(n);
                dead_links.extend(t.links_of(n).map(|l| l.id));
            }
            Item::Cable(l) => {
                dead_links.insert(l);
            }
            Item::Sub(n, l, v) => {
                if let Some(l) = out.link_mut(l) {
                    let ep = if l.a.node == n { &mut l.a } else { &mut l.b };
                    ep.iface.vlans.retain(|s| s.vid != v);
                }
            }
        }
    }
    let mut keep: BTreeSet<LinkId> = BTreeSet::new();
    for g in crate::bond::groups(t) {
        let alive: Vec<LinkId> = g
            .links
            .iter()
            .copied()
            .filter(|l| !dead_links.contains(l))
            .collect();
        if alive.is_empty() {
            continue;
        }
        if g.second.is_none() {
            // Bondets inställningar ligger på den första kabeln.
            keep.extend(g.links.iter().copied());
        } else if dead_links.contains(&g.primary()) {
            // En switch i paret är borta: flytta inställningarna till en kvar.
            let end = t
                .link(g.primary())
                .and_then(|l| l.ends_for(g.a))
                .map(|e| e.0.iface.clone());
            if let (Some(iface), Some(l)) = (end, out.link_mut(alive[0])) {
                let ep = if l.a.node == g.a { &mut l.a } else { &mut l.b };
                ep.iface = iface;
            }
        }
    }
    for l in &mut out.links {
        if dead_links.contains(&l.id) {
            l.a.iface.up = false;
            l.b.iface.up = false;
        }
    }
    out.links.retain(|l| {
        !dead_links.contains(&l.id)
            || (keep.contains(&l.id) && !dead_nodes.contains(&l.a.node) && !dead_nodes.contains(&l.b.node))
    });
    out.nodes.retain(|n| !dead_nodes.contains(&n.id));
    out
}

/// Ritningen som vägspårningen ser den.
fn prepare(original: &Topology, t: &Topology) -> Topology {
    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    // Trådlösa datorer vars accesspunkt försvunnit går över till en annan.
    let mut moved = std::collections::BTreeMap::new();
    for ap in original
        .nodes
        .iter()
        .filter(|n| crate::wifi::ap(n).is_some() && t.node(n.id).is_none())
    {
        for s in crate::wifi::stations(original, ap.id) {
            let next = crate::wifi_roam::targets(original, ap.id, &s.login.ssid)
                .into_iter()
                .find(|x| t.node(x.ap).is_some());
            if let Some(x) = next {
                moved.insert(s.node.name.clone(), x.name);
            }
        }
    }
    let view = crate::wifi_roam::associated(&view, &moved);
    crate::bond::logical(&view).into_owned()
}

/// Ritningen med DHCP-lånen inskrivna: de finns kvar när något går sönder.
fn pinned(t: &Topology) -> Topology {
    let ready = prepare(t, t);
    let leases = Tracer::new(&ready).leases();
    let mut out = t.clone();
    for (link, node, addr, gw) in leases {
        if let Some(l) = out.link_mut(link) {
            let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
            ep.iface.addrs = vec![addr];
            ep.iface.dhcp = false;
        }
        if let (Some(gw), Some(n)) = (gw, out.node_mut(node))
            && n.ns.gateway.trim().is_empty()
        {
            n.ns.gateway = gw.to_string();
        }
    }
    out
}

/// En tjänst att nå.
#[derive(Clone, Debug, PartialEq)]
struct Svc {
    node: NodeId,
    name: String,
    flow: Flow,
}

fn services(t: &Topology) -> Vec<Svc> {
    let mut out = Vec::new();
    for n in &t.nodes {
        for s in &n.ns.services {
            let port = if s.port != 0 { s.port } else { s.kind.port() };
            if port == 0 {
                continue;
            }
            let udp = matches!(s.kind, ServiceKind::Dns | ServiceKind::Radius | ServiceKind::Vpn);
            out.push(Svc {
                node: n.id,
                name: format!("{} {port}", tr(s.kind.label())),
                flow: Flow { udp, port },
            });
        }
        if !n.ns.dhcp_servers.is_empty() {
            out.push(Svc {
                node: n.id,
                name: "DHCP".into(),
                flow: Flow { udp: true, port: 67 },
            });
        }
    }
    out
}

/// Ett prov: från en enhet till en annan, kanske till en tjänst.
#[derive(Clone, Debug)]
struct Probe {
    from: NodeId,
    to: NodeId,
    ip: IpAddr,
    svc: Option<usize>,
}

/// Vägen om provet går fram, som en följd av kablar.
fn run(tr: &mut Tracer, t: &Topology, p: &Probe, flow: Option<Flow>) -> Option<Vec<LinkId>> {
    t.node(p.from)?;
    t.node(p.to)?;
    // Adressen kan ha försvunnit med sitt gränssnitt; en annan duger då.
    let mine = tr.addresses(p.to);
    let ip = if mine.contains(&p.ip) {
        p.ip
    } else {
        *mine.iter().find(|a| a.is_ipv4() == p.ip.is_ipv4())?
    };
    let trace: Trace = tr.trace(p.from, ip, Some(p.to), flow);
    (trace.outcome == Outcome::Reached && trace.hops.last().is_some_and(|h| h.node == p.to))
        .then(|| trace.hops.iter().flat_map(|h| h.links.iter().copied()).collect())
}

/// Enheterna längs vägen.
fn route_names(t: &Topology, from: NodeId, links: &[LinkId]) -> Vec<String> {
    let mut at = from;
    let mut out = vec![name(t, from)];
    for l in links {
        let Some(l) = t.link(*l) else { continue };
        at = l.other(at);
        out.push(name(t, at));
    }
    out
}

/// Enheterna man pratar mellan: datorer och VM:ar med adress, annars även routrar.
fn endpoints(t: &Topology, tr: &Tracer) -> Vec<(NodeId, IpAddr)> {
    let pick = |routers: bool| -> Vec<(NodeId, IpAddr)> {
        t.nodes
            .iter()
            .filter(|n| !n.kind.is_switch() && n.kind != NodeKind::External)
            .filter(|n| routers || (n.kind != NodeKind::Router && n.system().is_none()))
            .filter_map(|n| {
                let a = tr.addresses(n.id);
                let ip = a.iter().find(|a| a.is_ipv4()).or(a.first())?;
                Some((n.id, *ip))
            })
            .collect()
    };
    let ends = pick(false);
    if ends.len() < 2 { pick(true) } else { ends }
}

/// Proven: varje enhet mot varje annan (eller mot två i varje nät när de är
/// många), och varje enhet mot varje tjänst.
fn probes(t: &Topology, tr: &Tracer, svcs: &[Svc], few: bool) -> (Vec<Probe>, bool) {
    let ends = endpoints(t, tr);
    let all = ends.len() * ends.len().saturating_sub(1);
    let sampled = few || all > MAX_PAIRS;
    let mut dests = ends.clone();
    if sampled {
        let mut picked: BTreeSet<NodeId> = BTreeSet::new();
        for s in crate::addressing::l2_segments(t) {
            let here = ends
                .iter()
                .filter(|e| s.ends.iter().any(|x| x.1 == e.0))
                .map(|e| e.0)
                .take(2);
            picked.extend(here);
        }
        dests.retain(|d| picked.contains(&d.0));
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for &(to, ip) in &dests {
        for &(from, _) in &ends {
            if from == to || (sampled && !seen.insert((from.min(to), from.max(to)))) {
                continue;
            }
            out.push(Probe {
                from,
                to,
                ip,
                svc: None,
            });
        }
    }
    for (i, s) in svcs.iter().enumerate() {
        let a = tr.addresses(s.node);
        let Some(&ip) = a.iter().find(|a| a.is_ipv4()).or(a.first()) else {
            continue;
        };
        for &(from, _) in &ends {
            if from != s.node {
                out.push(Probe {
                    from,
                    to: s.node,
                    ip,
                    svc: Some(i),
                });
            }
        }
    }
    (out, sampled)
}

/// Proven som går fram i den hela ritningen, med vägen. Går ett par bara åt
/// det ena hållet provas det.
fn baseline(
    t: &Topology,
    tr: &mut Tracer,
    probes: Vec<Probe>,
    svcs: &[Svc],
    both: bool,
) -> (Vec<(Probe, Vec<LinkId>)>, usize) {
    let mut out = Vec::new();
    let mut dead = 0;
    for p in probes {
        let flow = p.svc.map(|i| svcs[i].flow);
        let mut found = run(tr, t, &p, flow).map(|path| (p.clone(), path));
        if found.is_none() && both && p.svc.is_none() {
            let a = tr.addresses(p.from);
            if let Some(&ip) = a.iter().find(|a| a.is_ipv4()).or(a.first()) {
                let back = Probe {
                    from: p.to,
                    to: p.from,
                    ip,
                    svc: None,
                };
                found = run(tr, t, &back, None).map(|path| (back, path));
            }
        }
        match found {
            Some(f) => out.push(f),
            None => dead += 1,
        }
    }
    (out, dead)
}

/// Ett par (eller en enhet och en tjänst).
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Pair {
    pub from: String,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

impl Pair {
    pub fn text(&self) -> String {
        match &self.service {
            Some(s) => trf(format!("{} till {s} på {}", self.from, self.to)),
            None => trf(format!("{} till {}", self.from, self.to)),
        }
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Rerouted {
    #[serde(flatten)]
    pub pair: Pair,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// Vad som händer.
#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct Impact {
    /// Det som tagits bort.
    pub removed: Vec<String>,
    /// Det som slutar fungera.
    pub lost: Vec<Pair>,
    /// Det som byter väg.
    pub changed: Vec<Rerouted>,
    pub unaffected: usize,
    /// Prov som inte gick fram ens i den hela ritningen.
    pub unreachable_before: usize,
    /// Labbtester som skulle gå sönder.
    pub tests: Vec<String>,
    /// Det som inte räknas med.
    pub notes: Vec<String>,
    /// Enheter som tappar något (för ritytan).
    #[serde(skip)]
    pub hurt: Vec<NodeId>,
}

/// Det vägspårningen inte räknar med för just den här ritningen.
fn notes(t: &Topology) -> Vec<String> {
    let mut out = vec![tr("Tiden det tar att ställa om räknas inte, bara läget efteråt.").to_string()];
    let any = |f: &dyn Fn(&crate::model::Node) -> bool| t.nodes.iter().any(f);
    if any(&|n| n.switch.stp || n.switch.rstp || n.switch.mstp.is_some()) {
        out.push(tr("Räknas inte: vilka portar spanning tree spärrar och vem som blir rot. Vilken ledig väg som helst antas gå.").into());
    }
    if any(&|n| !n.ns.dhcp_servers.is_empty()) {
        out.push(tr("DHCP-lån behålls, som i verkligheten tills de går ut.").into());
    }
    if any(&|n| !crate::wan::uplinks(n).is_empty()) {
        out.push(tr("Räknas inte: hälsokontrollen mot leverantören. Bara att det egna gränssnittet försvinner byter internetlänk.").into());
    }
    if t.sdwan.is_some() {
        out.push(tr("Räknas inte: SD-WAN-agentens mätningar och byte efter SLA.").into());
    }
    if any(&|n| n.ns.routing.evpn.is_some() || !n.switch.vxlans.is_empty() || !n.ns.vxlans.is_empty()) {
        out.push(tr("Räknas inte: om VXLAN-tunnlarnas underlag går. Näten antas hänga ihop så länge enheterna finns.").into());
    }
    if any(&|n| n.ns.routing.pim.is_some()) {
        out.push(tr("Räknas inte: multicast.").into());
    }
    if !t.clusters.is_empty() {
        out.push(tr("Räknas inte: poddar och tjänster i Kubernetes.").into());
    }
    out
}

fn passing(t: &Topology) -> Vec<(u32, String, bool)> {
    labbtest::run(t, None, &labbtest::Net::Off, labbtest::Options::default())
        .into_iter()
        .map(|o| (o.id, o.title().to_string(), o.status == Status::Godkant))
        .collect()
}

/// Vad som händer om `items` försvinner.
pub fn analyze(t: &Topology, items: &[Item]) -> Result<Impact, String> {
    if items.is_empty() {
        return Err(tr("Välj vad som ska försvinna.").into());
    }
    if let Some(i) = items.iter().find(|i| !choices(t).contains(i)) {
        return Err(trf(format!("Delen finns inte i ritningen: {i:?}")));
    }
    let base = pinned(t);
    let whole = prepare(&base, &base);
    let damaged = without(&base, items);
    let broken = prepare(&base, &damaged);
    let svcs = services(&base);
    let mut before = Tracer::new(&whole);
    let (probes, sampled) = probes(&whole, &before, &svcs, false);
    let (ok, dead) = baseline(&whole, &mut before, probes, &svcs, false);
    let mut after = Tracer::new(&broken);
    let mut r = Impact {
        removed: items.iter().map(|i| label(t, *i)).collect(),
        unreachable_before: dead,
        notes: notes(t),
        ..Impact::default()
    };
    if sampled {
        r.notes
            .push(tr("Nätet är stort: två enheter i varje nät provas som mål.").into());
    }
    let mut hurt = BTreeSet::new();
    let gone: BTreeSet<NodeId> = base
        .nodes
        .iter()
        .filter(|n| damaged.node(n.id).is_none())
        .map(|n| n.id)
        .collect();
    for (p, path) in ok {
        // Enheten som försvinner tappar sig själv; det behöver inte sägas.
        if gone.contains(&p.from) || (gone.contains(&p.to) && p.svc.is_none()) {
            continue;
        }
        let pair = Pair {
            from: name(t, p.from),
            to: name(t, p.to),
            service: p.svc.map(|i| svcs[i].name.clone()),
        };
        match run(&mut after, &broken, &p, p.svc.map(|i| svcs[i].flow)) {
            None => {
                hurt.insert(p.from);
                r.lost.push(pair);
            }
            Some(new) if new != path => r.changed.push(Rerouted {
                pair,
                before: route_names(&whole, p.from, &path),
                after: route_names(&broken, p.from, &new),
            }),
            Some(_) => r.unaffected += 1,
        }
    }
    r.hurt = hurt.into_iter().collect();
    let now = passing(&without(t, items));
    for (id, title, ok) in passing(t) {
        if ok && now.iter().any(|x| x.0 == id && !x.2) {
            r.tests.push(title);
        }
    }
    Ok(r)
}

/// En enda felpunkt.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Weak {
    #[serde(skip)]
    pub item: Item,
    pub part: String,
    /// Par av enheter som slutar nå varandra.
    pub pairs: usize,
    /// Tjänster som någon enhet slutar nå.
    pub services: usize,
}

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct WeakPoints {
    pub points: Vec<Weak>,
    /// Antal par och tjänsteprov i den hela ritningen.
    pub tested: usize,
    pub notes: Vec<String>,
}

/// Går igenom varje kabel och enhet. `progress(klara, av)` ropas efter hand;
/// `cancel` avbryter (då blir svaret `None`).
pub fn weak_points(
    t: &Topology,
    progress: &(dyn Fn(usize, usize) + Sync),
    cancel: &AtomicBool,
) -> Option<WeakPoints> {
    let base = pinned(t);
    let whole = prepare(&base, &base);
    let svcs = services(&base);
    let mut before = Tracer::new(&whole);
    let (probes, sampled) = probes(&whole, &before, &svcs, true);
    let (ok, _) = baseline(&whole, &mut before, probes, &svcs, true);
    let parts: Vec<Item> = choices(t)
        .into_iter()
        .filter(|i| !matches!(i, Item::Sub(..)))
        .collect();
    let next = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let found: Mutex<BTreeMap<usize, Weak>> = Mutex::new(BTreeMap::new());
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().min(8));
    std::thread::scope(|scope| {
        for _ in 0..threads.min(parts.len().max(1)) {
            scope.spawn(|| {
                loop {
                    if cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(&item) = parts.get(i) else { break };
                    let damaged = without(&base, &[item]);
                    let broken = prepare(&base, &damaged);
                    let mut after = Tracer::new(&broken);
                    let (mut pairs, mut services) = (0, 0);
                    for (p, _) in &ok {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let gone = |n: NodeId| item == Item::Node(n);
                        if gone(p.from) || (gone(p.to) && p.svc.is_none()) {
                            continue;
                        }
                        if run(&mut after, &broken, p, p.svc.map(|i| svcs[i].flow)).is_none() {
                            match p.svc {
                                Some(_) => services += 1,
                                None => pairs += 1,
                            }
                        }
                    }
                    if pairs + services > 0 {
                        let w = Weak {
                            item,
                            part: label(t, item),
                            pairs,
                            services,
                        };
                        found.lock().unwrap_or_else(|e| e.into_inner()).insert(i, w);
                    }
                    progress(done.fetch_add(1, Ordering::SeqCst) + 1, parts.len());
                }
            });
        }
    });
    if cancel.load(Ordering::SeqCst) {
        return None;
    }
    let mut points: Vec<Weak> = found
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_values()
        .collect();
    points.sort_by(|a, b| {
        (b.pairs + b.services, b.pairs)
            .cmp(&(a.pairs + a.services, a.pairs))
            .then_with(|| a.part.cmp(&b.part))
    });
    let mut notes = notes(t);
    if sampled {
        notes.push(tr("Varje enhet provas mot två enheter i varje nät och mot varje tjänst.").into());
    }
    Some(WeakPoints {
        points,
        tested: ok.len(),
        notes,
    })
}

/// Resultatet som text.
pub fn text(r: &Impact) -> String {
    let mut o = trf(format!("Utan {}:\n", r.removed.join(", ")));
    o.push_str(&trf(format!(
        "{} slutar fungera, {} byter väg, {} påverkas inte.\n",
        r.lost.len(),
        r.changed.len(),
        r.unaffected
    )));
    if !r.lost.is_empty() {
        o.push_str(tr("\nSlutar fungera:\n"));
        for p in &r.lost {
            o.push_str(&format!("  {}\n", p.text()));
        }
    }
    if !r.changed.is_empty() {
        o.push_str(tr("\nByter väg:\n"));
        for c in &r.changed {
            o.push_str(&trf(format!(
                "  {}\n    före: {}\n    efter: {}\n",
                c.pair.text(),
                c.before.join(", "),
                c.after.join(", ")
            )));
        }
    }
    if !r.tests.is_empty() {
        o.push_str(tr("\nLabbtester som går sönder:\n"));
        for x in &r.tests {
            o.push_str(&format!("  {}\n", trl(x)));
        }
    }
    o.push('\n');
    for n in &r.notes {
        o.push_str(&format!("{n}\n"));
    }
    o
}

/// De svaga punkterna som text.
pub fn weak_text(w: &WeakPoints) -> String {
    let mut o = String::new();
    if w.points.is_empty() {
        o.push_str(tr("Inga enda felpunkter: allt har en reservväg.\n"));
    } else {
        o.push_str(&trf(format!(
            "Enda felpunkter ({} par och tjänsteprov i hela ritningen):\n",
            w.tested
        )));
        for p in &w.points {
            o.push_str(&trf(format!(
                "  {}: {} par och {} tjänsteprov slutar fungera\n",
                p.part, p.pairs, p.services
            )));
        }
    }
    o.push('\n');
    for n in &w.notes {
        o.push_str(&format!("{n}\n"));
    }
    o
}

/// Svaret till `natlabb_what_if`.
pub fn mcp_reply(t: &Topology, without: &[String], weak: bool) -> crate::control::Response {
    let fail = |message: String| crate::control::Response {
        ok: false,
        message,
        ..Default::default()
    };
    if without.is_empty() && !weak {
        return fail(tr("Välj vad som ska försvinna.").into());
    }
    let mut message = String::new();
    let mut impact = None;
    if !without.is_empty() {
        let items: Result<Vec<Item>, String> = without.iter().map(|s| parse(t, s)).collect();
        match items.and_then(|i| analyze(t, &i)) {
            Ok(r) => {
                message.push_str(&text(&r));
                impact = Some(r);
            }
            Err(e) => return fail(e),
        }
    }
    let points = weak
        .then(|| weak_points(t, &|_, _| {}, &AtomicBool::new(false)))
        .flatten();
    if let Some(w) = &points {
        message.push_str(&weak_text(w));
    }
    crate::control::Response {
        ok: true,
        message,
        data: serde_json::json!({"impact": impact, "weak_points": points}),
    }
}

#[cfg(test)]
#[path = "vadhanderom_tests.rs"]
mod tests;
