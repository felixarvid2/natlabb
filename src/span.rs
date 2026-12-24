//! Portspegling (SPAN): en switch kopierar trafiken på källportarna till en
//! målport, till exempel en IDS.
//!
//! - I en Linuxbrygga läggs ett `tc`-filter (`matchall` med `mirred mirror`)
//!   på källportens `clsact`-kö, i ingången (`in`) eller utgången (`ut`).
//!   Filtret har en fast och låg prioritet ([`PREF`]), så att 802.1X:s flytt
//!   av EAPOL-ramar körs först. Kabelegenskaperna (`netem`) ligger i en annan
//!   kö och påverkas inte. Målporten bär bara kopiorna: en nftables-tabell
//!   (`bridge natlabb_span_<id>`) stoppar bryggans egen trafik till och från
//!   den, om inte [`Mirror::keep_traffic`] är satt. `mirred` går förbi
//!   bryggan, så kopiorna passerar.
//! - I Open vSwitch blir varje session en `Mirror`-post på bryggan. Open
//!   vSwitch reserverar själv målporten för kopiorna.
//! - Ett bond speglas som en port, under bondets namn.
//!
//! En IDS i IDS-läge som lyssnar på ett gränssnitt kopplat till en målport får
//! det gränssnittet inställt som en ren lyssnarport: promiskuöst, utan ARP och
//! utan IPv6 (se [`taps`]).

use std::collections::BTreeSet;

use crate::bond;
use crate::model::{IdsMode, LinkId, Mirror, Node, NodeId, NodeKind, Topology};
use crate::validate::Severity;

/// Prefixet för nftables-tabellerna och Open vSwitch-posterna.
pub const PREFIX: &str = "natlabb_span_";
/// `tc`-filtrens prioritet. Högre tal körs senare, så 802.1X:s filter (som får
/// en prioritet nära 49152) kommer före.
pub const PREF: &str = "60000";

/// En port i switchen som kan speglas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub name: String,
    /// Namnet, och för ett bond även kablarnas namn.
    pub aliases: Vec<String>,
    /// Vad som sitter i andra änden (`None` för en VXLAN-tunnel).
    pub peer: Option<NodeId>,
    pub link: Option<LinkId>,
    /// Gränssnittet i andra änden.
    pub peer_iface: String,
    pub bond: bool,
}

/// Switchens portar, i namnordning. `t` ska vara ritningen med alla kablar.
pub fn switch_ports(t: &Topology, n: &Node) -> Vec<Port> {
    if !n.kind.is_switch() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut bonded: BTreeSet<LinkId> = BTreeSet::new();
    for g in bond::groups(t) {
        for part in bond::parts(t, &g) {
            if part.node != n.id {
                continue;
            }
            let name = bond::iface_name(t, n.id, part.primary());
            let mut aliases = vec![name.clone()];
            aliases.extend(bond::members(t, &g, n.id).into_iter().map(|m| m.0));
            let other = t.link(part.primary()).map(|l| l.other(n.id));
            bonded.extend(part.links.iter().copied());
            out.push(Port {
                name,
                aliases,
                peer: other,
                link: Some(part.primary()),
                peer_iface: String::new(),
                bond: true,
            });
        }
    }
    for l in t.links_of(n.id).filter(|l| !bonded.contains(&l.id)) {
        let Some((me, peer)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, peer) else {
            continue;
        };
        if p.ifname.is_empty() {
            continue;
        }
        out.push(Port {
            aliases: vec![p.ifname.clone()],
            name: p.ifname,
            peer: Some(peer.node),
            link: Some(l.id),
            peer_iface: peer.iface.name.clone(),
            bond: false,
        });
    }
    for v in &n.switch.vxlans {
        out.push(Port {
            name: v.name.clone(),
            aliases: vec![v.name.clone()],
            peer: None,
            link: None,
            peer_iface: String::new(),
            bond: false,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Porten som heter `name` (eller har en kabel med det namnet).
pub fn find<'a>(ports: &'a [Port], name: &str) -> Option<&'a Port> {
    let name = name.trim();
    ports.iter().find(|p| p.aliases.iter().any(|a| a == name))
}

/// En session som går att bygga, med portnamnen uppslagna.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Sessionens plats i switchens lista.
    pub index: usize,
    /// Källportarna: namn, in och ut. I namnordning.
    pub sources: Vec<(String, bool, bool)>,
    pub target: String,
    pub keep: bool,
}

/// Varför en session inte går att bygga, eller sessionen.
fn resolve(t: &Topology, n: &Node, ports: &[Port], index: usize, m: &Mirror) -> Result<Session, String> {
    let all = &n.switch.mirrors;
    let what = format!("Portspegling {} på `{}`", index + 1, n.name);
    let target = m.target.trim();
    let Some(tp) = find(ports, target) else {
        return Err(format!("{what}: målporten `{target}` finns inte på switchen."));
    };
    if tp.bond {
        return Err(format!(
            "{what}: målporten `{target}` ingår i ett bond och kan inte vara mål."
        ));
    }
    let Some(peer) = tp.peer.and_then(|id| t.node(id)) else {
        return Err(format!("{what}: en tunnel kan inte vara målport."));
    };
    let bridged = |l: LinkId| {
        t.link(l)
            .and_then(|l| l.ends_for(peer.id))
            .is_some_and(|(e, _)| e.iface.bridged)
    };
    if peer.kind.is_switch() || (peer.kind == NodeKind::Host && tp.link.is_some_and(bridged)) {
        return Err(format!(
            "{what}: målporten `{target}` går till `{}`, som skulle skicka kopiorna vidare och kan ge en \
             loop. Målporten ska gå till en enhet som lyssnar.",
            peer.name
        ));
    }
    if peer.kind == NodeKind::External {
        return Err(format!(
            "{what}: målporten får inte vara ett av datorns egna gränssnitt."
        ));
    }
    for (i, other) in all.iter().enumerate() {
        if i != index && find(ports, &other.target).is_some_and(|p| p.name == tp.name) {
            return Err(format!(
                "{what}: målporten `{target}` är redan mål för en annan session."
            ));
        }
        if other
            .sources
            .iter()
            .any(|s| find(ports, &s.port).is_some_and(|p| p.name == tp.name))
        {
            return Err(format!(
                "{what}: målporten `{target}` är också källport. Det ger en loop."
            ));
        }
    }
    let mut sources: Vec<(String, bool, bool)> = Vec::new();
    for s in &m.sources {
        let Some(p) = find(ports, &s.port) else {
            return Err(format!(
                "{what}: källporten `{}` finns inte på switchen.",
                s.port.trim()
            ));
        };
        if p.peer
            .and_then(|id| t.node(id))
            .is_some_and(|x| x.kind == NodeKind::External)
        {
            return Err(format!(
                "{what}: `{}` är ett av datorns egna gränssnitt och speglas inte.",
                p.name
            ));
        }
        let (i, o) = (s.direction.incoming(), s.direction.outgoing());
        match sources.iter_mut().find(|x| x.0 == p.name) {
            Some(x) => {
                x.1 |= i;
                x.2 |= o;
            }
            None => sources.push((p.name.clone(), i, o)),
        }
    }
    sources.sort();
    if m.keep_traffic && n.kind == NodeKind::OvsSwitch {
        return Err(format!(
            "{what}: Open vSwitch reserverar målporten för kopiorna. Stäng av vanlig trafik på målporten."
        ));
    }
    if tp
        .link
        .and_then(|l| t.link(l))
        .and_then(|l| l.ends_for(n.id))
        .is_some_and(|(e, _)| e.iface.dot1x)
    {
        return Err(format!("{what}: målporten `{target}` kan inte kräva 802.1X."));
    }
    Ok(Session {
        index,
        sources,
        target: tp.name.clone(),
        keep: m.keep_traffic,
    })
}

/// Sessionerna på switchen som går att bygga. `t` ska ha alla kablar.
pub fn sessions(t: &Topology, n: &Node) -> Vec<Session> {
    if !n.kind.is_switch() || n.switch.mirrors.is_empty() {
        return Vec::new();
    }
    let ports = switch_ports(t, n);
    n.switch
        .mirrors
        .iter()
        .enumerate()
        .filter(|(_, m)| !m.sources.is_empty())
        .filter_map(|(i, m)| resolve(t, n, &ports, i, m).ok())
        .collect()
}

/// Fel och varningar för portspeglingen i ritningen.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        if n.switch.mirrors.is_empty() {
            continue;
        }
        if !n.kind.is_switch() {
            out.push((
                n.id,
                Severity::Warning,
                format!(
                    "Portspegling på `{}` används bara på en switch och ignoreras.",
                    n.name
                ),
            ));
            continue;
        }
        let ports = switch_ports(t, n);
        for (i, m) in n.switch.mirrors.iter().enumerate() {
            match resolve(t, n, &ports, i, m) {
                Err(e) => out.push((n.id, Severity::Error, e)),
                Ok(s) if s.sources.is_empty() => out.push((
                    n.id,
                    Severity::Warning,
                    format!(
                        "Portspegling {} på `{}` har inga källportar och byggs inte.",
                        i + 1,
                        n.name
                    ),
                )),
                Ok(s) => {
                    let secured = find(&ports, &s.target)
                        .and_then(|p| p.link)
                        .and_then(|l| t.link(l))
                        .and_then(|l| l.ends_for(n.id))
                        .is_some_and(|(e, _)| e.iface.port_security.is_some());
                    if secured && !s.keep {
                        out.push((
                            n.id,
                            Severity::Warning,
                            format!(
                                "Port security på målporten `{}` har ingen verkan: porten tar inte emot något.",
                                s.target
                            ),
                        ));
                    }
                }
            }
        }
    }
    // En IPS sitter inline och kan inte lyssna på en speglad port.
    for n in &t.nodes {
        for s in n.ns.services.iter().filter(|s| crate::ids::is_ids(s)) {
            let iface = crate::ids::iface(s);
            if !on_mirror(t, n.id, &iface) {
                continue;
            }
            if s.ids_mode == IdsMode::Ips && !s.ids_iface.trim().is_empty() {
                out.push((
                    n.id,
                    Severity::Error,
                    format!(
                        "`{}`: en IPS kan inte lyssna på en speglad port ({iface}). Välj IDS-läget.",
                        n.name
                    ),
                ));
            } else if s.ids_mode == IdsMode::Ids
                && t.links_of(n.id)
                    .filter_map(|l| l.ends_for(n.id))
                    .any(|(e, _)| e.iface.name == iface && (!e.iface.addrs.is_empty() || e.iface.dhcp))
            {
                out.push((
                    n.id,
                    Severity::Warning,
                    format!(
                        "`{}`: {iface} lyssnar på en speglad port och behöver ingen adress. Målporten släpper ändå \
                         ingen annan trafik fram.",
                        n.name
                    ),
                ));
            }
        }
    }
    out
}

/// Är gränssnittet `iface` på noden kopplat till en målport?
pub fn on_mirror(t: &Topology, node: NodeId, iface: &str) -> bool {
    t.nodes.iter().filter(|n| n.kind.is_switch()).any(|sw| {
        let sessions = sessions(t, sw);
        !sessions.is_empty()
            && switch_ports(t, sw).iter().any(|p| {
                p.peer == Some(node) && p.peer_iface == iface && sessions.iter().any(|s| s.target == p.name)
            })
    })
}

/// Lyssnargränssnitten bakom switchen `sw`: IDS-enheten och dess gränssnitt.
pub fn taps(t: &Topology, sw: &Node) -> Vec<(NodeId, String)> {
    let sessions = sessions(t, sw);
    let mut out: Vec<(NodeId, String)> = switch_ports(t, sw)
        .into_iter()
        .filter(|p| sessions.iter().any(|s| s.target == p.name))
        .filter_map(|p| {
            let n = t.node(p.peer?)?;
            let listens = n.ns.services.iter().any(|s| {
                crate::ids::is_ids(s) && s.ids_mode == IdsMode::Ids && crate::ids::iface(s) == p.peer_iface
            });
            (n.creates_netns() && listens && crate::ids::iface_ok(&p.peer_iface))
                .then(|| (n.id, p.peer_iface.clone()))
        })
        .collect();
    out.sort();
    out
}

/// Det som byggs för switchen. Ändras det byggs speglingen om.
pub fn signature(t: &Topology, sw: &Node) -> String {
    format!("{:?} {:?}", sessions(t, sw), taps(t, sw))
}

// ------------------------------------------------------------ Linuxbryggan

pub fn table_name(id: NodeId) -> String {
    format!("{PREFIX}{id}")
}

/// Stoppar bryggans egen trafik till och från målportarna. Tom utan sådana.
pub fn script(id: NodeId, targets: &[String]) -> String {
    if targets.is_empty() {
        return String::new();
    }
    let table = table_name(id);
    let rules = |key: &str| -> String {
        targets
            .iter()
            .map(|p| format!("    {key} \"{p}\" counter drop\n"))
            .collect()
    };
    let (input, output) = (rules("iifname"), rules("oifname"));
    format!(
        "add table bridge {table}\n\
         delete table bridge {table}\n\
         table bridge {table} {{\n\
         \x20 chain prerouting {{\n\
         \x20   type filter hook prerouting priority -340; policy accept;\n\
         {input}\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -340; policy accept;\n\
         {output}\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority -340; policy accept;\n\
         {output}\
         \x20 }}\n\
         }}\n"
    )
}

/// Portarna i ett regelverk, om texten är exakt ett från [`script`].
pub fn parse_script(text: &str) -> Option<Vec<String>> {
    let id: NodeId = text
        .lines()
        .next()?
        .strip_prefix("add table bridge ")?
        .strip_prefix(PREFIX)?
        .parse()
        .ok()?;
    let mut ports: Vec<String> = Vec::new();
    for l in text.lines().map(str::trim) {
        if let Some(p) = l
            .strip_prefix("iifname \"")
            .and_then(|r| r.strip_suffix("\" counter drop"))
        {
            ports.push(p.to_string());
        }
    }
    (ports.iter().all(|p| crate::dot1x::iface_ok(p)) && !ports.is_empty() && script(id, &ports) == text)
        .then_some(ports)
}

/// Är `script` borttagningen av en av tabellerna?
pub fn delete_ok(script: &str) -> bool {
    script
        .strip_prefix("delete table bridge ")
        .and_then(|t| t.strip_prefix(PREFIX))
        .is_some_and(|n| n.parse::<u32>().is_ok())
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Källporten, riktningen (`ingress` eller `egress`) och målen dit kopiorna går.
pub fn filters(sessions: &[Session]) -> Vec<(String, &'static str, Vec<String>)> {
    let mut map: std::collections::BTreeMap<(String, &'static str), BTreeSet<String>> = Default::default();
    for s in sessions {
        for (port, i, o) in &s.sources {
            for (on, dir) in [(*i, "ingress"), (*o, "egress")] {
                if on {
                    map.entry((port.clone(), dir))
                        .or_default()
                        .insert(s.target.clone());
                }
            }
        }
    }
    map.into_iter()
        .map(|((p, d), t)| (p, d, t.into_iter().collect()))
        .collect()
}

/// Ett kommando i speglingen: argv och om fel ska ignoreras.
pub type Command = (Vec<String>, bool);

fn filter_del(port: &str, dir: &str) -> Vec<String> {
    argv(&["tc", "filter", "del", "dev", port, dir, "pref", PREF])
}

/// Kommandona som bygger speglingen på switchen.
pub fn up(t: &Topology, sw: &Node) -> Vec<Command> {
    let sessions = sessions(t, sw);
    let mut out = Vec::new();
    if sw.kind == NodeKind::OvsSwitch {
        for s in &sessions {
            out.push((ovs_remove(&sw.name, sw.id, s.index), true));
            out.push((ovs_create(&sw.name, sw.id, s), false));
        }
        return out;
    }
    let closed: Vec<String> = sessions
        .iter()
        .filter(|s| !s.keep)
        .map(|s| s.target.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let rules = script(sw.id, &closed);
    if !rules.is_empty() {
        out.push((argv(&["nft", &rules]), false));
    }
    let mut ready: BTreeSet<String> = BTreeSet::new();
    for (port, dir, targets) in filters(&sessions) {
        if ready.insert(port.clone()) {
            // Kön kan redan finnas (802.1X använder samma).
            out.push((argv(&["tc", "qdisc", "add", "dev", &port, "clsact"]), true));
        }
        out.push((filter_del(&port, dir), true));
        let mut a = argv(&["tc", "filter", "add", "dev", &port, dir, "pref", PREF, "matchall"]);
        for to in &targets {
            a.extend(argv(&["action", "mirred", "egress", "mirror", "dev", to]));
        }
        out.push((a, false));
    }
    out
}

/// Kommandona som tar bort speglingen. `shared` är portarna vars `clsact`-kö
/// någon annan (802.1X) använder.
pub fn down(t: &Topology, sw: &Node, shared: &[String]) -> Vec<Command> {
    let sessions = sessions(t, sw);
    let mut out = Vec::new();
    if sw.kind == NodeKind::OvsSwitch {
        for s in &sessions {
            out.push((ovs_remove(&sw.name, sw.id, s.index), true));
        }
        return out;
    }
    let mut ports: BTreeSet<String> = BTreeSet::new();
    for (port, dir, _) in filters(&sessions) {
        out.push((filter_del(&port, dir), true));
        ports.insert(port);
    }
    for port in ports.iter().filter(|p| !shared.contains(p)) {
        out.push((argv(&["tc", "qdisc", "del", "dev", port, "clsact"]), true));
    }
    if sessions.iter().any(|s| !s.keep) {
        out.push((
            argv(&["nft", &format!("delete table bridge {}", table_name(sw.id))]),
            true,
        ));
    }
    out
}

/// Kommandona (i enhetens namnrymd) som gör gränssnittet till lyssnarport,
/// eller ställer tillbaka det.
pub fn tap_commands(iface: &str, ipv6: bool, on: bool) -> Vec<Command> {
    let (arp, promisc, off6) = if on {
        ("off", "on", "1")
    } else {
        ("on", "off", "0")
    };
    let mut out = vec![(
        argv(&["ip", "link", "set", iface, "arp", arp, "promisc", promisc]),
        !on,
    )];
    if ipv6 {
        out.push((
            argv(&[
                "sysctl",
                "-w",
                &format!("net.ipv6.conf.{iface}.disable_ipv6={off6}"),
            ]),
            true,
        ));
    }
    out
}

// ------------------------------------------------------------ Open vSwitch

fn mirror_name(id: NodeId, index: usize) -> String {
    format!("{PREFIX}{id}_{index}")
}

fn ovs_remove(br: &str, id: NodeId, index: usize) -> Vec<String> {
    let name = mirror_name(id, index);
    argv(&[
        "ovs-vsctl",
        "--",
        "--id=@m",
        "get",
        "Mirror",
        &name,
        "--",
        "remove",
        "Bridge",
        br,
        "mirrors",
        "@m",
    ])
}

fn ovs_create(br: &str, id: NodeId, s: &Session) -> Vec<String> {
    let mut a = argv(&["ovs-vsctl"]);
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    for (i, (port, inc, out)) in s.sources.iter().enumerate() {
        a.extend(argv(&["--", &format!("--id=@s{i}"), "get", "Port", port]));
        if *inc {
            incoming.push(format!("@s{i}"));
        }
        if *out {
            outgoing.push(format!("@s{i}"));
        }
    }
    a.extend(argv(&["--", "--id=@t", "get", "Port", &s.target]));
    a.extend(argv(&["--", "--id=@m", "create", "Mirror"]));
    a.push(format!("name={}", mirror_name(id, s.index)));
    if !incoming.is_empty() {
        a.push(format!("select_src_port={}", incoming.join(",")));
    }
    if !outgoing.is_empty() {
        a.push(format!("select_dst_port={}", outgoing.join(",")));
    }
    a.extend(argv(&[
        "output_port=@t",
        "--",
        "add",
        "Bridge",
        br,
        "mirrors",
        "@m",
    ]));
    a
}

/// Bryggan och portarna i ett `ovs-vsctl`-kommando (utan programnamnet), om det
/// är exakt ett av speglingens: att lägga till en `Mirror` eller ta bort den.
pub fn parse_ovs(args: &[String]) -> Option<(String, Vec<String>)> {
    let full: Vec<String> = std::iter::once("ovs-vsctl".to_string())
        .chain(args.iter().cloned())
        .collect();
    let name_of = |s: &str| -> Option<(NodeId, usize)> {
        let (id, index) = s.strip_prefix(PREFIX)?.split_once('_')?;
        Some((id.parse().ok()?, index.parse().ok()?))
    };
    let segments: Vec<&[String]> = args.split(|a| a == "--").filter(|s| !s.is_empty()).collect();
    let last = segments.last()?;
    let [verb, table, br, column, value] = last else {
        return None;
    };
    if table != "Bridge" || column != "mirrors" || value != "@m" || !crate::dot1x::iface_ok(br) {
        return None;
    }
    if verb == "remove" {
        let [_, _, _, name] = segments.first()? else {
            return None;
        };
        let (id, index) = name_of(name)?;
        return (ovs_remove(br, id, index) == full).then(|| (br.clone(), Vec::new()));
    }
    let create = segments.get(segments.len().checked_sub(2)?)?;
    let [_, _, _, name, columns @ ..] = create else {
        return None;
    };
    let (id, index) = name_of(name.strip_prefix("name=")?)?;
    let mut ports = Vec::new();
    for s in &segments[..segments.len() - 2] {
        let [_, get, port_table, port] = s else {
            return None;
        };
        if get != "get" || port_table != "Port" || !crate::dot1x::iface_ok(port) {
            return None;
        }
        ports.push(port.clone());
    }
    let target = ports.pop()?;
    let listed = |prefix: &str| -> Vec<String> {
        columns
            .iter()
            .find_map(|c| c.strip_prefix(prefix))
            .map(|l| l.split(',').map(String::from).collect())
            .unwrap_or_default()
    };
    let (inc, out) = (listed("select_src_port="), listed("select_dst_port="));
    let session = Session {
        index,
        sources: ports
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let r = format!("@s{i}");
                (p.clone(), inc.contains(&r), out.contains(&r))
            })
            .collect(),
        target: target.clone(),
        keep: false,
    };
    if ovs_create(br, id, &session) != full {
        return None;
    }
    ports.push(target);
    Some((br.clone(), ports))
}

/// Målportens räknare (sända ramar och byte) i värden.
pub fn counter_paths(port: &str) -> [String; 2] {
    ["tx_packets", "tx_bytes"].map(|f| format!("/sys/class/net/{port}/statistics/{f}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MirrorDirection, MirrorSource};

    fn lab(kind: NodeKind) -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let sw = t.add_node(kind, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "br0".into();
        let mut ids = 0;
        for name in ["a", "b", "ids"] {
            let n = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            t.node_mut(n).unwrap().name = name.into();
            let l = t.add_link(sw, n);
            let l = t.link_mut(l).unwrap();
            l.a.iface.name = format!("v-{name}");
            l.b.iface.name = "eth0".into();
            ids = n;
        }
        t.node_mut(sw).unwrap().switch.mirrors = vec![Mirror {
            sources: vec![
                MirrorSource {
                    port: "v-b".into(),
                    direction: MirrorDirection::In,
                },
                MirrorSource {
                    port: "v-a".into(),
                    direction: MirrorDirection::Both,
                },
            ],
            target: "v-ids".into(),
            keep_traffic: false,
        }];
        (t, sw, ids)
    }

    fn lines(c: &[Command]) -> Vec<String> {
        c.iter().map(|c| c.0.join(" ")).collect()
    }

    #[test]
    fn linux_bygger_filter_och_sparr_och_tar_bort_dem() {
        let (t, sw, _) = lab(NodeKind::Switch);
        let n = t.node(sw).unwrap();
        let up = lines(&up(&t, n));
        assert!(up[0].starts_with("nft add table bridge natlabb_span_"));
        assert_eq!(
            up.iter().filter(|l| l.contains("filter add")).collect::<Vec<_>>(),
            [
                "tc filter add dev v-a egress pref 60000 matchall action mirred egress mirror dev v-ids",
                "tc filter add dev v-a ingress pref 60000 matchall action mirred egress mirror dev v-ids",
                "tc filter add dev v-b ingress pref 60000 matchall action mirred egress mirror dev v-ids",
            ]
        );
        assert!(parse_script(&script(sw, &["v-ids".into()])).is_some());
        assert!(parse_script("add table bridge natlabb_span_1\nflush ruleset\n").is_none());
        // En port med 802.1X behåller sin kö.
        let down = lines(&down(&t, n, &["v-a".into()]));
        assert!(
            down.contains(&"tc qdisc del dev v-b clsact".to_string()),
            "{down:?}"
        );
        assert!(
            !down.contains(&"tc qdisc del dev v-a clsact".to_string()),
            "{down:?}"
        );
        assert!(down.last().unwrap().contains("delete table bridge"));
    }

    #[test]
    fn open_vswitch_far_en_mirror_som_kanns_igen() {
        let (t, sw, _) = lab(NodeKind::OvsSwitch);
        let n = t.node(sw).unwrap();
        for (a, _) in up(&t, n) {
            let (br, _) = parse_ovs(&a[1..]).unwrap_or_else(|| panic!("{a:?}"));
            assert_eq!(br, "br0");
        }
        let mut a = up(&t, n)[1].0.clone();
        a.push("select_all=true".into());
        assert!(parse_ovs(&a[1..]).is_none());
        let a: Vec<String> = up(&t, n)[1]
            .0
            .iter()
            .map(|s| s.replace("natlabb_span_", "egen_"))
            .collect();
        assert!(parse_ovs(&a[1..]).is_none());
    }

    #[test]
    fn felaktiga_sessioner_rapporteras() {
        let errors = |f: &dyn Fn(&mut Mirror)| {
            let (mut t, sw, _) = lab(NodeKind::Switch);
            f(&mut t.node_mut(sw).unwrap().switch.mirrors[0]);
            let p = problems(&t);
            assert!(sessions(&t, t.node(sw).unwrap()).is_empty() || p.is_empty());
            p.iter().map(|p| p.2.clone()).collect::<String>()
        };
        assert!(errors(&|_| {}).is_empty());
        assert!(errors(&|m| m.target = "v-a".into()).contains("också källport"));
        assert!(errors(&|m| m.target = "v-x".into()).contains("finns inte"));
        assert!(errors(&|m| m.sources[0].port = "v-x".into()).contains("finns inte"));
        let (mut t, sw, _) = lab(NodeKind::Switch);
        let copy = t.node(sw).unwrap().switch.mirrors[0].clone();
        t.node_mut(sw).unwrap().switch.mirrors.push(copy);
        assert!(problems(&t)[0].2.contains("redan mål"));
        assert!(sessions(&t, t.node(sw).unwrap()).is_empty());
        // Målet går till en annan switch: en loop.
        let (mut t, sw, _) = lab(NodeKind::Switch);
        let other = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let l = t.add_link(sw, other);
        t.link_mut(l).unwrap().a.iface.name = "v-sw".into();
        t.node_mut(sw).unwrap().switch.mirrors[0].target = "v-sw".into();
        assert!(problems(&t)[0].2.contains("loop"));
        // Open vSwitch kan inte dela målporten.
        let (mut t, sw, _) = lab(NodeKind::OvsSwitch);
        t.node_mut(sw).unwrap().switch.mirrors[0].keep_traffic = true;
        assert!(problems(&t)[0].2.contains("reserverar"));
    }

    #[test]
    fn ids_lyssnar_pa_den_speglade_porten() {
        let (mut t, sw, ids) = lab(NodeKind::Switch);
        assert!(taps(&t, t.node(sw).unwrap()).is_empty());
        t.node_mut(ids).unwrap().ns.services = vec![crate::model::Service {
            kind: crate::model::ServiceKind::Ids,
            engine: crate::model::ServiceEngine::Suricata,
            ids_rules: crate::ids::default_rules(),
            ..Default::default()
        }];
        assert_eq!(taps(&t, t.node(sw).unwrap()), [(ids, "eth0".to_string())]);
        assert!(problems(&t).is_empty(), "{:?}", problems(&t));
        t.node_mut(ids).unwrap().ns.services[0].ids_mode = IdsMode::Ips;
        t.node_mut(ids).unwrap().ns.services[0].ids_iface = "eth0".into();
        assert!(problems(&t)[0].2.contains("IPS kan inte lyssna"));
        assert!(taps(&t, t.node(sw).unwrap()).is_empty());
    }

    #[test]
    fn gamla_labbfiler_lases_och_skrivs_utan_faltet() {
        let (mut t, sw, _) = lab(NodeKind::Switch);
        let json = serde_json::to_string(&t).unwrap();
        assert!(json.contains("\"mirrors\""));
        t.node_mut(sw).unwrap().switch.mirrors.clear();
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("\"mirrors\""));
        assert_eq!(serde_json::from_str::<Topology>(&json).unwrap(), t);
    }
}
