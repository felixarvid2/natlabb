//! Spanning tree: inställningar, loopar och det avlästa läget.
//!
//! Inställningarna sitter på switchen (`SwitchConfig`) och porten (`Iface`).
//! Kärnans Linuxbrygga har bara STP; RSTP gör Nätlabb själv där
//! (`crate::rstpd`). Open vSwitch har båda.
//!
//! En loop utan spanning tree ger en broadcaststorm på den riktiga datorn.
//! [`unprotected_loops`] hittar kablarna i sådana loopar: `validate` varnar,
//! spårningen säger att inget kommer fram och planen stryper dem (se
//! [`STORM_RATE_KBIT`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{LinkId, NodeId, NodeKind, SwitchConfig, Topology};
use crate::netem::Netem;

/// Bandbredden (kbit/s) som kablarna i en loop utan spanning tree stryps till,
/// så att en storm inte tar all processortid.
pub const STORM_RATE_KBIT: u32 = 1000;

/// Kortaste och längsta forward delay i sekunder.
pub const FORWARD_DELAY: std::ops::RangeInclusive<u8> = 4..=30;

/// Bryggprioritetens steg och största värde.
pub const PRIORITY_STEP: u16 = 4096;
pub const PRIORITY_MAX: u16 = 61440;

/// Portprioritetens steg och största värde (standardvärdet är 128).
pub const PORT_PRIORITY_STEP: u8 = 16;
pub const PORT_PRIORITY_MAX: u8 = 240;

/// Längsta väntan på ett meddelande från roten, anpassad till forward delay
/// (standardens villkor är 2 * (forward delay - 1) >= max age).
fn max_age(forward_delay: u8) -> u32 {
    (2 * (u32::from(forward_delay) - 1)).min(20)
}

/// Tilläggen till `ip link add ... type bridge`.
pub fn bridge_args(s: &SwitchConfig) -> Vec<String> {
    let mut a = Vec::new();
    // Med RSTP körs bryggan utan kärnans STP; se `crate::rstpd`.
    if !s.stp || s.rstp {
        return a;
    }
    a.extend(["stp_state".to_string(), "1".to_string()]);
    if let Some(p) = s.priority {
        a.extend(["priority".to_string(), p.to_string()]);
    }
    if let Some(d) = s.forward_delay {
        // Kärnan räknar i hundradels sekunder.
        a.extend(["forward_delay".to_string(), (u32::from(d) * 100).to_string()]);
        a.extend(["max_age".to_string(), (max_age(d) * 100).to_string()]);
    }
    a
}

/// Kolumnerna till `ovs-vsctl set bridge NAMN`.
pub fn ovs_bridge_args(s: &SwitchConfig) -> Vec<String> {
    let mut a = Vec::new();
    if !s.stp {
        return a;
    }
    let p = if s.rstp { "rstp" } else { "stp" };
    a.push(format!("{p}_enable=true"));
    if let Some(v) = s.priority {
        a.push(format!("other_config:{p}-priority={v}"));
    }
    if let Some(d) = s.forward_delay {
        a.push(format!("other_config:{p}-forward-delay={d}"));
        a.push(format!("other_config:{p}-max-age={}", max_age(d)));
    }
    a
}

/// Kommandona som ställer in en ports kostnad och prioritet.
pub fn port_argv(
    kind: NodeKind,
    rstp: bool,
    port: &str,
    cost: Option<u32>,
    priority: Option<u8>,
) -> Vec<Vec<String>> {
    let s = |a: &[&str]| a.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    if cost.is_none() && priority.is_none() {
        return Vec::new();
    }
    if kind == NodeKind::OvsSwitch {
        let p = if rstp { "rstp" } else { "stp" };
        let mut a = s(&["ovs-vsctl", "set", "port", port]);
        if let Some(c) = cost {
            a.push(format!("other_config:{p}-path-cost={c}"));
        }
        if let Some(v) = priority {
            a.push(format!("other_config:{p}-port-priority={v}"));
        }
        return vec![a];
    }
    let mut out = Vec::new();
    if let Some(c) = cost {
        out.push(s(&["bridge", "link", "set", "dev", port, "cost", &c.to_string()]));
    }
    if let Some(v) = priority {
        // Linuxbryggans portprioritet är 0 till 63 (standard 32).
        out.push(s(&[
            "bridge",
            "link",
            "set",
            "dev",
            port,
            "priority",
            &(v / 4).to_string(),
        ]));
    }
    out
}

// ------------------------------------------------------------------ loopar

/// En kabel mellan två bryggor (switchar, och värdars bryggor).
struct Edge {
    link: LinkId,
    a: NodeId,
    b: NodeId,
}

/// Kablarna mellan bryggor där båda ändarna är påslagna. Ett bond är en kabel.
fn edges(t: &Topology) -> Vec<Edge> {
    let logical = crate::bond::logical(t);
    logical
        .links
        .iter()
        .filter(|l| l.a.node != l.b.node && l.a.iface.up && l.b.iface.up)
        .filter(|l| {
            [&l.a, &l.b].iter().all(|e| {
                t.node(e.node)
                    .is_some_and(|n| n.kind.is_switch() || (n.kind == NodeKind::Host && e.iface.bridged))
            })
        })
        .map(|l| Edge {
            link: l.id,
            a: l.a.node,
            b: l.b.node,
        })
        .collect()
}

/// Noderna som nås från `from` längs `edges` (utom kabeln `without`).
fn reach(edges: &[&Edge], from: NodeId, without: Option<LinkId>) -> BTreeSet<NodeId> {
    let mut seen = BTreeSet::from([from]);
    let mut todo = vec![from];
    while let Some(n) = todo.pop() {
        for e in edges.iter().filter(|e| Some(e.link) != without) {
            let other = if e.a == n {
                e.b
            } else if e.b == n {
                e.a
            } else {
                continue;
            };
            if seen.insert(other) {
                todo.push(other);
            }
        }
    }
    seen
}

fn has_stp(t: &Topology, n: NodeId) -> bool {
    t.node(n).is_some_and(|n| n.kind.is_switch() && n.switch.stp)
}

/// Kablarna i loopar som spanning tree inte bryter: en ring utan någon switch
/// med STP, eller en ring med en Open vSwitch utan STP (den släpper inte
/// igenom de andras BPDU:er, så de ser aldrig ringen). Linuxbryggor utan STP
/// skickar dem vidare.
pub fn unprotected_loops(t: &Topology) -> BTreeSet<LinkId> {
    let all = edges(t);
    let every: Vec<&Edge> = all.iter().collect();
    let plain: Vec<&Edge> = all
        .iter()
        .filter(|e| !has_stp(t, e.a) && !has_stp(t, e.b))
        .collect();
    // På en ring: ändarna hänger ihop även utan kabeln.
    let on_ring = |set: &[&Edge], e: &Edge| reach(set, e.a, Some(e.link)).contains(&e.b);
    let mut out: BTreeSet<LinkId> = plain
        .iter()
        .filter(|e| on_ring(&plain, e))
        .map(|e| e.link)
        .collect();
    let blind = |n: NodeId| {
        t.node(n)
            .is_some_and(|n| n.kind == NodeKind::OvsSwitch && !n.switch.stp)
    };
    let ring: Vec<&Edge> = every.iter().copied().filter(|e| on_ring(&every, e)).collect();
    for e in &ring {
        let part = reach(&ring, e.a, None);
        if part.iter().any(|n| blind(*n)) && part.iter().any(|n| has_stp(t, *n)) {
            out.insert(e.link);
        }
    }
    out
}

/// Bryggorna på kablarna `links`, för meddelanden.
pub fn switches_of(t: &Topology, links: &BTreeSet<LinkId>) -> Vec<NodeId> {
    let mut v: BTreeSet<NodeId> = BTreeSet::new();
    for l in links.iter().filter_map(|l| t.link(*l)) {
        v.extend([l.a.node, l.b.node]);
    }
    v.into_iter().collect()
}

/// Når stormen från en oskyddad loop någon av kablarna `path`, alltså sitter
/// loopen i samma lager 2-nät av bryggor?
pub fn storm_reaches(t: &Topology, path: &[LinkId]) -> bool {
    let loops = unprotected_loops(t);
    if loops.is_empty() {
        return false;
    }
    let all = edges(t);
    let every: Vec<&Edge> = all.iter().collect();
    let looped: BTreeSet<NodeId> = switches_of(t, &loops).into_iter().collect();
    path.iter().filter_map(|l| t.link(*l)).any(|l| {
        [l.a.node, l.b.node].iter().any(|n| {
            t.node(*n).is_some_and(|x| x.kind.is_switch())
                && reach(&every, *n, None).iter().any(|m| looped.contains(m))
        })
    })
}

/// Kabelns egenskaper som de sätts i kärnan: kabelns egna, och en strypning
/// när den sitter i en oskyddad loop.
pub fn effective_netem(t: &Topology, loops: &BTreeSet<LinkId>, link: LinkId) -> Option<Netem> {
    let own = t.link(link).and_then(|l| l.netem_active());
    if !loops.contains(&link) {
        return own;
    }
    let mut n = own.unwrap_or_default();
    n.rate_kbit = match n.rate_kbit {
        0 => STORM_RATE_KBIT,
        r => r.min(STORM_RATE_KBIT),
    };
    Some(n)
}

// ------------------------------------------------------------------ liveinfo

/// En ports läge enligt spanning tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub name: String,
    /// `forwarding`, `blocking`, `listening`, `learning`, `discarding` ...
    pub state: String,
}

impl Port {
    pub fn label(&self) -> &str {
        state_label(&self.state)
    }
}

/// Svenskt namn på ett porttillstånd.
pub fn state_label(state: &str) -> &str {
    match state {
        "forwarding" => "vidarebefordrar",
        "blocking" | "discarding" => "spärrad",
        "listening" => "lyssnar",
        "learning" => "lär sig",
        "disabled" => "avstängd",
        other => other,
    }
}

/// Spärrar porten trafiken?
pub fn is_blocked(state: &str) -> bool {
    matches!(state, "blocking" | "discarding")
}

/// En bryggas läge.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bridge {
    /// Rotbryggans MAC-adress (`aa:bb:..`), tom om den inte syns.
    pub root: String,
    /// Är den här bryggan rot?
    pub is_root: bool,
    pub ports: Vec<Port>,
}

/// `1.a:2...` (kärnan utelämnar nollor) blir `01:0a:02:...`.
fn mac(s: &str) -> String {
    s.split(':')
        .map(|p| format!("{p:0>2}"))
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_lowercase()
}

/// `ovs-appctl stp/show NAMN` eller `rstp/show NAMN`.
pub fn ovs_show_argv(rstp: bool, bridge: &str) -> Vec<String> {
    let cmd = if rstp { "rstp/show" } else { "stp/show" };
    ["ovs-appctl", cmd, bridge].map(String::from).to_vec()
}

/// Linuxbryggorna ur `ip -d -j link show` (datorns egen namnrymd).
///
/// Bryggans eget `root_id` går inte att lita på (iproute2 skriver bryggans
/// eget id där), så rotporten avgör om bryggan är rot och portarna säger
/// vilken roten är.
pub fn parse_links(json: &str) -> BTreeMap<String, Bridge> {
    let all: Vec<serde_json::Value> = serde_json::from_str(json).unwrap_or_default();
    let mut out: BTreeMap<String, Bridge> = BTreeMap::new();
    let id = |v: &serde_json::Value| v.as_str().and_then(|v| v.split_once('.')).map(|x| mac(x.1));
    for l in &all {
        let info = &l["linkinfo"];
        let Some(name) = l["ifname"].as_str() else {
            continue;
        };
        if info["info_kind"] == "bridge" && info["info_data"]["stp_state"].as_u64() > Some(0) {
            let d = &info["info_data"];
            let b = out.entry(name.to_string()).or_default();
            b.is_root = d["root_port"].as_u64() == Some(0);
            if b.is_root {
                b.root = id(&d["bridge_id"]).unwrap_or_default();
            }
        }
        let data = &info["info_slave_data"];
        if info["info_slave_kind"] == "bridge"
            && let (Some(master), Some(state)) = (l["master"].as_str(), data["state"].as_str())
        {
            let b = out.entry(master.to_string()).or_default();
            if !b.is_root
                && let Some(root) = id(&data["root_id"])
            {
                b.root = root;
            }
            b.ports.push(Port {
                name: name.to_string(),
                state: state.to_string(),
            });
        }
    }
    out
}

/// Portens namn på switchens ände av en kabel (ett bond heter som bondet).
pub fn port_name(t: &Topology, link: LinkId, node: NodeId) -> Option<String> {
    if let Some(p) = crate::bond::part_of(t, link, node) {
        return Some(crate::bond::iface_name(t, node, p.primary()));
    }
    let l = t.link(link)?;
    let (own, peer) = l.ends_for(node)?;
    t.placement(own, peer).map(|p| p.ifname)
}

/// Portens avlästa läge, om switchen kör spanning tree och har lästs av.
pub fn port_state<'a>(
    t: &Topology,
    live: &'a BTreeMap<String, Bridge>,
    link: LinkId,
    node: NodeId,
) -> Option<&'a Port> {
    let n = t.node(node).filter(|n| n.kind.is_switch())?;
    let b = live.get(&n.name)?;
    let port = port_name(t, link, node)?;
    b.ports.iter().find(|p| p.name == port)
}

/// En brygga ur `ovs-appctl stp/show` eller `rstp/show`.
pub fn parse_ovs(out: &str) -> Bridge {
    let mut b = Bridge::default();
    let (mut in_root, mut in_table) = (false, false);
    for l in out.lines() {
        let t = l.trim();
        if t.starts_with("Root ID") {
            in_root = true;
        } else if t.starts_with("Bridge ID") {
            in_root = false;
        } else if t.starts_with("----------") {
            in_table = true;
        } else if t == "This bridge is the root" {
            b.is_root = true;
        } else if in_root && let Some(m) = t.strip_prefix("stp-system-id") {
            b.root = mac(m.trim());
        } else if in_table {
            let mut w = t.split_whitespace();
            if let (Some(name), Some(_role), Some(state)) = (w.next(), w.next(), w.next()) {
                b.ports.push(Port {
                    name: name.to_string(),
                    state: state.to_ascii_lowercase(),
                });
            }
        }
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tre switchar i en triangel.
    fn triangle(kinds: [NodeKind; 3], stp: [bool; 3]) -> Topology {
        let mut t = Topology::default();
        let ids: Vec<NodeId> = (0..3).map(|i| t.add_node(kinds[i], [0.0, 0.0])).collect();
        for i in 0..3 {
            t.node_mut(ids[i]).unwrap().switch.stp = stp[i];
            t.add_link(ids[i], ids[(i + 1) % 3]);
        }
        t
    }

    #[test]
    fn loopar() {
        use NodeKind::{OvsSwitch as O, Switch as S};
        assert_eq!(unprotected_loops(&triangle([S; 3], [false; 3])).len(), 3);
        // En brygga med STP räcker när de andra skickar BPDU:erna vidare ...
        assert!(unprotected_loops(&triangle([S; 3], [true, false, false])).is_empty());
        // ... men inte när en Open vSwitch utan STP sitter i ringen.
        assert_eq!(
            unprotected_loops(&triangle([S, O, S], [true, false, true])).len(),
            3
        );
        assert!(unprotected_loops(&triangle([O; 3], [true; 3])).is_empty());
        // En avstängd port bryter ringen.
        let mut t = triangle([S; 3], [false; 3]);
        t.links[0].a.iface.up = false;
        assert!(unprotected_loops(&t).is_empty());
        // Ett bond är ingen loop.
        let mut t = Topology::default();
        let a = t.add_node(S, [0.0, 0.0]);
        let b = t.add_node(S, [0.0, 0.0]);
        t.add_link(a, b);
        t.add_link(a, b);
        assert_eq!(unprotected_loops(&t).len(), 2);
        crate::bond::set(&mut t, a, b, Some(crate::bond::BondMode::Lacp)).unwrap();
        assert!(unprotected_loops(&t).is_empty());
    }

    #[test]
    fn kommandon() {
        let mut s = SwitchConfig {
            stp: true,
            priority: Some(4096),
            forward_delay: Some(4),
            ..SwitchConfig::default()
        };
        assert_eq!(
            bridge_args(&s).join(" "),
            "stp_state 1 priority 4096 forward_delay 400 max_age 600"
        );
        s.rstp = true;
        assert_eq!(
            ovs_bridge_args(&s).join(" "),
            "rstp_enable=true other_config:rstp-priority=4096 other_config:rstp-forward-delay=4 other_config:rstp-max-age=6"
        );
        s.stp = false;
        assert!(bridge_args(&s).is_empty() && ovs_bridge_args(&s).is_empty());
        let v = port_argv(NodeKind::Switch, false, "v-a", Some(10), Some(64));
        assert_eq!(v[1].join(" "), "bridge link set dev v-a priority 16");
    }

    #[test]
    fn laser_karnans_bryggor() {
        // Bryggans `root_id` är fel i iproute2; portens stämmer.
        let j = r#"[{"ifname":"xb","linkinfo":{"info_kind":"bridge","info_data":{"stp_state":1,"root_port":1,"bridge_id":"8000.1a:61:c2:4f:8:b4","root_id":"8000.1a:61:c2:4f:8:b4"}}},
          {"ifname":"p1","master":"xb","linkinfo":{"info_slave_kind":"bridge","info_slave_data":{"state":"blocking","root_id":"1000.42:58:6:fd:b9:a5"}}}]"#;
        let b = &parse_links(j)["xb"];
        assert_eq!(b.root, "42:58:06:fd:b9:a5");
        assert!(!b.is_root && is_blocked(&b.ports[0].state));
    }

    #[test]
    fn laser_ovs() {
        let out = "---- oc ----\nRoot ID:\n  stp-priority  4096\n  stp-system-id   1a:36:2e:89:95:44\n\nBridge ID:\n  stp-system-id   1a:1e:29:4b:90:48\n\n  Interface  Role       State      Cost  Pri.Nbr \n  ---------- ---------- ---------- ----- -------\n  oc-ob      designated forwarding 2     128.1\n  oc-oa      alternate  Discarding 2     128.2\n";
        let b = parse_ovs(out);
        assert_eq!(b.root, "1a:36:2e:89:95:44");
        assert!(!b.is_root);
        assert_eq!(b.ports.len(), 2);
        assert_eq!(b.ports[1].label(), "spärrad");
    }
}
