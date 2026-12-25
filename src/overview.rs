//! Nätverksöversikten ("Network Inspector"): en sammanfattning av hela nätet
//! (antal enheter, nät, VLAN, gränssnitt uppe/nere, problem) och grupper
//! (nät och VLAN) som ritytan kan rita som hullar bakom noderna.
//!
//! Nätens uppdelning kommer från `addressing::l2_segments`; här läggs bara
//! VLAN-id, switchar och gateways till. `in_cidr` är en liten lokal hjälpfunktion
//! (adressmodulen exporterar ingen).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::addressing;
use crate::i18n::{tr, trf, trl};
use crate::inspect::LiveState;
use crate::model::{Endpoint, Link, LinkId, NodeId, NodeKind, Topology, VlanMode};
use crate::validate::{Problem, Severity};

#[derive(Clone, Debug, PartialEq)]
pub struct SubnetInfo {
    /// T.ex. `192.168.10.0/24`.
    pub cidr: String,
    /// VLAN-id om nätet ligger i ett VLAN.
    pub vlan: Option<u16>,
    /// Enheterna i nätet: datorer, routrar, VM:ar och switcharna de sitter i.
    pub nodes: Vec<NodeId>,
    /// Routrarnas adresser i nätet (annars gatewayerna som noderna pekar på).
    pub gateways: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VlanInfo {
    pub vid: u16,
    /// Switchar som bär VLAN:et.
    pub switches: Vec<NodeId>,
    /// Antal switchportar och tunnlar som bär det (access eller trunk).
    pub ports: usize,
    /// Näten som ligger i VLAN:et.
    pub subnets: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DownReason {
    /// Avslaget i modellen (`up = false`).
    Model,
    /// Modellen säger uppe, men det byggda nätet har det nere.
    Live,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfaceDown {
    pub node: NodeId,
    pub iface: String,
    pub reason: DownReason,
}

/// Ett problem knutet till en enhet (eller en länk, då `node` är länkens första ände).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeProblem {
    pub node: NodeId,
    pub link: Option<LinkId>,
    /// Gäller länken som helhet (då väljs länken, inte enheten).
    pub on_link: bool,
    pub text: String,
    /// Fel (nätet går inte att bygga) eller varning/avvikelse.
    pub error: bool,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Summary {
    pub nodes: usize,
    pub links: usize,
    /// Antal per slag, alla slag i `NodeKind::ALL`-ordning (även nollor).
    pub by_kind: Vec<(NodeKind, usize)>,
    pub routers: usize,
    /// Linuxbryggor och Open vSwitch.
    pub switches: usize,
    /// Virtuella maskiner (QEMU m.fl., inte Azure).
    pub vms: usize,
    /// Namnrymder programmet skapar.
    pub namespaces: usize,
    pub subnets: Vec<SubnetInfo>,
    pub vlans: Vec<VlanInfo>,
    /// Gränssnitt som är uppe (bekräftat uppe i nätet om `live` fanns).
    pub ifaces_up: usize,
    pub ifaces_down: Vec<IfaceDown>,
    pub problems: Vec<NodeProblem>,
    /// Nodernas namn och slag, så att fönstret inte behöver topologin.
    pub node_names: BTreeMap<NodeId, String>,
    pub node_kinds: BTreeMap<NodeId, NodeKind>,
    /// Alla VM-noder (för CPU/minne-rader).
    pub vm_nodes: Vec<NodeId>,
}

impl Summary {
    pub fn count(&self, kind: NodeKind) -> usize {
        self.by_kind
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(0, |(_, n)| *n)
    }

    /// Antal enheter med minst ett fel.
    pub fn nodes_with_errors(&self) -> usize {
        self.problems
            .iter()
            .filter(|p| p.error)
            .map(|p| p.node)
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Antal enheter med något avvikande (fel eller varning).
    pub fn nodes_with_problems(&self) -> usize {
        self.problems
            .iter()
            .map(|p| p.node)
            .collect::<BTreeSet<_>>()
            .len()
    }

    pub fn name(&self, id: NodeId) -> &str {
        self.node_names.get(&id).map_or("?", |s| s.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKind {
    Subnet,
    Vlan,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub kind: GroupKind,
    /// `192.168.10.0/24` eller `VLAN 10`.
    pub label: String,
    /// Index för färgen, löpande per slag. Använd modulo paletten.
    pub color_idx: usize,
    pub nodes: Vec<NodeId>,
}

// ---------- Gemensam analys ----------

struct Net {
    cidr: String,
    vlan: Option<u16>,
    /// Slutenheter i segmentet.
    hosts: Vec<NodeId>,
    /// Switchar i samma L2-domän.
    switches: Vec<NodeId>,
    gateways: Vec<String>,
}

fn in_cidr(addr: &str, cidr: &str) -> bool {
    let parse = |s: &str| -> Option<(IpAddr, u8)> {
        let (ip, len) = s.trim().split_once('/')?;
        Some((ip.trim().parse().ok()?, len.trim().parse().ok()?))
    };
    let (Some((ip, _)), Some((net, len))) = (parse(addr), parse(cidr)) else {
        return false;
    };
    let len = u32::from(len);
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) => {
            let m = u32::MAX.checked_shl(32u32.saturating_sub(len)).unwrap_or(0);
            u32::from(ip) & m == u32::from(net) & m
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) => {
            let m = u128::MAX.checked_shl(128u32.saturating_sub(len)).unwrap_or(0);
            u128::from(ip) & m == u128::from(net) & m
        }
        _ => false,
    }
}

/// VLAN:en en port bär taggade.
fn tagged_vids(kind: NodeKind, vlan: &VlanMode, native: Option<u16>, all: &[u16]) -> Vec<u16> {
    match (kind, vlan) {
        // I Open vSwitch betyder ingen inställning trunk för alla VLAN.
        (NodeKind::OvsSwitch, VlanMode::None) => all.to_vec(),
        (k, VlanMode::Trunk(ids)) if k.is_switch() => {
            ids.iter().copied().filter(|v| Some(*v) != native).collect()
        }
        _ => Vec::new(),
    }
}

/// VLAN:et (eller `None` = otaggat) som portens otaggade trafik hör till.
fn untagged_key(kind: NodeKind, vlan: &VlanMode, native: Option<u16>) -> Option<u16> {
    match (kind, vlan) {
        (NodeKind::OvsSwitch | NodeKind::Switch, VlanMode::Access(v)) => Some(*v),
        // Native-VLAN:et på en trunk bärs otaggat.
        (NodeKind::Switch, VlanMode::Trunk(_)) => native,
        _ => None,
    }
}

fn all_vids(t: &Topology) -> Vec<u16> {
    let mut set = BTreeSet::new();
    let mut add = |m: &VlanMode| match m {
        VlanMode::Access(v) => {
            set.insert(*v);
        }
        VlanMode::Trunk(ids) => set.extend(ids.iter().copied()),
        VlanMode::None => {}
    };
    for l in &t.links {
        add(&l.a.iface.vlan);
        add(&l.b.iface.vlan);
    }
    for n in &t.nodes {
        for v in &n.switch.vxlans {
            add(&v.vlan);
        }
    }
    set.into_iter().collect()
}

/// Switchar som hör till samma L2-domän som `start` (switch, VLAN-nyckel).
fn switch_domain(t: &Topology, start: Vec<(NodeId, Option<u16>)>, vids: &[u16]) -> BTreeSet<NodeId> {
    let mut seen: BTreeSet<(NodeId, Option<u16>)> = BTreeSet::new();
    let mut stack = start;
    while let Some((sw, dom)) = stack.pop() {
        if !seen.insert((sw, dom)) {
            continue;
        }
        for l in t.links_of(sw) {
            let Some((mine, other)) = l.ends_for(sw) else {
                continue;
            };
            let (Some(sk), Some(ok)) = (t.node(sw).map(|n| n.kind), t.node(other.node).map(|n| n.kind))
            else {
                continue;
            };
            if !ok.is_switch() || other.node == sw {
                continue;
            }
            if dom == untagged_key(sk, &mine.iface.vlan, mine.iface.native_vlan) {
                stack.push((
                    other.node,
                    untagged_key(ok, &other.iface.vlan, other.iface.native_vlan),
                ));
            }
            if let Some(v) = dom
                && tagged_vids(sk, &mine.iface.vlan, mine.iface.native_vlan, vids).contains(&v)
                && tagged_vids(ok, &other.iface.vlan, other.iface.native_vlan, vids).contains(&v)
            {
                stack.push((other.node, Some(v)));
            }
        }
    }
    seen.into_iter().map(|(s, _)| s).collect()
}

fn nets(t: &Topology) -> Vec<Net> {
    let vids = all_vids(t);
    let mut out = Vec::new();
    // Ett segment med båda familjerna ger ett nät för var.
    for (seg, cidr) in addressing::l2_segments(t).iter().flat_map(|s| {
        [&s.subnet, &s.subnet6]
            .into_iter()
            .flatten()
            .map(move |c| (s, c.clone()))
    }) {
        let mut hosts = BTreeSet::new();
        let mut vlan: Option<u16> = None;
        let mut start: Vec<(NodeId, Option<u16>)> = Vec::new();
        let mut gateways = BTreeSet::new();
        for &(link, node, vid) in &seg.ends {
            hosts.insert(node);
            if vid.is_some() {
                vlan = vlan.or(vid);
            }
            let Some(l) = t.link(link) else { continue };
            let Some((_, peer)) = l.ends_for(node) else {
                continue;
            };
            if let Some(pk) = t.node(peer.node).map(|n| n.kind)
                && pk.is_switch()
            {
                let key = match vid {
                    Some(v) => Some(v),
                    None => untagged_key(pk, &peer.iface.vlan, peer.iface.native_vlan),
                };
                if vlan.is_none() {
                    vlan = key;
                }
                start.push((peer.node, key));
            }
            if t.node(node).is_some_and(|n| n.kind == NodeKind::Router) {
                gateways.extend(
                    addressing::end_addrs_vid(t, link, node, vid)
                        .into_iter()
                        .filter(|a| in_cidr(a, &cidr))
                        .map(|a| a.split('/').next().unwrap_or(&a).to_string()),
                );
            }
        }
        if gateways.is_empty() {
            gateways.extend(
                hosts
                    .iter()
                    .filter_map(|&h| t.node(h))
                    .flat_map(|n| {
                        if n.kind == NodeKind::Vm {
                            [n.vm.gateway.trim(), ""]
                        } else {
                            [n.ns.gateway.trim(), n.ns.gateway6.trim()]
                        }
                    })
                    .filter(|g| !g.is_empty() && in_cidr(&format!("{g}/32"), &cidr))
                    .map(String::from),
            );
        }
        let switches = switch_domain(t, start, &vids);
        out.push(Net {
            cidr,
            vlan,
            hosts: hosts.into_iter().collect(),
            switches: switches.into_iter().collect(),
            gateways: gateways.into_iter().collect(),
        });
    }
    out
}

/// Switchportarna (och tunnlarna) som bär varje VLAN: switch -> antal.
fn vlan_ports(t: &Topology) -> BTreeMap<u16, BTreeMap<NodeId, usize>> {
    let vids = all_vids(t);
    let mut out: BTreeMap<u16, BTreeMap<NodeId, usize>> = BTreeMap::new();
    let mut add = |sw: NodeId, kind: NodeKind, m: &VlanMode, native: Option<u16>| {
        if !kind.is_switch() {
            return;
        }
        let mut carried: Vec<u16> = match (kind, m) {
            (_, VlanMode::Access(v)) => vec![*v],
            // Native-VLAN:et räknas en gång, som otaggat.
            (_, VlanMode::Trunk(ids)) => ids.iter().copied().filter(|v| Some(*v) != native).collect(),
            (NodeKind::OvsSwitch, VlanMode::None) => vids.clone(),
            _ => Vec::new(),
        };
        if let Some(n) = native {
            carried.push(n);
        }
        for v in carried {
            *out.entry(v).or_default().entry(sw).or_default() += 1;
        }
    };
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            if let Some(n) = t.node(ep.node) {
                add(n.id, n.kind, &ep.iface.vlan, ep.iface.native_vlan);
            }
        }
    }
    for n in &t.nodes {
        for v in &n.switch.vxlans {
            add(n.id, n.kind, &v.vlan, None);
        }
    }
    // VLAN-subgränssnitt på routrar och datorer: VLAN:et finns även om ingen switch bär det.
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            for s in &ep.iface.vlans {
                out.entry(s.vid).or_default();
            }
        }
    }
    out
}

// ---------- Sammanfattning ----------

fn live_link<'a>(
    live: &'a LiveState,
    ns: &Option<String>,
    name: &str,
) -> Option<&'a crate::inspect::LinkInfo> {
    live.ns
        .get(ns.as_deref().unwrap_or(""))
        .and_then(|s| s.links.iter().find(|l| l.name == name))
}

/// Sammanfattar nätet. `live`: det byggda nätets tillstånd om det är byggt
/// (då bekräftas uppe/nere där, och avvikelser rapporteras som problem).
/// `problems`: resultatet av `validate::validate`.
pub fn summary(t: &Topology, live: Option<&LiveState>, problems: &[Problem]) -> Summary {
    let mut s = Summary {
        nodes: t.nodes.len(),
        links: t.links.len(),
        ..Default::default()
    };
    s.by_kind = NodeKind::ALL
        .iter()
        .map(|&k| (k, t.nodes.iter().filter(|n| n.kind == k).count()))
        .collect();
    s.routers = s.count(NodeKind::Router);
    s.switches = s.count(NodeKind::Switch) + s.count(NodeKind::OvsSwitch);
    s.vms = s.count(NodeKind::Vm);
    s.namespaces = t
        .nodes
        .iter()
        .filter_map(|n| n.netns())
        .collect::<BTreeSet<_>>()
        .len();
    for n in &t.nodes {
        s.node_names.insert(n.id, n.name.clone());
        s.node_kinds.insert(n.id, n.kind);
        if n.kind == NodeKind::Vm {
            s.vm_nodes.push(n.id);
        }
    }

    // Nät och VLAN.
    let nets = nets(t);
    let ports = vlan_ports(t);
    for net in &nets {
        let mut ns: BTreeSet<NodeId> = net.hosts.iter().copied().collect();
        ns.extend(net.switches.iter().copied());
        s.subnets.push(SubnetInfo {
            cidr: net.cidr.clone(),
            vlan: net.vlan,
            nodes: ns.into_iter().collect(),
            gateways: net.gateways.clone(),
        });
    }
    let mut vids: BTreeSet<u16> = ports.keys().copied().collect();
    vids.extend(nets.iter().filter_map(|n| n.vlan));
    for vid in vids {
        let p = ports.get(&vid);
        let mut subnets: Vec<String> = nets
            .iter()
            .filter(|n| n.vlan == Some(vid))
            .map(|n| n.cidr.clone())
            .collect();
        subnets.sort();
        subnets.dedup();
        s.vlans.push(VlanInfo {
            vid,
            switches: p.map(|m| m.keys().copied().collect()).unwrap_or_default(),
            ports: p.map_or(0, |m| m.values().sum()),
            subnets,
        });
    }

    // Gränssnitt uppe/nere. Varje kabeländes eget gränssnitt räknas; VM-/kortsidan har inget.
    let mut ends: Vec<(&Link, &Endpoint, &Endpoint)> = Vec::new();
    for l in &t.links {
        ends.push((l, &l.a, &l.b));
        ends.push((l, &l.b, &l.a));
    }
    let mut live_problems: Vec<NodeProblem> = Vec::new();
    let mut ns_missing_reported: BTreeSet<NodeId> = BTreeSet::new();
    for (l, ep, peer) in ends {
        let Some(pl) = t.placement(ep, peer) else {
            continue;
        };
        if !ep.iface.up {
            s.ifaces_down.push(IfaceDown {
                node: ep.node,
                iface: pl.ifname,
                reason: DownReason::Model,
            });
            continue;
        }
        let Some(live) = live else {
            s.ifaces_up += 1;
            continue;
        };
        let ns_name = pl.ns.clone().unwrap_or_default();
        if live.missing_ns.contains(&ns_name) {
            if ns_missing_reported.insert(ep.node) {
                live_problems.push(NodeProblem {
                    node: ep.node,
                    link: None,
                    on_link: false,
                    text: tr("namnrymden finns inte i nätet (inte byggd?)").into(),
                    error: false,
                });
            }
            continue;
        }
        match live_link(live, &pl.ns, &pl.ifname) {
            Some(info) if info.oper_up => s.ifaces_up += 1,
            Some(_) => s.ifaces_down.push(IfaceDown {
                node: ep.node,
                iface: pl.ifname,
                reason: DownReason::Live,
            }),
            None if live.ns.contains_key(&ns_name) => live_problems.push(NodeProblem {
                node: ep.node,
                link: Some(l.id),
                on_link: false,
                text: trf(format!("gränssnittet {} finns inte i nätet", pl.ifname)),
                error: false,
            }),
            None => {}
        }
    }
    if let Some(live) = live {
        for n in t
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Router && n.netns().is_some())
        {
            let fw = live.ns.get(&n.name).and_then(|st| st.forwarding);
            if fw == Some(false) && n.ns.forwarding {
                live_problems.push(NodeProblem {
                    node: n.id,
                    link: None,
                    on_link: false,
                    text: tr("vidarebefordran (ip_forward) är av i nätet men på i modellen").into(),
                    error: false,
                });
            }
        }
    }

    // Problem från valideringen, sedan avvikelser i det byggda nätet.
    for p in problems {
        let (node, link) = match (p.node, p.link) {
            (Some(n), l) => (n, l),
            (None, Some(l)) => match t.link(l) {
                Some(lk) => (lk.a.node, Some(l)),
                None => continue,
            },
            (None, None) => continue,
        };
        let text = match (p.node, p.link.and_then(|l| t.link(l))) {
            (None, Some(lk)) => {
                let nm = |id| t.node(id).map_or("?", |n| n.name.as_str());
                trf(format!("länk {}–{}: {}", nm(lk.a.node), nm(lk.b.node), p.message))
            }
            _ => trl(&p.message).into_owned(),
        };
        s.problems.push(NodeProblem {
            node,
            link,
            on_link: p.node.is_none(),
            text,
            error: p.severity == Severity::Error,
        });
    }
    s.problems.extend(live_problems);
    s
}

// ---------- Grupper ----------

/// Nät och VLAN som ritytan kan rita hullar kring. Bara grupper med minst
/// två enheter (en enda nod behöver inget hull).
pub fn groups(t: &Topology) -> Vec<Group> {
    let nets = nets(t);
    let mut out = Vec::new();
    let mut idx = 0;
    for net in &nets {
        let nodes: BTreeSet<NodeId> = net.hosts.iter().chain(&net.switches).copied().collect();
        if nodes.len() >= 2 {
            // IPv4- och IPv6-nätet i samma segment blir en enda grupp.
            if let Some(g) = out
                .iter_mut()
                .find(|g: &&mut Group| g.nodes.iter().copied().eq(nodes.iter().copied()))
            {
                g.label = format!("{}, {}", g.label, net.cidr);
                continue;
            }
            out.push(Group {
                kind: GroupKind::Subnet,
                label: net.cidr.clone(),
                color_idx: idx,
                nodes: nodes.into_iter().collect(),
            });
            idx += 1;
        }
    }
    let ports = vlan_ports(t);
    let mut vids: BTreeSet<u16> = ports.keys().copied().collect();
    vids.extend(nets.iter().filter_map(|n| n.vlan));
    let mut vidx = 0;
    for vid in vids {
        let mut nodes: BTreeSet<NodeId> = ports
            .get(&vid)
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        for net in nets.iter().filter(|n| n.vlan == Some(vid)) {
            nodes.extend(net.hosts.iter().chain(&net.switches).copied());
        }
        if nodes.len() >= 2 {
            out.push(Group {
                kind: GroupKind::Vlan,
                label: format!("VLAN {vid}"),
                color_idx: vidx,
                nodes: nodes.into_iter().collect(),
            });
            vidx += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{LinkInfo, NsState};
    use crate::templates;
    use crate::validate;

    fn tpl(id: &str) -> Topology {
        (templates::all().into_iter().find(|t| t.id == id).unwrap().build)()
    }

    #[test]
    fn labb_01a_ett_nat() {
        let t = tpl("01a");
        let s = summary(&t, None, &validate::validate(&t));
        assert_eq!((s.nodes, s.links), (3, 2));
        assert_eq!(s.switches, 1);
        assert_eq!(s.count(NodeKind::Pc), 2);
        assert_eq!(s.namespaces, 2);
        assert_eq!(s.subnets.len(), 1);
        assert_eq!(s.subnets[0].cidr, "192.168.10.0/24");
        assert_eq!(s.subnets[0].vlan, None);
        assert_eq!(s.subnets[0].nodes.len(), 3); // två datorer och switchen
        assert!(s.vlans.is_empty());
        assert_eq!(s.ifaces_up, 4);
        assert!(s.ifaces_down.is_empty());
        assert_eq!(s.nodes_with_errors(), 0);
    }

    #[test]
    fn labb_01b_vlan_och_gateway() {
        let t = tpl("01b");
        let s = summary(&t, None, &validate::validate(&t));
        assert!(s.vlans.len() >= 2, "{:?}", s.vlans);
        for v in &s.vlans {
            assert!(v.ports >= 1);
            assert!(!v.switches.is_empty());
            assert_eq!(v.subnets.len(), 1, "VLAN {} saknar nät", v.vid);
        }
        assert_eq!(s.routers, 1);
        assert_eq!(s.subnets.len(), 2);
        for sn in &s.subnets {
            assert!(sn.vlan.is_some());
            assert_eq!(sn.gateways.len(), 1, "{sn:?}");
        }
        let g = groups(&t);
        assert!(
            g.iter()
                .any(|g| g.kind == GroupKind::Vlan && g.label.starts_with("VLAN "))
        );
        assert!(g.iter().any(|g| g.kind == GroupKind::Subnet));
    }

    #[test]
    fn linuxbrygga_med_vlan_i_oversikten() {
        use crate::model::VlanMode;
        let mut t = Topology::default();
        let sw = |t: &mut Topology, name: &str| {
            let id = t.add_node(NodeKind::Switch, [0.0, 0.0]);
            t.node_mut(id).unwrap().name = name.into();
            id
        };
        let s = sw(&mut t, "br1");
        for (name, vlan, ip) in [
            ("a", 10, "10.70.0.1/24"),
            ("b", 10, "10.70.0.2/24"),
            ("c", 20, "10.70.1.1/24"),
        ] {
            let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            t.node_mut(pc).unwrap().name = name.into();
            let l = t.add_link(s, pc);
            t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(vlan);
            t.link_mut(l).unwrap().b.iface.addrs = vec![ip.into()];
        }
        let s = summary(&t, None, &validate::validate(&t));
        assert_eq!(s.subnets.len(), 2, "{:?}", s.subnets);
        for sn in &s.subnets {
            assert!(sn.vlan.is_some(), "{sn:?}");
        }
        assert!(s.vlans.iter().any(|v| v.vid == 10));
        assert!(s.vlans.iter().any(|v| v.vid == 20));
    }

    #[test]
    fn nordvik_router_pa_en_pinne() {
        let t = tpl("nordvik");
        let s = summary(&t, None, &validate::validate(&t));
        assert!(s.vlans.len() >= 2);
        assert!(s.subnets.iter().filter(|n| n.vlan.is_some()).count() >= 2);
        assert!(s.subnets.iter().all(|n| !n.nodes.is_empty()));
        for g in groups(&t) {
            assert!(g.nodes.len() >= 2);
            assert!(g.nodes.iter().all(|id| t.node(*id).is_some()), "{g:?}");
        }
    }

    #[test]
    fn alla_mallar_ger_konsistent_summering() {
        for tp in templates::all() {
            let t = (tp.build)();
            let s = summary(&t, None, &validate::validate(&t));
            assert_eq!(
                s.by_kind.iter().map(|(_, n)| n).sum::<usize>(),
                s.nodes,
                "{}",
                tp.id
            );
            assert_eq!(s.node_names.len(), s.nodes);
            for sn in &s.subnets {
                assert!(sn.nodes.iter().all(|id| t.node(*id).is_some()));
            }
        }
    }

    #[test]
    fn gransnitt_nere_i_modellen_och_live() {
        let mut t = tpl("01a");
        let pc = t.nodes.iter().find(|n| n.name == "a").unwrap().id;
        let l = t
            .links
            .iter_mut()
            .find(|l| l.a.node == pc || l.b.node == pc)
            .unwrap();
        if l.a.node == pc {
            l.a.iface.up = false;
        } else {
            l.b.iface.up = false;
        }
        let s = summary(&t, None, &[]);
        assert_eq!(
            s.ifaces_down,
            vec![IfaceDown {
                node: pc,
                iface: "eth0".into(),
                reason: DownReason::Model
            }]
        );
        assert_eq!(s.ifaces_up, 3);

        // Byggt nät där b:s eth0 inte har bärare.
        let mut live = LiveState::default();
        let link = |name: &str, up: bool| LinkInfo {
            name: name.into(),
            admin_up: true,
            oper_up: up,
            ..Default::default()
        };
        live.ns.insert(
            "a".into(),
            NsState {
                links: vec![link("eth0", true)],
                ..Default::default()
            },
        );
        live.ns.insert(
            "b".into(),
            NsState {
                links: vec![link("eth0", false)],
                ..Default::default()
            },
        );
        live.ns.insert(
            String::new(),
            NsState {
                links: vec![link("v-a", true), link("v-b", true)],
                ..Default::default()
            },
        );
        let s = summary(&tpl("01a"), Some(&live), &[]);
        assert_eq!(s.ifaces_down.len(), 1);
        assert_eq!(s.ifaces_down[0].reason, DownReason::Live);
        assert_eq!(s.ifaces_up, 3);
        assert!(s.problems.is_empty(), "{:?}", s.problems);
    }

    #[test]
    fn problem_fran_valideringen() {
        let mut t = tpl("01a");
        let b = t.nodes.iter().find(|n| n.name == "b").unwrap().id;
        t.node_mut(b).unwrap().name = "a".into(); // dubblett
        let p = validate::validate(&t);
        assert!(validate::has_errors(&p));
        let s = summary(&t, None, &p);
        assert!(s.nodes_with_errors() >= 1);
        assert!(s.problems.iter().all(|p| t.node(p.node).is_some()));
    }

    #[test]
    fn byggd_men_namnrymd_saknas_ger_avvikelse() {
        let t = tpl("01a");
        let live = LiveState {
            missing_ns: vec!["a".into()],
            ..Default::default()
        };
        let s = summary(&t, Some(&live), &[]);
        assert!(s.problems.iter().any(|p| p.text.contains("namnrymden")));
    }

    #[test]
    fn cidr_traff() {
        assert!(in_cidr("10.0.0.7/24", "10.0.0.0/24"));
        assert!(!in_cidr("10.0.1.7/24", "10.0.0.0/24"));
        assert!(!in_cidr("nonsens", "10.0.0.0/24"));
    }
}
