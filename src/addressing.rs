//! Automatiska adresser för nybörjare: varje L2-segment (allt som hänger
//! ihop via switchar och bryggor) får ett eget nät, routrar får `.1` och
//! datorer och VM:ar får nästa lediga adress och routern som gateway.

use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;

use crate::model::{LinkId, NodeId, NodeKind, Topology, VlanMode};

/// Ett L2-segment: kabeländar (länk, nod) med L3 på samma switchnät.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub ends: Vec<(LinkId, NodeId)>,
    /// Nätet segmentet redan använder (från en befintlig adress), t.ex. `192.168.1.0/24`.
    pub subnet: Option<String>,
}

/// En punkt i L2-grafen. Punkter som slås ihop är samma segment.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum V {
    /// Switch, och för Open vSwitch ett VLAN (`None` = otaggat).
    Sw(NodeId, Option<u16>),
    /// Bryggan i en värd.
    Bridge(NodeId),
    /// En direkt kabel mellan två L3-noder.
    Direct(LinkId),
}

#[derive(Default)]
struct Dsu {
    idx: HashMap<V, usize>,
    parent: Vec<usize>,
}

impl Dsu {
    fn id(&mut self, v: V) -> usize {
        if let Some(&i) = self.idx.get(&v) {
            return i;
        }
        let i = self.parent.len();
        self.parent.push(i);
        self.idx.insert(v, i);
        i
    }

    fn find(&mut self, mut i: usize) -> usize {
        while self.parent[i] != i {
            self.parent[i] = self.parent[self.parent[i]];
            i = self.parent[i];
        }
        i
    }

    fn union(&mut self, a: V, b: V) {
        let (a, b) = (self.id(a), self.id(b));
        let (a, b) = (self.find(a), self.find(b));
        self.parent[a] = b;
    }
}

/// Hur en kabeländes sitter ihop med nätet.
enum Attach {
    /// Port i en switch eller brygga: otaggad sida och VLAN som bärs taggade.
    Carrier {
        untagged: V,
        tagged: Vec<u16>,
        sw: Option<NodeId>,
    },
    /// En dator, router eller värdens egen sida: har egna adresser.
    L3,
    /// En VM:s gäst.
    Guest,
    Other,
}

fn attach(t: &Topology, node: NodeId, vlan: &VlanMode, bridged: bool, all_vids: &[u16]) -> Attach {
    let Some(n) = t.node(node) else {
        return Attach::Other;
    };
    match n.kind {
        NodeKind::Switch => Attach::Carrier {
            untagged: V::Sw(node, None),
            tagged: vec![],
            sw: Some(node),
        },
        NodeKind::OvsSwitch => match vlan {
            VlanMode::Access(v) => Attach::Carrier {
                untagged: V::Sw(node, Some(*v)),
                tagged: vec![],
                sw: Some(node),
            },
            VlanMode::None => Attach::Carrier {
                untagged: V::Sw(node, None),
                tagged: all_vids.to_vec(),
                sw: Some(node),
            },
            VlanMode::Trunk(ids) => Attach::Carrier {
                untagged: V::Sw(node, None),
                tagged: ids.clone(),
                sw: Some(node),
            },
        },
        NodeKind::Host if bridged => Attach::Carrier {
            untagged: V::Bridge(node),
            tagged: vec![],
            sw: None,
        },
        NodeKind::Pc | NodeKind::Router | NodeKind::Host => Attach::L3,
        NodeKind::Vm | NodeKind::Azure => Attach::Guest,
        NodeKind::External => Attach::Other,
    }
}

/// Alla VLAN-id som nämns på någon port eller tunnel.
fn all_vlan_ids(t: &Topology) -> Vec<u16> {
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

/// Segmenten och, för varje, punkten de hör till.
fn build(t: &Topology) -> Vec<(Vec<(LinkId, NodeId)>, V)> {
    let vids = all_vlan_ids(t);
    let mut dsu = Dsu::default();
    let mut ends: Vec<(LinkId, NodeId, V)> = Vec::new();

    for l in &t.links {
        if l.a.node == l.b.node || t.node(l.a.node).is_none() || t.node(l.b.node).is_none() {
            continue;
        }
        let aa = attach(t, l.a.node, &l.a.iface.vlan, l.a.iface.bridged, &vids);
        let ab = attach(t, l.b.node, &l.b.iface.vlan, l.b.iface.bridged, &vids);
        let has_subifs = |n: NodeId| l.ends_for(n).is_some_and(|(ep, _)| !ep.iface.vlans.is_empty());
        match (&aa, &ab) {
            (
                Attach::Carrier {
                    untagged: ua,
                    tagged: ta,
                    sw: sa,
                },
                Attach::Carrier {
                    untagged: ub,
                    tagged: tb,
                    sw: sb,
                },
            ) => {
                dsu.union(*ua, *ub);
                if let (Some(sa), Some(sb)) = (sa, sb) {
                    for v in ta.iter().filter(|v| tb.contains(v)) {
                        dsu.union(V::Sw(*sa, Some(*v)), V::Sw(*sb, Some(*v)));
                    }
                }
            }
            (Attach::Carrier { untagged, .. }, Attach::L3 | Attach::Guest) => {
                dsu.id(*untagged);
                if !has_subifs(l.b.node) {
                    ends.push((l.id, l.b.node, *untagged));
                }
            }
            (Attach::L3 | Attach::Guest, Attach::Carrier { untagged, .. }) => {
                dsu.id(*untagged);
                if !has_subifs(l.a.node) {
                    ends.push((l.id, l.a.node, *untagged));
                }
            }
            (Attach::L3 | Attach::Guest, Attach::L3 | Attach::Guest) => {
                if matches!((&aa, &ab), (Attach::Guest, Attach::Guest)) {
                    continue;
                }
                let d = V::Direct(l.id);
                dsu.id(d);
                for n in [l.a.node, l.b.node] {
                    if !has_subifs(n) {
                        ends.push((l.id, n, d));
                    }
                }
            }
            _ => {}
        }
    }

    // VXLAN-tunnlar som hör ihop (samma VNI, local/remote åt andra hållet) slår ihop sina sidor.
    let mut tunnels: Vec<(V, u32, &str, &str)> = Vec::new();
    for n in &t.nodes {
        if n.kind == NodeKind::Host {
            for v in n.ns.vxlans.iter().filter(|v| v.bridged) {
                tunnels.push((V::Bridge(n.id), v.vni, v.local.trim(), v.remote.trim()));
            }
        }
        if n.kind.is_switch() {
            for v in &n.switch.vxlans {
                let dom = match (n.kind, &v.vlan) {
                    (NodeKind::OvsSwitch, VlanMode::Access(a)) => V::Sw(n.id, Some(*a)),
                    _ => V::Sw(n.id, None),
                };
                tunnels.push((dom, v.vni, v.local.trim(), v.remote.trim()));
            }
        }
    }
    for i in 0..tunnels.len() {
        for j in i + 1..tunnels.len() {
            let (a, b) = (&tunnels[i], &tunnels[j]);
            if a.1 == b.1 && a.2 == b.3 && a.3 == b.2 {
                dsu.union(a.0, b.0);
            }
        }
    }

    let mut groups: Vec<(Vec<(LinkId, NodeId)>, V)> = Vec::new();
    let mut by_root: HashMap<usize, usize> = HashMap::new();
    for (l, n, v) in ends {
        let r = dsu.id(v);
        let r = dsu.find(r);
        let gi = *by_root.entry(r).or_insert_with(|| {
            groups.push((Vec::new(), v));
            groups.len() - 1
        });
        groups[gi].0.push((l, n));
    }
    groups
}

// ---------- Adresser ----------

fn parse_v4(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    (len <= 32).then_some((ip, len))
}

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

/// Adresserna på en kabeländes gränssnitt (för en VM: gästens adresser).
fn end_addrs(t: &Topology, link: LinkId, node: NodeId) -> Vec<String> {
    let Some(n) = t.node(node) else { return Vec::new() };
    match n.kind {
        NodeKind::Vm => return n.vm.addrs.clone(),
        NodeKind::Azure => return n.azure.addrs.clone(),
        _ => {}
    }
    t.link(link)
        .and_then(|l| l.ends_for(node))
        .map(|(ep, _)| ep.iface.addrs.clone())
        .unwrap_or_default()
}

/// Alla IPv4-adresser i hela topologin.
fn used_v4(t: &Topology) -> BTreeSet<Ipv4Addr> {
    let mut set = BTreeSet::new();
    let mut add = |a: &String| {
        if let Some((ip, _)) = parse_v4(a) {
            set.insert(ip);
        }
    };
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            ep.iface.addrs.iter().for_each(&mut add);
            ep.iface.vlans.iter().flat_map(|s| &s.addrs).for_each(&mut add);
        }
    }
    for n in &t.nodes {
        n.vm.addrs.iter().for_each(&mut add);
        n.azure.addrs.iter().for_each(&mut add);
    }
    set
}

pub fn segments(t: &Topology) -> Vec<Segment> {
    build(t)
        .into_iter()
        .map(|(ends, _)| {
            let subnet = ends
                .iter()
                .flat_map(|(l, n)| end_addrs(t, *l, *n))
                .find_map(|a| parse_v4(&a))
                .map(|(ip, len)| format!("{}/{len}", Ipv4Addr::from(u32::from(ip) & mask(len))));
            Segment { ends, subnet }
        })
        .collect()
}

/// Föreslår en adress (med prefix) för `node`s ände av `link`.
pub fn suggest(t: &Topology, link: LinkId, node: NodeId) -> Option<String> {
    let segs = segments(t);
    let seg = segs.iter().find(|s| s.ends.contains(&(link, node)))?;
    let router = t.node(node)?.kind == NodeKind::Router;
    let used = used_v4(t);
    match &seg.subnet {
        Some(s) => next_in_subnet(s, &used, router),
        None => {
            let n = (1..=254u32).find(|n| {
                !used.iter().any(|ip| {
                    let o = ip.octets();
                    o[0] == 192 && o[1] == 168 && u32::from(o[2]) == *n
                })
            })?;
            Some(format!("192.168.{n}.{}/24", if router { 1 } else { 10 }))
        }
    }
}

fn next_in_subnet(subnet: &str, used: &BTreeSet<Ipv4Addr>, router: bool) -> Option<String> {
    let (ip, len) = parse_v4(subnet)?;
    if len > 30 {
        return None;
    }
    let net = u32::from(ip) & mask(len);
    let first = net + 1;
    let last = (net | !mask(len)) - 1;
    let from = (net + 10).clamp(first, last + 1);
    let candidates: Box<dyn Iterator<Item = u32>> = if router {
        Box::new(first..=last)
    } else {
        Box::new((from..=last).chain(first..from))
    };
    candidates
        .map(Ipv4Addr::from)
        .find(|c| !used.contains(c))
        .map(|c| format!("{c}/{len}"))
}

fn set_addr(t: &mut Topology, link: LinkId, node: NodeId, addr: String) {
    if t.node(node).is_some_and(|n| n.kind == NodeKind::Vm) {
        t.node_mut(node).unwrap().vm.addrs = vec![addr];
    } else if t.node(node).is_some_and(|n| n.kind == NodeKind::Azure) {
        t.node_mut(node).unwrap().azure.addrs = vec![addr];
    } else if let Some(l) = t.link_mut(link) {
        let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
        ep.iface.addrs = vec![addr];
    }
}

/// Ger alla L3-gränssnitt utan adress en adress, och datorer/VM:ar utan
/// gateway routerns adress i segmentet. Returnerar en beskrivning per ändring
/// (på svenska, t.ex. "pc1 eth0: 192.168.1.10/24").
pub fn auto_address(t: &mut Topology) -> Vec<String> {
    let mut changes = Vec::new();

    // Routrar först, så att de får `.1`.
    let mut todo: Vec<(LinkId, NodeId)> = segments(t)
        .into_iter()
        .flat_map(|s| s.ends)
        .filter(|(l, n)| {
            let Some(node) = t.node(*n) else { return false };
            !(node.kind == NodeKind::Host && node.ns.in_root) && end_addrs(t, *l, *n).is_empty()
        })
        .collect();
    todo.sort_by_key(|(_, n)| t.node(*n).map(|x| x.kind != NodeKind::Router));
    for (l, n) in todo {
        let Some(addr) = suggest(t, l, n) else { continue };
        let node = t.node(n).unwrap();
        let what = if matches!(node.kind, NodeKind::Vm | NodeKind::Azure) {
            node.name.clone()
        } else {
            let ifname = t
                .link(l)
                .and_then(|lk| lk.ends_for(n).map(|(ep, peer)| (ep.clone(), peer.clone())))
                .and_then(|(ep, peer)| t.placement(&ep, &peer))
                .map(|p| p.ifname)
                .unwrap_or_default();
            format!("{} {ifname}", node.name)
        };
        changes.push(format!("{what}: {addr}"));
        set_addr(t, l, n, addr);
    }

    // Gateway: routerns adress, om det finns exakt en router i segmentet.
    for seg in segments(t) {
        let Some((snet, slen)) = seg.subnet.as_deref().and_then(parse_v4) else {
            continue;
        };
        let in_net = |ip: Ipv4Addr| u32::from(ip) & mask(slen) == u32::from(snet);
        let mut routers: Vec<(NodeId, Ipv4Addr)> = Vec::new();
        for (l, n) in &seg.ends {
            if t.node(*n).is_some_and(|x| x.kind == NodeKind::Router)
                && let Some(ip) = end_addrs(t, *l, *n)
                    .iter()
                    .filter_map(|a| parse_v4(a))
                    .map(|(ip, _)| ip)
                    .find(|ip| in_net(*ip))
                && !routers.iter().any(|(r, _)| r == n)
            {
                routers.push((*n, ip));
            }
        }
        let [(_, gw)] = routers[..] else { continue };
        for (l, n) in &seg.ends {
            let Some(node) = t.node(*n) else { continue };
            let has_gw = match node.kind {
                NodeKind::Pc => !node.ns.gateway.trim().is_empty(),
                NodeKind::Vm => !node.vm.gateway.trim().is_empty(),
                _ => continue,
            };
            let has_addr = end_addrs(t, *l, *n)
                .iter()
                .filter_map(|a| parse_v4(a))
                .any(|(ip, _)| in_net(ip));
            if has_gw || !has_addr {
                continue;
            }
            changes.push(format!("{}: gateway {gw}", node.name));
            let node = t.node_mut(*n).unwrap();
            if node.kind == NodeKind::Pc {
                node.ns.gateway = gw.to_string();
            } else {
                node.vm.gateway = gw.to_string();
            }
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind::*;

    fn addrs_of(t: &Topology, name: &str) -> Vec<String> {
        let n = t.nodes.iter().find(|n| n.name == name).unwrap();
        if n.kind == Vm {
            return n.vm.addrs.clone();
        }
        t.links_of(n.id)
            .flat_map(|l| l.ends_for(n.id).unwrap().0.iface.addrs.clone())
            .collect()
    }

    fn named(t: &mut Topology, kind: NodeKind, name: &str) -> NodeId {
        let id = t.add_node(kind, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        id
    }

    #[test]
    fn two_pcs_on_a_switch() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        t.add_link(s, a);
        t.add_link(s, b);
        assert_eq!(segments(&t).len(), 1);
        let ch = auto_address(&mut t);
        assert_eq!(ch, ["pc1 eth0: 192.168.1.10/24", "pc2 eth0: 192.168.1.11/24"]);
        assert_eq!(segments(&t)[0].subnet.as_deref(), Some("192.168.1.0/24"));
        assert!(t.node(a).unwrap().ns.gateway.is_empty());
    }

    #[test]
    fn router_between_two_switches() {
        let mut t = Topology::default();
        let s1 = named(&mut t, Switch, "br1");
        let s2 = named(&mut t, Switch, "br2");
        let r = named(&mut t, Router, "r");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        t.add_link(s1, a);
        t.add_link(s1, r);
        t.add_link(s2, r);
        t.add_link(s2, b);
        assert_eq!(segments(&t).len(), 2);
        let ch = auto_address(&mut t);
        assert!(ch.contains(&"r eth0: 192.168.1.1/24".to_string()), "{ch:?}");
        assert!(ch.contains(&"r eth1: 192.168.2.1/24".to_string()));
        assert!(ch.contains(&"pc1 eth0: 192.168.1.10/24".to_string()));
        assert!(ch.contains(&"pc1: gateway 192.168.1.1".to_string()));
        assert!(ch.contains(&"pc2: gateway 192.168.2.1".to_string()));
        assert_eq!(t.node(b).unwrap().ns.gateway, "192.168.2.1");
    }

    #[test]
    fn ovs_vlans_are_split() {
        let mut t = Topology::default();
        let s = named(&mut t, OvsSwitch, "sw0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let c = named(&mut t, Pc, "pc3");
        for (pc, v) in [(a, 10), (b, 10), (c, 20)] {
            let l = t.add_link(s, pc);
            t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(v);
        }
        assert_eq!(segments(&t).len(), 2);
        auto_address(&mut t);
        assert_eq!(addrs_of(&t, "pc1"), ["192.168.1.10/24"]);
        assert_eq!(addrs_of(&t, "pc2"), ["192.168.1.11/24"]);
        assert_eq!(addrs_of(&t, "pc3"), ["192.168.2.10/24"]);
    }

    #[test]
    fn existing_subnet_is_reused() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let la = t.add_link(s, a);
        t.add_link(s, b);
        t.link_mut(la).unwrap().b.iface.addrs = vec!["10.0.0.5/24".into()];
        assert_eq!(segments(&t)[0].subnet.as_deref(), Some("10.0.0.0/24"));
        let ch = auto_address(&mut t);
        assert_eq!(ch, ["pc2 eth0: 10.0.0.10/24"]);
    }

    #[test]
    fn vm_on_a_switch() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let a = named(&mut t, Pc, "pc1");
        let v = named(&mut t, Vm, "vm1");
        t.add_link(s, a);
        t.add_link(s, v);
        let ch = auto_address(&mut t);
        assert_eq!(ch, ["pc1 eth0: 192.168.1.10/24", "vm1: 192.168.1.11/24"]);
        assert_eq!(t.node(v).unwrap().vm.addrs, ["192.168.1.11/24"]);
    }

    #[test]
    fn azure_guest_gets_address_but_no_gateway() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let r = named(&mut t, Router, "r");
        let a = named(&mut t, Pc, "pc1");
        let z = named(&mut t, Azure, "az1");
        t.add_link(s, r);
        t.add_link(s, a);
        t.add_link(s, z);
        let ch = auto_address(&mut t);
        assert!(ch.contains(&"az1: 192.168.1.11/24".to_string()), "{ch:?}");
        assert_eq!(t.node(z).unwrap().azure.addrs, ["192.168.1.11/24"]);
        assert!(!ch.iter().any(|c| c.starts_with("az1: gateway")));
        assert!(t.node(z).unwrap().azure.routes.is_empty());
        assert!(auto_address(&mut t).is_empty());
    }

    #[test]
    fn vm_gets_gateway_from_router() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let r = named(&mut t, Router, "r");
        let v = named(&mut t, Vm, "vm1");
        t.add_link(s, r);
        t.add_link(s, v);
        let ch = auto_address(&mut t);
        assert!(ch.contains(&"vm1: gateway 192.168.1.1".to_string()), "{ch:?}");
    }

    #[test]
    fn second_run_changes_nothing() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let r = named(&mut t, Router, "r");
        let a = named(&mut t, Pc, "pc1");
        let v = named(&mut t, Vm, "vm1");
        t.add_link(s, r);
        t.add_link(s, a);
        t.add_link(s, v);
        assert!(!auto_address(&mut t).is_empty());
        let before = t.clone();
        assert!(auto_address(&mut t).is_empty());
        assert_eq!(t, before);
    }

    #[test]
    fn direct_cable_is_its_own_segment() {
        let mut t = Topology::default();
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let c = named(&mut t, Pc, "pc3");
        t.add_link(a, b);
        t.add_link(b, c);
        assert_eq!(segments(&t).len(), 2);
        auto_address(&mut t);
        assert_eq!(addrs_of(&t, "pc1"), ["192.168.1.10/24"]);
        // pc2 har två kablar och tar .10 i det andra nätet före pc3.
        assert_eq!(addrs_of(&t, "pc3"), ["192.168.2.11/24"]);
    }

    #[test]
    fn in_root_host_is_not_touched() {
        let mut t = Topology::default();
        let g = named(&mut t, Host, "gbg");
        let h = named(&mut t, Host, "vard");
        t.node_mut(g).unwrap().ns.in_root = true;
        let l = t.add_link(g, h);
        auto_address(&mut t);
        assert!(t.link(l).unwrap().a.iface.addrs.is_empty());
        assert_eq!(t.link(l).unwrap().b.iface.addrs.len(), 1);
    }

    #[test]
    fn vxlan_joins_bridged_segments() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "02a")
            .unwrap()
            .build)();
        let segs = segments(&t);
        let name = |n: NodeId| t.node(n).unwrap().name.clone();
        let both: Vec<_> = segs
            .iter()
            .filter(|s| s.ends.len() == 2)
            .map(|s| s.ends.iter().map(|e| name(e.1)).collect::<Vec<_>>())
            .collect();
        assert!(
            both.iter()
                .any(|v| v.contains(&"vm-a".to_string()) && v.contains(&"vm-b".to_string())),
            "{both:?}"
        );
    }

    #[test]
    fn trunk_parent_with_subinterfaces_is_skipped() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "nordvik")
            .unwrap()
            .build)();
        let r = t.nodes.iter().find(|n| n.name == "r").unwrap().id;
        assert!(segments(&t).iter().all(|s| s.ends.iter().all(|e| e.1 != r)));
    }
}
