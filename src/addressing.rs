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
    /// Ett EVPN-nät.
    Vni(u32),
    /// Switch, och för Open vSwitch ett VLAN (`None` = otaggat).
    Sw(NodeId, Option<u16>),
    /// Bryggan i en värd.
    Bridge(NodeId),
    /// En direkt kabel mellan två L3-noder.
    Direct(LinkId),
    /// VLAN `vid` på en direkt kabel (subgränssnitt i båda ändar).
    DirectVlan(LinkId, u16),
    /// Kundens VLAN inuti operatörens yttre VLAN (QinQ) i en switch.
    Inner(NodeId, u16, u16),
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
        /// Kundport på en operatörsswitch: taggarna i `tagged` bärs inuti
        /// detta yttre VLAN.
        svid: Option<u16>,
        sw: Option<NodeId>,
    },
    /// En dator, router eller värdens egen sida: har egna adresser.
    L3,
    /// En VM:s gäst.
    Guest,
    Other,
}

fn attach(
    t: &Topology,
    node: NodeId,
    vlan: &VlanMode,
    native: Option<u16>,
    bridged: bool,
    all_vids: &[u16],
) -> Attach {
    let Some(n) = t.node(node) else {
        return Attach::Other;
    };
    match n.kind {
        NodeKind::Switch | NodeKind::OvsSwitch if n.switch.qinq && matches!(vlan, VlanMode::Access(_)) => {
            let VlanMode::Access(v) = vlan else {
                return Attach::Other;
            };
            Attach::Carrier {
                untagged: V::Sw(node, Some(*v)),
                tagged: all_vids.to_vec(),
                svid: Some(*v),
                sw: Some(node),
            }
        }
        NodeKind::Switch => match vlan {
            VlanMode::Access(v) => Attach::Carrier {
                untagged: V::Sw(node, Some(*v)),
                tagged: vec![],
                svid: None,
                sw: Some(node),
            },
            VlanMode::Trunk(ids) => Attach::Carrier {
                untagged: match native {
                    Some(v) => V::Sw(node, Some(v)),
                    None => V::Sw(node, None),
                },
                tagged: ids.clone(),
                svid: None,
                sw: Some(node),
            },
            VlanMode::None => Attach::Carrier {
                untagged: V::Sw(node, None),
                tagged: vec![],
                svid: None,
                sw: Some(node),
            },
        },
        NodeKind::OvsSwitch => match vlan {
            VlanMode::Access(v) => Attach::Carrier {
                untagged: V::Sw(node, Some(*v)),
                tagged: vec![],
                svid: None,
                sw: Some(node),
            },
            VlanMode::None => Attach::Carrier {
                untagged: V::Sw(node, None),
                tagged: all_vids.to_vec(),
                svid: None,
                sw: Some(node),
            },
            VlanMode::Trunk(ids) => Attach::Carrier {
                untagged: V::Sw(node, None),
                tagged: ids.clone(),
                svid: None,
                sw: Some(node),
            },
        },
        // En accesspunkt med VLAN på nätnamnen: den trådlösa länken är en
        // accessport i sitt VLAN och kablarna bär dem taggade.
        NodeKind::Host
            if bridged
                && n.ns
                    .ap
                    .as_ref()
                    .is_some_and(|c| !crate::wifi_enterprise::vlans(t, c).is_empty()) =>
        {
            let tagged =
                n.ns.ap
                    .as_ref()
                    .map(|c| crate::wifi_enterprise::vlans(t, c))
                    .unwrap_or_default();
            match vlan {
                VlanMode::Access(v) => Attach::Carrier {
                    untagged: V::Sw(node, Some(*v)),
                    tagged: vec![],
                    svid: None,
                    sw: Some(node),
                },
                _ => Attach::Carrier {
                    untagged: V::Bridge(node),
                    tagged,
                    svid: None,
                    sw: Some(node),
                },
            }
        }
        NodeKind::Host if bridged => Attach::Carrier {
            untagged: V::Bridge(node),
            tagged: vec![],
            svid: None,
            sw: None,
        },
        NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => Attach::L3,
        NodeKind::Vm | NodeKind::Azure | NodeKind::Aws => Attach::Guest,
        NodeKind::External => Attach::Other,
    }
}

/// Alla VLAN-id som nämns på någon port eller tunnel.
fn all_vlan_ids(t: &Topology) -> Vec<u16> {
    let mut set = BTreeSet::new();
    for c in t.nodes.iter().filter_map(|n| n.ns.ap.as_ref()) {
        set.extend(crate::wifi_enterprise::vlans(t, c));
    }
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
    // Kundernas VLAN på operatörsnätet står bara på datorernas undergränssnitt.
    if t.nodes.iter().any(|n| n.switch.qinq) {
        for l in &t.links {
            for ep in [&l.a, &l.b] {
                set.extend(ep.iface.vlans.iter().map(|s| s.vid));
            }
        }
    }
    set.into_iter().collect()
}

/// En kabeländes plats i ett segment: (länk, nod, VLAN-subgränssnitt om det gäller ett).
type End3 = (LinkId, NodeId, Option<u16>);

/// Segmenten och, för varje, punkten de hör till. Med `subifs` ingår också
/// VLAN-subgränssnitt (router på en pinne), var och ett i sitt VLAN.
type Group = (Vec<End3>, Option<u32>);

/// Näten: ändarna, och VNI:t för ett EVPN-nät.
fn build(t: &Topology, subifs: bool) -> Vec<Group> {
    // Ett bond är en enda kabel: dess andra kablar får inga egna nät.
    let logical = crate::bond::logical(t);
    let t: &Topology = &logical;
    let vids = all_vlan_ids(t);
    let mut dsu = Dsu::default();
    let mut ends: Vec<(End3, V)> = Vec::new();

    for l in &t.links {
        if l.a.node == l.b.node || t.node(l.a.node).is_none() || t.node(l.b.node).is_none() {
            continue;
        }
        // Accesspunktens ände av en trådlös länk hamnar i nätnamnets VLAN.
        let radio_vlan = |me: &crate::model::Endpoint| {
            if l.is_radio() && me.iface.wifi.is_none() {
                crate::wifi_roam::link_vlan(t, me.node, l)
            } else {
                me.iface.vlan.clone()
            }
        };
        let aa = attach(
            t,
            l.a.node,
            &radio_vlan(&l.a),
            l.a.iface.native_vlan,
            l.a.iface.bridged,
            &vids,
        );
        let ab = attach(
            t,
            l.b.node,
            &radio_vlan(&l.b),
            l.b.iface.native_vlan,
            l.b.iface.bridged,
            &vids,
        );
        let sub_vids = |n: NodeId| -> Vec<u16> {
            l.ends_for(n)
                .map(|(ep, _)| ep.iface.vlans.iter().map(|s| s.vid).collect())
                .unwrap_or_default()
        };
        // L3-sidan `n` på en port: själva gränssnittet (om det inte bara är en trunk) och subgränssnitten.
        let on_port = |dsu: &mut Dsu, ends: &mut Vec<(End3, V)>, n: NodeId, carrier: &Attach| {
            let Attach::Carrier {
                untagged,
                tagged,
                svid,
                sw,
            } = carrier
            else {
                return;
            };
            dsu.id(*untagged);
            let subs = sub_vids(n);
            if subs.is_empty() || subifs {
                ends.push(((l.id, n, None), *untagged));
            }
            if subifs {
                for vid in subs {
                    let is_ovs = sw
                        .and_then(|s| t.node(s))
                        .is_some_and(|s| s.kind == NodeKind::OvsSwitch);
                    let v = match sw {
                        Some(s) if svid.is_some() => V::Inner(*s, svid.unwrap_or(0), vid),
                        Some(s) if !is_ovs || tagged.contains(&vid) => V::Sw(*s, Some(vid)),
                        _ => continue,
                    };
                    dsu.id(v);
                    ends.push(((l.id, n, Some(vid)), v));
                }
            }
        };
        match (&aa, &ab) {
            (
                Attach::Carrier {
                    untagged: ua,
                    tagged: ta,
                    svid: qa,
                    sw: sa,
                },
                Attach::Carrier {
                    untagged: ub,
                    tagged: tb,
                    svid: qb,
                    sw: sb,
                },
            ) => {
                dsu.union(*ua, *ub);
                if let (Some(sa), Some(sb)) = (sa, sb) {
                    let inner = |sw: NodeId, q: &Option<u16>, v: u16| match q {
                        Some(s) => V::Inner(sw, *s, v),
                        None => V::Sw(sw, Some(v)),
                    };
                    for v in ta.iter().filter(|v| tb.contains(v)) {
                        dsu.union(inner(*sa, qa, *v), inner(*sb, qb, *v));
                    }
                    // Mellan operatörsswitchar följer kundens VLAN med i det yttre.
                    let qinq = |n: NodeId| t.node(n).is_some_and(|n| n.switch.qinq);
                    if qinq(*sa) && qinq(*sb) && qa.is_none() && qb.is_none() {
                        for s in ta.iter().filter(|v| tb.contains(v)) {
                            for c in &vids {
                                dsu.union(V::Inner(*sa, *s, *c), V::Inner(*sb, *s, *c));
                            }
                        }
                    }
                }
            }
            (carrier @ Attach::Carrier { .. }, Attach::L3 | Attach::Guest) => {
                on_port(&mut dsu, &mut ends, l.b.node, carrier)
            }
            (Attach::L3 | Attach::Guest, carrier @ Attach::Carrier { .. }) => {
                on_port(&mut dsu, &mut ends, l.a.node, carrier)
            }
            (Attach::L3 | Attach::Guest, Attach::L3 | Attach::Guest) => {
                if matches!((&aa, &ab), (Attach::Guest, Attach::Guest)) {
                    continue;
                }
                let d = V::Direct(l.id);
                dsu.id(d);
                for n in [l.a.node, l.b.node] {
                    let subs = sub_vids(n);
                    if subs.is_empty() || subifs {
                        ends.push(((l.id, n, None), d));
                    }
                    if subifs {
                        for vid in subs {
                            let v = V::DirectVlan(l.id, vid);
                            dsu.id(v);
                            ends.push(((l.id, n, Some(vid)), v));
                        }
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

    // EVPN: portarna i samma VNI är ett enda nät, och de är bryggportar utan
    // egna adresser (de hör inte till segmentet).
    let mut members: HashMap<(NodeId, String), u32> = HashMap::new();
    for n in &t.nodes {
        for (vni, ifaces) in crate::evpn::vnis(t, n) {
            members.extend(ifaces.into_iter().map(|i| ((n.id, i), vni)));
        }
    }
    if !members.is_empty() {
        ends.retain(|&((link, node, vid), v)| {
            let name = t
                .link(link)
                .and_then(|l| l.ends_for(node))
                .and_then(|(me, peer)| {
                    let ifname = t.placement(me, peer)?.ifname;
                    Some(vid.map_or(ifname.clone(), |v| format!("{ifname}.{v}")))
                });
            match name.and_then(|name| members.get(&(node, name))) {
                Some(&vni) => {
                    dsu.id(V::Vni(vni));
                    dsu.union(v, V::Vni(vni));
                    false
                }
                None => true,
            }
        });
    }

    let mut groups: Vec<Group> = Vec::new();
    let mut by_root: HashMap<usize, usize> = HashMap::new();
    for (e, v) in ends {
        let r = dsu.id(v);
        let r = dsu.find(r);
        let gi = *by_root.entry(r).or_insert_with(|| {
            groups.push((Vec::new(), None));
            groups.len() - 1
        });
        groups[gi].0.push(e);
    }
    for &vni in members.values() {
        let r = dsu.id(V::Vni(vni));
        let r = dsu.find(r);
        if let Some(&gi) = by_root.get(&r) {
            groups[gi].1 = Some(vni);
        }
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
        NodeKind::Vm if n.system().is_none() => return n.vm.addrs.clone(),
        NodeKind::Azure => return n.azure.addrs.clone(),
        NodeKind::Aws => return n.aws.addrs.clone(),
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
        n.aws.addrs.iter().for_each(&mut add);
        n.ns.vrrp.iter().for_each(|v| add(&v.address));
        n.ns.hsrp.iter().for_each(|g| add(&g.address));
    }
    crate::evpn_gw::addresses(t).iter().for_each(&mut add);
    set
}

/// En router, även en VM med ett nätverkssystem.
fn routes(n: &crate::model::Node) -> bool {
    n.kind == NodeKind::Router || n.system().is_some()
}

pub fn segments(t: &Topology) -> Vec<Segment> {
    build(t, false)
        .into_iter()
        .map(|(ends, _)| {
            let ends: Vec<(LinkId, NodeId)> = ends.into_iter().map(|(l, n, _)| (l, n)).collect();
            let subnet = subnet_of(t, ends.iter().map(|(l, n)| (*l, *n, None)));
            Segment { ends, subnet }
        })
        .collect()
}

/// Ett L2-segment där även VLAN-subgränssnitt (router på en pinne) ingår.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2Segment {
    /// EVPN-nätets VNI, när segmentet är ett sådant.
    pub vni: Option<u32>,
    /// (länk, nod, subgränssnittets VLAN-id; `None` = själva gränssnittet).
    pub ends: Vec<(LinkId, NodeId, Option<u16>)>,
    pub subnet: Option<String>,
    /// Segmentets IPv6-nät (från en befintlig adress), t.ex. `fd00:10::/64`.
    pub subnet6: Option<String>,
}

pub fn l2_segments(t: &Topology) -> Vec<L2Segment> {
    build(t, true)
        .into_iter()
        .map(|(ends, vni)| {
            let subnet = subnet_of(t, ends.iter().copied());
            let subnet6 = subnet6_of(t, &ends);
            L2Segment {
                vni,
                ends,
                subnet,
                subnet6,
            }
        })
        .collect()
}

fn subnet_of(t: &Topology, ends: impl Iterator<Item = End3>) -> Option<String> {
    ends.flat_map(|(l, n, v)| end_addrs_vid(t, l, n, v))
        .find_map(|a| parse_v4(&a))
        .map(|(ip, len)| format!("{}/{len}", Ipv4Addr::from(u32::from(ip) & mask(len))))
}

fn subnet6_of(t: &Topology, ends: &[End3]) -> Option<String> {
    ends.iter()
        .flat_map(|&(l, n, v)| end_addrs_vid(t, l, n, v))
        .find_map(|a| {
            let (ip, len) = a.trim().split_once('/')?;
            let ip: std::net::Ipv6Addr = ip.trim().parse().ok()?;
            let len: u8 = len.trim().parse().ok().filter(|l| *l <= 128)?;
            let m = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            Some(format!("{}/{len}", std::net::Ipv6Addr::from(u128::from(ip) & m)))
        })
}

/// Adresserna på en kabelände eller (med `vid`) på dess VLAN-subgränssnitt.
pub fn end_addrs_vid(t: &Topology, link: LinkId, node: NodeId, vid: Option<u16>) -> Vec<String> {
    match vid {
        None => end_addrs(t, link, node),
        Some(v) => t
            .link(link)
            .and_then(|l| l.ends_for(node))
            .and_then(|(ep, _)| ep.iface.vlans.iter().find(|s| s.vid == v))
            .map(|s| s.addrs.clone())
            .unwrap_or_default(),
    }
}

/// Första lediga adressen i `subnet` (`10.0.0.0/24`); routrar föredrar `.1`.
pub fn suggest_in_subnet(t: &Topology, subnet: &str, router: bool) -> Option<String> {
    next_in_subnet(subnet, &used_v4(t), router, &dhcp_pools(t))
}

/// DHCP-poolerna i topologin som (första, sista) adress.
fn dhcp_pools(t: &Topology) -> Vec<(u32, u32)> {
    t.nodes
        .iter()
        .flat_map(|n| &n.ns.dhcp_servers)
        .filter_map(|s| {
            let a: Ipv4Addr = s.pool_start.trim().parse().ok()?;
            let b: Ipv4Addr = s.pool_end.trim().parse().ok()?;
            Some((u32::from(a), u32::from(b)))
        })
        .collect()
}

/// Har gränssnittet i änden `node` av `link` DHCP påslaget?
fn end_dhcp(t: &Topology, link: LinkId, node: NodeId) -> bool {
    t.node(node).is_some_and(|n| !n.kind.is_single_iface())
        && t.link(link)
            .and_then(|l| l.ends_for(node))
            .is_some_and(|(ep, _)| ep.iface.dhcp)
}

/// Föreslår en adress (med prefix) för `node`s ände av `link`.
pub fn suggest(t: &Topology, link: LinkId, node: NodeId) -> Option<String> {
    let segs = segments(t);
    let seg = segs.iter().find(|s| s.ends.contains(&(link, node)))?;
    let router = routes(t.node(node)?);
    let used = used_v4(t);
    match &seg.subnet {
        Some(s) => next_in_subnet(s, &used, router, &dhcp_pools(t)),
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

fn next_in_subnet(
    subnet: &str,
    used: &BTreeSet<Ipv4Addr>,
    router: bool,
    pools: &[(u32, u32)],
) -> Option<String> {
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
        .find(|c| {
            let v = u32::from(*c);
            !used.contains(c) && !pools.iter().any(|(a, b)| (*a..=*b).contains(&v))
        })
        .map(|c| format!("{c}/{len}"))
}

fn set_addr(t: &mut Topology, link: LinkId, node: NodeId, addr: String) {
    if t.node(node)
        .is_some_and(|n| n.kind == NodeKind::Vm && n.system().is_none())
    {
        t.node_mut(node).unwrap().vm.addrs = vec![addr];
    } else if t.node(node).is_some_and(|n| n.kind.is_cloud()) {
        if let Some(addrs) = t.node_mut(node).and_then(|n| n.cloud_addrs_mut()) {
            *addrs = vec![addr];
        }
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
            !(node.kind == NodeKind::Host && node.ns.in_root)
                && end_addrs(t, *l, *n).is_empty()
                && !end_dhcp(t, *l, *n)
        })
        .collect();
    todo.sort_by_key(|(_, n)| t.node(*n).map(|x| !routes(x)));
    for (l, n) in todo {
        let Some(addr) = suggest(t, l, n) else { continue };
        let node = t.node(n).unwrap();
        let what = if (node.kind == NodeKind::Vm || node.kind.is_cloud()) && node.system().is_none() {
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
            if t.node(*n).is_some_and(routes)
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
                NodeKind::Pc | NodeKind::Container => !node.ns.gateway.trim().is_empty(),
                NodeKind::Vm if node.system().is_none() => !node.vm.gateway.trim().is_empty(),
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
            if matches!(node.kind, NodeKind::Pc | NodeKind::Container) {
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
    fn linux_vlans_are_split() {
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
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
    fn linux_trunk_with_native_vlan() {
        let mut t = Topology::default();
        let s1 = named(&mut t, Switch, "br1");
        let s2 = named(&mut t, Switch, "br2");
        let trunk = t.add_link(s1, s2);
        for (node, native) in [(s1, Some(10)), (s2, Some(10))] {
            let e = t.link_mut(trunk).unwrap();
            let ep = if e.a.node == node { &mut e.a } else { &mut e.b };
            ep.iface.vlan = VlanMode::Trunk(vec![10, 20]);
            ep.iface.native_vlan = native;
        }
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let c = named(&mut t, Pc, "pc3");
        for (pc, sw, v) in [(a, s1, 10), (b, s2, 10), (c, s1, 20)] {
            let l = t.add_link(sw, pc);
            t.link_mut(l).unwrap().a.iface.vlan = VlanMode::Access(v);
        }
        // VLAN 10 bärs otaggat (native) över trunken.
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
    fn dhcp_clients_are_skipped_and_pools_avoided() {
        use crate::model::DhcpServer;
        let mut t = Topology::default();
        let s = named(&mut t, Switch, "br0");
        let r = named(&mut t, Router, "r");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let lr = t.add_link(s, r);
        let la = t.add_link(s, a);
        t.add_link(s, b);
        t.link_mut(lr).unwrap().b.iface.addrs = vec!["192.168.5.1/24".into()];
        t.link_mut(la).unwrap().b.iface.dhcp = true;
        t.node_mut(r).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: "192.168.5.10".into(),
            pool_end: "192.168.5.20".into(),
            ..Default::default()
        }];
        let ch = auto_address(&mut t);
        // pc1 hämtar sin adress; pc2 får första adressen utanför poolen.
        assert!(!ch.iter().any(|c| c.starts_with("pc1")), "{ch:?}");
        assert!(ch.contains(&"pc2 eth0: 192.168.5.21/24".to_string()), "{ch:?}");
        assert!(t.link(la).unwrap().b.iface.addrs.is_empty());
        assert!(auto_address(&mut t).is_empty());
    }

    #[test]
    fn l2_segments_include_subinterfaces() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "nordvik")
            .unwrap()
            .build)();
        let r = t.nodes.iter().find(|n| n.name == "r").unwrap().id;
        let segs = l2_segments(&t);
        let with_r: Vec<_> = segs.iter().filter(|s| s.ends.iter().any(|e| e.1 == r)).collect();
        assert_eq!(with_r.len(), 5, "fyra VLAN och själva trunken");
        let vlan10 = segs
            .iter()
            .find(|s| s.ends.iter().any(|e| e.1 == r && e.2 == Some(10)))
            .unwrap();
        assert_eq!(vlan10.subnet.as_deref(), Some("192.168.1.0/26"));
        assert_eq!(vlan10.ends.len(), 2, "k10 och routerns trunk.10");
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
