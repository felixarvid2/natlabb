//! Vad OSPF, RIP och BGP ger för rutter i ritningen, utan att nätet är byggt.
//! `pathtrace` lägger till dem efter de anslutna och statiska rutterna.
//!
//! IPv4 och IPv6 räknas var för sig med samma regler, som OSPFv2/OSPFv3 och
//! RIP/RIPng i FRR. Nästa hopp är grannens vanliga adress i nätet; kärnan
//! använder dess länklokala.
//!
//! Modellen är en förenkling av FRR:
//!
//! - Grannar finns bara mellan gränssnitt i samma L2-segment och subnät, med
//!   båda sidor påslagna. Brandväggsregler som stoppar protokollen räknas inte.
//! - OSPF: SPF per area med kostnader (10 när ingen anges, som FRR ger en
//!   veth), samma area och hello-tid, och inget passivt gränssnitt. Mellan
//!   areor går trafiken genom area 0.
//! - RIP: antalet routrar, högst 15.
//! - BGP: sessionen kräver rätt adress och AS på båda sidor; eBGP bara mellan
//!   direkt anslutna. Bästa vägen väljs på AS-vägens längd, sedan eBGP före
//!   iBGP och lägst router-id.
//! - Vid samma nät vinner anslutna och statiska rutter, sedan eBGP (20), OSPF
//!   (110), RIP (120) och iBGP (200).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::frr::{self, BgpNeighbor};
use crate::model::{NodeId, Topology};

/// Ett gränssnitt med adresser, som `pathtrace` ser det.
pub(crate) struct Port {
    pub node: NodeId,
    pub name: String,
    /// Adresserna, utan länklokala.
    pub addrs: Vec<(IpAddr, u8)>,
    /// Påslaget i båda ändar av kabeln.
    pub up: bool,
    /// L2-segmentet.
    pub seg: Option<usize>,
}

/// En ansluten eller statisk rutt.
pub(crate) struct Base {
    pub net: IpAddr,
    pub len: u8,
    /// `None` för ett anslutet nät.
    pub via: Option<IpAddr>,
    /// Index i gränssnittslistan.
    pub port: usize,
}

/// En rutt från ett routingprotokoll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Learned {
    pub net: IpAddr,
    pub len: u8,
    pub via: IpAddr,
    pub port: usize,
    /// `ospf`, `rip` eller `bgp`, som i kärnan.
    pub proto: &'static str,
}

type Prefix = (IpAddr, u8);
/// Nästa hopp: (adress, gränssnitt).
type Hops = Vec<(IpAddr, usize)>;
/// Bästa kostnaden och nästa hopp per nät.
type Table = BTreeMap<Prefix, (u32, Hops)>;
type Tables = HashMap<NodeId, Table>;
/// Per area och nod: (granne, kostnad, dess adress, eget gränssnitt).
type Edges = HashMap<(Ipv4Addr, NodeId), Vec<(NodeId, u32, IpAddr, usize)>>;

const DEFAULT_COST: u32 = 10;

/// `ip` med bara nätdelen.
fn masked(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            Ipv4Addr::from(u32::from(a) & m).into()
        }
        IpAddr::V6(a) => {
            let m = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            Ipv6Addr::from(u128::from(a) & m).into()
        }
    }
}

fn net_of(a: (IpAddr, u8)) -> Prefix {
    (masked(a.0, a.1), a.1)
}

/// Familjens standardrutt (`0.0.0.0/0` eller `::/0`).
fn default_net(v6: bool) -> Prefix {
    let ip = if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    (ip, 0)
}

/// Behåller den billigaste vägen; lika billiga ger flera nästa hopp.
fn offer(table: &mut Table, p: Prefix, cost: u32, hops: &[(IpAddr, usize)]) {
    let e = table.entry(p).or_insert((u32::MAX, Vec::new()));
    if cost < e.0 {
        *e = (cost, hops.to_vec());
    } else if cost == e.0 {
        for h in hops {
            if !e.1.contains(h) {
                e.1.push(*h);
            }
        }
    }
}

/// Har gränssnitten ett gemensamt nät? Ger då den andras adress.
fn peer_addr(a: &Port, b: &Port) -> Option<IpAddr> {
    if a.node == b.node || !a.up || !b.up || a.seg.is_none() || a.seg != b.seg {
        return None;
    }
    b.addrs
        .iter()
        .find(|y| a.addrs.iter().any(|x| net_of(*x) == net_of(**y)))
        .map(|y| y.0)
}

// ---------------------------------------------------------------- OSPF

struct OspfPort {
    node: NodeId,
    port: usize,
    area: Ipv4Addr,
    cost: u32,
    passive: bool,
    hello: u16,
}

/// Kortaste vägarna i en area från `from`: avstånd och första hopp per nod.
fn spf(area: Ipv4Addr, from: NodeId, edges: &Edges) -> HashMap<NodeId, (u32, Hops)> {
    let mut dist: HashMap<NodeId, (u32, Hops)> = HashMap::from([(from, (0, Vec::new()))]);
    let mut done: Vec<NodeId> = Vec::new();
    while let Some((n, d, hops)) = dist
        .iter()
        .filter(|(n, _)| !done.contains(n))
        .min_by_key(|(n, v)| (v.0, **n))
        .map(|(n, v)| (*n, v.0, v.1.clone()))
    {
        done.push(n);
        for &(to, cost, via, port) in edges.get(&(area, n)).into_iter().flatten() {
            let first = if n == from {
                vec![(via, port)]
            } else {
                hops.clone()
            };
            let e = dist.entry(to).or_insert((u32::MAX, Vec::new()));
            if d + cost < e.0 {
                *e = (d + cost, first);
            } else if d + cost == e.0 {
                for h in first {
                    if !e.1.contains(&h) {
                        e.1.push(h);
                    }
                }
            }
        }
    }
    dist
}

fn ospf(t: &Topology, ports: &[Port], base: &HashMap<NodeId, Vec<Base>>, v6: bool) -> Tables {
    let mut active = Vec::new();
    let mut ids: HashMap<NodeId, Option<Ipv4Addr>> = HashMap::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let Some(o) = &n.ns.routing.ospf else { continue };
        ids.insert(n.id, frr::router_id(t, n));
        for i in &o.ifaces {
            let Some(area) = frr::area_of(&i.area) else {
                continue;
            };
            let Some(port) = ports
                .iter()
                .position(|p| p.node == n.id && p.name == i.iface.trim() && p.up)
            else {
                continue;
            };
            active.push(OspfPort {
                node: n.id,
                port,
                area,
                cost: if i.cost == 0 {
                    DEFAULT_COST
                } else {
                    u32::from(i.cost)
                },
                passive: i.passive,
                hello: o.hello,
            });
        }
    }
    let mut edges = Edges::new();
    for a in &active {
        for b in &active {
            if a.passive
                || b.passive
                || a.area != b.area
                || a.hello != b.hello
                || ids[&a.node] == ids[&b.node]
            {
                continue;
            }
            if let Some(via) = peer_addr(&ports[a.port], &ports[b.port]) {
                edges
                    .entry((a.area, a.node))
                    .or_default()
                    .push((b.node, a.cost, via, a.port));
            }
        }
    }
    // Näten som varje nod har i varje area. Den som annonserar standardrutten
    // (och har en egen) räknas som att den har nätet 0.0.0.0/0.
    let mut stubs: HashMap<(Ipv4Addr, NodeId), Vec<(Prefix, u32)>> = HashMap::new();
    let mut areas: BTreeMap<NodeId, Vec<Ipv4Addr>> = BTreeMap::new();
    for a in &active {
        let list = stubs.entry((a.area, a.node)).or_default();
        list.extend(ports[a.port].addrs.iter().map(|x| (net_of(*x), a.cost)));
        let have = areas.entry(a.node).or_default();
        if !have.contains(&a.area) {
            have.push(a.area);
            let originates = t
                .node(a.node)
                .is_some_and(|n| n.ns.routing.ospf.as_ref().is_some_and(|o| o.default_originate))
                && base
                    .get(&a.node)
                    .is_some_and(|b| b.iter().any(|r| r.len == 0 && r.net.is_ipv6() == v6));
            if originates {
                list.push((default_net(v6), 0));
            }
        }
    }
    let mut dists: HashMap<(Ipv4Addr, NodeId), HashMap<NodeId, (u32, Hops)>> = HashMap::new();
    // Vägarna inom varje area, även nodens egna nät (utan nästa hopp).
    let mut intra: HashMap<(Ipv4Addr, NodeId), Table> = HashMap::new();
    for (&node, have) in &areas {
        for &area in have {
            let dist = spf(area, node, &edges);
            let mut table = Table::new();
            for (other, (d, hops)) in &dist {
                for &(p, cost) in stubs.get(&(area, *other)).into_iter().flatten() {
                    offer(&mut table, p, d + cost, hops);
                }
            }
            intra.insert((area, node), table);
            dists.insert((area, node), dist);
        }
    }
    let backbone = Ipv4Addr::UNSPECIFIED;
    let abrs: Vec<NodeId> = areas
        .iter()
        .filter(|(_, a)| a.len() > 1 && a.contains(&backbone))
        .map(|(n, _)| *n)
        .collect();
    // Det kantroutrarna annonserar i area 0 från sina andra areor.
    let mut inter0: Tables = HashMap::new();
    for (&node, have) in &areas {
        if !have.contains(&backbone) {
            continue;
        }
        let mut table = Table::new();
        for &abr in abrs.iter().filter(|a| **a != node) {
            let Some((d, hops)) = dists[&(backbone, node)].get(&abr) else {
                continue;
            };
            for &area in areas[&abr].iter().filter(|a| **a != backbone) {
                for (p, (cost, _)) in &intra[&(area, abr)] {
                    offer(&mut table, *p, d + cost, hops);
                }
            }
        }
        inter0.insert(node, table);
    }
    let mut out: Tables = HashMap::new();
    for (&node, have) in &areas {
        let mut inter = inter0.get(&node).cloned().unwrap_or_default();
        if !abrs.contains(&node) {
            for &area in have.iter().filter(|a| **a != backbone) {
                for &abr in &abrs {
                    let Some((d, hops)) = dists[&(area, node)].get(&abr) else {
                        continue;
                    };
                    let from_backbone = intra.get(&(backbone, abr)).into_iter().chain(inter0.get(&abr));
                    for (p, (cost, _)) in from_backbone.flatten() {
                        offer(&mut inter, *p, d + cost, hops);
                    }
                }
            }
        }
        let mut table = Table::new();
        for &area in have {
            for (p, (cost, hops)) in &intra[&(area, node)] {
                offer(&mut table, *p, *cost, hops);
            }
        }
        // Vägar inom en area går före vägar mellan areor.
        for (p, v) in inter {
            table.entry(p).or_insert(v);
        }
        table.retain(|_, v| !v.1.is_empty());
        out.insert(node, table);
    }
    out
}

// ---------------------------------------------------------------- RIP

fn rip(t: &Topology, ports: &[Port]) -> Tables {
    let mut active: Vec<(NodeId, usize, bool)> = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let Some(r) = &n.ns.routing.rip else { continue };
        for i in &r.ifaces {
            if let Some(port) = ports
                .iter()
                .position(|p| p.node == n.id && p.name == i.iface.trim() && p.up)
            {
                active.push((n.id, port, i.passive));
            }
        }
    }
    let mut tables: Tables = HashMap::new();
    for &(node, port, _) in &active {
        for a in &ports[port].addrs {
            offer(tables.entry(node).or_default(), net_of(*a), 1, &[]);
        }
    }
    // Varje varv når uppdateringarna en router längre.
    for _ in 0..16 {
        let mut next = tables.clone();
        for &(node, port, _) in &active {
            for &(other, from, passive) in &active {
                // Ett passivt gränssnitt tar emot men skickar inget.
                if passive || node == other {
                    continue;
                }
                let Some(via) = peer_addr(&ports[port], &ports[from]) else {
                    continue;
                };
                for (p, (metric, _)) in tables.get(&other).into_iter().flatten() {
                    if metric + 1 < 16 {
                        offer(next.entry(node).or_default(), *p, metric + 1, &[(via, port)]);
                    }
                }
            }
        }
        if next == tables {
            break;
        }
        tables = next;
    }
    for table in tables.values_mut() {
        table.retain(|_, v| !v.1.is_empty());
    }
    tables
}

// ---------------------------------------------------------------- BGP

/// Vägen till `ip` genom anslutna, statiska, OSPF- och RIP-rutter. Standardrutten
/// räknas inte, som i FRR.
fn resolve(ip: IpAddr, base: Option<&Vec<Base>>, igp: &[Option<&Table>]) -> Option<(IpAddr, usize)> {
    let hit = |net: IpAddr, len: u8| len > 0 && net.is_ipv4() == ip.is_ipv4() && masked(ip, len) == net;
    let mut best: Option<(u8, (IpAddr, usize))> = None;
    for r in base.into_iter().flatten().filter(|r| hit(r.net, r.len)) {
        if best.is_none_or(|b| r.len > b.0) {
            best = Some((r.len, (r.via.unwrap_or(ip), r.port)));
        }
    }
    for table in igp.iter().flatten() {
        for (&(net, len), (_, hops)) in table.iter() {
            if hit(net, len)
                && best.is_none_or(|b| len > b.0)
                && let Some(h) = hops.iter().min()
            {
                best = Some((len, *h));
            }
        }
    }
    best.map(|b| b.1)
}

struct Session {
    from: NodeId,
    to: NodeId,
    /// Avsändarens adress i sessionen.
    addr: IpAddr,
    ebgp: bool,
    next_hop_self: bool,
}

#[derive(Clone, PartialEq)]
struct Path {
    as_path: Vec<u32>,
    local: bool,
    ibgp: bool,
    next_hop: IpAddr,
    router_id: Ipv4Addr,
}

impl Path {
    /// Lägre är bättre.
    fn rank(&self) -> (bool, usize, bool, Ipv4Addr, IpAddr) {
        (
            !self.local,
            self.as_path.len(),
            self.ibgp,
            self.router_id,
            self.next_hop,
        )
    }
}

fn bgp(
    t: &Topology,
    ports: &[Port],
    base: &HashMap<NodeId, Vec<Base>>,
    ospf: &Tables,
    rip: &Tables,
    v6: bool,
) -> HashMap<NodeId, BTreeMap<Prefix, Path>> {
    let speakers: Vec<_> = t
        .nodes
        .iter()
        .filter(|n| n.creates_netns())
        .filter_map(|n| Some((n, n.ns.routing.bgp.as_ref().filter(|b| b.asn > 0)?)))
        .collect();
    let reach = |node: NodeId, ip: IpAddr| resolve(ip, base.get(&node), &[ospf.get(&node), rip.get(&node)]);
    // Grannraden i `list` som pekar på ett av `node`s gränssnitt.
    let entry = |list: &[BgpNeighbor], node: NodeId, asn: u32| {
        list.iter().find_map(|x| {
            // En IPv4-granne bär bara IPv4, en IPv6-granne bara IPv6.
            let ip = frr::bgp_address(&x.address).filter(|a| a.is_ipv6() == v6)?;
            let port = ports
                .iter()
                .position(|p| p.node == node && p.up && p.addrs.iter().any(|a| a.0 == ip))?;
            (x.remote_as == asn).then_some((ip, port, x.next_hop_self))
        })
    };
    let mut sessions = Vec::new();
    for (a, ab) in &speakers {
        for (b, bb) in &speakers {
            if a.id == b.id {
                continue;
            }
            // `a` pekar på `b`:s adress och tvärtom.
            let (Some((to_b, b_port, self_hop)), Some((to_a, a_port, _))) = (
                entry(&ab.neighbors, b.id, bb.asn),
                entry(&bb.neighbors, a.id, ab.asn),
            ) else {
                continue;
            };
            let ebgp = ab.asn != bb.asn;
            let ok = if ebgp {
                peer_addr(&ports[a_port], &ports[b_port]).is_some()
                    && ports[a_port].addrs.iter().any(|x| {
                        ports[b_port]
                            .addrs
                            .iter()
                            .any(|y| x.0 == to_a && y.0 == to_b && net_of(*x) == net_of(*y))
                    })
            } else {
                // Avsändaradressen är den på utgående gränssnitt; den ena
                // sidan måste ringa upp från adressen den andra väntar sig.
                let calls = |from: NodeId, to: IpAddr, src: IpAddr| {
                    reach(from, to).is_some_and(|(_, p)| ports[p].addrs.iter().any(|x| x.0 == src))
                };
                reach(a.id, to_b).is_some()
                    && reach(b.id, to_a).is_some()
                    && (calls(a.id, to_b, to_a) || calls(b.id, to_a, to_b))
            };
            if ok {
                sessions.push(Session {
                    from: a.id,
                    to: b.id,
                    addr: to_a,
                    ebgp,
                    next_hop_self: self_hop,
                });
            }
        }
    }
    // Det varje nod själv annonserar.
    let mut local: HashMap<NodeId, BTreeMap<Prefix, Path>> = HashMap::new();
    for (n, b) in &speakers {
        let mut nets: Vec<Prefix> = if v6 {
            b.networks
                .iter()
                .filter_map(|s| frr::prefix6_of(s))
                .map(|(ip, len)| (ip.into(), len))
                .collect()
        } else {
            b.networks
                .iter()
                .filter_map(|s| frr::prefix_of(s))
                .map(|(ip, len)| (ip.into(), len))
                .collect()
        };
        if b.redistribute_connected {
            nets.extend(
                base.get(&n.id)
                    .into_iter()
                    .flatten()
                    .filter(|r| r.via.is_none() && r.net.is_ipv6() == v6)
                    .map(|r| (r.net, r.len)),
            );
        }
        if b.redistribute_ospf {
            nets.extend(ospf.get(&n.id).into_iter().flat_map(|x| x.keys().copied()));
        }
        let path = Path {
            as_path: Vec::new(),
            local: true,
            ibgp: false,
            next_hop: default_net(v6).0,
            router_id: Ipv4Addr::UNSPECIFIED,
        };
        local.insert(n.id, nets.into_iter().map(|p| (p, path.clone())).collect());
    }
    let mut best = local.clone();
    // Ett varv per hopp; taket hindrar att en omöjlig ritning går runt för alltid.
    for _ in 0..speakers.len() * 2 + 2 {
        let mut next = local.clone();
        for s in &sessions {
            let Some((sender, sb)) = speakers.iter().find(|x| x.0.id == s.from) else {
                continue;
            };
            let Some(my_as) = speakers.iter().find(|x| x.0.id == s.to).map(|x| x.1.asn) else {
                continue;
            };
            for (p, path) in &best[&s.from] {
                // Det som lärts av iBGP skickas inte vidare till iBGP-grannar.
                if path.ibgp && !s.ebgp {
                    continue;
                }
                let mut as_path = path.as_path.clone();
                if s.ebgp {
                    as_path.insert(0, sb.asn);
                }
                if as_path.contains(&my_as) {
                    continue;
                }
                let next_hop = if s.ebgp || path.local || s.next_hop_self {
                    s.addr
                } else {
                    path.next_hop
                };
                if reach(s.to, next_hop).is_none() {
                    continue;
                }
                let new = Path {
                    as_path,
                    local: false,
                    ibgp: !s.ebgp,
                    next_hop,
                    router_id: frr::bgp_router_id(t, sender).unwrap_or(Ipv4Addr::UNSPECIFIED),
                };
                let table = next.entry(s.to).or_default();
                if table.get(p).is_none_or(|old| new.rank() < old.rank()) {
                    table.insert(*p, new);
                }
            }
        }
        let same = next == best;
        best = next;
        if same {
            break;
        }
    }
    best
}

// ---------------------------------------------------------------- tillsammans

/// Rutterna som protokollen ger varje nod, utom till nät som redan har en
/// ansluten eller statisk rutt.
pub(crate) fn learned(
    t: &Topology,
    ports: &[Port],
    base: &HashMap<NodeId, Vec<Base>>,
) -> HashMap<NodeId, Vec<Learned>> {
    let mut out: HashMap<NodeId, Vec<Learned>> = HashMap::new();
    for v6 in [false, true] {
        if v6 && !ports.iter().any(|p| p.addrs.iter().any(|a| a.0.is_ipv6())) {
            continue;
        }
        for (node, routes) in learned_family(t, ports, base, v6) {
            out.entry(node).or_default().extend(routes);
        }
    }
    out
}

/// [`learned`] för en adressfamilj.
fn learned_family(
    t: &Topology,
    ports: &[Port],
    base: &HashMap<NodeId, Vec<Base>>,
    v6: bool,
) -> HashMap<NodeId, Vec<Learned>> {
    let ports: Vec<Port> = ports
        .iter()
        .map(|p| Port {
            node: p.node,
            name: p.name.clone(),
            addrs: p.addrs.iter().copied().filter(|a| a.0.is_ipv6() == v6).collect(),
            up: p.up,
            seg: p.seg,
        })
        .collect();
    let ports = &ports[..];
    let ospf = ospf(t, ports, base, v6);
    let rip = rip(t, ports);
    let bgp = bgp(t, ports, base, &ospf, &rip, v6);
    let mut out = HashMap::new();
    for n in t.nodes.iter().filter(|n| !n.ns.routing.is_empty()) {
        // (avstånd, protokoll, nästa hopp) per nät.
        let mut best: BTreeMap<Prefix, (u8, &'static str, Hops)> = BTreeMap::new();
        let mut add = |p: Prefix, distance: u8, proto: &'static str, hops: Hops| {
            if best.get(&p).is_none_or(|x| distance < x.0) {
                best.insert(p, (distance, proto, hops));
            }
        };
        for (p, (_, hops)) in ospf.get(&n.id).into_iter().flatten() {
            add(*p, 110, "ospf", hops.clone());
        }
        for (p, (_, hops)) in rip.get(&n.id).into_iter().flatten() {
            add(*p, 120, "rip", hops.clone());
        }
        for (p, path) in bgp.get(&n.id).into_iter().flatten() {
            if path.local {
                continue;
            }
            if let Some(hop) = resolve(path.next_hop, base.get(&n.id), &[ospf.get(&n.id), rip.get(&n.id)]) {
                add(*p, if path.ibgp { 200 } else { 20 }, "bgp", vec![hop]);
            }
        }
        let routes: Vec<Learned> = best
            .into_iter()
            .filter(|(p, _)| {
                !base
                    .get(&n.id)
                    .is_some_and(|b| b.iter().any(|r| (r.net, r.len) == *p))
            })
            .flat_map(|((net, len), (_, proto, mut hops))| {
                hops.sort();
                hops.into_iter().map(move |(via, port)| Learned {
                    net,
                    len,
                    via,
                    port,
                    proto,
                })
            })
            .collect();
        out.insert(n.id, routes);
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::frr::{Bgp, BgpNeighbor, Ospf, OspfIface, Rip, RipIface};
    use crate::model::{NodeKind, Topology};
    use crate::{pathtrace, templates};

    fn template(id: &str) -> Topology {
        (templates::all().into_iter().find(|x| x.id == id).unwrap().build)()
    }

    fn id(t: &Topology, name: &str) -> crate::model::NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    /// Nodens inlärda rutter som "nät via hopp protokoll".
    fn learned(t: &Topology, node: &str) -> Vec<String> {
        pathtrace::model_routes(t, id(t, node))
            .into_iter()
            .filter(|r| ["ospf", "bgp", "rip"].contains(&r.proto.as_str()))
            .map(|r| format!("{} via {} {}", r.dst, r.via, r.proto))
            .collect()
    }

    fn ospf_mut<'a>(t: &'a mut Topology, node: &str) -> &'a mut Ospf {
        let i = id(t, node);
        t.node_mut(i).unwrap().ns.routing.ospf.as_mut().unwrap()
    }

    fn iface<'a>(t: &'a mut Topology, node: &str, name: &str) -> &'a mut OspfIface {
        ospf_mut(t, node)
            .ifaces
            .iter_mut()
            .find(|i| i.iface == name)
            .unwrap()
    }

    fn reaches(t: &Topology) -> bool {
        crate::scenario::reaches(t, id(t, "pc1"), "10.2.0.10")
    }

    fn set_up(t: &mut Topology, node: &str, ifname: &str, up: bool) {
        let n = id(t, node);
        for l in &mut t.links {
            for end in [&mut l.a, &mut l.b] {
                if end.node == n && end.iface.name == ifname {
                    end.iface.up = up;
                }
            }
        }
    }

    #[test]
    fn ospf_i_triangeln_och_utan_den_direkta_lanken() {
        let mut t = template("ospf");
        assert_eq!(
            learned(&t, "r1"),
            [
                "10.0.23.0/30 via 10.0.12.2 ospf",
                "10.0.23.0/30 via 10.0.13.2 ospf",
                "10.2.0.0/24 via 10.0.12.2 ospf",
            ]
        );
        assert!(reaches(&t));
        set_up(&mut t, "r1", "eth1", false);
        assert!(learned(&t, "r1").contains(&"10.2.0.0/24 via 10.0.13.2 ospf".to_string()));
        assert!(learned(&t, "r2").contains(&"10.1.0.0/24 via 10.0.23.2 ospf".to_string()));
        assert!(reaches(&t));
    }

    #[test]
    fn kostnad_area_och_passivt_styr_vagen() {
        let via3 = "10.2.0.0/24 via 10.0.13.2 ospf".to_string();
        let mut t = template("ospf");
        iface(&mut t, "r1", "eth1").cost = 100;
        assert!(learned(&t, "r1").contains(&via3));
        let mut t = template("ospf");
        iface(&mut t, "r1", "eth1").area = "1".into();
        assert!(learned(&t, "r1").contains(&via3), "{:?}", learned(&t, "r1"));
        let mut t = template("ospf");
        iface(&mut t, "r1", "eth1").passive = true;
        iface(&mut t, "r1", "eth2").passive = true;
        assert!(learned(&t, "r1").is_empty());
        assert!(!reaches(&t));
    }

    #[test]
    fn mellan_areor_gar_genom_area_0() {
        // r1 och r2 i area 1 respektive 2 bakom r3, som har båda plus area 0
        // på länken r1-r2 finns inte: alltså ingen väg.
        let mut t = template("ospf");
        set_up(&mut t, "r1", "eth1", false);
        for (n, i, area) in [
            ("r1", "eth0", "1"),
            ("r1", "eth2", "1"),
            ("r3", "eth1", "1"),
            ("r2", "eth0", "2"),
            ("r2", "eth2", "2"),
            ("r3", "eth2", "2"),
        ] {
            iface(&mut t, n, i).area = area.into();
        }
        assert!(learned(&t, "r1").is_empty(), "{:?}", learned(&t, "r1"));
        // Med area 0 på ena sidan annonserar r3 mellan areorna.
        for (n, i) in [("r2", "eth0"), ("r2", "eth2"), ("r3", "eth2")] {
            iface(&mut t, n, i).area = "0".into();
        }
        assert!(learned(&t, "r1").contains(&"10.2.0.0/24 via 10.0.13.2 ospf".to_string()));
        assert!(reaches(&t));
    }

    #[test]
    fn standardrutten_och_statiska_rutter() {
        let mut t = template("ospf");
        let r1 = id(&t, "r1");
        t.node_mut(r1).unwrap().ns.gateway = "10.1.0.10".into();
        ospf_mut(&mut t, "r1").default_originate = true;
        assert!(learned(&t, "r3").contains(&"default via 10.0.13.1 ospf".to_string()));
        // En statisk rutt går före.
        let r3 = id(&t, "r3");
        t.node_mut(r3).unwrap().ns.routes.push(crate::model::Route {
            dest: "10.2.0.0/24".into(),
            via: "10.0.13.1".into(),
            dev: String::new(),
        });
        assert!(!learned(&t, "r3").iter().any(|r| r.starts_with("10.2.0.0/24")));
    }

    #[test]
    fn bgp_kraver_ratt_as_pa_bada_sidor() {
        let t = template("bgp");
        assert_eq!(learned(&t, "r1"), ["10.2.0.0/24 via 10.0.12.2 bgp"]);
        assert!(reaches(&t));
        for (node, change) in [("r1", 0), ("r2", 1)] {
            let mut t = t.clone();
            let n = id(&t, node);
            let b = t.node_mut(n).unwrap().ns.routing.bgp.as_mut().unwrap();
            if change == 0 {
                b.neighbors[0].remote_as = 65009;
            } else {
                b.asn = 65009;
            }
            assert!(learned(&t, "r1").is_empty());
            assert!(!reaches(&t));
        }
    }

    /// r1 (AS 1) - r2 (AS 2) - r3 (AS 2).
    fn bgp_line(next_hop_self: bool) -> Topology {
        let mut t = Topology::default();
        let ids: Vec<_> = (1..=3)
            .map(|i| {
                let n = t.add_node(NodeKind::Router, [0.0, 0.0]);
                let node = t.node_mut(n).unwrap();
                node.name = format!("r{i}");
                node.ns.forwarding = true;
                n
            })
            .collect();
        for (a, b, ia, ib, net) in [(0, 1, "eth1", "eth1", 12), (1, 2, "eth2", "eth1", 23)] {
            let l = t.add_link(ids[a], ids[b]);
            let l = t.link_mut(l).unwrap();
            l.a.iface.name = ia.into();
            l.a.iface.addrs = vec![format!("10.0.{net}.1/30")];
            l.b.iface.name = ib.into();
            l.b.iface.addrs = vec![format!("10.0.{net}.2/30")];
        }
        let neighbor = |address: &str, remote_as, next_hop_self| BgpNeighbor {
            address: address.into(),
            remote_as,
            next_hop_self,
        };
        for (i, asn, neighbors, networks) in [
            (0, 1, vec![neighbor("10.0.12.2", 2, false)], vec!["10.1.0.0/24"]),
            (
                1,
                2,
                vec![
                    neighbor("10.0.12.1", 1, false),
                    neighbor("10.0.23.2", 2, next_hop_self),
                ],
                vec![],
            ),
            (2, 2, vec![neighbor("10.0.23.1", 2, false)], vec!["10.3.0.0/24"]),
        ] {
            t.node_mut(ids[i]).unwrap().ns.routing.bgp = Some(Bgp {
                asn,
                neighbors,
                networks: networks.into_iter().map(String::from).collect(),
                ..Bgp::default()
            });
        }
        t
    }

    #[test]
    fn ibgp_utan_next_hop_self_nar_inte_nasta_hopp() {
        let t = bgp_line(true);
        assert_eq!(learned(&t, "r3"), ["10.1.0.0/24 via 10.0.23.1 bgp"]);
        assert_eq!(learned(&t, "r1"), ["10.3.0.0/24 via 10.0.12.2 bgp"]);
        assert!(learned(&bgp_line(false), "r3").is_empty());
    }

    #[test]
    fn rip_raknar_routrar_och_passivt_skickar_inget() {
        let mut t = template("ospf");
        for name in ["r1", "r2", "r3"] {
            let n = id(&t, name);
            let r = &mut t.node_mut(n).unwrap().ns.routing;
            let o = r.ospf.take().unwrap();
            r.rip = Some(Rip {
                ifaces: o
                    .ifaces
                    .into_iter()
                    .map(|i| RipIface {
                        iface: i.iface,
                        passive: i.passive,
                    })
                    .collect(),
                update: 0,
            });
        }
        assert!(learned(&t, "r1").contains(&"10.2.0.0/24 via 10.0.12.2 rip".to_string()));
        assert!(reaches(&t));
        // Passivt: r2 hör fortfarande de andra men de hör inte r2.
        let r2 = id(&t, "r2");
        for i in &mut t.node_mut(r2).unwrap().ns.routing.rip.as_mut().unwrap().ifaces {
            i.passive = true;
        }
        assert!(learned(&t, "r2").iter().any(|r| r.starts_with("10.1.0.0/24")));
        assert!(!learned(&t, "r1").iter().any(|r| r.starts_with("10.2.0.0/24")));
        assert!(!reaches(&t));
    }

    /// Ger varje adress `10.a.b.c` en syskonadress `fd00:a:b::c/64`.
    fn dual_stack(t: &mut Topology) {
        for l in &mut t.links {
            for ep in [&mut l.a, &mut l.b] {
                let extra: Vec<String> = ep
                    .iface
                    .addrs
                    .iter()
                    .filter_map(|a| {
                        let o: Vec<&str> = a.split('/').next()?.split('.').collect();
                        Some(format!("fd00:{}:{}::{}/64", o.get(1)?, o.get(2)?, o.get(3)?))
                    })
                    .collect();
                ep.iface.addrs.extend(extra);
            }
        }
        for n in &mut t.nodes {
            n.ns.disable_ipv6 = false;
            let gw: Vec<&str> = n.ns.gateway.split('.').collect();
            if let [_, a, b, c] = gw[..] {
                n.ns.gateway6 = format!("fd00:{a}:{b}::{c}");
            }
        }
    }

    fn reaches6(t: &Topology) -> bool {
        pathtrace::trace(t, id(t, "pc1"), "fd00:2::10", None)
            .is_ok_and(|tr| tr.outcome == pathtrace::Outcome::Reached)
    }

    #[test]
    fn ospfv3_i_triangeln() {
        let mut t = template("ospf");
        dual_stack(&mut t);
        let all = learned(&t, "r1");
        assert!(
            all.contains(&"10.2.0.0/24 via 10.0.12.2 ospf".to_string())
                && all.contains(&"fd00:2::/64 via fd00:0:12::2 ospf".to_string()),
            "{all:?}"
        );
        assert!(reaches6(&t) && reaches(&t));
        set_up(&mut t, "r1", "eth1", false);
        assert!(learned(&t, "r1").contains(&"fd00:2::/64 via fd00:0:13::2 ospf".to_string()));
        assert!(reaches6(&t));
    }

    #[test]
    fn ripng_och_bgp_over_ipv6() {
        let mut t = template("ospf");
        dual_stack(&mut t);
        for name in ["r1", "r2", "r3"] {
            let n = id(&t, name);
            let rip = crate::frr::rip_defaults(&t, t.node(n).unwrap());
            let r = &mut t.node_mut(n).unwrap().ns.routing;
            r.ospf = None;
            r.rip = Some(rip);
        }
        assert!(learned(&t, "r1").contains(&"fd00:2::/64 via fd00:0:12::2 rip".to_string()));
        assert!(reaches6(&t));

        let mut t = template("bgp");
        dual_stack(&mut t);
        // Bara IPv4-grannarna: ingen IPv6-rutt.
        assert!(!reaches6(&t));
        for n in &mut t.nodes {
            let Some(b) = &mut n.ns.routing.bgp else { continue };
            let extra: Vec<BgpNeighbor> = b
                .neighbors
                .iter()
                .map(|x| {
                    let o: Vec<&str> = x.address.split('.').collect();
                    BgpNeighbor {
                        address: format!("fd00:{}:{}::{}", o[1], o[2], o[3]),
                        ..x.clone()
                    }
                })
                .collect();
            b.neighbors.extend(extra);
            let nets: Vec<String> = b
                .networks
                .iter()
                .map(|x| {
                    let o: Vec<&str> = x.split('.').collect();
                    format!("fd00:{}:{}::/64", o[1], o[2])
                })
                .collect();
            b.networks.extend(nets);
        }
        let all = learned(&t, "r1");
        assert!(
            all.iter()
                .any(|r| r.starts_with("fd00:2::/64 via fd00:0:12::2 bgp")),
            "{all:?}"
        );
        assert!(reaches6(&t) && reaches(&t));
    }
}
