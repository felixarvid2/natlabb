//! SRv6 (Segment Routing över IPv6): vägen genom nätet skrivs som en lista av
//! IPv6-adresser (SID) i paketet.
//!
//! Varje SRv6-router har en **locator**, ett eget nät (/48 eller /64) som dess
//! SID tas ur. Inget routingprotokoll behövs: Nätlabb räknar ut kortaste vägen
//! mellan SRv6-routrarna och lägger in allt i kärnan (`ip -6 route`), så att
//! det fungerar med vilken FRR-version som helst, och utan FRR.
//!
//! - `locator::1` är routerns **End**-SID: skicka vidare mot nästa segment.
//! - `locator::e00+n` är **End.X**: skicka till just en viss granne.
//! - `locator::d000+n` är **End.DT46**: packa upp och slå upp målet i en VRF
//!   (L3VPN över SRv6).
//! - `locator::d4` och `::d6` packar upp till den vanliga tabellen.
//! - `locator::ffff` är routerns egen adress, avsändaren på det yttre huvudet.
//!
//! En **policy** väljer vägen: en lista med routrar (`r2`) eller grannlänkar
//! (`r2>r3`) före målet. Utan policy går paketet kortaste vägen till målets
//! uppackande SID.
//!
//! SID tas bara emot från grannar som kör SRv6: på andra gränssnitt kastas
//! paket till den egna locatorn och paket som redan har en segmentlista.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::frr;
use crate::model::{Node, NodeId, Topology};
use crate::mpls::Lsp;
use crate::vrf;

/// Tabellen i nftables.
pub const NFT_TABLE: &str = "natlabb_srv6";
/// Numret (`proto`) alla rutter får, så att de går att ta bort för sig.
pub const PROTO: &str = "157";
/// Högsta antalet segment i en lista, målets uppackande SID medräknat.
pub const MAX_SEGMENTS: usize = 6;
const MAX_NAME: usize = 32;
/// Måttet på rutterna: går före FRR:s (20).
const METRIC: &str = "5";
/// `$0` i skriptet som läser det byggda nätet.
pub const SHOW_NAME: &str = "natlabb-srv6-show";

/// Vad hoppen i vägen börjar med.
pub const INGRESS_NOTE: &str = "SRv6 in till ";
pub const TRANSIT_NOTE: &str = "SRv6 mot ";

/// SRv6 i en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Srv6 {
    /// Routerns nät för SID, t.ex. `fc00:0:1::/48`. Tom = väljs ur ritningen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub locator: String,
    /// VRF:er som delas med samma VRF i de andra SRv6-routrarna (L3VPN).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<String>,
    /// Egna vägar genom nätet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<Policy>,
}

/// En styrd väg till en annan SRv6-router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Policy {
    pub name: String,
    /// Routern där vägen slutar.
    pub endpoint: String,
    /// Vägen dit: routernamn (`p2`) eller en grannlänk (`p2>p3`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    /// Nät bakom målet (utan VRF) som går den här vägen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    /// VRF:er vars trafik till målet går den här vägen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<String>,
}

/// Nodens SRv6, om den kan köra det.
pub fn of(n: &Node) -> Option<&Srv6> {
    n.ns.routing.srv6.as_ref().filter(|_| n.creates_netns())
}

/// Har ritningen SRv6 någonstans?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| of(n).is_some())
}

/// `fc00:0:1::/48`: ett eget nät med /48 eller /64, utan bitar utanför.
pub fn locator_text(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (a, len) = s.trim().split_once('/')?;
    let a: Ipv6Addr = a.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok().filter(|l| matches!(l, 48 | 64))?;
    let clean = u128::from(a) & (u128::MAX << (128 - u32::from(len))) == u128::from(a);
    let usable = !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !a.is_unicast_link_local();
    (clean && usable).then_some((a, len))
}

/// Alla SRv6-routrars locatorer: de angivna, och för resten `fc00:0:N::/48`
/// med minsta lediga N i den ordning routrarna skapades.
pub fn locators(t: &Topology) -> BTreeMap<NodeId, (Ipv6Addr, u8)> {
    let mut out = BTreeMap::new();
    let mut auto = Vec::new();
    for n in &t.nodes {
        let Some(s) = of(n) else { continue };
        if s.locator.trim().is_empty() {
            auto.push(n.id);
        } else if let Some(l) = locator_text(&s.locator) {
            out.insert(n.id, l);
        }
    }
    auto.sort_unstable();
    let mut next = 1u16;
    for id in auto {
        let l = loop {
            let l = (Ipv6Addr::new(0xfc00, 0, next, 0, 0, 0, 0, 0), 48);
            next += 1;
            if !out.values().any(|o| overlap(*o, l)) {
                break l;
            }
        };
        out.insert(id, l);
    }
    out
}

fn overlap(a: (Ipv6Addr, u8), b: (Ipv6Addr, u8)) -> bool {
    let m = u128::MAX << (128 - u32::from(a.1.min(b.1)));
    u128::from(a.0) & m == u128::from(b.0) & m
}

/// SID nummer `n` i en locator.
fn sid(locator: (Ipv6Addr, u8), n: u16) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(locator.0) | u128::from(n))
}

const END: u16 = 1;
const ENDX: u16 = 0x0e00;
const DT46: u16 = 0xd000;
const DX4: u16 = 0x00d4;
const DT6: u16 = 0x00d6;
const OWN: u16 = 0xffff;

/// En granne som också kör SRv6.
#[derive(Clone, Debug, PartialEq)]
pub struct Neighbor {
    pub node: NodeId,
    /// Vårt gränssnitt mot grannen.
    pub iface: String,
    /// Grannens adress i det nätet.
    pub addr: Ipv6Addr,
}

/// En global adress med prefix: värdadressen, inte nätet.
fn global6(a: &str) -> Option<(Ipv6Addr, u8)> {
    crate::dhcp::split_cidr6(a).filter(|(a, l)| !a.is_unicast_link_local() && !a.is_multicast() && *l < 128)
}

/// Grannarna för varje SRv6-router: de på samma L2-segment med en IPv6-adress
/// i samma nät, på gränssnitt utanför VRF:erna.
pub fn neighbors(t: &Topology) -> BTreeMap<NodeId, Vec<Neighbor>> {
    let mut out: BTreeMap<NodeId, Vec<Neighbor>> = BTreeMap::new();
    for segment in crate::addressing::l2_segments(t) {
        let ends: Vec<(NodeId, String, Ipv6Addr, u8)> = segment
            .ends
            .iter()
            .filter_map(|&(link, node, vid)| {
                let n = t.node(node).filter(|n| of(n).is_some())?;
                let (me, other) = t.link(link)?.ends_for(node)?;
                let port = t.placement(me, other)?.ifname;
                let iface = match vid {
                    None => port,
                    Some(v) => me.iface.vlans.iter().find(|s| s.vid == v)?.name(&port),
                };
                let (_, addrs) = frr::interfaces_in(t, n, "").into_iter().find(|i| i.0 == iface)?;
                let up = me.iface.up;
                let (addr, len) = addrs.iter().find_map(|a| global6(a))?;
                up.then_some((node, iface, addr, len))
            })
            .collect();
        for a in &ends {
            for b in &ends {
                let m = u128::MAX.checked_shl(128 - u32::from(a.3)).unwrap_or(0);
                if a.0 == b.0 || u128::from(a.2) & m != u128::from(b.2) & m {
                    continue;
                }
                let list = out.entry(a.0).or_default();
                let nb = Neighbor {
                    node: b.0,
                    iface: a.1.clone(),
                    addr: b.2,
                };
                if !list.contains(&nb) {
                    list.push(nb);
                }
            }
        }
    }
    let name = |id: NodeId| t.node(id).map_or("", |n| n.name.as_str());
    for list in out.values_mut() {
        list.sort_by(|a, b| (name(a.node), &a.iface).cmp(&(name(b.node), &b.iface)));
    }
    out
}

/// Första hoppet mot varje annan SRv6-router: kortaste vägen.
fn first_hops(neighbors: &BTreeMap<NodeId, Vec<Neighbor>>, from: NodeId) -> BTreeMap<NodeId, Neighbor> {
    let mut out: BTreeMap<NodeId, Neighbor> = BTreeMap::new();
    let mut queue = VecDeque::new();
    for n in neighbors.get(&from).into_iter().flatten() {
        if let std::collections::btree_map::Entry::Vacant(e) = out.entry(n.node) {
            e.insert(n.clone());
            queue.push_back(n.node);
        }
    }
    while let Some(at) = queue.pop_front() {
        for n in neighbors.get(&at).into_iter().flatten() {
            if n.node != from && !out.contains_key(&n.node) {
                let first = out[&at].clone();
                out.insert(n.node, first);
                queue.push_back(n.node);
            }
        }
    }
    out
}

/// Vad ett SID gör.
#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    End,
    /// Till grannen med den här adressen.
    EndX(Neighbor),
    /// Uppackning till en VRF (namn och tabellnummer).
    Dt46(String, u32),
    /// Uppackning av IPv4 till vanliga tabellen.
    Dx4,
    Dt6,
}

impl Action {
    pub fn text(&self, t: &Topology) -> String {
        match self {
            Action::End => "End".into(),
            Action::EndX(n) => format!("End.X mot {}", t.node(n.node).map_or("?", |n| n.name.as_str())),
            Action::Dt46(v, _) => format!("End.DT46 VRF {v}"),
            Action::Dx4 => "End.DX4 (IPv4)".into(),
            Action::Dt6 => "End.DT6 (IPv6)".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Sid {
    pub sid: Ipv6Addr,
    pub action: Action,
}

/// VRF:erna som delas, med tabellnummer.
fn shared_vrfs(n: &Node) -> Vec<(String, u32)> {
    let Some(s) = of(n) else {
        return Vec::new();
    };
    let tables = vrf::tables(n);
    let mut names: Vec<&str> = s.vrfs.iter().map(|v| v.trim()).collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .filter_map(|v| tables.iter().find(|t| t.0 == v))
        .map(|t| (t.0.to_string(), t.1))
        .collect()
}

/// Routerns SID.
pub fn sids(t: &Topology, n: NodeId) -> Vec<Sid> {
    let (Some(node), Some(&loc)) = (t.node(n), locators(t).get(&n)) else {
        return Vec::new();
    };
    let mut out = vec![Sid {
        sid: sid(loc, END),
        action: Action::End,
    }];
    for (k, nb) in neighbors(t)
        .remove(&n)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
    {
        out.push(Sid {
            sid: sid(loc, ENDX + k as u16),
            action: Action::EndX(nb),
        });
    }
    for (k, (name, table)) in shared_vrfs(node).into_iter().enumerate() {
        out.push(Sid {
            sid: sid(loc, DT46 + k as u16),
            action: Action::Dt46(name, table),
        });
    }
    out.push(Sid {
        sid: sid(loc, DX4),
        action: Action::Dx4,
    });
    out.push(Sid {
        sid: sid(loc, DT6),
        action: Action::Dt6,
    });
    out
}

/// Ett steg i en segmentlista.
#[derive(Clone, Debug, PartialEq)]
pub struct Segment {
    /// Routern som äger SID:et.
    pub node: NodeId,
    pub sid: Ipv6Addr,
    /// End.X: grannen paketet tvingas till.
    pub next: Option<Ipv6Addr>,
}

/// En rutt som kapslar in trafiken.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// VRF:en i routern (tom = vanliga tabellen).
    pub vrf: String,
    pub table: u32,
    pub net: IpAddr,
    pub len: u8,
    pub segments: Vec<Segment>,
    /// Policyn (tom = kortaste vägen).
    pub policy: String,
    pub egress: NodeId,
    /// VRF:en i målroutern.
    pub egress_vrf: String,
    /// Gränssnittet mot första segmentet.
    pub dev: String,
}

fn named<'a>(t: &'a Topology, name: &str) -> Option<&'a Node> {
    t.nodes.iter().find(|n| n.name == name.trim() && of(n).is_some())
}

/// Stegen i en policys väg (utan målets uppackning). `Err` är ordet som inte
/// går att tolka.
pub fn via(t: &Topology, p: &Policy) -> Result<Vec<Segment>, String> {
    let (loc, nbs) = (locators(t), neighbors(t));
    p.via
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .map(|word| {
            let bad = || word.to_string();
            let (name, to) = match word.split_once('>') {
                Some((a, b)) => (a, Some(b)),
                None => (word, None),
            };
            let n = named(t, name).ok_or_else(bad)?;
            let l = *loc.get(&n.id).ok_or_else(bad)?;
            let Some(to) = to else {
                return Ok(Segment {
                    node: n.id,
                    sid: sid(l, END),
                    next: None,
                });
            };
            let to = named(t, to).ok_or_else(bad)?;
            let list = nbs.get(&n.id).ok_or_else(bad)?;
            let k = list.iter().position(|x| x.node == to.id).ok_or_else(bad)?;
            Ok(Segment {
                node: n.id,
                sid: sid(l, ENDX + k as u16),
                next: Some(list[k].addr),
            })
        })
        .collect()
}

fn net_of(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// Ett nät, av någondera familjen. Standardrutten och länklokalt räknas inte.
pub fn prefix(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.trim().split_once('/')?;
    let ip: IpAddr = a.trim().parse().ok()?;
    let l: u8 = l.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let local = matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local());
    (l > 0 && l <= max && !local && !ip.is_multicast() && !ip.is_loopback()).then(|| (net_of(ip, l), l))
}

/// Näten i en VRF: anslutna och statiska rutter.
fn vrf_prefixes(t: &Topology, n: &Node, name: &str) -> BTreeSet<(IpAddr, u8)> {
    let connected = frr::interfaces_in(t, n, name).into_iter().flat_map(|i| i.1);
    let routed =
        n.ns.routes
            .iter()
            .filter(|r| r.vrf == name)
            .map(|r| r.dest.clone());
    connected.chain(routed).filter_map(|a| prefix(&a)).collect()
}

/// Alla inkapslande rutter i routern `n`.
pub fn entries(t: &Topology, n: NodeId) -> Vec<Entry> {
    let Some((node, s)) = t.node(n).and_then(|x| Some((x, of(x)?))) else {
        return Vec::new();
    };
    let loc = locators(t);
    let hops = first_hops(&neighbors(t), n);
    // Vägen, målets uppackande SID sist, och gränssnittet mot första steget.
    let path = |policy: Option<&Policy>, end: &Node, last: Ipv6Addr| -> Option<(Vec<Segment>, String)> {
        let mut list = match policy {
            Some(p) => via(t, p).ok()?,
            None => Vec::new(),
        };
        // Det egna routerns End säger ingenting.
        while list.first().is_some_and(|x| x.node == n && x.next.is_none()) {
            list.remove(0);
        }
        list.push(Segment {
            node: end.id,
            sid: last,
            next: None,
        });
        if list.len() > MAX_SEGMENTS {
            return None;
        }
        // Första steget får vara en egen grannlänk, annars kortaste vägen dit.
        let first = &list[0];
        let dev = match (first.node == n, first.next) {
            (true, Some(next)) => neighbors(t)
                .get(&n)?
                .iter()
                .find(|x| x.addr == next)?
                .iface
                .clone(),
            _ => hops.get(&first.node)?.iface.clone(),
        };
        Some((list, dev))
    };
    let mut out: Vec<Entry> = Vec::new();
    let mut seen: BTreeSet<(String, IpAddr, u8)> = BTreeSet::new();
    // Policyerna med nät utan VRF.
    for p in &s.policies {
        let Some(end) = named(t, &p.endpoint).filter(|e| e.id != n) else {
            continue;
        };
        let Some(&el) = loc.get(&end.id) else { continue };
        for (net, len) in p.prefixes.iter().filter_map(|x| prefix(x)) {
            let last = sid(el, if net.is_ipv4() { DX4 } else { DT6 });
            let Some((segments, dev)) = path(Some(p), end, last) else {
                continue;
            };
            if seen.insert((String::new(), net, len)) {
                out.push(Entry {
                    vrf: String::new(),
                    table: 0,
                    net,
                    len,
                    segments,
                    policy: p.name.clone(),
                    egress: end.id,
                    egress_vrf: String::new(),
                    dev,
                });
            }
        }
    }
    // L3VPN: samma VRF-namn i en annan SRv6-router.
    for (name, table) in shared_vrfs(node) {
        let own = vrf_prefixes(t, node, &name);
        let mut others: Vec<&Node> = t.nodes.iter().filter(|o| o.id != n && of(o).is_some()).collect();
        others.sort_by(|a, b| a.name.cmp(&b.name));
        for o in others {
            let theirs = shared_vrfs(o);
            let Some(k) = theirs.iter().position(|v| v.0 == name) else {
                continue;
            };
            let Some(&el) = loc.get(&o.id) else { continue };
            let policy = s.policies.iter().find(|p| {
                p.vrfs.iter().any(|v| v.trim() == name) && named(t, &p.endpoint).is_some_and(|e| e.id == o.id)
            });
            let Some((segments, dev)) = path(policy, o, sid(el, DT46 + k as u16)) else {
                continue;
            };
            for (net, len) in vrf_prefixes(t, o, &name) {
                if own.contains(&(net, len)) || !seen.insert((name.clone(), net, len)) {
                    continue;
                }
                out.push(Entry {
                    vrf: name.clone(),
                    table,
                    net,
                    len,
                    segments: segments.clone(),
                    policy: policy.map_or_else(String::new, |p| p.name.clone()),
                    egress: o.id,
                    egress_vrf: name.clone(),
                    dev: dev.clone(),
                });
            }
        }
    }
    out
}

/// Rutterna till de andra locatorerna: (nät, nästa hopp, gränssnitt).
pub fn locator_routes(t: &Topology, n: NodeId) -> Vec<(String, Ipv6Addr, String)> {
    let locs = locators(t);
    if !locs.contains_key(&n) {
        return Vec::new();
    }
    first_hops(&neighbors(t), n)
        .into_iter()
        .filter_map(|(other, hop)| {
            let (net, len) = locs.get(&other)?;
            Some((format!("{net}/{len}"), hop.addr, hop.iface))
        })
        .collect()
}

// ------------------------------------------------------------------ bygget

fn words(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn route6(rest: &[&str]) -> Vec<String> {
    let mut v = words(&["ip", "-6", "route", "replace"]);
    v.extend(words(rest));
    v.extend(words(&["proto", PROTO]));
    v
}

/// Gränssnitten mot SRv6-grannar.
pub fn core_ifaces(t: &Topology, n: NodeId) -> Vec<String> {
    let set: BTreeSet<String> = neighbors(t)
        .remove(&n)
        .unwrap_or_default()
        .into_iter()
        .map(|x| x.iface)
        .collect();
    set.into_iter().collect()
}

/// Regelverket som bara släpper in SID från grannarna.
pub fn nft_script(locator: (Ipv6Addr, u8), core: &[String]) -> String {
    let trusted: Vec<String> = ["lo".to_string()]
        .into_iter()
        .chain(core.iter().filter(|i| frr::iface_name_ok(i)).cloned())
        .map(|i| format!("\"{i}\""))
        .collect();
    let trusted = trusted.join(", ");
    let (net, len) = locator;
    format!(
        "add table ip6 {NFT_TABLE}\ndelete table ip6 {NFT_TABLE}\ntable ip6 {NFT_TABLE} {{\n\
         \tchain in {{\n\t\ttype filter hook prerouting priority -300; policy accept;\n\
         \t\tiifname != {{ {trusted} }} ip6 daddr {net}/{len} counter drop\n\
         \t\tiifname != {{ {trusted} }} rt type 4 counter drop\n\t}}\n}}\n"
    )
}

/// Kommandona (utan `ip netns exec`) i routerns namnrymd.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let Some(&loc) = locators(t).get(&n.id) else {
        return Vec::new();
    };
    if of(n).is_none() || n.ns.disable_ipv6 {
        return Vec::new();
    }
    let core = core_ifaces(t, n.id);
    let vrfs = shared_vrfs(n);
    let own = sid(loc, OWN).to_string();
    let mut out = vec![
        words(&["sysctl", "-w", "net.ipv6.conf.all.forwarding=1"]),
        words(&["sysctl", "-w", "net.ipv6.conf.all.seg6_enabled=1"]),
    ];
    for i in &core {
        out.push(words(&[
            "sysctl",
            "-w",
            &format!("net/ipv6/conf/{i}/seg6_enabled=1"),
        ]));
    }
    if !vrfs.is_empty() {
        out.push(words(&["sysctl", "-w", "net.vrf.strict_mode=1"]));
    }
    // Ett uppackat IPv4-paket räknas som inkommet på VRF:en eller stamnätets
    // gränssnitt. De har ingen IPv4-adress, och då kastar avsändarkontrollen
    // paketet, även i det lösa läget (2) som Ubuntu har som förval.
    // Kundernas gränssnitt behåller sin kontroll.
    out.push(words(&["sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"]));
    for i in core.iter().chain(vrfs.iter().map(|v| &v.0)) {
        out.push(words(&[
            "sysctl",
            "-w",
            &format!("net/ipv4/conf/{i}/rp_filter=0"),
        ]));
    }
    // Regeln före rutterna, så att inget SID är öppet ens en kort stund.
    out.push(words(&["nft", &nft_script(loc, &core)]));
    out.push(words(&[
        "ip",
        "-6",
        "addr",
        "replace",
        &format!("{own}/128"),
        "dev",
        "lo",
        "nodad",
    ]));
    out.push(words(&["ip", "sr", "tunsrc", "set", &own]));
    let Some(dev) = core.first() else {
        return out;
    };
    for s in sids(t, n.id) {
        let sid = format!("{}/128", s.sid);
        let head = [sid.as_str(), "encap", "seg6local", "action"];
        let rest: Vec<String> = match &s.action {
            Action::End => words(&["End", "dev", dev]),
            Action::EndX(nb) => words(&["End.X", "nh6", &nb.addr.to_string(), "dev", &nb.iface]),
            Action::Dt46(v, table) => words(&["End.DT46", "vrftable", &table.to_string(), "dev", v]),
            Action::Dx4 => words(&["End.DX4", "nh4", "0.0.0.0", "dev", dev]),
            Action::Dt6 => words(&["End.DT6", "table", "254", "dev", dev]),
        };
        let all: Vec<&str> = head.into_iter().chain(rest.iter().map(String::as_str)).collect();
        out.push(route6(&all));
    }
    let locator_nets = locator_routes(t, n.id);
    for (net, via, iface) in &locator_nets {
        out.push(route6(&[net, "via", &via.to_string(), "dev", iface]));
    }
    // Det yttre huvudet slås upp i paketets VRF, så locatorerna behövs även
    // där; annars träffar de VRF:ens `unreachable default`.
    let tables: BTreeSet<u32> = entries(t, n.id)
        .iter()
        .filter(|e| !e.vrf.is_empty())
        .map(|e| e.table)
        .collect();
    for table in tables {
        for (net, via, iface) in &locator_nets {
            let table = table.to_string();
            out.push(route6(&[
                net,
                "via",
                &via.to_string(),
                "dev",
                iface,
                "table",
                &table,
            ]));
        }
    }
    for e in entries(t, n.id) {
        let segs: Vec<String> = e.segments.iter().map(|s| s.sid.to_string()).collect();
        let mut a = words(&["ip"]);
        if e.net.is_ipv6() {
            a.push("-6".into());
        }
        a.extend(words(&[
            "route",
            "replace",
            &format!("{}/{}", e.net, e.len),
            "encap",
            "seg6",
            "mode",
            "encap",
            "segs",
            &segs.join(","),
            "dev",
            &e.dev,
        ]));
        if !e.vrf.is_empty() {
            a.extend(words(&["table", &e.table.to_string()]));
        }
        a.extend(words(&["metric", METRIC, "proto", PROTO]));
        out.push(a);
    }
    out
}

/// Kommandona som tar bort det [`plan_argv`] lagt, när routern inte byggs om.
pub fn clear_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let Some(&loc) = locators(t).get(&n.id) else {
        return Vec::new();
    };
    if of(n).is_none() || n.ns.disable_ipv6 {
        return Vec::new();
    }
    vec![
        words(&["ip", "-6", "route", "flush", "table", "all", "proto", PROTO]),
        words(&["ip", "-4", "route", "flush", "table", "all", "proto", PROTO]),
        words(&[
            "ip",
            "-6",
            "addr",
            "del",
            &format!("{}/128", sid(loc, OWN)),
            "dev",
            "lo",
        ]),
        words(&["nft", &format!("delete table ip6 {NFT_TABLE}")]),
    ]
}

// ------------------------------------------------------------------ vägspårning

/// Inkapslingen ett paket till `dst` får i `head`, i VRF:en `vrf`.
pub fn lookup(t: &Topology, head: NodeId, vrf: &str, dst: IpAddr) -> Option<Lsp> {
    let e = entries(t, head)
        .into_iter()
        .filter(|e| e.vrf == vrf && e.net == net_of(dst, e.len))
        .max_by_key(|e| e.len)?;
    Some(Lsp {
        egress: e.egress,
        vrf: e.egress_vrf,
        target: IpAddr::V6(e.segments.first()?.sid),
        stack: Vec::new(),
        policy: e.policy,
        srv6: e.segments,
    })
}

/// Tar bort de segment `cur` har gjort sitt med och pekar vägen mot nästa.
pub fn advance(cur: NodeId, lsp: &mut Lsp) {
    let mut forced = None;
    while lsp.srv6.len() > 1 && lsp.srv6[0].node == cur {
        forced = lsp.srv6.remove(0).next;
    }
    if let Some(s) = lsp.srv6.first() {
        lsp.target = IpAddr::V6(forced.unwrap_or(s.sid));
    }
}

/// Segmenten på kabeln, det aktiva först.
pub fn wire_segments(lsp: &Lsp) -> String {
    lsp.srv6
        .iter()
        .map(|s| s.sid.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Segmentlistan i ett hopps text.
pub fn segments_in(note: &str) -> Option<Vec<String>> {
    let inner = note.split_once(" segment [")?.1.split_once(']')?.0;
    Some(inner.split(", ").map(String::from).collect())
}

// ------------------------------------------------------------------ tabell

/// En rad i tabellen för en router.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct RouterTable {
    pub node: String,
    pub locator: String,
    pub sids: Vec<SidRow>,
    pub routes: Vec<RouteRow>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SidRow {
    pub sid: String,
    pub action: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct RouteRow {
    pub vrf: String,
    pub prefix: String,
    /// Routrarna och SID:en i ordning.
    pub segments: Vec<String>,
    pub path: String,
    pub policy: String,
}

/// Locatorer, SID och vägar för alla SRv6-routrar, ur ritningen.
pub fn table(t: &Topology) -> Vec<RouterTable> {
    let locs = locators(t);
    let name = |id: NodeId| t.node(id).map_or_else(String::new, |n| n.name.clone());
    t.nodes
        .iter()
        .filter_map(|n| Some((n, locs.get(&n.id)?)))
        .map(|(n, (net, len))| RouterTable {
            node: n.name.clone(),
            locator: format!("{net}/{len}"),
            sids: sids(t, n.id)
                .into_iter()
                .map(|s| SidRow {
                    sid: s.sid.to_string(),
                    action: s.action.text(t),
                })
                .collect(),
            routes: entries(t, n.id)
                .into_iter()
                .map(|e| RouteRow {
                    vrf: e.vrf,
                    prefix: format!("{}/{}", e.net, e.len),
                    segments: e.segments.iter().map(|s| s.sid.to_string()).collect(),
                    path: e
                        .segments
                        .iter()
                        .map(|s| name(s.node))
                        .collect::<Vec<_>>()
                        .join(", "),
                    policy: e.policy,
                })
                .collect(),
        })
        .collect()
}

// ------------------------------------------------------------------ live

/// Skriptet som läser SRv6-rutterna och regelns räknare i routerns namnrymd.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser SRv6-rutterna i kärnan.
ip -6 route show table all proto 157
ip -4 route show table all proto 157
echo "--- nft ---"
nft list table ip6 natlabb_srv6
true
"#
}

/// argv (med `ip netns exec`) som läser läget i routern `node`.
pub fn show_argv(node: &str) -> Vec<String> {
    words(&["ip", "netns", "exec", node, "sh", "-c", show_script(), SHOW_NAME])
}

/// En rutt i det byggda nätet.
#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct LiveRoute {
    /// Nät eller SID.
    pub dst: String,
    /// `seg6` (inkapsling), `seg6local` (SID) eller tom (locator).
    pub kind: String,
    /// `End`, `End.DT46` ... eller segmenten.
    pub what: String,
    /// VRF:ens tabell, tom för vanliga.
    pub table: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Default)]
pub struct Live {
    pub routes: Vec<LiveRoute>,
    /// Paket som kastats för att de inte kom från en granne.
    pub dropped: u64,
}

fn word_after<'a>(w: &[&'a str], key: &str) -> Option<&'a str> {
    w.iter()
        .position(|x| *x == key)
        .and_then(|i| w.get(i + 1))
        .copied()
}

/// Tolkar utskriften av [`show_script`].
pub fn parse_show(out: &str) -> Live {
    let (routes, nft) = out.split_once("--- nft ---").unwrap_or((out, ""));
    let mut live = Live::default();
    for line in routes.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        let Some(dst) = w.first() else { continue };
        let (kind, what) = match word_after(&w, "encap") {
            Some("seg6local") => (
                "seg6local",
                word_after(&w, "action").unwrap_or_default().to_string(),
            ),
            Some("seg6") => {
                let list = w
                    .iter()
                    .skip_while(|x| **x != "[")
                    .skip(1)
                    .take_while(|x| **x != "]")
                    .copied()
                    .collect::<Vec<_>>();
                ("seg6", list.join(", "))
            }
            _ => match word_after(&w, "via") {
                Some(v) => ("", format!("via {v}")),
                None => continue,
            },
        };
        live.routes.push(LiveRoute {
            dst: dst.to_string(),
            kind: kind.into(),
            what,
            table: word_after(&w, "table").unwrap_or_default().to_string(),
        });
    }
    for line in nft.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if let Some(n) = word_after(&w, "packets").and_then(|x| x.parse::<u64>().ok()) {
            live.dropped += n;
        }
    }
    live
}

// ------------------------------------------------------------------ kontroll

/// Får namnet stå i en policy?
pub fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Byte som det yttre huvudet och segmentlistan lägger till med `n` segment.
pub fn overhead(n: usize) -> u32 {
    40 + 8 + 16 * n as u32
}

/// Fel (`true`) och varningar om SRv6.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    let locs = locators(t);
    let nbs = neighbors(t);
    let mut seen: Vec<((Ipv6Addr, u8), String)> = Vec::new();
    for n in &t.nodes {
        let Some(s) = &n.ns.routing.srv6 else { continue };
        let name = &n.name;
        let mut push = |error: bool, text: String| out.push((error, n.id, text));
        if !n.creates_netns() {
            push(
                true,
                format!("SRv6 kräver en router med egen namnrymd, inte `{name}`."),
            );
            continue;
        }
        if n.ns.disable_ipv6 {
            push(true, format!("`{name}` kör SRv6 men IPv6 är avstängt i enheten."));
        }
        if !n.ns.forwarding {
            push(
                false,
                format!("`{name}` kör SRv6 men vidarebefordrar inte trafik."),
            );
        }
        if !s.locator.trim().is_empty() && locator_text(&s.locator).is_none() {
            push(
                true,
                format!("SRv6 i `{name}`: locatorn ska vara ett nät med /48 eller /64, t.ex. fc00:0:1::/48."),
            );
        }
        if let Some(&l) = locs.get(&n.id) {
            if let Some((_, other)) = seen.iter().find(|x| overlap(x.0, l)) {
                push(
                    true,
                    format!("`{name}` och `{other}` har överlappande locatorer."),
                );
            }
            seen.push((l, name.clone()));
        }
        if !n.ns.disable_ipv6 && !nbs.contains_key(&n.id) {
            push(
                false,
                format!("`{name}` har ingen SRv6-granne: ge länken IPv6-adresser i samma nät i båda ändar."),
            );
        } else if !n.ns.disable_ipv6 {
            let hops = first_hops(&nbs, n.id);
            for o in t.nodes.iter().filter(|o| o.id != n.id && of(o).is_some()) {
                if !hops.contains_key(&o.id) {
                    push(
                        false,
                        format!("`{name}` hittar ingen väg av SRv6-routrar till `{}`.", o.name),
                    );
                }
            }
        }
        let mut vrfs = BTreeSet::new();
        for v in &s.vrfs {
            let v = v.trim();
            if !vrf::defined(n, v) {
                push(true, format!("SRv6 i `{name}`: VRF:en `{v}` finns inte."));
                continue;
            }
            if !vrfs.insert(v) {
                push(true, format!("`{name}` har VRF:en `{v}` två gånger i SRv6."));
            }
            if crate::mpls::of(n).is_some_and(|m| m.vrfs.iter().any(|x| x.vrf == v)) {
                push(
                    true,
                    format!("VRF:en `{v}` i `{name}` går redan över MPLS. Välj MPLS eller SRv6."),
                );
            }
            let partner = t
                .nodes
                .iter()
                .any(|o| o.id != n.id && of(o).is_some_and(|s| s.vrfs.iter().any(|x| x.trim() == v)));
            if !partner {
                push(
                    false,
                    format!("Ingen annan SRv6-router delar VRF:en `{v}` med `{name}`."),
                );
            }
        }
        let mut names = BTreeSet::new();
        for p in &s.policies {
            let pn = &p.name;
            if !name_ok(pn) {
                push(
                    true,
                    format!(
                        "SRv6-policyn \"{pn}\" i `{name}` behöver ett namn med bokstäver, siffror, - eller _."
                    ),
                );
            } else if !names.insert(pn) {
                push(true, format!("`{name}` har SRv6-policyn `{pn}` två gånger."));
            }
            if named(t, &p.endpoint).is_none_or(|e| e.id == n.id) {
                push(
                    true,
                    format!("SRv6-policyn `{pn}` i `{name}`: målet ska vara en annan SRv6-router."),
                );
            }
            match via(t, p) {
                Err(word) => push(
                    true,
                    format!(
                        "SRv6-policyn `{pn}` i `{name}`: \"{word}\" är ingen SRv6-router eller grannlänk (p2>p3)."
                    ),
                ),
                Ok(list) if list.len() + 1 > MAX_SEGMENTS => push(
                    true,
                    format!("SRv6-policyn `{pn}` i `{name}` har för många segment (högst {MAX_SEGMENTS})."),
                ),
                Ok(_) => {}
            }
            for x in &p.prefixes {
                if prefix(x).is_none() {
                    push(
                        true,
                        format!("SRv6-policyn `{pn}` i `{name}`: \"{x}\" är inget nät som 10.2.0.0/24."),
                    );
                }
            }
            for v in &p.vrfs {
                if !s.vrfs.iter().any(|x| x.trim() == v.trim()) {
                    push(
                        true,
                        format!("SRv6-policyn `{pn}` i `{name}`: VRF:en `{v}` delas inte med SRv6 här."),
                    );
                }
            }
            if p.prefixes.is_empty() && p.vrfs.is_empty() {
                push(
                    false,
                    format!("SRv6-policyn `{pn}` i `{name}` har varken nät eller VRF, så den används inte."),
                );
            }
        }
        // Inkapslingen tar plats: länkarna i kärnan behöver större MTU.
        let most = entries(t, n.id).iter().map(|e| e.segments.len()).max();
        if let Some(most) = most {
            let need = 1500 + overhead(most);
            let core = core_ifaces(t, n.id);
            let small = t.links_of(n.id).filter_map(|l| {
                let (me, other) = l.ends_for(n.id)?;
                let port = t.placement(me, other)?.ifname;
                core.contains(&port).then(|| me.iface.mtu.unwrap_or(1500))
            });
            if let Some(mtu) = small.min().filter(|m| *m < need) {
                let byte = need - 1500;
                push(
                    false,
                    format!(
                        "SRv6 i `{name}` lägger till {byte} byte. Sätt MTU {need} på länkarna mellan SRv6-routrarna (nu {mtu})."
                    ),
                );
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
