//! Segment Routing (SR-MPLS): etiketterna delas ut av OSPF eller IS-IS själva i
//! stället för av LDP.
//!
//! Varje router har ett nod-SID: ett index i ett gemensamt etikettblock (SRGB,
//! normalt 16000-23999). Etiketten till routern med index 3 är då 16003 i hela
//! nätet, och den annonseras i OSPF eller IS-IS tillsammans med loopbacken.
//! Näst sista routern tar bort den, precis som med LDP, så L3VPN fungerar
//! oförändrat ovanpå.
//!
//! En SR-policy styr trafik en egen väg: en lista av nod-SID (eller etiketter)
//! som FRR:s `pathd` lägger på paketet, i stället för den kortaste vägen. Den
//! används av statiska rutter (`staticd`, `color`) och av VPN-rutter, som får
//! färgen av en route-map i `bgpd`. Faller den, till exempel för att en etikett
//! saknas, går trafiken den vanliga vägen.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::frr;
use crate::model::{Node, NodeId, Topology};
use crate::mpls::{self, Lsp, Mpls};

pub const DEFAULT_SRGB: (u32, u32) = (16000, 23999);
/// FRR:s eget block för etiketter till enskilda grannar (adjacency-SID).
pub const SRLB: (u32, u32) = (15000, 15999);
pub const DEFAULT_PREFERENCE: u32 = 100;
const MAX_LABEL: u32 = 99_999;
const MAX_NAME: usize = 32;
const MAX_SEGMENTS: usize = 8;
/// IPv6-SID:ets index är IPv4-indexet plus detta.
pub const INDEX6: u32 = 1000;

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// Segment Routing i en MPLS-router. Finns den delar OSPF eller IS-IS ut
/// etiketterna, annars LDP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Sr {
    /// Första etiketten i SRGB (0 = 16000). Alla routrar ska ha samma.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub srgb_start: u32,
    /// Sista etiketten i SRGB (0 = 23999).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub srgb_end: u32,
    /// Nod-SID:ets index (0 = väljs ur ritningen).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub index: u32,
    /// Egna vägar genom nätet. Rader med samma mål och färg är kandidater till
    /// samma policy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<SrPolicy>,
}

/// En kandidatväg i en SR-policy.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct SrPolicy {
    pub name: String,
    /// Routern där vägen slutar.
    pub endpoint: String,
    /// Färgen som binder rutterna till policyn.
    #[serde(default)]
    pub color: u32,
    /// Vägen: routernamn (deras nod-SID) eller etikettnummer.
    #[serde(default)]
    pub segments: Vec<String>,
    /// Högst vinner bland kandidaterna (0 = 100).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub preference: u32,
    /// Statiska IPv4-nät som går genom policyn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
    /// VRF:er vars VPN-rutter från målet går genom policyn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<String>,
    /// Binding-SID: en etikett som leder in i policyn (0 = ingen).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bsid: u32,
}

impl SrPolicy {
    fn preference(&self) -> u32 {
        if self.preference == 0 {
            DEFAULT_PREFERENCE
        } else {
            self.preference
        }
    }
}

/// Nodens SR, om den kan köra MPLS och har SR påslaget.
pub fn of(n: &Node) -> Option<&Sr> {
    mpls::of(n).and_then(|m| m.sr.as_ref())
}

/// Har ritningen SR någonstans?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| of(n).is_some())
}

impl Sr {
    /// Etikettblocket, första och sista.
    pub fn srgb(&self) -> (u32, u32) {
        (
            if self.srgb_start == 0 {
                DEFAULT_SRGB.0
            } else {
                self.srgb_start
            },
            if self.srgb_end == 0 {
                DEFAULT_SRGB.1
            } else {
                self.srgb_end
            },
        )
    }

    /// Går blocket att använda?
    fn srgb_ok(&self) -> bool {
        let (a, b) = self.srgb();
        a >= 16 && a < b && b <= MAX_LABEL && (b < SRLB.0 || a > SRLB.1)
    }
}

/// Varje SR-routers nod-index: de angivna, och för resten det minsta lediga
/// från 1 i den ordning enheterna skapades.
pub fn indices(t: &Topology) -> BTreeMap<NodeId, u32> {
    let routers: Vec<(NodeId, u32)> = t
        .nodes
        .iter()
        .filter_map(|n| Some((n.id, of(n)?.index)))
        .collect();
    let mut taken: BTreeSet<u32> = routers.iter().map(|r| r.1).filter(|i| *i != 0).collect();
    let mut out = BTreeMap::new();
    let mut next = 1;
    for (id, index) in {
        let mut r = routers;
        r.sort();
        r
    } {
        let index = if index != 0 {
            index
        } else {
            while taken.contains(&next) {
                next += 1;
            }
            taken.insert(next);
            next
        };
        out.insert(id, index);
    }
    out
}

fn named<'a>(t: &'a Topology, name: &str) -> Option<&'a Node> {
    let name = name.trim();
    t.nodes.iter().find(|n| n.name == name)
}

fn loopback_of(n: &Node) -> Option<Ipv4Addr> {
    mpls::of(n).and_then(mpls::loopback)
}

/// Nodens IPv6-loopback, när den får ett SID (IS-IS).
fn loopback6_of(n: &Node) -> Option<Ipv6Addr> {
    of(n).and_then(|_| mpls::loopback6(n))
}

/// Ett steg i en segmentlista: etiketten och, när den är ett nod-SID, routern.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Segment {
    pub node: Option<NodeId>,
    pub label: u32,
}

/// Segmentlistan som etiketter, sett från routern `head`. `Err` är det steg som
/// inte går att tolka.
pub fn segments(t: &Topology, head: &Node, p: &SrPolicy, six: bool) -> Result<Vec<Segment>, String> {
    let base = of(head).map_or(DEFAULT_SRGB.0, |s| s.srgb().0) + if six { INDEX6 } else { 0 };
    let index = indices(t);
    let by_label = |label: u32| index.iter().find(|x| base + *x.1 == label).map(|x| *x.0);
    if p.segments.is_empty() || p.segments.len() > MAX_SEGMENTS {
        return Err(String::new());
    }
    p.segments
        .iter()
        .map(|s| {
            let s = s.trim();
            if let Ok(label) = s.parse::<u32>() {
                return (16..=MAX_LABEL)
                    .contains(&label)
                    .then_some(Segment {
                        node: by_label(label),
                        label,
                    })
                    .ok_or_else(|| s.to_string());
            }
            let n = named(t, s).filter(|n| loopback_of(n).is_some() && (!six || loopback6_of(n).is_some()));
            n.and_then(|n| {
                Some(Segment {
                    node: Some(n.id),
                    label: base + index.get(&n.id)?,
                })
            })
            .ok_or_else(|| s.to_string())
        })
        .collect()
}

/// Får namnet stå i konfigurationen?
pub fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn prefix_of(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (net, len) = frr::prefix_of(s)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    Some((Ipv4Addr::from(u32::from(net) & mask), len))
}

fn prefix6_of(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (net, len) = frr::prefix6_of(s)?;
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    Some((Ipv6Addr::from(u128::from(net) & mask), len))
}

/// Nätet i en policy, av någondera familjen.
fn any_prefix(s: &str) -> Option<(IpAddr, u8)> {
    prefix_of(s)
        .map(|(a, l)| (IpAddr::V4(a), l))
        .or_else(|| prefix6_of(s).map(|(a, l)| (IpAddr::V6(a), l)))
}

/// En policy som går att skriva.
pub struct Candidate<'a> {
    pub policy: &'a SrPolicy,
    pub endpoint: NodeId,
    /// Målets loopback: IPv4, eller IPv6 för IPv6-nät och IPv6-rutter i VRF.
    pub address: IpAddr,
    pub segments: Vec<Segment>,
}

/// Nodens kandidatvägar som går att skriva, den med högst preferens först inom
/// samma policy.
pub fn candidates<'a>(t: &Topology, n: &'a Node) -> Vec<Candidate<'a>> {
    let Some(sr) = of(n) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out: Vec<Candidate<'a>> = sr
        .policies
        .iter()
        .flat_map(|p| [false, true].map(|six| (p, six)))
        .filter_map(|(p, six)| {
            let end = named(t, &p.endpoint).filter(|e| e.id != n.id && of(e).is_some())?;
            let address = if six {
                // IPv6 bara för det som behöver det.
                let wanted = p.prefixes.iter().any(|x| prefix6_of(x).is_some()) || !p.vrfs.is_empty();
                loopback6_of(n)?;
                IpAddr::V6(loopback6_of(end).filter(|_| wanted)?)
            } else {
                IpAddr::V4(loopback_of(end)?)
            };
            let segments = segments(t, n, p, six).ok()?;
            (name_ok(&p.name) && p.color != 0 && segments[0].node != Some(n.id)).then_some(())?;
            seen.insert((address, p.color, p.preference()))
                .then_some(Candidate {
                    policy: p,
                    endpoint: end.id,
                    address,
                    segments,
                })
        })
        .collect();
    out.sort_by_key(|c| {
        (
            c.address,
            c.policy.color,
            std::cmp::Reverse(c.policy.preference()),
        )
    });
    out
}

/// Har noden en policy, så att `pathd` ska köras?
pub fn has_policies(t: &Topology, n: &Node) -> bool {
    !candidates(t, n).is_empty()
}

/// `pathd.conf`: segmentlistorna och policyerna.
pub fn pathd_conf(t: &Topology, n: &Node) -> Option<String> {
    let all = candidates(t, n);
    if all.is_empty() {
        return None;
    }
    let mut out = String::from("! Nätlabb: SR-policyer.\nsegment-routing\n traffic-eng\n");
    for (k, c) in all.iter().enumerate() {
        out.push_str(&format!("  segment-list NL{}\n", k + 1));
        for (i, s) in c.segments.iter().enumerate() {
            out.push_str(&format!("   index {} mpls label {}\n", (i + 1) * 10, s.label));
        }
        out.push_str("  exit\n");
    }
    let mut k = 0;
    while k < all.len() {
        let key = (all[k].address, all[k].policy.color);
        let group = all[k..]
            .iter()
            .take_while(|c| (c.address, c.policy.color) == key)
            .count();
        // pathd kräver att namnen på policyerna är olika: IPv6-målets policy
        // får ett eget, annars förkastas hela inställningen.
        let mut name = all[k].policy.name.clone();
        if key.0.is_ipv6() {
            name.truncate(MAX_NAME - 3);
            name.push_str("-v6");
        }
        out.push_str(&format!(
            "  policy color {} endpoint {}\n   name {name}\n",
            key.1, key.0
        ));
        if let Some(b) = all[k..k + group]
            .iter()
            .filter(|c| c.address.is_ipv4())
            .map(|c| c.policy.bsid)
            .find(|b| *b != 0)
        {
            out.push_str(&format!("   binding-sid {b}\n"));
        }
        for (j, c) in all[k..k + group].iter().enumerate() {
            out.push_str(&format!(
                "   candidate-path preference {} name {} explicit segment-list NL{}\n",
                c.policy.preference(),
                c.policy.name,
                k + j + 1
            ));
        }
        out.push_str("  exit\n");
        k += group;
    }
    out.push_str(" exit\nexit\n");
    Some(out)
}

/// `staticd.conf`: de statiska näten genom policyer.
pub fn staticd_conf(t: &Topology, n: &Node) -> Option<String> {
    let mut lines = BTreeSet::new();
    for c in candidates(t, n) {
        for (net, len) in c
            .policy
            .prefixes
            .iter()
            .filter_map(|p| any_prefix(p))
            .filter(|p| p.0.is_ipv6() == c.address.is_ipv6())
        {
            let ip = if net.is_ipv6() { "ipv6" } else { "ip" };
            lines.insert(format!(
                "{ip} route {net}/{len} {} color {}\n",
                c.address, c.policy.color
            ));
        }
    }
    (!lines.is_empty()).then(|| {
        format!(
            "! Nätlabb: rutter genom SR-policyer.\n{}",
            String::from_iter(lines)
        )
    })
}

/// Delarna av `bgpd.conf` som färgar VPN-rutter.
#[derive(Default)]
pub struct BgpColor {
    /// Listor och route-maps, utanför `router bgp`.
    pub global: String,
    /// Grannarna vars rutter går genom en route-map.
    pub peers: BTreeSet<Ipv4Addr>,
}

impl BgpColor {
    pub fn map(peer: Ipv4Addr) -> String {
        format!("NL-SR-{peer}")
    }
}

/// Färgningen: en route-map per mål, med en regel per VRF som känns igen på
/// sina route targets. `imports` är VRF:erna och deras RT in.
pub fn bgp_color(t: &Topology, n: &Node, imports: &[(String, Vec<String>)]) -> BgpColor {
    let mut maps: BTreeMap<Ipv4Addr, BTreeMap<&str, u32>> = BTreeMap::new();
    for c in candidates(t, n) {
        // Kartan hänger på grannen (IPv4); IPv6-rutterna går genom samma.
        let IpAddr::V4(address) = c.address else { continue };
        for v in &c.policy.vrfs {
            if let Some((name, _)) = imports.iter().find(|i| i.0 == *v) {
                maps.entry(address)
                    .or_default()
                    .entry(name)
                    .or_insert(c.policy.color);
            }
        }
    }
    let mut out = BgpColor::default();
    let used: BTreeSet<&str> = maps.values().flat_map(|m| m.keys().copied()).collect();
    for (name, targets) in imports.iter().filter(|i| used.contains(i.0.as_str())) {
        for rt in targets {
            out.global.push_str(&format!(
                "bgp extcommunity-list standard NL-SR-{name} permit rt {rt}\n"
            ));
        }
    }
    for (peer, rules) in &maps {
        let map = BgpColor::map(*peer);
        for (i, (vrf, color)) in rules.iter().enumerate() {
            out.global.push_str(&format!(
                "route-map {map} permit {}\n match extcommunity NL-SR-{vrf}\n set sr-te color {color}\nexit\n",
                (i + 1) * 10
            ));
        }
        out.global
            .push_str(&format!("route-map {map} permit 1000\nexit\n"));
        out.peers.insert(*peer);
    }
    out
}

/// Raderna i `router ospf` (utom VRF) för SR.
pub fn ospf_lines(t: &Topology, n: &Node, area: std::net::Ipv4Addr) -> String {
    let (Some(sr), Some(lo), Some(index)) = (of(n), loopback_of(n), indices(t).get(&n.id).copied()) else {
        return String::new();
    };
    if !sr.srgb_ok() {
        return String::new();
    }
    let (a, b) = sr.srgb();
    format!(
        " capability opaque\n mpls-te on\n mpls-te router-address {lo}\n router-info area {area}\n segment-routing on\n \
         segment-routing global-block {a} {b}\n segment-routing node-msd 8\n \
         segment-routing prefix {lo}/32 index {index}\n"
    )
}

/// Raderna i `router isis` för SR.
pub fn isis_lines(t: &Topology, n: &Node) -> String {
    let (Some(sr), Some(lo), Some(index)) = (of(n), loopback_of(n), indices(t).get(&n.id).copied()) else {
        return String::new();
    };
    if !sr.srgb_ok() {
        return String::new();
    }
    let (a, b) = sr.srgb();
    let six = match mpls::loopback6(n) {
        Some(lo6) => format!(" segment-routing prefix {lo6}/128 index {}\n", INDEX6 + index),
        None => String::new(),
    };
    format!(
        " segment-routing on\n segment-routing global-block {a} {b}\n segment-routing node-msd 8\n \
         segment-routing prefix {lo}/32 index {index}\n{six}"
    )
}

// ------------------------------------------------------------------ vägspårning

/// Segmentlistan för paket från `head` till `endpoint`: en policys, om VRF:en
/// eller nätet går genom en, annars bara målets nod-SID. Tom utan SR.
pub fn stack(t: &Topology, head: &Node, endpoint: NodeId, vrf: &str, six: bool) -> (Vec<Segment>, String) {
    if of(head).is_none() {
        return (Vec::new(), String::new());
    }
    if let Some(c) = candidates(t, head).into_iter().find(|c| {
        c.endpoint == endpoint && c.address.is_ipv6() == six && c.policy.vrfs.iter().any(|v| v == vrf)
    }) {
        return (c.segments, c.policy.name.clone());
    }
    let base = of(head).map_or(DEFAULT_SRGB.0, |s| s.srgb().0) + if six { INDEX6 } else { 0 };
    match indices(t).get(&endpoint) {
        Some(i) => (
            vec![Segment {
                node: Some(endpoint),
                label: base + i,
            }],
            String::new(),
        ),
        None => (Vec::new(), String::new()),
    }
}

/// Går `dst` genom en policy i `head` som ett statiskt nät?
pub fn prefix_lsp(t: &Topology, head: NodeId, dst: IpAddr) -> Option<Lsp> {
    let n = t.node(head)?;
    let fits = |p: &String| {
        any_prefix(p).is_some_and(|(net, len)| match (net, dst) {
            (IpAddr::V4(net), IpAddr::V4(d)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                u32::from(d) & mask == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(d)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                u128::from(d) & mask == u128::from(net)
            }
            _ => false,
        })
    };
    let c = candidates(t, n)
        .into_iter()
        .find(|c| c.address.is_ipv6() == dst.is_ipv6() && c.policy.prefixes.iter().any(fits))?;
    let target = core_address(t, c.endpoint, None)?;
    Some(Lsp {
        egress: c.endpoint,
        vrf: String::new(),
        target,
        stack: c.segments,
        policy: c.policy.name.clone(),
        srv6: Vec::new(),
    })
}

/// En adress i `node` på kärnnätet, helst på en kabel direkt till `from`.
pub fn core_address(t: &Topology, node: NodeId, from: Option<NodeId>) -> Option<IpAddr> {
    let n = t.node(node)?;
    let core = mpls::core_ifaces(t, n);
    let addrs: Vec<(String, IpAddr)> = frr::interfaces_in(t, n, "")
        .into_iter()
        .filter(|i| core.contains(&i.0))
        .filter_map(|i| {
            let a =
                i.1.iter()
                    .find_map(|a| a.trim().split('/').next()?.parse::<IpAddr>().ok())?;
            Some((i.0, a))
        })
        .collect();
    let adjacent = |name: &str| {
        t.links.iter().any(|l| {
            [(&l.a, &l.b), (&l.b, &l.a)]
                .iter()
                .any(|(x, y)| x.node == node && x.iface.name == name && Some(y.node) == from)
        })
    };
    addrs
        .iter()
        .find(|a| adjacent(&a.0))
        .or_else(|| addrs.first())
        .map(|a| a.1)
}

/// Paketet är i `cur`: segment som nåtts tas bort, och vägen går mot nästa.
pub fn advance(t: &Topology, cur: NodeId, lsp: &mut Lsp) {
    while lsp.stack.len() > 1 && lsp.stack[0].node == Some(cur) {
        lsp.stack.remove(0);
    }
    if let Some(s) = lsp.stack.first()
        && let Some(node) = s.node
        && let Some(a) = core_address(t, node, Some(cur))
    {
        lsp.target = a;
    }
}

/// Etiketterna på kabeln till `next`, ytterst först: näst sista routern har
/// tagit bort den yttersta. `VPN` står för VRF:ens etikett.
pub fn wire_labels(lsp: &Lsp, next: NodeId) -> Vec<String> {
    let skip = usize::from(lsp.stack.first().is_some_and(|s| s.node == Some(next)));
    let mut out: Vec<String> = lsp.stack.iter().skip(skip).map(|s| s.label.to_string()).collect();
    if !lsp.vrf.is_empty() {
        out.push("VPN".into());
    }
    out
}

// ------------------------------------------------------------------ live

/// Skriptet som frågar nodens `zebra`, `bgpd` och `pathd`: `$1` är katalogen.
/// Delarna har samma rubriker som MPLS-skriptets.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser Segment Routing-läget från nodens FRR.
show() {
    VTYSH_PAGER=cat vtysh --vty_socket "$1" -c "$2"
}
# Vakten tar bort policyerna och lägger in dem igen när vägarna ändras (se
# `srwatch` i FRR-skriptet). Vänta tills den är klar, men aldrig för länge.
n=0
settled() {
    while [ -e "$1/srwatch.busy" ] && [ "$n" -lt 25 ]; do n=$((n + 1)); sleep 0.2; done
}
settled "$1"
echo "--- lfib ---"
show "$1" "show mpls table json"
echo "--- vpn ---"
show "$1" "show bgp ipv4 vpn json"
show "$1" "show bgp ipv6 vpn json"
echo "--- policy ---"
policy=$(show "$1" "show sr-te policy detail")
if [ -e "$1/srwatch.busy" ]; then
    settled "$1"
    policy=$(show "$1" "show sr-te policy detail")
fi
echo "$policy"
true
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    ["sh", "-c", show_script(), frr::SHOW_NAME, &frr::node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// En policy i det byggda nätet.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PolicyState {
    pub name: String,
    pub endpoint: String,
    pub color: u32,
    pub bsid: String,
    pub active: bool,
    /// Den valda kandidatens preferens, 0 om ingen.
    pub preference: u32,
    /// Varför den inte är aktiv.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
}

/// En routers nod-SID sett från noden.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Sid {
    pub router: String,
    pub index: u32,
    pub label: u32,
    /// `egen`, nästa hopp eller tomt när den saknas i LFIB.
    pub next: String,
}

/// Tolkar `show sr-te policy detail`.
pub fn parse_policies(out: &str) -> Vec<PolicyState> {
    let word = |line: &str, key: &str| {
        line.split_once(key)
            .and_then(|x| x.1.split_whitespace().next())
            .unwrap_or_default()
            .to_string()
    };
    let mut all: Vec<PolicyState> = Vec::new();
    for line in out.lines() {
        if line.contains("Endpoint:") && line.contains("Color:") {
            all.push(PolicyState {
                name: word(line, "Name:"),
                endpoint: word(line, "Endpoint:"),
                color: word(line, "Color:").parse().unwrap_or(0),
                bsid: Some(word(line, "BSID:")).filter(|b| b != "-").unwrap_or_default(),
                active: word(line, "Status:") == "Active",
                ..PolicyState::default()
            });
        } else if line.trim_start().starts_with('*')
            && let Some(p) = all.last_mut()
        {
            p.preference = word(line, "Preference:").parse().unwrap_or(0);
        }
    }
    all.sort_by(|a, b| (&a.endpoint, a.color).cmp(&(&b.endpoint, b.color)));
    all
}

/// Lägger till nod-SID:en och varför en policy inte är aktiv, ur ritningen och
/// nodens LFIB.
pub fn explain(t: &Topology, n: &Node, live: &mut mpls::Live) {
    let Some(sr) = of(n) else { return };
    let base = sr.srgb().0;
    let index = indices(t);
    for (id, i) in &index {
        let Some(o) = t.node(*id) else { continue };
        let label = base + i;
        let next = if *id == n.id {
            "egen".to_string()
        } else {
            let hops: Vec<&str> = live
                .lfib
                .iter()
                .filter(|l| l.in_label == u64::from(label))
                .map(|l| l.next.as_str())
                .collect();
            hops.join(", ")
        };
        live.sids.push(Sid {
            router: o.name.clone(),
            index: *i,
            label,
            next,
        });
        if mpls::loopback6(o).is_some() && mpls::loopback6(n).is_some() {
            let label6 = label + INDEX6;
            let next = if *id == n.id {
                "egen".to_string()
            } else {
                let hops: Vec<&str> = live
                    .lfib
                    .iter()
                    .filter(|l| l.in_label == u64::from(label6))
                    .map(|l| l.next.as_str())
                    .collect();
                hops.join(", ")
            };
            live.sids.push(Sid {
                router: format!("{} (IPv6)", o.name),
                index: *i + INDEX6,
                label: label6,
                next,
            });
        }
    }
    live.sids.sort_by_key(|s| s.index);
    let labels: BTreeSet<u64> = live.lfib.iter().map(|l| l.in_label).collect();
    let all = candidates(t, n);
    for p in live.policies.iter_mut().filter(|p| !p.active) {
        let mine: Vec<&Candidate> = all
            .iter()
            .filter(|c| c.address.to_string() == p.endpoint && c.policy.color == p.color)
            .collect();
        // Bara det första steget slår upp pathd i LFIB.
        let missing: Vec<String> = mine
            .iter()
            .filter_map(|c| c.segments.first())
            .filter(|s| !labels.contains(&u64::from(s.label)))
            .map(|s| s.label.to_string())
            .collect();
        p.why = if mine.is_empty() {
            "policyn finns inte i ritningen".to_string()
        } else if missing.is_empty() {
            "pathd har inte installerat den än".to_string()
        } else {
            format!("etiketten {} finns inte i LFIB", missing.join(", "))
        };
    }
}

// ------------------------------------------------------------------ kontroll

/// Fel (`true`) och varningar om SR.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    let index = indices(t);
    let mut seen: BTreeMap<u32, &str> = BTreeMap::new();
    let mut block: Option<((u32, u32), &str)> = None;
    for n in &t.nodes {
        let Some(m) = mpls::of(n) else { continue };
        let name = &n.name;
        let mut push = |error: bool, text: String| out.push((error, n.id, text));
        // Grannar på kärnnätet ska dela ut etiketter på samma sätt.
        for o in neighbors(t, n, m) {
            if m.sr.is_some() && mpls::of(o).is_some_and(|om| om.sr.is_none()) {
                push(
                    true,
                    format!(
                        "`{name}` kör Segment Routing men grannen `{}` kör LDP, så de byter inga etiketter.",
                        o.name
                    ),
                );
            }
        }
        let Some(sr) = &m.sr else { continue };
        let (a, b) = sr.srgb();
        if !sr.srgb_ok() {
            push(
                true,
                format!(
                    "SRGB {a}-{b} i `{name}` går inte: det ska ligga inom 16-{MAX_LABEL} och inte överlappa {}-{}.",
                    SRLB.0, SRLB.1
                ),
            );
        }
        match block {
            None => block = Some(((a, b), name)),
            Some((other, on)) if other != (a, b) => push(
                false,
                format!(
                    "`{name}` har SRGB {a}-{b} men `{on}` har {}-{}: då betyder samma index olika etiketter.",
                    other.0, other.1
                ),
            ),
            Some(_) => {}
        }
        if let Some(i) = index.get(&n.id) {
            if let Some(other) = seen.insert(*i, name) {
                push(true, format!("`{name}` och `{other}` har samma nod-index ({i})."));
            }
            if mpls::loopback6(n).is_some() {
                if a.checked_add(*i + INDEX6).is_none_or(|l| l > b) {
                    push(
                        true,
                        format!(
                            "IPv6-indexet {} i `{name}` (nod-indexet + {INDEX6}) ligger utanför SRGB {a}-{b}.",
                            *i + INDEX6
                        ),
                    );
                }
                if index.iter().any(|(other, x)| *other != n.id && *x == *i + INDEX6) {
                    push(
                        true,
                        format!("Nod-indexet {} används redan för IPv6 i `{name}`.", *i + INDEX6),
                    );
                }
            }
            if a.checked_add(*i).is_none_or(|l| l > b) {
                push(
                    true,
                    format!("Nod-indexet {i} i `{name}` ligger utanför SRGB {a}-{b}."),
                );
            }
        }
        if n.ns.routing.ospf.is_none() && crate::isis::of(n).is_none() {
            push(
                true,
                format!("Segment Routing i `{name}` behöver OSPF eller IS-IS, som delar ut etiketterna."),
            );
        }
        policy_problems(t, n, m, sr, &mut push);
    }
    out
}

/// De andra MPLS-routrarna på andra änden av kärnnätets kablar.
fn neighbors<'a>(t: &'a Topology, n: &Node, m: &Mpls) -> Vec<&'a Node> {
    let mut out: Vec<&Node> = Vec::new();
    for l in &t.links {
        for (x, y) in [(&l.a, &l.b), (&l.b, &l.a)] {
            if x.node == n.id
                && m.ifaces.iter().any(|i| i.trim() == x.iface.name)
                && let Some(o) = t.node(y.node)
                && mpls::of(o).is_some_and(|om| om.ifaces.iter().any(|i| i.trim() == y.iface.name))
                && !out.iter().any(|h| h.id == o.id)
            {
                out.push(o);
            }
        }
    }
    out
}

fn policy_problems(t: &Topology, n: &Node, m: &Mpls, sr: &Sr, push: &mut impl FnMut(bool, String)) {
    let name = &n.name;
    let mut keys = BTreeSet::new();
    let mut bsids: BTreeMap<u32, (&str, u32)> = BTreeMap::new();
    let mut colors: BTreeMap<(&str, &str), u32> = BTreeMap::new();
    for p in &sr.policies {
        let pn = &p.name;
        if !name_ok(pn) {
            push(
                true,
                format!(
                    "SR-policyn \"{pn}\" i `{name}` behöver ett namn med bokstäver, siffror, - eller _ (högst {MAX_NAME})."
                ),
            );
        }
        let end =
            named(t, &p.endpoint).filter(|e| e.id != n.id && of(e).is_some() && loopback_of(e).is_some());
        if end.is_none() {
            push(
                true,
                format!(
                    "SR-policyn {pn} i `{name}`: målet \"{}\" är ingen annan router med Segment Routing och loopback.",
                    p.endpoint
                ),
            );
        }
        if p.color == 0 {
            push(
                true,
                format!("SR-policyn {pn} i `{name}` behöver en färg (ett tal över 0)."),
            );
        }
        if !keys.insert((p.endpoint.trim(), p.color, p.preference())) {
            push(
                true,
                format!("SR-policyn {pn} i `{name}` har samma mål, färg och preferens som en annan."),
            );
        }
        match segments(t, n, p, false) {
            Err(s) if s.is_empty() => push(
                true,
                format!("SR-policyn {pn} i `{name}` behöver 1-{MAX_SEGMENTS} steg i segmentlistan."),
            ),
            Err(s) => push(
                true,
                format!(
                    "SR-policyn {pn} i `{name}` går genom \"{s}\", som varken är en router med Segment Routing eller en etikett."
                ),
            ),
            Ok(list) => {
                if list[0].node == Some(n.id) {
                    push(
                        true,
                        format!("SR-policyn {pn} i `{name}` börjar med routern själv."),
                    );
                }
                if list.last().and_then(|s| s.node) != end.map(|e| e.id) && end.is_some() {
                    push(
                        false,
                        format!(
                            "SR-policyn {pn} i `{name}` slutar inte med målets nod-SID, så paketen kan hamna fel."
                        ),
                    );
                }
            }
        }
        if p.bsid != 0 {
            let (a, b) = sr.srgb();
            if !(16..=MAX_LABEL).contains(&p.bsid)
                || (a..=b).contains(&p.bsid)
                || (SRLB.0..=SRLB.1).contains(&p.bsid)
            {
                push(
                    true,
                    format!(
                        "Binding-SID {} i `{name}` ska ligga inom 16-{MAX_LABEL}, utanför SRGB och {}-{}.",
                        p.bsid, SRLB.0, SRLB.1
                    ),
                );
            } else if bsids
                .insert(p.bsid, (p.endpoint.trim(), p.color))
                .is_some_and(|x| x != (p.endpoint.trim(), p.color))
            {
                push(
                    true,
                    format!("`{name}` har binding-SID {} i två policyer.", p.bsid),
                );
            }
        }
        for x in &p.prefixes {
            match any_prefix(x) {
                None => push(
                    true,
                    format!(
                        "SR-policyn {pn} i `{name}`: \"{x}\" är inget nät som 10.9.0.0/24 eller 2001:db8:9::/64."
                    ),
                ),
                Some(net) => {
                    if net.0.is_ipv6()
                        && (mpls::loopback6(n).is_none() || end.is_some_and(|e| mpls::loopback6(e).is_none()))
                    {
                        push(
                            true,
                            format!(
                                "SR-policyn {pn} i `{name}`: IPv6-nätet {x} kräver IPv6-loopback och IS-IS både här och i målet."
                            ),
                        );
                    }
                    let taken =
                        n.ns.routes
                            .iter()
                            .any(|r| r.vrf.is_empty() && any_prefix(&r.dest) == Some(net));
                    if taken {
                        push(
                            true,
                            format!("`{name}` har både en statisk rutt och en SR-policy för {x}."),
                        );
                    }
                }
            }
        }
        for v in &p.vrfs {
            if !m.vrfs.iter().any(|x| &x.vrf == v) {
                push(
                    true,
                    format!("SR-policyn {pn} i `{name}`: VRF:en `{v}` har ingen VPN i MPLS."),
                );
                continue;
            }
            if colors
                .insert((v.as_str(), p.endpoint.trim()), p.color)
                .is_some_and(|c| c != p.color)
            {
                push(
                    true,
                    format!(
                        "`{name}` ger VRF:en `{v}` två färger mot {}: en rutt kan bara ha en.",
                        p.endpoint
                    ),
                );
            }
            if let Some(a) = end.and_then(loopback_of)
                && !m.peers.iter().any(|x| x.trim().parse() == Ok(a))
            {
                push(
                    false,
                    format!(
                        "SR-policyn {pn} i `{name}`: {} är ingen PE-granne, så inga VPN-rutter kommer därifrån.",
                        p.endpoint
                    ),
                );
            }
        }
        if p.prefixes.is_empty() && p.vrfs.is_empty() && p.bsid == 0 {
            push(
                false,
                format!(
                    "SR-policyn {pn} i `{name}` används inte: inget nät, ingen VRF och inget binding-SID."
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests;
