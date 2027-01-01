//! DHCP snooping och ARP-inspektion på en switch.
//!
//! Portarna är betrodda (mot DHCP-server, relä eller upplänk) eller obetrodda.
//! Från en obetrodd port kastas allt en DHCP-server skickar, och ARP släpps
//! bara fram när avsändarens adresser finns i bindningstabellen:
//!
//! - **Fasta adresser** ur ritningen: (port, IPv4) för allt som ligger bakom
//!   porten. Enheternas MAC-adresser är okända innan nätet byggs, så för fasta
//!   adresser kontrolleras porten och IP-adressen.
//! - **Utdelade adresser**: (port, MAC, IPv4) lärs ur DHCP-svaren (ACK) som
//!   kommer in på betrodda portar, av tjänsten `natlabb snoopd`, och gäller så
//!   länge lånet gäller. Dör tjänsten går bindningarna ut av sig själva och
//!   ingenting öppnas.
//!
//! En Linuxbrygga får reglerna i nftables (`bridge natlabb_snoop_<id>`). En
//! Open vSwitch får dem som OpenFlow-flöden med en egen kaka, eftersom
//! trafiken går förbi bryggans nftables-hakar (i användarläge går den helt
//! förbi kärnan). ARP skickas till tabell [`OVS_ARP_TABLE`]; en godkänd ram får
//! `reg2[0]` satt och går tillbaka till tabell 0, så att 802.1X och port
//! security gäller precis som förut.
//!
//! ```text
//! /run/natlabb/snoop/<id>/
//!     pid         tjänstens pid
//!     state.json  bindningstabellen, för liveinfon och omstarter
//!     log         felmeddelanden
//! ```
//!
//! **RA Guard** och **DHCPv6 Guard** ([`Guard`]) delar de betrodda portarna.
//! Från en obetrodd port kastas router advertisements (ICMPv6 134) och redirect
//! (137) respektive allt till DHCPv6-klientporten 546, även bakom
//! utökningshuvuden. Ett första fragment utan hela huvudkedjan kastas
//! (RFC 7113); senare fragment släpps fram. Grannupptäckten i övrigt
//! inspekteras inte, och redirect följer RA Guard.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::bond;
use crate::model::{Node, NodeId, NodeKind, Topology, VlanMode};
use crate::span;
use crate::validate::Severity;

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "snoopd";
pub const TABLE_PREFIX: &str = "natlabb_snoop_";
pub const RUN_DIR: &str = "/run/natlabb/snoop";
/// Kakan på Nätlabbs flöden. De nedre bitarna säger vad flödet gör.
pub const OVS_COOKIE: u64 = 0x4e41_5350_0000_0000;
pub const COOKIE_DHCP: u64 = OVS_COOKIE | 1;
pub const COOKIE_ARP: u64 = OVS_COOKIE | 2;
pub const COOKIE_ALLOW: u64 = OVS_COOKIE | 3;
pub const COOKIE_BIND: u64 = OVS_COOKIE | 4;
pub const COOKIE_RA: u64 = OVS_COOKIE | 5;
pub const COOKIE_DHCP6: u64 = OVS_COOKIE | 6;
pub const COOKIE_FRAG: u64 = OVS_COOKIE | 7;
/// OpenFlow-tabellen där ARP från obetrodda portar kontrolleras.
pub const OVS_ARP_TABLE: u8 = 210;
/// OpenFlow-tabellen där IPv6 från obetrodda portar kontrolleras.
pub const OVS_IP6_TABLE: u8 = 211;
/// Högsta takbegränsningen (paket per sekund).
pub const MAX_RATE: u32 = 10_000;
/// Lånetid för ett svar utan lånetid.
const DEFAULT_LEASE: u32 = 3600;
/// Längsta tid en bindning gäller utan att förnyas.
const MAX_LEASE: u32 = 7 * 24 * 3600;
/// Längsta `hard_timeout` i ett flöde.
const MAX_FLOW_SECS: u64 = 65_535;
const MAX_BINDINGS: usize = 4096;
const MAX_PENDING: usize = 1024;

pub fn table_name(id: NodeId) -> String {
    format!("{TABLE_PREFIX}{id}")
}

fn dir(id: NodeId) -> String {
    format!("{RUN_DIR}/{id}")
}

/// Bygger switchen något portskydd?
pub fn applies(n: &Node) -> bool {
    n.kind.is_switch() && n.switch.snooping.as_ref().is_some_and(|s| !s.is_off())
}

/// Vilka av skydden som är påslagna.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Guard {
    /// DHCP snooping och ARP-inspektion.
    pub ipv4: bool,
    pub ra: bool,
    pub dhcp6: bool,
}

impl Guard {
    fn ip6(self) -> bool {
        self.ra || self.dhcp6
    }

    const ALL: Guard = Guard {
        ipv4: true,
        ra: true,
        dhcp6: true,
    };
}

/// Skydden på switchen `n` (inga om den inte är en switch).
pub fn guard(n: &Node) -> Guard {
    match &n.switch.snooping {
        Some(s) if n.kind.is_switch() => Guard {
            ipv4: s.ipv4,
            ra: s.ra_guard,
            dhcp6: s.dhcp6_guard,
        },
        _ => Guard::default(),
    }
}

/// En port i switchen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// Portens namn (för ett bond bondets).
    pub name: String,
    /// Enheterna i kärnan: porten själv, eller kablarna i ett bond i Open vSwitch.
    pub devs: Vec<String>,
    pub trusted: bool,
    /// Accessportens VLAN, 0 annars.
    pub vlan: u16,
}

/// Switchens portar med kabel, i namnordning. Tunnlar räknas som betrodda och
/// är inte med. `t` ska vara ritningen med alla kablar.
pub fn ports(t: &Topology, n: &Node) -> Vec<Port> {
    if !applies(n) {
        return Vec::new();
    }
    let all = span::switch_ports(t, n);
    let trusted: BTreeSet<&str> = n
        .switch
        .snooping
        .iter()
        .flat_map(|s| &s.trusted)
        .filter_map(|p| span::find(&all, p).map(|p| p.name.as_str()))
        .collect();
    all.iter()
        .filter_map(|p| {
            let link = t.link(p.link?)?;
            let (me, peer) = link.ends_for(n.id)?;
            // Datorns egna kort rörs inte.
            if t.node(peer.node)?.kind == NodeKind::External {
                return None;
            }
            let devs = match bond::group_of(t, link.id) {
                Some(g) if p.bond && n.kind == NodeKind::OvsSwitch => {
                    bond::members(t, &g, n.id).into_iter().map(|m| m.0).collect()
                }
                _ => vec![p.name.clone()],
            };
            Some(Port {
                name: p.name.clone(),
                devs,
                trusted: trusted.contains(p.name.as_str()),
                vlan: match me.iface.vlan {
                    VlanMode::Access(v) => v,
                    _ => 0,
                },
            })
        })
        .filter(|p| p.devs.iter().all(|d| crate::dot1x::iface_ok(d)))
        .collect()
}

/// Enheterna bakom porten på kabeln `link` från switchen `sw`: allt i samma
/// L2-segment.
fn behind(t: &Topology, sw: NodeId, link: crate::model::LinkId) -> Vec<(&Node, &str)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([sw]);
    let mut queue = VecDeque::new();
    if let Some(l) = t.link(link) {
        queue.push_back((l.other(sw), link));
    }
    while let Some((id, via)) = queue.pop_front() {
        let Some(n) = t.node(id) else { continue };
        let Some((me, _)) = t.link(via).and_then(|l| l.ends_for(id)) else {
            continue;
        };
        let bridge = n.kind.is_switch() || (n.kind == NodeKind::Host && me.iface.bridged);
        if !bridge {
            out.push((n, me.iface.name.as_str()));
            continue;
        }
        if !seen.insert(id) {
            continue;
        }
        if n.kind == NodeKind::Host {
            out.push((n, ""));
        }
        for l in t.links_of(id).filter(|l| l.id != via) {
            let forwards = n.kind.is_switch() || l.ends_for(id).is_some_and(|(e, _)| e.iface.bridged);
            if forwards && !seen.contains(&l.other(id)) {
                queue.push_back((l.other(id), l.id));
            }
        }
    }
    out
}

fn v4(addr: &str) -> Option<Ipv4Addr> {
    addr.trim().split('/').next()?.parse().ok()
}

/// De fasta IPv4-adresserna på gränssnittet `iface` (och dess VLAN) på noden.
fn static_addrs(t: &Topology, n: &Node, iface: &str) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if n.kind.is_switch() {
        out.extend(n.switch.dot1x.as_ref().and_then(|d| v4(&d.address)));
    }
    if matches!(n.kind, NodeKind::Vm) {
        out.extend(n.vm.addrs.iter().filter_map(|a| v4(a)));
    }
    if n.kind == NodeKind::Azure {
        out.extend(n.azure.addrs.iter().filter_map(|a| v4(a)));
    }
    for (e, _) in t.links_of(n.id).filter_map(|l| l.ends_for(n.id)) {
        if e.iface.name != iface {
            continue;
        }
        if !e.iface.dhcp {
            out.extend(e.iface.addrs.iter().filter_map(|a| v4(a)));
        }
        out.extend(e.iface.vlans.iter().flat_map(|s| &s.addrs).filter_map(|a| v4(a)));
    }
    for v in &n.ns.vrrp {
        if v.iface == iface || v.iface.starts_with(&format!("{iface}.")) {
            out.extend(v4(&v.address));
        }
    }
    for g in &n.ns.hsrp {
        if g.iface == iface || g.iface.starts_with(&format!("{iface}.")) {
            out.extend(v4(&g.address));
        }
    }
    out
}

/// Adresserna bakom de betrodda portarna. En enhet bakom en obetrodd port får inte svara
/// för dem, inte ens om ritningen ger den samma adress. VRRP:s gemensamma adresser undantas.
fn trusted_addrs(t: &Topology, n: &Node) -> BTreeSet<Ipv4Addr> {
    let all = span::switch_ports(t, n);
    let logical = bond::logical(t);
    let shared: BTreeSet<Ipv4Addr> = t
        .nodes
        .iter()
        .flat_map(|x| {
            let vrrp = x.ns.vrrp.iter().map(|v| &v.address);
            vrrp.chain(x.ns.hsrp.iter().map(|g| &g.address))
        })
        .filter_map(|a| v4(a))
        .collect();
    let mut out = BTreeSet::new();
    for p in ports(t, n).iter().filter(|p| p.trusted) {
        let Some(link) = all.iter().find(|x| x.name == p.name).and_then(|x| x.link) else {
            continue;
        };
        for (node, iface) in behind(&logical, n.id, link) {
            out.extend(static_addrs(&logical, node, iface));
        }
    }
    out.retain(|ip| !shared.contains(ip));
    out
}

/// Kastar en switch det `router` skickar på `rif` innan det når `host` på
/// `hif`? Med `dhcp6` gäller det DHCPv6-svar, annars routerannonser. Returnerar
/// switchen och porten om varje väg går in genom en obetrodd port.
pub fn guard_blocks(
    t: &Topology,
    router: NodeId,
    rif: &str,
    host: NodeId,
    hif: &str,
    dhcp6: bool,
) -> Option<(String, String)> {
    let guarded = |n: &Node| {
        let g = guard(n);
        if dhcp6 { g.dhcp6 } else { g.ra }
    };
    if !t.nodes.iter().any(guarded) {
        return None;
    }
    let base = |s: &str| s.split('.').next().unwrap_or(s).to_string();
    let logical = bond::logical(t);
    let mut queue: VecDeque<(NodeId, crate::model::LinkId)> = logical
        .links_of(router)
        .filter(|l| l.ends_for(router).is_some_and(|(e, _)| e.iface.name == base(rif)))
        .map(|l| (l.other(router), l.id))
        .collect();
    let mut seen = BTreeSet::from([router]);
    let mut dropped = None;
    while let Some((id, via)) = queue.pop_front() {
        let Some(n) = logical.node(id) else { continue };
        let Some((me, _)) = logical.link(via).and_then(|l| l.ends_for(id)) else {
            continue;
        };
        if id == host && me.iface.name == base(hif) {
            return None;
        }
        if !(n.kind.is_switch() || (n.kind == NodeKind::Host && me.iface.bridged)) {
            continue;
        }
        if let Some(sw) = t.node(id).filter(|n| guarded(n)) {
            let all = span::switch_ports(t, sw);
            let untrusted = ports(t, sw)
                .into_iter()
                .find(|p| !p.trusted && all.iter().any(|a| a.name == p.name && a.link == Some(via)));
            if let Some(p) = untrusted {
                dropped = Some((sw.name.clone(), p.name));
                continue;
            }
        }
        if !seen.insert(id) {
            continue;
        }
        for l in logical.links_of(id).filter(|l| l.id != via) {
            queue.push_back((l.other(id), l.id));
        }
    }
    dropped
}

/// De fasta adresserna bakom varje obetrodd port: (enhet, adress).
pub fn statics(t: &Topology, n: &Node) -> Vec<(String, Ipv4Addr)> {
    let all = span::switch_ports(t, n);
    let logical = bond::logical(t);
    let taken = trusted_addrs(t, n);
    let mut out = BTreeSet::new();
    for p in ports(t, n).iter().filter(|p| !p.trusted) {
        let Some(link) = all.iter().find(|x| x.name == p.name).and_then(|x| x.link) else {
            continue;
        };
        for (node, iface) in behind(&logical, n.id, link) {
            for ip in static_addrs(&logical, node, iface) {
                if taken.contains(&ip) {
                    continue;
                }
                for d in &p.devs {
                    out.insert((d.clone(), ip));
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Portarna som bör vara betrodda: de som leder till en DHCP-server eller ett
/// relä, annars de som leder till en router.
pub fn suggest(t: &Topology, sw: NodeId) -> Vec<String> {
    let Some(n) = t.node(sw) else {
        return Vec::new();
    };
    let logical = bond::logical(t);
    let all = span::switch_ports(t, n);
    let leads = |want: &dyn Fn(&Node) -> bool| -> Vec<String> {
        all.iter()
            .filter(|p| {
                p.link
                    .is_some_and(|l| behind(&logical, sw, l).iter().any(|(n, _)| want(n)))
            })
            .map(|p| p.name.clone())
            .collect()
    };
    let dhcp = leads(&|n| !n.ns.dhcp_servers.is_empty() || n.ns.dhcp_relay.is_some());
    if dhcp.is_empty() {
        leads(&|n| n.kind == NodeKind::Router)
    } else {
        dhcp
    }
}

/// Fel och varningar för snoopingen i ritningen.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    let logical = bond::logical(t);
    for n in &t.nodes {
        let Some(s) = n.switch.snooping.as_ref().filter(|s| !s.is_off()) else {
            continue;
        };
        if !n.kind.is_switch() {
            out.push((
                n.id,
                Severity::Warning,
                format!("Portskyddet på `{}` används bara på en switch.", n.name),
            ));
            continue;
        }
        let all = span::switch_ports(t, n);
        for p in &s.trusted {
            if span::find(&all, p).is_none() {
                out.push((
                    n.id,
                    Severity::Error,
                    format!("`{}`: den betrodda porten `{p}` finns inte på switchen.", n.name),
                ));
            }
        }
        if s.rate_limit.is_some_and(|r| r == 0 || r > MAX_RATE) {
            out.push((
                n.id,
                Severity::Error,
                format!(
                    "`{}`: takbegränsningen ska vara 1 till {MAX_RATE} paket per sekund.",
                    n.name
                ),
            ));
        }
        if s.ipv4 && s.rate_limit.is_some() && n.kind == NodeKind::OvsSwitch {
            out.push((
                n.id,
                Severity::Warning,
                format!(
                    "`{}`: takbegränsningen byggs bara på en Linuxbrygga, inte i Open vSwitch.",
                    n.name
                ),
            ));
        }
        let taken = trusted_addrs(t, n);
        for p in ports(t, n).iter().filter(|p| !p.trusted) {
            let Some(link) = all.iter().find(|x| x.name == p.name).and_then(|x| x.link) else {
                continue;
            };
            for (x, iface) in behind(&logical, n.id, link) {
                if s.ra_guard && x.ns.ra.iter().any(|r| r.iface.split('.').next() == Some(iface)) {
                    out.push((
                        n.id,
                        Severity::Warning,
                        format!(
                            "`{}`: routern `{}` ligger bakom den obetrodda porten `{}`, så dess router \
                             advertisements kastas. Gör porten betrodd om den ska få annonsera.",
                            n.name, x.name, p.name
                        ),
                    ));
                }
                if s.dhcp6_guard
                    && x.ns
                        .ra
                        .iter()
                        .any(|r| r.dhcp6 && r.iface.split('.').next() == Some(iface))
                {
                    out.push((
                        n.id,
                        Severity::Warning,
                        format!(
                            "`{}`: DHCPv6-servern `{}` ligger bakom den obetrodda porten `{}`, så svaren \
                             kastas. Gör porten betrodd.",
                            n.name, x.name, p.name
                        ),
                    ));
                }
                if !s.ipv4 {
                    continue;
                }
                for ip in static_addrs(&logical, x, iface) {
                    if taken.contains(&ip) {
                        out.push((
                            n.id,
                            Severity::Warning,
                            format!(
                                "`{}`: `{}` har adressen {ip}, som redan finns bakom en betrodd port. \
                                 ARP om den kastas på porten `{}`.",
                                n.name, x.name, p.name
                            ),
                        ));
                    }
                }
            }
            let server = behind(&logical, n.id, link)
                .into_iter()
                .find(|(x, _)| s.ipv4 && (!x.ns.dhcp_servers.is_empty() || x.ns.dhcp_relay.is_some()));
            if let Some((x, _)) = server {
                out.push((
                    n.id,
                    Severity::Warning,
                    format!(
                        "`{}`: DHCP-servern eller reläet `{}` ligger bakom den obetrodda porten `{}`, så \
                         svaren kastas. Gör porten betrodd.",
                        n.name, x.name, p.name
                    ),
                ));
            }
        }
    }
    out
}

/// Det som byggs för switchen. Ändras det byggs snoopingen om.
pub fn signature(t: &Topology, n: &Node) -> String {
    if !applies(n) {
        return String::new();
    }
    format!(
        "{:?} {:?} {:?} {:?}",
        guard(n),
        ports(t, n),
        statics(t, n),
        n.switch.snooping.as_ref().and_then(|s| s.rate_limit)
    )
}

// ------------------------------------------------------------ planen

/// De obetrodda portarnas enheter.
fn untrusted(t: &Topology, n: &Node) -> Vec<String> {
    ports(t, n)
        .into_iter()
        .filter(|p| !p.trusted)
        .flat_map(|p| p.devs)
        .collect()
}

/// Regelverket för Linuxbryggan `n`.
pub fn nft_script(t: &Topology, n: &Node) -> String {
    script(
        n.id,
        &untrusted(t, n),
        &statics(t, n),
        n.switch.snooping.as_ref().and_then(|s| s.rate_limit),
        guard(n),
    )
}

/// Kommandona som ersätter snoopingens flöden i Open vSwitch `n`.
pub fn ovs_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let mut out = vec![ovs_clear_argv(&n.name)];
    let g = guard(n);
    if g.ip6() {
        // Utan det nollar Open vSwitch ICMP-typ och portar även i första fragmentet.
        out.push(frags_argv(&n.name));
    }
    out.extend(
        flows(&untrusted(t, n), &statics(t, n), g)
            .into_iter()
            .map(|f| vec!["ovs-ofctl".into(), "add-flow".into(), n.name.clone(), f]),
    );
    out
}

pub fn frags_argv(bridge: &str) -> Vec<String> {
    ["ovs-ofctl", "set-frags", bridge, "nx-match"]
        .map(String::from)
        .to_vec()
}

pub fn ovs_clear_argv(bridge: &str) -> Vec<String> {
    ["ovs-ofctl", "del-flows", bridge, &clear_filter()]
        .map(String::from)
        .to_vec()
}

/// Enheterna med en DHCP-klient bakom switchens obetrodda portar.
pub fn clients(t: &Topology, sw: NodeId) -> Vec<NodeId> {
    let Some(n) = t.node(sw).filter(|n| guard(n).ipv4) else {
        return Vec::new();
    };
    let all = span::switch_ports(t, n);
    let logical = bond::logical(t);
    let mut out = BTreeSet::new();
    for p in ports(t, n).iter().filter(|p| !p.trusted) {
        let Some(link) = all.iter().find(|x| x.name == p.name).and_then(|x| x.link) else {
            continue;
        };
        for (node, iface) in behind(&logical, sw, link) {
            let dhcp = logical
                .links_of(node.id)
                .filter_map(|l| l.ends_for(node.id))
                .any(|(e, _)| e.iface.name == iface && e.iface.dhcp);
            if dhcp {
                out.insert(node.id);
            }
        }
    }
    out.into_iter().collect()
}

// ------------------------------------------------------------ Linuxbryggan

/// Regelverket för en Linuxbrygga. Tom bindningsmängd: tjänsten fyller den.
pub fn script(
    id: NodeId,
    devs: &[String],
    statics: &[(String, Ipv4Addr)],
    rate: Option<u32>,
    g: Guard,
) -> String {
    let table = table_name(id);
    let mut s = format!(
        "add table bridge {table}\ndelete table bridge {table}\ntable bridge {table} {{\n\
         \x20 set bind {{\n\
         \x20   type ifname . ether_addr . ether_addr . ipv4_addr\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         \x20 set fixed {{\n\
         \x20   type ifname . ipv4_addr\n"
    );
    if !statics.is_empty() {
        let e: Vec<String> = statics.iter().map(|(p, ip)| format!("\"{p}\" . {ip}")).collect();
        s.push_str(&format!("    elements = {{ {} }}\n", e.join(", ")));
    }
    s.push_str("  }\n  chain prerouting {\n    type filter hook prerouting priority -320; policy accept;\n");
    for (i, d) in devs.iter().enumerate() {
        s.push_str(&format!("    iifname \"{d}\" jump c{i}\n"));
    }
    s.push_str("  }\n");
    for (i, d) in devs.iter().enumerate() {
        s.push_str(&format!("  chain c{i} {{\n"));
        let drop = |what: &str| format!("counter drop comment \"{what} {d}\"\n");
        // Dubbla taggar har ingen användning här och skulle smita förbi.
        s.push_str(&format!("    ether type vlan vlan type vlan {}", drop("annat")));
        s.push_str(&format!("    ether type 8021ad {}", drop("annat")));
        for tag in ["ether type ip6", "ether type vlan vlan type ip6"] {
            if g.ra {
                s.push_str(&format!(
                    "    {tag} icmpv6 type {{ nd-router-advert, nd-redirect }} {}",
                    drop("ra")
                ));
            }
            if g.dhcp6 {
                s.push_str(&format!("    {tag} udp dport 546 {}", drop("dhcpv6")));
            }
            if g.ip6() {
                s.push_str(&format!("    {tag} frag frag-off 0 jump f{i}\n"));
            }
        }
        for tag in ["ether type ip", "ether type vlan vlan type ip"] {
            if !g.ipv4 {
                break;
            }
            s.push_str(&format!("    {tag} udp dport 68 {}", drop("dhcp")));
            s.push_str(&format!("    {tag} udp sport 67 udp dport 67 {}", drop("dhcp")));
        }
        if let Some(r) = rate.filter(|_| g.ipv4) {
            for what in ["ether type ip udp dport 67", "ether type arp"] {
                s.push_str(&format!(
                    "    {what} limit rate over {r}/second burst {r} packets {}",
                    drop("takt")
                ));
            }
        }
        for tag in ["ether type arp", "ether type vlan vlan type arp"] {
            if !g.ipv4 {
                break;
            }
            // En förfrågan utan avsändaradress (ARP-sond) kan inte förgifta något.
            s.push_str(&format!(
                "    {tag} arp operation request arp saddr ip 0.0.0.0 accept\n"
            ));
            s.push_str(&format!("    {tag} iifname . arp saddr ip @fixed accept\n"));
            s.push_str(&format!(
                "    {tag} iifname . ether saddr . arp saddr ether . arp saddr ip @bind accept\n"
            ));
            s.push_str(&format!("    {tag} {}", drop("arp")));
        }
        s.push_str("  }\n");
        if g.ip6() {
            // Första fragmentet måste ha hela huvudkedjan (RFC 7113): bara de
            // ramar där det översta huvudet går att läsa går tillbaka.
            s.push_str(&format!(
                "  chain f{i} {{\n\
                 \x20   meta l4proto icmpv6 icmpv6 type 0-255 return\n\
                 \x20   meta l4proto udp udp dport 0-65535 return\n\
                 \x20   meta l4proto {{ 4, 6, 41, 47, 50, 51, 89, 103, 112, 132, 136 }} return\n\
                 \x20   {}\
                 \x20 }}\n",
                drop("fragment")
            ));
        }
    }
    s.push_str("}\n");
    s
}

/// Enheterna, de fasta adresserna och takten i ett regelverk, om texten är
/// exakt ett från [`script`].
pub fn parse_script(text: &str) -> Option<Vec<String>> {
    let id: NodeId = text
        .lines()
        .next()?
        .strip_prefix("add table bridge ")?
        .strip_prefix(TABLE_PREFIX)?
        .parse()
        .ok()?;
    let mut devs = Vec::new();
    let mut statics = Vec::new();
    let mut rate = None;
    for l in text.lines().map(str::trim) {
        if let Some(r) = l.strip_prefix("iifname \"")
            && let Some((d, _)) = r.split_once("\" jump c")
        {
            devs.push(d.to_string());
        }
        if let Some(e) = l.strip_prefix("elements = { ").and_then(|r| r.strip_suffix(" }")) {
            for one in e.split(", ") {
                let (p, ip) = one.strip_prefix('"')?.split_once("\" . ")?;
                statics.push((p.to_string(), ip.parse().ok()?));
            }
        }
        if let Some(r) = l.strip_prefix("ether type arp limit rate over ") {
            rate = r.split('/').next()?.parse().ok();
        }
    }
    let names_ok = devs
        .iter()
        .chain(statics.iter().map(|s| &s.0))
        .all(|d| crate::dot1x::iface_ok(d));
    let known = [false, true].into_iter().any(|ipv4| {
        [false, true].into_iter().any(|ra| {
            [false, true]
                .into_iter()
                .any(|dhcp6| script(id, &devs, &statics, rate, Guard { ipv4, ra, dhcp6 }) == text)
        })
    });
    (names_ok && known).then_some(devs)
}

/// Är `script` borttagningen av en av tabellerna?
pub fn delete_ok(script: &str) -> bool {
    script
        .strip_prefix("delete table bridge ")
        .and_then(|t| t.strip_prefix(TABLE_PREFIX))
        .is_some_and(|n| n.parse::<u32>().is_ok())
}

/// nft-kommandot som lägger till (eller förnyar) en bindning.
fn element(table: &str, dev: &str, b: &Binding, secs: u64) -> String {
    let key = format!("\"{dev}\" . {m} . {m} . {}", b.ip, m = b.mac);
    let e = format!("element bridge {table} bind {{ {key} }}");
    format!("add {e}; delete {e}; add element bridge {table} bind {{ {key} timeout {secs}s }}")
}

// ------------------------------------------------------------ Open vSwitch

/// Åtgärden som släpper vidare en kontrollerad ARP-ram till tabell 0.
const PASS: &str = "load:1->NXM_NX_REG2[0],resubmit(,0)";

/// Som [`PASS`], för IPv6.
const PASS6: &str = "load:1->NXM_NX_REG2[1],resubmit(,0)";

/// Flödena för enheterna `devs` med de fasta adresserna.
pub fn flows(devs: &[String], statics: &[(String, Ipv4Addr)], g: Guard) -> Vec<String> {
    let mut out = Vec::new();
    let t = OVS_ARP_TABLE;
    let t6 = OVS_IP6_TABLE;
    for d in devs {
        if g.ip6() {
            out.push(format!(
                "cookie={COOKIE_ALLOW:#x},table=0,priority=500,ipv6,in_port={d},reg2=0 actions=resubmit(,{t6})"
            ));
            out.push(format!(
                "cookie={COOKIE_ALLOW:#x},table={t6},priority=1,ipv6,in_port={d} actions={PASS6}"
            ));
            out.push(format!(
                "cookie={COOKIE_FRAG:#x},table={t6},priority=200,ipv6,in_port={d},ip_frag=first,nw_proto=0 actions=drop"
            ));
        }
        if g.ra {
            for kind in [134, 137] {
                out.push(format!(
                    "cookie={COOKIE_RA:#x},table={t6},priority=300,icmp6,in_port={d},icmp_type={kind} actions=drop"
                ));
            }
            out.push(format!(
                "cookie={COOKIE_FRAG:#x},table={t6},priority=200,icmp6,in_port={d},ip_frag=first,icmp_type=0 actions=drop"
            ));
        }
        if g.dhcp6 {
            out.push(format!(
                "cookie={COOKIE_DHCP6:#x},table={t6},priority=300,udp6,in_port={d},tp_dst=546 actions=drop"
            ));
            out.push(format!(
                "cookie={COOKIE_FRAG:#x},table={t6},priority=200,udp6,in_port={d},ip_frag=first,tp_dst=0 actions=drop"
            ));
        }
        if !g.ipv4 {
            continue;
        }
        for m in ["tp_dst=68", "tp_src=67,tp_dst=67"] {
            out.push(format!(
                "cookie={COOKIE_DHCP:#x},table=0,priority=510,udp,in_port={d},{m} actions=drop"
            ));
        }
        out.push(format!(
            "cookie={COOKIE_ALLOW:#x},table=0,priority=500,arp,in_port={d},reg2=0 actions=resubmit(,{t})"
        ));
        out.push(format!(
            "cookie={COOKIE_ALLOW:#x},table={t},priority=100,arp,in_port={d},arp_op=1,arp_spa=0.0.0.0 actions={PASS}"
        ));
        out.push(format!(
            "cookie={COOKIE_ARP:#x},table={t},priority=1,arp,in_port={d} actions=drop"
        ));
    }
    for (d, ip) in statics.iter().filter(|_| g.ipv4) {
        out.push(format!(
            "cookie={COOKIE_ALLOW:#x},table={t},priority=100,arp,in_port={d},arp_spa={ip} actions={PASS}"
        ));
    }
    out
}

/// Är `flow` ett av flödena från [`flows`]?
pub fn flow_ok(flow: &str) -> bool {
    let Some(dev) = flow
        .split_once(",in_port=")
        .and_then(|(_, r)| r.split([',', ' ']).next())
    else {
        return false;
    };
    if !crate::dot1x::iface_ok(dev) {
        return false;
    }
    let ip = flow
        .split_once(",arp_spa=")
        .and_then(|(_, r)| r.split(' ').next())
        .and_then(|a| a.parse::<Ipv4Addr>().ok());
    let statics: Vec<(String, Ipv4Addr)> = ip.map(|ip| (dev.to_string(), ip)).into_iter().collect();
    flows(&[dev.to_string()], &statics, Guard::ALL)
        .iter()
        .any(|f| f == flow)
}

/// Urvalet som tar bort alla snoopingflöden och inga andra.
pub fn clear_filter() -> String {
    format!("cookie={OVS_COOKIE:#x}/0xffffffff00000000")
}

fn bind_match(dev: &str, b: &Binding) -> String {
    format!(
        "table={OVS_ARP_TABLE},priority=100,arp,in_port={dev},dl_src={m},arp_sha={m},arp_spa={}",
        b.ip,
        m = b.mac
    )
}

// ------------------------------------------------------------ tjänsten: argument

/// Det tjänsten startas med.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub id: NodeId,
    pub ovs: bool,
    pub bridge: String,
    pub ports: Vec<Port>,
}

pub fn config(t: &Topology, n: &Node) -> Config {
    Config {
        id: n.id,
        ovs: n.kind == NodeKind::OvsSwitch,
        bridge: n.name.clone(),
        ports: ports(t, n),
    }
}

impl Config {
    fn args(&self) -> Vec<String> {
        let mut a = vec![
            self.id.to_string(),
            if self.ovs { "ovs" } else { "linux" }.to_string(),
            self.bridge.clone(),
        ];
        a.extend(self.ports.iter().map(|p| {
            format!(
                "{},{},{},{}",
                p.name,
                if p.trusted { "t" } else { "u" },
                p.vlan,
                p.devs.join("+")
            )
        }));
        a
    }

    /// Tolkar argumenten. Bara exakt den form planen skriver godtas.
    fn parse(args: &[String]) -> Option<Config> {
        let [id, kind, bridge, ports @ ..] = args else {
            return None;
        };
        let c = Config {
            id: id.parse().ok()?,
            ovs: match kind.as_str() {
                "ovs" => true,
                "linux" => false,
                _ => return None,
            },
            bridge: bridge.clone(),
            ports: ports
                .iter()
                .map(|p| {
                    let mut w = p.split(',');
                    Some(Port {
                        name: w.next()?.to_string(),
                        trusted: w.next()? == "t",
                        vlan: w.next()?.parse().ok()?,
                        devs: w.next()?.split('+').map(String::from).collect(),
                    })
                })
                .collect::<Option<_>>()?,
        };
        let ok = c.args() == args
            && crate::dot1x::iface_ok(&c.bridge)
            && c.ports.iter().all(|p| {
                p.vlan <= 4094
                    && crate::dot1x::iface_ok(&p.name)
                    && p.devs.iter().all(|d| crate::dot1x::iface_ok(d))
            });
        ok.then_some(c)
    }
}

fn command(action: &str, args: Vec<String>) -> Vec<String> {
    let mut v = vec![crate::rstpd::exe(), COMMAND.to_string(), action.to_string()];
    v.extend(args);
    v
}

pub fn start_argv(c: &Config) -> Vec<String> {
    command("start", c.args())
}

/// Stoppar tjänsten och tar bort dess filer.
pub fn stop_argv(id: NodeId) -> Vec<String> {
    command("stop", vec![id.to_string()])
}

/// Skriver ut bindningstabellen.
pub fn show_argv(id: NodeId) -> Vec<String> {
    command("show", vec![id.to_string()])
}

/// Är argumenten efter `natlabb snoopd` några planen eller liveinfon ger?
pub fn args_ok(args: &[String]) -> bool {
    match args.split_first() {
        Some((a, rest)) if a == "start" => Config::parse(rest).is_some(),
        Some((a, [id])) if a == "stop" || a == "show" => {
            id.parse::<u32>().is_ok_and(|n| n.to_string() == *id)
        }
        _ => false,
    }
}

// ------------------------------------------------------------ DHCP-ramar

/// Det tjänsten behöver ur ett DHCP-paket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp {
    pub src_mac: [u8; 6],
    /// VLAN-taggen i ramen, 0 utan.
    pub vlan: u16,
    /// 1 = förfrågan, 2 = svar.
    pub op: u8,
    pub xid: u32,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    /// Option 53.
    pub kind: u8,
    /// Option 51, i sekunder.
    pub lease: Option<u32>,
}

/// Tolkar en Ethernetram. Allt i den kommer från nätet, så varje längd
/// kontrolleras och allt annat än ett helt DHCP-paket avvisas.
pub fn parse(frame: &[u8]) -> Option<Dhcp> {
    let be16 = |b: &[u8], at: usize| Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?));
    let be32 = |b: &[u8], at: usize| Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?));
    let src_mac: [u8; 6] = frame.get(6..12)?.try_into().ok()?;
    let mut ethertype = be16(frame, 12)?;
    let mut start = 14;
    let mut vlan = 0;
    if ethertype == 0x8100 {
        vlan = be16(frame, 14)? & 0x0fff;
        ethertype = be16(frame, 16)?;
        start = 18;
    }
    if ethertype != 0x0800 {
        return None;
    }
    let ip = frame.get(start..)?;
    let header = usize::from(ip.first()? & 0x0f) * 4;
    let total = usize::from(be16(ip, 2)?);
    // Inga fragment: varken flaggan "fler" eller en förskjutning.
    if ip.first()? >> 4 != 4 || header < 20 || *ip.get(9)? != 17 || be16(ip, 6)? & 0x3fff != 0 {
        return None;
    }
    let udp = ip.get(..total)?.get(header..)?;
    let (from, to) = (be16(udp, 0)?, be16(udp, 2)?);
    if ![67, 68].contains(&from) || ![67, 68].contains(&to) {
        return None;
    }
    let body = udp.get(..usize::from(be16(udp, 4)?))?.get(8..)?;
    let op = *body.first()?;
    if !(1..=2).contains(&op) || body.get(1..3)? != [1, 6] || body.get(236..240)? != [99, 130, 83, 99] {
        return None;
    }
    let addr = |at: usize| Some(Ipv4Addr::from(be32(body, at)?));
    let mut kind = None;
    let mut lease = None;
    let mut at = 240;
    loop {
        match *body.get(at)? {
            0 => at += 1,
            255 => break,
            code => {
                let len = usize::from(*body.get(at + 1)?);
                let value = body.get(at + 2..at + 2 + len)?;
                match (code, len) {
                    (53, 1) => kind = value.first().copied(),
                    (51, 4) => lease = Some(u32::from_be_bytes(value.try_into().ok()?)),
                    (53 | 51, _) => return None,
                    _ => {}
                }
                at += 2 + len;
            }
        }
    }
    Some(Dhcp {
        src_mac,
        vlan,
        op,
        xid: be32(body, 4)?,
        ciaddr: addr(12)?,
        yiaddr: addr(16)?,
        chaddr: body.get(28..34)?.try_into().ok()?,
        kind: kind?,
        lease,
    })
}

// ------------------------------------------------------------ bindningarna

/// En bindning i tabellen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub port: String,
    pub vlan: u16,
    /// Sekunder sedan 1970 då lånet går ut.
    pub expires: u64,
}

const DISCOVER: u8 = 1;
const REQUEST: u8 = 3;
const DECLINE: u8 = 4;
const ACK: u8 = 5;
const RELEASE: u8 = 7;
const INFORM: u8 = 8;

pub fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

/// Vad en ram ändrar i tabellen.
#[derive(Debug, PartialEq, Eq)]
pub enum Change {
    Add(Binding),
    Remove(Binding),
}

/// Bindningstabellen och förfrågningarna som väntar på svar.
#[derive(Default)]
pub struct Table {
    pub bindings: Vec<Binding>,
    /// (chaddr, xid) till port och VLAN, och när förfrågan kom.
    pending: BTreeMap<([u8; 6], u32), (String, u16, u64)>,
}

impl Table {
    /// Ett varvs ramar. Klienternas frågor går före svaren: portarna har var sin
    /// socket, så ordningen mellan dem säger inget om vad som kom först.
    fn frames(&mut self, mut frames: Vec<(&Port, Dhcp)>, now: u64) -> Vec<Change> {
        frames.sort_by_key(|(port, _)| port.trusted);
        frames
            .iter()
            .flat_map(|(port, m)| self.frame(port, m, now))
            .collect()
    }

    /// En ram som kom in på porten `port`.
    pub fn frame(&mut self, port: &Port, m: &Dhcp, now: u64) -> Vec<Change> {
        let mut out = Vec::new();
        let vlan = if m.vlan != 0 { m.vlan } else { port.vlan };
        if !port.trusted {
            // Bara klienter: deras egen adress i både ramen och paketet.
            if m.op != 1 || m.chaddr != m.src_mac || m.chaddr[0] & 1 != 0 {
                return out;
            }
            match m.kind {
                DISCOVER | REQUEST | INFORM => {
                    self.pending.retain(|_, v| now.saturating_sub(v.2) < 120);
                    if self.pending.len() < MAX_PENDING {
                        let entry =
                            self.pending
                                .entry((m.chaddr, m.xid))
                                .or_insert((port.name.clone(), vlan, now));
                        // Den första porten behåller förfrågan.
                        if entry.0 == port.name {
                            entry.2 = now;
                        }
                    }
                }
                RELEASE | DECLINE => {
                    let mac = mac_text(m.chaddr);
                    self.bindings.retain(|b| {
                        let gone =
                            b.mac == mac && b.port == port.name && (b.ip == m.ciaddr || m.kind == DECLINE);
                        if gone {
                            out.push(Change::Remove(b.clone()));
                        }
                        !gone
                    });
                }
                _ => {}
            }
            return out;
        }
        if m.op != 2 || m.kind != ACK || m.yiaddr.is_unspecified() || m.yiaddr.is_broadcast() {
            return out;
        }
        let Some((port_name, vlan, _)) = self.pending.get(&(m.chaddr, m.xid)).cloned() else {
            return out;
        };
        let lease = m.lease.unwrap_or(DEFAULT_LEASE).min(MAX_LEASE);
        let b = Binding {
            mac: mac_text(m.chaddr),
            ip: m.yiaddr,
            port: port_name,
            vlan,
            expires: now + u64::from(lease),
        };
        // En adress per MAC och VLAN, och en MAC per adress.
        self.bindings.retain(|x| {
            let gone = x.vlan == b.vlan && (x.mac == b.mac || x.ip == b.ip);
            if gone && (x.ip != b.ip || x.mac != b.mac || x.port != b.port) {
                out.push(Change::Remove(x.clone()));
            }
            !gone
        });
        if self.bindings.len() < MAX_BINDINGS {
            self.bindings.push(b.clone());
            out.push(Change::Add(b));
        }
        out
    }

    /// Tar bort de utgångna. Sant om något togs bort.
    pub fn expire(&mut self, now: u64) -> bool {
        let n = self.bindings.len();
        self.bindings.retain(|b| b.expires > now);
        n != self.bindings.len()
    }
}

// ------------------------------------------------------------ tjänsten

/// Huvudprogrammet för `natlabb snoopd ARGUMENT`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let Some((action, rest)) = args.split_first() else {
        bail!("snoopd tar start, run, stop eller show");
    };
    match (action.as_str(), rest) {
        ("start", _) => start(&Config::parse(rest).context("ogiltiga argument")?),
        ("run", _) => run(&Config::parse(rest).context("ogiltiga argument")?),
        ("stop", [id]) => {
            let id = id.parse().context("ogiltigt id")?;
            kill(id);
            let _ = std::fs::remove_dir_all(dir(id));
            let _ = std::fs::remove_dir(RUN_DIR);
            let _ = std::fs::remove_dir(crate::portsecurity::RUN_PARENT);
            Ok(())
        }
        ("show", [id]) => {
            let id: u32 = id.parse().context("ogiltigt id")?;
            let text = std::fs::read_to_string(format!("{}/state.json", dir(id)))?;
            println!("{}", text.trim_end());
            if running(id).is_none() {
                bail!("snoopingtjänsten kör inte");
            }
            Ok(())
        }
        _ => bail!("snoopd tar start, run, stop eller show"),
    }
}

/// Tjänstens pid, om den lever och verkligen är den.
fn running(id: NodeId) -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(format!("{}/pid", dir(id)))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let line = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args = line.split(|b| *b == 0).skip(1);
    (args.next() == Some(COMMAND.as_bytes())
        && args.next() == Some(b"run")
        && args.next() == Some(id.to_string().as_bytes()))
    .then_some(pid)
}

/// Stoppar tjänsten men behåller dess filer.
fn kill(id: NodeId) {
    if let Some(pid) = running(id) {
        // SAFETY: inga pekare; pid-numret har kontrollerats mot kommandoraden.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..100 {
            if running(id).is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn start(c: &Config) -> anyhow::Result<()> {
    kill(c.id);
    let d = dir(c.id);
    std::fs::create_dir_all(&d).with_context(|| format!("kunde inte skapa {d}"))?;
    let _ = std::fs::remove_file(format!("{d}/pid"));
    let log = std::fs::File::create(format!("{d}/log"))?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg(COMMAND)
        .arg("run")
        .args(c.args())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log);
    // SAFETY: setsid är säker att anropa mellan fork och exec.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("kunde inte starta snoopingtjänsten")?;
    // Pid-filen skrivs när socketarna lyssnar.
    let ready = format!("{d}/pid");
    for _ in 0..500 {
        if Path::new(&ready).exists() {
            return Ok(());
        }
        if child.try_wait()?.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    bail!(
        "snoopingtjänsten för {} startade inte: {}",
        c.bridge,
        std::fs::read_to_string(format!("{d}/log")).unwrap_or_default()
    )
}

/// En socket som bara får UDP till port 67 och 68 (och taggade ramar) på
/// gränssnittet `index`.
fn socket(index: u32) -> std::io::Result<OwnedFd> {
    let proto = (libc::ETH_P_ALL as u16).to_be();
    // SAFETY: vanliga socket-anrop; strukturerna lever under anropen och
    // längderna är deras storlekar.
    unsafe {
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let op = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        use libc::{
            BPF_ABS, BPF_B, BPF_H, BPF_IND, BPF_JEQ, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_LDX, BPF_MSH,
            BPF_RET,
        };
        let mut code = [
            op(BPF_LD | BPF_H | BPF_ABS, 12, 0, 0),
            op(BPF_JMP | BPF_JEQ | BPF_K, 0x8100, 10, 0),
            op(BPF_JMP | BPF_JEQ | BPF_K, 0x0800, 0, 10),
            op(BPF_LD | BPF_B | BPF_ABS, 23, 0, 0),
            op(BPF_JMP | BPF_JEQ | BPF_K, 17, 0, 8),
            op(BPF_LD | BPF_H | BPF_ABS, 20, 0, 0),
            op(BPF_JMP | BPF_JSET | BPF_K, 0x1fff, 6, 0),
            op(BPF_LDX | BPF_B | BPF_MSH, 14, 0, 0),
            op(BPF_LD | BPF_H | BPF_IND, 16, 0, 0),
            op(BPF_JMP | BPF_JEQ | BPF_K, 67, 2, 0),
            op(BPF_JMP | BPF_JEQ | BPF_K, 68, 1, 0),
            op(BPF_JMP | BPF_K, 1, 0, 0),
            op(BPF_RET | BPF_K, 0xffff, 0, 0),
            op(BPF_RET | BPF_K, 0, 0, 0),
        ];
        let prog = libc::sock_fprog {
            len: code.len() as u16,
            filter: code.as_mut_ptr(),
        };
        let one: libc::c_int = 1;
        for (level, name, value, size) in [
            (
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&raw const prog).cast::<libc::c_void>(),
                std::mem::size_of_val(&prog),
            ),
            (
                libc::SOL_PACKET,
                libc::PACKET_AUXDATA,
                (&raw const one).cast::<libc::c_void>(),
                std::mem::size_of_val(&one),
            ),
        ] {
            if libc::setsockopt(fd.as_raw_fd(), level, name, value, size as libc::socklen_t) < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let mut addr: libc::sockaddr_ll = std::mem::zeroed();
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto;
        addr.sll_ifindex = index as i32;
        if libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        ) < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(fd)
    }
}

/// Nästa inkommande ram och dess VLAN (kärnan lyfter ut taggen ur ramen).
fn receive(fd: &OwnedFd, buf: &mut [u8]) -> Option<(usize, u16)> {
    loop {
        let mut control = [0u64; 16];
        // SAFETY: alla pekare går till lokala värden som lever under anropet,
        // med deras egna storlekar.
        unsafe {
            let mut addr: libc::sockaddr_ll = std::mem::zeroed();
            let mut io = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = (&raw mut addr).cast();
            msg.msg_namelen = std::mem::size_of_val(&addr) as libc::socklen_t;
            msg.msg_iov = &raw mut io;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0);
            if n < 0 {
                return None;
            }
            if addr.sll_pkttype == libc::PACKET_OUTGOING {
                continue;
            }
            let mut vlan = 0;
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_PACKET && (*c).cmsg_type == libc::PACKET_AUXDATA {
                    let aux: libc::tpacket_auxdata = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast());
                    if aux.tp_status & libc::TP_STATUS_VLAN_VALID != 0 {
                        vlan = aux.tp_vlan_tci & 0x0fff;
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
            return Some((n as usize, vlan));
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Kör ett av tjänstens egna kommandon. Argumenten är kontrollerade namn och
/// adresser, inget skal.
fn tool(argv: &[&str]) {
    let Some((prog, args)) = argv.split_first() else {
        return;
    };
    match Command::new(prog).args(args).output() {
        Ok(o) if !o.status.success() => eprintln!("{prog}: {}", String::from_utf8_lossy(&o.stderr)),
        Ok(_) => {}
        Err(e) => eprintln!("{prog}: {e}"),
    }
}

struct Daemon {
    cfg: Config,
    table: Table,
}

impl Daemon {
    fn devs(&self, port: &str) -> &[String] {
        self.cfg
            .ports
            .iter()
            .find(|p| p.name == port && !p.trusted)
            .map_or(&[], |p| &p.devs)
    }

    /// Lägger in bindningen i reglerna med tiden som är kvar.
    fn open(&self, b: &Binding) {
        let left = b.expires.saturating_sub(now()).max(1);
        for d in self.devs(&b.port) {
            if self.cfg.ovs {
                let flow = format!(
                    "cookie={COOKIE_BIND:#x},{},hard_timeout={} actions={PASS}",
                    bind_match(d, b),
                    left.min(MAX_FLOW_SECS)
                );
                tool(&["ovs-ofctl", "add-flow", &self.cfg.bridge, &flow]);
            } else {
                tool(&["nft", &element(&table_name(self.cfg.id), d, b, left)]);
            }
        }
    }

    fn close(&self, b: &Binding) {
        for d in self.devs(&b.port) {
            if self.cfg.ovs {
                let filter = format!("cookie={COOKIE_BIND:#x}/-1,{}", bind_match(d, b));
                // --strict kräver samma prioritet, som står i matchningen.
                tool(&["ovs-ofctl", "--strict", "del-flows", &self.cfg.bridge, &filter]);
            } else {
                let key = format!("\"{d}\" . {m} . {m} . {}", b.ip, m = b.mac);
                let table = table_name(self.cfg.id);
                tool(&["nft", &format!("delete element bridge {table} bind {{ {key} }}")]);
            }
        }
    }

    fn save(&self) {
        let d = dir(self.cfg.id);
        let tmp = format!("{d}/state.tmp");
        let Ok(json) = serde_json::to_string(&self.table.bindings) else {
            return;
        };
        let written = std::fs::File::create(&tmp).and_then(|mut f| f.write_all(json.as_bytes()));
        if written.is_ok() {
            let _ = std::fs::rename(&tmp, format!("{d}/state.json"));
        }
    }
}

/// Bindningarna från förra körningen som fortfarande gäller.
fn load(c: &Config, text: &str, now: u64) -> Vec<Binding> {
    serde_json::from_str::<Vec<Binding>>(text)
        .unwrap_or_default()
        .into_iter()
        .filter(|b| {
            b.expires > now
                && crate::model::mac_normalized(&b.mac).as_deref() == Some(b.mac.as_str())
                && c.ports.iter().any(|p| p.name == b.port && !p.trusted)
        })
        .take(MAX_BINDINGS)
        .collect()
}

fn run(c: &Config) -> anyhow::Result<()> {
    let d = dir(c.id);
    let index = |dev: &str| -> u32 {
        std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    };
    let devs: Vec<(usize, &str)> = c
        .ports
        .iter()
        .enumerate()
        .flat_map(|(i, p)| p.devs.iter().map(move |d| (i, d.as_str())))
        .collect();
    let mut sockets: Vec<(u32, Option<OwnedFd>)> = devs.iter().map(|_| (0, None)).collect();
    let mut daemon = Daemon {
        cfg: c.clone(),
        table: Table::default(),
    };
    let old = std::fs::read_to_string(format!("{d}/state.json")).unwrap_or_default();
    daemon.table.bindings = load(c, &old, now());
    for b in &daemon.table.bindings {
        daemon.open(b);
    }
    daemon.save();
    let mut checked: Option<Instant> = None;
    let mut refreshed = Instant::now();
    let mut buf = [0u8; 2048];
    loop {
        if checked.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            for (s, (_, dev)) in sockets.iter_mut().zip(&devs) {
                let i = index(dev);
                if i != s.0 || (i != 0 && s.1.is_none()) {
                    s.0 = i;
                    s.1 = (i != 0)
                        .then(|| socket(i).map_err(|e| eprintln!("{dev}: {e}")).ok())
                        .flatten();
                }
            }
            if daemon.table.expire(now()) {
                daemon.save();
            }
            if checked.is_none() {
                std::fs::write(format!("{d}/pid"), std::process::id().to_string())?;
            }
            checked = Some(Instant::now());
        }
        // Ett flöde gäller högst 65535 s: förnya de längre lånen.
        if c.ovs && refreshed.elapsed() >= Duration::from_secs(MAX_FLOW_SECS / 2) {
            for b in &daemon.table.bindings {
                daemon.open(b);
            }
            refreshed = Instant::now();
        }
        let mut fds: Vec<libc::pollfd> = sockets
            .iter()
            .map(|s| libc::pollfd {
                fd: s.1.as_ref().map_or(-1, |s| s.as_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: vektorn lever under anropet och längden stämmer.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 500) };
        // De betrodda portarna läses först och hanteras sist: frågan bakom ett
        // svar har då alltid kommit fram, fast den kom in på en annan socket.
        let trusted = |i: usize| c.ports[devs[i].0].trusted;
        let (first, last): (Vec<usize>, Vec<usize>) = (0..fds.len()).partition(|i| trusted(*i));
        let mut frames = Vec::new();
        for i in first.into_iter().chain(last) {
            if trusted(i) && fds[i].revents == 0 {
                continue;
            }
            // Högst så här många per varv, så att en flod inte stannar tjänsten.
            for _ in 0..32 {
                let Some((n, vlan)) = sockets[i].1.as_ref().and_then(|s| receive(s, &mut buf)) else {
                    break;
                };
                let Some(mut m) = parse(&buf[..n]) else {
                    continue;
                };
                if vlan != 0 {
                    m.vlan = vlan;
                }
                frames.push((&c.ports[devs[i].0], m));
            }
        }
        let changes = daemon.table.frames(frames, now());
        for change in &changes {
            match change {
                Change::Add(b) => daemon.open(b),
                Change::Remove(b) => daemon.close(b),
            }
        }
        if !changes.is_empty() {
            daemon.save();
        }
    }
}

/// Bindningarna ur `natlabb snoopd show`.
pub fn parse_show(text: &str) -> Vec<Binding> {
    text.lines()
        .find_map(|l| serde_json::from_str(l).ok())
        .unwrap_or_default()
}

/// Bindningstabellen som text, för AI-assistenten.
pub fn bindings_text(list: &[Binding]) -> String {
    let mut s = format!("\nDHCP snooping: {} bindningar.", list.len());
    for b in list {
        s.push_str(&format!("\n{} {} på {}", b.ip, b.mac, b.port));
    }
    s
}

/// Kastade paket per port ur `nft -j list table bridge` (Linuxbryggan):
/// (port, slag) till antal. Slaget är `dhcp`, `arp`, `takt`, `ra`, `dhcpv6`,
/// `fragment` eller `annat`.
pub fn parse_nft_counters(json: &str) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else {
        return out;
    };
    for r in v["nftables"].as_array().into_iter().flatten() {
        let rule = &r["rule"];
        let Some((kind, port)) = rule["comment"].as_str().and_then(|c| c.split_once(' ')) else {
            continue;
        };
        let packets = rule["expr"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|e| e["counter"]["packets"].as_u64())
            .unwrap_or(0);
        *out.entry((port.to_string(), kind.to_string())).or_insert(0) += packets;
    }
    out
}

/// Kastade paket per port ur `ovs-ofctl --names dump-flows`.
pub fn parse_ovs_counters(text: &str) -> BTreeMap<(String, String), u64> {
    let mut out = BTreeMap::new();
    let kinds = [
        (COOKIE_DHCP, "dhcp"),
        (COOKIE_ARP, "arp"),
        (COOKIE_RA, "ra"),
        (COOKIE_DHCP6, "dhcpv6"),
        (COOKIE_FRAG, "fragment"),
    ];
    for l in text.lines() {
        let Some((_, kind)) = kinds.iter().find(|(c, _)| l.contains(&format!("cookie={c:#x},"))) else {
            continue;
        };
        let field = |key: &str| l.split_once(key).and_then(|(_, r)| r.split([',', ' ']).next());
        let Some(packets) = field("n_packets=").and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        let Some(port) = field("in_port=") else {
            continue;
        };
        *out.entry((port.trim_matches('"').to_string(), kind.to_string()))
            .or_insert(0) += packets;
    }
    out
}

/// Liveinfons avläsning av räknarna.
pub fn counters_argv(n: &Node) -> Vec<String> {
    if n.kind == NodeKind::OvsSwitch {
        ["ovs-ofctl", "--names", "dump-flows", &n.name]
            .map(String::from)
            .to_vec()
    } else {
        ["nft", "-j", "list", "table", "bridge", &table_name(n.id)]
            .map(String::from)
            .to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DhcpServer, Snooping};

    const CLIENT: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const SERVER: [u8; 6] = [2, 0, 0, 0, 0, 2];

    /// Ett DHCP-paket i en Ethernetram, med eller utan VLAN-tagg.
    fn frame(src: [u8; 6], vlan: u16, op: u8, chaddr: [u8; 6], options: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; 240];
        body[0] = op;
        body[1] = 1;
        body[2] = 6;
        body[4..8].copy_from_slice(&7u32.to_be_bytes());
        if op == 2 {
            body[16..20].copy_from_slice(&[10, 0, 0, 100]);
        }
        body[28..34].copy_from_slice(&chaddr);
        body[236..240].copy_from_slice(&[99, 130, 83, 99]);
        body.extend_from_slice(options);
        let mut udp = Vec::new();
        let (from, to) = if op == 1 { (68u16, 67u16) } else { (67, 68) };
        udp.extend(from.to_be_bytes());
        udp.extend(to.to_be_bytes());
        udp.extend((body.len() as u16 + 8).to_be_bytes());
        udp.extend([0, 0]);
        udp.extend(body);
        let mut ip = vec![0x45, 0];
        ip.extend((udp.len() as u16 + 20).to_be_bytes());
        ip.extend([0, 0, 0, 0, 64, 17, 0, 0]);
        ip.extend([0u8; 8]);
        ip.extend(udp);
        let mut f = vec![0xff; 6];
        f.extend(src);
        if vlan != 0 {
            f.extend([0x81, 0x00]);
            f.extend(vlan.to_be_bytes());
        }
        f.extend([0x08, 0x00]);
        f.extend(ip);
        f
    }

    const REQ: &[u8] = &[53, 1, 3, 255];
    const ACKED: &[u8] = &[0, 53, 1, 5, 51, 4, 0, 0, 0, 60, 255];

    fn port(name: &str, trusted: bool) -> Port {
        Port {
            name: name.into(),
            devs: vec![name.into()],
            trusted,
            vlan: 0,
        }
    }

    #[test]
    fn dhcp_ramar_tolkas() {
        let m = parse(&frame(SERVER, 0, 2, CLIENT, ACKED)).unwrap();
        assert_eq!((m.op, m.kind, m.xid, m.lease, m.vlan), (2, ACK, 7, Some(60), 0));
        assert_eq!(m.yiaddr, Ipv4Addr::new(10, 0, 0, 100));
        assert_eq!((m.chaddr, m.src_mac), (CLIENT, SERVER));
        assert_eq!(parse(&frame(CLIENT, 20, 1, CLIENT, REQ)).unwrap().vlan, 20);
    }

    #[test]
    fn trasiga_ramar_avvisas() {
        let good = frame(SERVER, 0, 2, CLIENT, ACKED);
        // Varje avklippt ram avvisas, och ingen får tjänsten att krascha.
        for n in 0..good.len() {
            assert_eq!(parse(&good[..n]), None, "{n} byte");
        }
        let change = |at: usize, value: u8| {
            let mut f = good.clone();
            f[at] = value;
            parse(&f)
        };
        assert_eq!(change(12, 0x86), None, "inte IPv4");
        assert_eq!(change(14, 0x44), None, "för kort IP-huvud");
        assert_eq!(change(14, 0x4f), None, "IP-huvud förbi UDP");
        assert_eq!(change(16, 0xff), None, "IP-längd förbi ramen");
        assert_eq!(change(20, 0x20), None, "fragment");
        assert_eq!(change(23, 6), None, "inte UDP");
        assert_eq!(change(35, 80), None, "fel port");
        assert_eq!(change(38, 0xff), None, "UDP-längd förbi paketet");
        let mut short = good.clone();
        short[38..40].copy_from_slice(&3u16.to_be_bytes());
        assert_eq!(parse(&short), None, "UDP-längd under huvudet");
        assert_eq!(change(42, 3), None, "okänd op");
        assert_eq!(change(44, 16), None, "fel adresslängd");
        assert_eq!(change(278, 0), None, "fel kaka");
        for options in [
            &[53, 1, 5][..],
            &[53, 200, 5, 255],
            &[53, 2, 5, 5, 255],
            &[51, 2, 0, 1, 53, 1, 5, 255],
            &[255],
            &[0, 0, 0],
            &[53],
        ] {
            assert_eq!(parse(&frame(SERVER, 0, 2, CLIENT, options)), None, "{options:?}");
        }
        // Skräp av alla längder.
        let mut x = 1u32;
        let noise: Vec<u8> = (0..600)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 16) as u8
            })
            .collect();
        for n in 0..noise.len() {
            parse(&noise[..n]);
            let mut f = good[..40].to_vec();
            f.extend(&noise[..n]);
            parse(&f);
        }
    }

    #[test]
    fn bindningar_lars_bara_genom_betrodda_portar() {
        let (client, server, evil) = (port("v-pc", false), port("v-srv", true), port("v-ond", false));
        let req = parse(&frame(CLIENT, 0, 1, CLIENT, REQ)).unwrap();
        let ack = parse(&frame(SERVER, 0, 2, CLIENT, ACKED)).unwrap();
        let mut t = Table::default();
        // Ett svar utan förfrågan ger ingenting.
        assert!(t.frame(&server, &ack, 100).is_empty());
        t.frame(&client, &req, 100);
        // En annan port kan inte ta över förfrågan, och inte svara på den.
        t.frame(&evil, &req, 101);
        assert!(t.frame(&evil, &ack, 101).is_empty());
        let Some(Change::Add(b)) = t.frame(&server, &ack, 102).pop() else {
            panic!("ingen bindning");
        };
        assert_eq!(
            (b.port.as_str(), b.mac.as_str(), b.expires),
            ("v-pc", "02:00:00:00:00:01", 162)
        );
        // En förfrågan för någon annans MAC godtas inte.
        let forged = parse(&frame(SERVER, 0, 1, CLIENT, REQ)).unwrap();
        let mut other = Table::default();
        other.frame(&evil, &forged, 0);
        assert!(other.frame(&server, &ack, 1).is_empty());
        // Någon annan kan inte lämna tillbaka adressen.
        let mut release = req.clone();
        release.kind = RELEASE;
        release.ciaddr = b.ip;
        assert!(t.frame(&evil, &release, 103).is_empty());
        assert_eq!(t.frame(&client, &release, 104), vec![Change::Remove(b)]);
        t.frame(&server, &ack, 105);
        assert!(!t.expire(106));
        assert!(t.expire(1000) && t.bindings.is_empty());
    }

    #[test]
    fn svaret_far_lasas_fore_fragan() {
        // Båda väntade i var sin socket, och den betrodda porten lästes först.
        let (client, server) = (port("v-pc", false), port("v-srv", true));
        let req = parse(&frame(CLIENT, 0, 1, CLIENT, REQ)).unwrap();
        let ack = parse(&frame(SERVER, 0, 2, CLIENT, ACKED)).unwrap();
        let changes = Table::default().frames(vec![(&server, ack), (&client, req)], 100);
        assert!(
            matches!(&changes[..], [Change::Add(b)] if b.port == "v-pc"),
            "{changes:?}"
        );
    }

    #[test]
    fn sparade_bindningar_lases_bara_for_obetrodda_portar() {
        let c = Config {
            id: 1,
            ovs: false,
            bridge: "sw".into(),
            ports: vec![port("v-a", false), port("v-b", true)],
        };
        let b = |port: &str, mac: &str, expires| Binding {
            mac: mac.into(),
            ip: Ipv4Addr::new(10, 0, 0, 1),
            port: port.into(),
            vlan: 0,
            expires,
        };
        let text = serde_json::to_string(&[
            b("v-a", "02:00:00:00:00:01", 200),
            b("v-a", "02:00:00:00:00:02", 50),
            b("v-b", "02:00:00:00:00:03", 200),
            b("v-c", "02:00:00:00:00:04", 200),
            b("v-a", "\"; rm", 200),
        ])
        .unwrap();
        assert_eq!(load(&c, &text, 100), vec![b("v-a", "02:00:00:00:00:01", 200)]);
        assert!(load(&c, "skräp", 100).is_empty());
    }

    #[test]
    fn argument_regler_och_floden_har_exakt_form() {
        let c = Config {
            id: 3,
            ovs: true,
            bridge: "sw1".into(),
            ports: vec![port("v-a", false), port("v-b", true)],
        };
        assert_eq!(Config::parse(&c.args()), Some(c.clone()));
        let words = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert!(args_ok(&words("stop 3")) && args_ok(&words("show 3")));
        for bad in [
            "stop 03",
            "stop ../x",
            "run 3 ovs sw1",
            "start 3 xx sw1",
            "start 3 ovs a;b",
            "start 3 ovs sw1 v-a,x,0,v-a",
            "start 3 ovs sw1 v-a,u,9999,v-a",
            "start 3 ovs sw1 v-a,u,0",
            "start 3 ovs sw1 v-a,u,0,a\"b",
        ] {
            assert!(!args_ok(&words(bad)), "{bad}");
        }

        let devs = vec!["v-a".to_string()];
        let statics = vec![("v-a".to_string(), Ipv4Addr::new(10, 0, 0, 5))];
        for (s, rate) in [(&statics, None), (&Vec::new(), Some(20))] {
            let g = Guard {
                ipv4: true,
                ..Guard::default()
            };
            let text = script(3, &devs, s, rate, g);
            assert_eq!(parse_script(&text), Some(devs.clone()), "{text}");
            assert_eq!(parse_script(&text.replace("policy accept", "policy drop")), None);
            assert_eq!(parse_script(&format!("{text}flush ruleset\n")), None);
        }
        assert!(delete_ok("delete table bridge natlabb_snoop_3"));
        assert!(!delete_ok("delete table bridge natlabb_snoop_3; flush ruleset"));
        for f in flows(&devs, &statics, Guard::ALL) {
            assert!(flow_ok(&f), "{f}");
            assert!(!flow_ok(&f.replace("actions=", "actions=normal,")), "{f}");
        }
        assert!(!flow_ok(
            "cookie=0x0,table=0,priority=510,udp,in_port=v-a,tp_dst=68 actions=drop"
        ));
    }

    #[test]
    fn raknarna_tolkas() {
        let json = r#"{"nftables":[{"rule":{"comment":"arp v-a","expr":[{"counter":{"packets":3}}]}},
            {"rule":{"comment":"arp v-a","expr":[{"counter":{"packets":2}}]}},
            {"rule":{"comment":"dhcp v-b","expr":[{"counter":{"packets":1}}]}}]}"#;
        let n = parse_nft_counters(json);
        assert_eq!(n[&("v-a".to_string(), "arp".to_string())], 5);
        assert_eq!(n[&("v-b".to_string(), "dhcp".to_string())], 1);
        assert!(parse_nft_counters("skräp").is_empty());
        let text = format!(
            " cookie={COOKIE_ARP:#x}, duration=1s, table=210, n_packets=4, n_bytes=1, priority=1,arp,in_port=\"v-a\" actions=drop\n \
             cookie={COOKIE_DHCP:#x}, duration=1s, table=0, n_packets=2, n_bytes=1, priority=510,udp,in_port=v-a,tp_dst=68 actions=drop\n"
        );
        let n = parse_ovs_counters(&text);
        assert_eq!(n[&("v-a".to_string(), "arp".to_string())], 4);
        assert_eq!(n[&("v-a".to_string(), "dhcp".to_string())], 2);
    }

    /// En switch med en DHCP-server (v-srv), en klient och en fast adress.
    fn lab(kind: NodeKind) -> (Topology, NodeId) {
        let mut t = Topology::default();
        let add = |t: &mut Topology, k: NodeKind, name: &str| {
            let id = t.add_node(k, [0.0, 0.0]);
            t.node_mut(id).unwrap().name = name.into();
            id
        };
        let sw = add(&mut t, kind, "sw");
        for (name, addr, dhcp) in [
            ("srv", "10.0.0.1/24", false),
            ("pc", "", true),
            ("fast", "10.0.0.5/24", false),
        ] {
            let id = add(&mut t, NodeKind::Pc, name);
            let link = t.add_link(id, sw);
            let l = t.link_mut(link).unwrap();
            let (me, peer) = if l.a.node == id {
                (&mut l.a.iface, &mut l.b.iface)
            } else {
                (&mut l.b.iface, &mut l.a.iface)
            };
            me.name = "eth0".into();
            me.dhcp = dhcp;
            me.addrs = (!addr.is_empty()).then(|| addr.to_string()).into_iter().collect();
            peer.name = format!("v-{name}");
            if name == "srv" {
                t.node_mut(id).unwrap().ns.dhcp_servers = vec![DhcpServer::default()];
            }
        }
        t.node_mut(sw).unwrap().switch.snooping = Some(Snooping {
            trusted: vec!["v-srv".into()],
            rate_limit: None,
            ..Default::default()
        });
        (t, sw)
    }

    #[test]
    fn portarna_adresserna_och_forslaget_kommer_ur_ritningen() {
        for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
            let (mut t, sw) = lab(kind);
            let n = t.node(sw).unwrap();
            assert_eq!(suggest(&t, sw), ["v-srv"]);
            assert_eq!(untrusted(&t, n), ["v-fast", "v-pc"]);
            assert_eq!(
                statics(&t, n),
                [("v-fast".to_string(), Ipv4Addr::new(10, 0, 0, 5))]
            );
            assert_eq!(clients(&t, sw).len(), 1);
            assert!(problems(&t).is_empty(), "{:?}", problems(&t));
            let s = t.node_mut(sw).unwrap().switch.snooping.as_mut().unwrap();
            s.trusted = vec!["finns-inte".into()];
            let p = problems(&t);
            assert!(p.iter().any(|x| x.1 == Severity::Error), "{p:?}");
            assert!(
                p.iter().any(|x| x.2.contains("obetrodda porten `v-srv`")),
                "{p:?}"
            );
        }
    }

    #[test]
    fn guard_regler_och_floden() {
        let devs = vec!["v-fel".to_string()];
        for (ipv4, ra, dhcp6) in [(false, true, false), (false, false, true), (true, true, true)] {
            let g = Guard { ipv4, ra, dhcp6 };
            let s = script(7, &devs, &[], None, g);
            assert_eq!(parse_script(&s), Some(devs.clone()), "{s}");
            assert_eq!(s.contains("nd-router-advert"), ra, "{s}");
            assert_eq!(s.contains("udp dport 546"), dhcp6, "{s}");
            assert_eq!(s.contains("arp operation"), ipv4, "{s}");
            assert!(s.contains("frag frag-off 0 jump f0"), "{s}");
            for f in flows(&devs, &[], g) {
                assert!(flow_ok(&f), "{f}");
            }
        }
        let only = flows(
            &devs,
            &[],
            Guard {
                ipv4: false,
                ra: true,
                dhcp6: false,
            },
        )
        .join("\n");
        assert!(
            only.contains("icmp_type=134") && only.contains("icmp_type=137"),
            "{only}"
        );
        assert!(!only.contains("arp") && !only.contains("tp_dst=546"), "{only}");
        // Ett flöde eller regelverk som inte är Nätlabbs släpps inte fram.
        assert!(!flow_ok(
            "cookie=0x4e41535000000005,table=0,priority=300,icmp6,in_port=v-fel,icmp_type=134 actions=drop"
        ));
        let s = script(
            7,
            &devs,
            &[],
            None,
            Guard {
                ipv4: false,
                ra: true,
                dhcp6: false,
            },
        );
        assert_eq!(parse_script(&s.replace("counter drop", "counter accept")), None);
    }

    #[test]
    fn mallen_raguard_modell_och_plan() {
        use crate::plan::{self, PlanOptions};
        let mut off = (crate::templates::all()
            .iter()
            .find(|x| x.id == "raguard")
            .unwrap()
            .build)();
        let id = |t: &Topology, n: &str| t.nodes.iter().find(|x| x.name == n).unwrap().id;
        let (sw, pc, r, fel) = (id(&off, "sw1"), id(&off, "pc1"), id(&off, "r1"), id(&off, "fel"));
        assert!(!applies(off.node(sw).unwrap()));
        let mut on = off.clone();
        {
            let s = on.node_mut(sw).unwrap().switch.snooping.as_mut().unwrap();
            (s.ra_guard, s.dhcp6_guard) = (true, true);
        }
        assert_eq!(
            guard_blocks(&on, fel, "eth0", pc, "eth0", false),
            Some(("sw1".into(), "v-fel".into()))
        );
        assert_eq!(guard_blocks(&on, r, "eth0", pc, "eth0", false), None);
        assert_eq!(guard_blocks(&off, fel, "eth0", pc, "eth0", false), None);
        let warnings: Vec<_> = problems(&on).into_iter().filter(|p| p.0 == sw).collect();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].2.contains("`fel`"), "{warnings:?}");

        let text = |p: &plan::Plan| {
            p.steps
                .iter()
                .flat_map(|s| &s.cmds)
                .map(|c| c.argv.join(" "))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let opts = PlanOptions::default();
        for c in plan::build_plan(&on, &opts).cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
        let built = text(&plan::build_plan(&on, &opts));
        assert!(built.contains("nd-router-advert"), "{built}");
        assert!(!built.contains("snoopd start"), "{built}");
        let diff = text(&plan::diff_plan(&off, &on, &opts));
        assert!(
            diff.contains("nd-router-advert") && !diff.contains("snoopd start"),
            "{diff}"
        );
        // Snoopingen av men vakterna kvar: tjänsten stoppas.
        off = on.clone();
        off.node_mut(sw).unwrap().switch.snooping.as_mut().unwrap().ipv4 = true;
        let diff = text(&plan::diff_plan(&off, &on, &opts));
        assert!(
            diff.contains("snoopd stop") && !diff.contains("snoopd start"),
            "{diff}"
        );

        // Open vSwitch: samma sak som flöden, med fragmentläget satt.
        let mut ovs = on.clone();
        ovs.node_mut(sw).unwrap().kind = NodeKind::OvsSwitch;
        for c in plan::build_plan(&ovs, &opts).cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
        assert!(text(&plan::build_plan(&ovs, &opts)).contains("set-frags sw1 nx-match"));
    }

    #[test]
    fn gamla_labbfiler_har_bara_snooping() {
        let s: crate::model::Snooping = serde_json::from_str(r#"{"trusted":["v-r"]}"#).unwrap();
        assert!(s.ipv4 && !s.ra_guard && !s.dhcp6_guard);
        assert_eq!(serde_json::to_string(&s).unwrap(), r#"{"trusted":["v-r"]}"#);
    }
}
