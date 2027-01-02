//! Dynamisk routing med FRR: OSPF, BGP och RIP på routrar (och andra noder med
//! egen namnrymd).
//!
//! Nätlabb startar `zebra` och de demoner noden behöver (`ospfd`, `ospf6d`,
//! `bgpd`, `ripd`, `ripngd`) direkt i nodens namnrymd, inte via
//! `frrinit.sh`. Varje nod får en egen katalog, så att flera routrar och
//! värdens egen FRR inte krockar:
//!
//! ```text
//! /run/natlabb/frr/<nod>/
//!     zebra.conf, ospfd.conf   konfigurationen (även bgpd och ripd)
//!     zebra.pid, ospfd.pid     pid-filerna som stoppet läser
//!     zebra.log, ospfd.log     loggarna
//!     zserv.api                zebras socket
//!     zebra.vty, ospfd.vty     vtysh-socketarna
//!     state/                   visas för demonerna som /run/frr
//!     error.log                utskrifter vid start
//! ```
//!
//! Demonerna skriver ibland filer i `/run/frr` (ospfd sparar sitt tillstånd för
//! omstart) och i `/var/tmp/frr`. De körs därför i en egen mountnamnrymd där
//! de katalogerna är bindningar mot `state/`, så att värdens FRR aldrig rörs.
//!
//! Rutterna får `proto ospf`, `bgp` eller `rip` och metrik 20 i kärnan. Planens egna
//! statiska rutter (`proto static`, metrik 0) ligger därför kvar och går före.
//! Planen tar aldrig bort rutter med `flush` eller `del`, och `zebra` tar bort
//! sina egna rutter när den stoppas.
//!
//! [`Routing`] har en del per protokoll. Varje demon i [`DAEMONS`] har en egen
//! konfigurationsfil.
//!
//! IPv6 följer med av sig självt: har ett deltagande gränssnitt en adress som
//! inte är länklokal körs `ospf6d` (OSPFv3) respektive `ripngd` (RIPng) med
//! samma inställningar, bredvid `ospfd` och `ripd`. BGP tar IPv6-grannar och
//! IPv6-nät i sin IPv6-familj. En IPv4-granne bär bara IPv4 och en
//! IPv6-granne bara IPv6. Rutterna får `proto ripng` från `ripngd`, annars
//! samma namn som i IPv4.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::bgppol;
use crate::model::{Node, NodeId, Topology};
use crate::services::base64;
use crate::vrf::{self, VrfRouting};

/// Mappen för nodernas FRR-kataloger.
pub const RUN_DIR: &str = "/run/natlabb/frr";
/// Demonerna Nätlabb får starta. `zebra` måste stå först.
pub const DAEMONS: [&str; 13] = [
    "zebra", "nhrpd", "bfdd", "ospfd", "ospf6d", "bgpd", "ripd", "ripngd", "isisd", "pimd", "ldpd", "pathd",
    "staticd",
];
/// `$0` i skriptet som skriver konfigurationen, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-frr";
/// Samma skript när konfigurationen har lösenord, så att den inte visas.
pub const SECRET_SETUP_NAME: &str = "natlabb-frr-hemlig";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-frr-start";
/// `$0` när startskriptet startar en enda stoppad demon igen (feltestet).
pub const RESTART_NAME: &str = "natlabb-frr-omstart";
/// `$0` i stoppskriptet.
pub const STOP_NAME: &str = "natlabb-frr-stop";
/// `$0` i skripten som läser grannar och sessioner.
pub const SHOW_NAME: &str = "natlabb-frr-show";
/// Katalogerna där distributionerna lägger FRR:s demoner.
pub const PROGRAM_DIRS: [&str; 2] = ["/usr/lib/frr", "/usr/libexec/frr"];

/// Dynamisk routing i en nod, ett fält per protokoll.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Routing {
    /// OSPF version 2. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
    /// BGP. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<Bgp>,
    /// RIP version 2. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rip: Option<Rip>,
    /// BGP EVPN med VXLAN. Se `crate::evpn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evpn: Option<crate::evpn::Evpn>,
    /// PIM-SM (multicast). Se `crate::pim`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pim: Option<crate::pim::Pim>,
    /// IS-IS. `None` = av. Se `crate::isis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isis: Option<crate::isis::Isis>,
    /// MPLS med LDP och L3VPN. Se `crate::mpls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mpls: Option<crate::mpls::Mpls>,
    /// SRv6: Segment Routing över IPv6, utan FRR. Se `crate::srv6`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv6: Option<crate::srv6::Srv6>,
    /// BFD-tiderna för routern. BFD slås på per gränssnitt och granne, se
    /// `crate::bfd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<crate::bfd::Bfd>,
    /// OSPF och BGP i VRF:er (`ospf` och `bgp` ovan gäller den vanliga
    /// tabellen). RIP körs bara i den vanliga.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<VrfRouting>,
}

impl Routing {
    /// Är inget protokoll påslaget?
    pub fn is_empty(&self) -> bool {
        self.ospf.is_none()
            && self.bgp.is_none()
            && self.rip.is_none()
            && self.isis.is_none()
            && self.evpn.is_none()
            && self.pim.is_none()
            && self.mpls.is_none()
            && self.srv6.is_none()
            && !self.has_vrf()
    }

    /// Behövs FRR? SRv6 ensamt läggs direkt i kärnan.
    pub fn uses_frr(&self) -> bool {
        let mut other = self.clone();
        other.srv6 = None;
        !other.is_empty()
    }

    /// Körs OSPF eller BGP i någon VRF?
    fn has_vrf(&self) -> bool {
        self.vrfs.iter().any(|v| v.ospf.is_some() || v.bgp.is_some())
    }

    /// De påslagna protokollens namn, t.ex. `OSPF, BGP`.
    pub fn labels(&self) -> String {
        [
            (self.ospf.is_some() || self.vrfs.iter().any(|v| v.ospf.is_some())).then_some("OSPF"),
            (self.bgp.is_some() || self.vrfs.iter().any(|v| v.bgp.is_some())).then_some("BGP"),
            self.rip.is_some().then_some("RIP"),
            self.isis.is_some().then_some("IS-IS"),
            self.evpn.is_some().then_some("EVPN"),
            self.pim.is_some().then_some("PIM"),
            self.mpls.is_some().then_some("MPLS"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
    }
}

/// OSPF-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Ospf {
    /// Router-id, t.ex. `1.1.1.1`. Tomt = nodens högsta adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_id: String,
    /// Gränssnitten som deltar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<OspfIface>,
    /// Annonsera nodens standardrutt till grannarna
    /// (`default-information originate`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_originate: bool,
    /// Sekunder mellan hello-paketen. Dead-tiden blir fyra gånger så lång.
    /// 0 = OSPF:s standard (10 och 40 sekunder). Grannar måste ha samma värde.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hello: u16,
}

/// Ett gränssnitt som deltar i OSPF.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct OspfIface {
    /// T.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// Area, som tal (`0`) eller med punkter (`0.0.0.0`). Tom = 0.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub area: String,
    /// Kostnaden för gränssnittet. 0 = räknas ut av OSPF.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub cost: u16,
    /// Nätet annonseras, men inga grannar söks på gränssnittet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    /// BFD mot grannarna på gränssnittet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
}

/// BGP-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Bgp {
    /// Det egna AS-numret, 1 eller större.
    #[serde(default)]
    pub asn: u32,
    /// Router-id. Tomt = nodens högsta adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub neighbors: Vec<BgpNeighbor>,
    /// Nät som annonseras, t.ex. `10.1.0.0/24`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Annonsera de anslutna näten.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    /// Annonsera rutterna som OSPF gett.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_ospf: bool,
    /// Ursprungskontroll med RPKI, se `crate::rpki`. Bara i den vanliga tabellen.
    #[serde(default, skip_serializing_if = "crate::rpki::Client::is_default")]
    pub rpki: crate::rpki::Client,
}

/// En BGP-granne. Samma AS som det egna ger iBGP, annars eBGP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct BgpNeighbor {
    /// Grannens adress, IPv4 eller IPv6 (inte länklokal).
    pub address: String,
    /// Grannens AS-nummer.
    pub remote_as: u32,
    /// Sätt den egna adressen som nästa hopp i det som skickas hit (behövs
    /// oftast mot iBGP-grannar).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub next_hop_self: bool,
    /// BFD mot grannen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    /// Lösenord för sessionen (TCP MD5). Tomt = inget. Båda sidor måste ha
    /// samma, se [`crate::bgppol`].
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Regler för det som tas emot av grannen. Tom = allt släpps igenom.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_in: Vec<bgppol::Rule>,
    /// Regler för det som skickas till grannen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules_out: Vec<bgppol::Rule>,
}

/// RIP-inställningarna för en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Rip {
    /// Gränssnitten som deltar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<RipIface>,
    /// Sekunder mellan uppdateringarna. En rutt förfaller efter sex gånger så
    /// lång tid. 0 = RIP:s standard (30 s).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub update: u16,
}

/// Ett gränssnitt som deltar i RIP.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct RipIface {
    pub iface: String,
    /// Nätet annonseras, men inga uppdateringar skickas här.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
}

/// `a.b.c.d/len` som (nätadress, prefix). `None` om det inte går att tolka.
pub fn prefix_of(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
    (len <= 32).then(|| (Ipv4Addr::from(u32::from(ip) & mask), len))
}

/// Är adressen länklokal (`fe80::/10`)?
pub fn is_link_local(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}

/// `addr/len` som IPv6-nät (nätadress, prefix). `None` för annat.
pub fn prefix6_of(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv6Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok().filter(|l| *l <= 128)?;
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    Some((Ipv6Addr::from(u128::from(ip) & mask), len))
}

/// Har någon av adresserna IPv6 som routingprotokollen kan annonsera?
fn has_v6(addrs: &[String]) -> bool {
    addrs
        .iter()
        .any(|a| prefix6_of(a).is_some_and(|(ip, len)| !is_link_local(ip) && len > 0))
}

fn has_v4(addrs: &[String]) -> bool {
    addrs.iter().any(|a| prefix_of(a).is_some())
}

/// Delar protokollet upp sig för gränssnitten i `names`: (IPv4, IPv6). Utan
/// IPv6 körs bara IPv4-demonen, precis som förut.
fn families<'a>(t: &Topology, n: &Node, names: impl Iterator<Item = &'a str>) -> (bool, bool) {
    let have = interfaces(t, n);
    let (mut v4, mut v6) = (false, false);
    for name in names {
        for (_, addrs) in have.iter().filter(|(x, _)| x == name.trim()) {
            v4 |= has_v4(addrs);
            v6 |= !n.ns.disable_ipv6 && has_v6(addrs);
        }
    }
    (v4 || !v6, v6)
}

/// Gränssnitten som har IPv6 att annonsera. Tom när IPv6 är avstängt.
fn v6_ifaces(t: &Topology, n: &Node) -> Vec<String> {
    if n.ns.disable_ipv6 {
        return Vec::new();
    }
    interfaces(t, n)
        .into_iter()
        .filter(|(_, a)| has_v6(a))
        .map(|(name, _)| name)
        .collect()
}

/// Ska noden köra demonen `daemon`?
pub fn runs(t: &Topology, n: &Node, daemon: &str) -> bool {
    configs(t, n).iter().any(|c| c.0 == daemon)
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

/// Arean i punktform. Tom = `0.0.0.0`, `None` om den inte går att tolka.
pub fn area_of(s: &str) -> Option<Ipv4Addr> {
    let s = s.trim();
    if s.is_empty() {
        return Some(Ipv4Addr::UNSPECIFIED);
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        return s.parse::<u32>().ok().map(Ipv4Addr::from);
    }
    s.parse().ok()
}

/// Kör noden någon routingdemon (även `nhrpd` för DMVPN)?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns() && (n.ns.routing.uses_frr() || n.ns.dmvpn.is_some())
}

/// Nodens gränssnitt (även VLAN-undergränssnitt) med sina adresser.
pub fn interfaces(t: &Topology, n: &Node) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, other) else { continue };
        out.push((p.ifname.clone(), me.iface.addrs.clone()));
        for sub in &me.iface.vlans {
            out.push((sub.name(&p.ifname), sub.addrs.clone()));
        }
    }
    out.extend(crate::gre::tunnel_ifaces(n));
    out
}

/// Gränssnitten i VRF:en `vrf` (tom = den vanliga tabellen).
pub fn interfaces_in(t: &Topology, n: &Node, vrf: &str) -> Vec<(String, Vec<String>)> {
    vrf::ifaces(t, n)
        .into_iter()
        .filter(|x| vrf::effective(n, &x.1) == vrf)
        .map(|x| (x.0, x.2))
        .collect()
}

/// Den högsta IPv4-adressen på gränssnitten i VRF:en `vrf`.
fn highest_addr(t: &Topology, n: &Node, vrf: &str) -> Option<Ipv4Addr> {
    interfaces_in(t, n, vrf)
        .iter()
        .flat_map(|(_, addrs)| addrs.iter())
        .filter_map(|a| a.trim().split('/').next()?.parse().ok())
        .max()
}

/// Router-id för en nod utan IPv4-adress: `10.255.x.y` ur nodens nummer i
/// ritningen, så att det är samma vid varje bygge och olika mellan noderna.
pub fn derived_router_id(n: &Node) -> Ipv4Addr {
    let [_, _, hi, lo] = n.id.to_be_bytes();
    Ipv4Addr::new(10, 255, hi, lo)
}

/// Det angivna router-id:t, annars nodens högsta IPv4-adress, annars (bara
/// IPv6) det härledda. `None` om noden varken har ett giltigt id eller någon
/// adress.
fn chosen_id(t: &Topology, n: &Node, id: &str, vrf: &str) -> Option<Ipv4Addr> {
    let id = id.trim();
    if id.is_empty() {
        highest_addr(t, n, vrf).or_else(|| (!v6_ifaces(t, n).is_empty()).then(|| derived_router_id(n)))
    } else {
        id.parse().ok()
    }
}

/// Router-id som skrivs i OSPF-konfigurationen.
pub fn router_id(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    chosen_id(t, n, &n.ns.routing.ospf.as_ref()?.router_id, "")
}

/// Router-id för en instans (`id` är det angivna) i VRF:en `vrf`.
pub fn router_id_in(t: &Topology, n: &Node, id: &str, vrf: &str) -> Option<Ipv4Addr> {
    chosen_id(t, n, id, vrf)
}

/// Det router-id som ett tomt fält ger en nod utan IPv4-adress, för visning.
pub fn router_id_hint(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    (highest_addr(t, n, "").is_none() && !v6_ifaces(t, n).is_empty()).then(|| derived_router_id(n))
}

/// Router-id som skrivs i BGP-konfigurationen.
pub fn bgp_router_id(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    chosen_id(t, n, &n.ns.routing.bgp.as_ref()?.router_id, "")
}

/// Får gränssnittsnamnet stå i konfigurationen?
pub fn iface_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@' | ':'))
}

/// Nodens namn utan tecken som FRR inte tar som `hostname`.
pub(crate) fn host_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect()
}

/// ` vrf X` efter `router ...`, tomt för den vanliga tabellen.
fn vrf_arg(vrf: &str) -> String {
    if vrf.is_empty() {
        String::new()
    } else {
        format!(" vrf {vrf}")
    }
}

/// `ospfd.conf`. Bara värden som går att tolka skrivs, så att labbfilens text
/// aldrig blir egna konfigurationsrader.
pub fn ospfd_conf(t: &Topology, n: &Node) -> String {
    let mut out = format!(
        "! Nätlabb: OSPF på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    for (vrf, o, _) in vrf::instances(n) {
        if let Some(o) = o {
            if vrf.is_empty() {
                out.push_str(&ospf_loopback(n, o));
            }
            out.push_str(&ospf_instance(t, n, o, vrf));
        }
    }
    out
}

/// EVPN:s och MPLS loopback annonseras i underlaget av sig själv, i första gränssnittets
/// area.
fn ospf_loopback(n: &Node, o: &Ospf) -> String {
    let area = o.ifaces.iter().find_map(|i| area_of(&i.area));
    let evpn = crate::evpn::of(n).and_then(crate::evpn::loopback);
    match (evpn.or_else(|| crate::mpls::underlay_loopback(n)), area) {
        (Some(_), Some(area)) => format!("interface lo\n ip ospf area {area}\nexit\n"),
        _ => String::new(),
    }
}

/// `router ospf [vrf X]` med sina gränssnitt.
fn ospf_instance(t: &Topology, n: &Node, o: &Ospf, vrf: &str) -> String {
    let mut out = String::new();
    for i in &o.ifaces {
        let name = i.iface.trim();
        let Some(area) = area_of(&i.area) else { continue };
        if !iface_name_ok(name) || vrf::of_iface(t, n, name) != vrf {
            continue;
        }
        out.push_str(&format!("interface {name}\n ip ospf area {area}\n"));
        if let Some(kind) = crate::gre::ospf_network(n, name) {
            out.push_str(&format!(" ip ospf network {kind}\n"));
        }
        if i.cost > 0 {
            out.push_str(&format!(" ip ospf cost {}\n", i.cost));
        }
        if o.hello > 0 {
            out.push_str(&format!(
                " ip ospf hello-interval {}\n ip ospf dead-interval {}\n",
                o.hello,
                u32::from(o.hello) * 4
            ));
        }
        if i.passive {
            out.push_str(" ip ospf passive\n");
        } else if i.bfd {
            out.push_str(&format!(
                " ip ospf bfd\n ip ospf bfd profile {}\n",
                crate::bfd::PROFILE
            ));
        }
        out.push_str("exit\n");
    }
    out.push_str(&format!("router ospf{}\n", vrf_arg(vrf)));
    if let Some(id) = chosen_id(t, n, &o.router_id, vrf) {
        out.push_str(&format!(" ospf router-id {id}\n"));
    }
    if o.default_originate {
        out.push_str(" default-information originate\n");
    }
    // Kundens routrar i VRF:en får de andra platsernas nät från BGP.
    if !vrf.is_empty() && crate::mpls::exports(n, vrf) {
        out.push_str(" redistribute bgp\n");
    }
    if vrf.is_empty() {
        let area = o.ifaces.iter().find_map(|i| area_of(&i.area));
        out.push_str(&crate::sr::ospf_lines(
            t,
            n,
            area.unwrap_or(Ipv4Addr::UNSPECIFIED),
        ));
    }
    out.push_str("exit\n");
    out
}

/// `ospf6d.conf`: samma area, kostnad, hello-tid och passivt läge som i
/// OSPFv2, för gränssnitten med IPv6.
pub fn ospf6d_conf(t: &Topology, n: &Node) -> String {
    let mut out = format!(
        "! Nätlabb: OSPFv3 på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    for (vrf, o, _) in vrf::instances(n) {
        if let Some(o) = o {
            out.push_str(&ospf6_instance(t, n, o, vrf));
        }
    }
    out
}

/// `router ospf6 [vrf X]` med sina gränssnitt.
fn ospf6_instance(t: &Topology, n: &Node, o: &Ospf, vrf: &str) -> String {
    let mut out = String::new();
    let have = v6_ifaces(t, n);
    for i in &o.ifaces {
        let name = i.iface.trim();
        let Some(area) = area_of(&i.area) else { continue };
        if !iface_name_ok(name) || !have.iter().any(|x| x == name) || vrf::of_iface(t, n, name) != vrf {
            continue;
        }
        out.push_str(&format!("interface {name}\n ipv6 ospf6 area {area}\n"));
        if i.cost > 0 {
            out.push_str(&format!(" ipv6 ospf6 cost {}\n", i.cost));
        }
        if o.hello > 0 {
            out.push_str(&format!(
                " ipv6 ospf6 hello-interval {}\n ipv6 ospf6 dead-interval {}\n",
                o.hello,
                u32::from(o.hello) * 4
            ));
        }
        if i.passive {
            out.push_str(" ipv6 ospf6 passive\n");
        } else if i.bfd {
            out.push_str(&format!(
                " ipv6 ospf6 bfd\n ipv6 ospf6 bfd profile {}\n",
                crate::bfd::PROFILE
            ));
        }
        out.push_str("exit\n");
    }
    out.push_str(&format!("router ospf6{}\n", vrf_arg(vrf)));
    if let Some(id) = chosen_id(t, n, &o.router_id, vrf) {
        out.push_str(&format!(" ospf6 router-id {id}\n"));
    }
    if o.default_originate {
        out.push_str(" default-information originate\n");
    }
    out.push_str("exit\n");
    out
}

/// `bgpd.conf`. Policykravet för eBGP är avstängt, så att grannar utan
/// route-map utbyter rutter, och `network` annonseras även utan egen rutt.
pub fn bgpd_conf(t: &Topology, n: &Node) -> String {
    let mut out = format!(
        "! Nätlabb: BGP på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    for (vrf, _, b) in vrf::instances(n) {
        if let Some(b) = b {
            if vrf.is_empty() && b.asn > 0 {
                out.push_str(&crate::rpki::global_config(t, n, &b.rpki));
            }
            out.push_str(&bgp_instance(t, n, b, vrf));
        }
    }
    out
}

/// `router bgp AS [vrf X]` med sina route-maps.
fn bgp_instance(t: &Topology, n: &Node, b: &Bgp, vrf: &str) -> String {
    let mut out = String::new();
    if b.asn == 0 {
        return out;
    }
    out.push_str(&format!("router bgp {}{}\n", b.asn, vrf_arg(vrf)));
    // Route-maps i olika instanser får inte heta lika.
    let map_name = |i: usize, outward: bool| {
        let name = bgppol::map_name(i, outward);
        if vrf.is_empty() {
            name
        } else {
            format!("{name}-{vrf}")
        }
    };
    if let Some(id) = chosen_id(t, n, &b.router_id, vrf) {
        out.push_str(&format!(" bgp router-id {id}\n"));
    }
    out.push_str(" no bgp ebgp-requires-policy\n no bgp network import-check\n");
    // Grannens plats i listan ger namnet på dess route-maps.
    let listed: Vec<(usize, IpAddr, &BgpNeighbor)> = b
        .neighbors
        .iter()
        .enumerate()
        .filter(|(_, x)| x.remote_as > 0)
        .filter_map(|(i, x)| Some((i, bgp_address(&x.address)?, x)))
        .collect();
    let neighbors: Vec<(IpAddr, &BgpNeighbor)> = listed.iter().map(|x| (x.1, x.2)).collect();
    // RPKI gäller bara det som tas emot av grannar i andra AS, i den vanliga tabellen.
    let checked = |x: &BgpNeighbor| {
        if vrf.is_empty() && x.remote_as != b.asn {
            b.rpki.mode
        } else {
            crate::rpki::Mode::Off
        }
    };
    // `neighbor … route-map` för grannarna i en familj.
    let maps = |v6: bool| -> String {
        let mut out = String::new();
        for (i, a, x) in listed.iter().filter(|x| x.1.is_ipv6() == v6) {
            for (rules, outward, way) in [(&x.rules_in, false, "in"), (&x.rules_out, true, "out")] {
                let rpki =
                    !outward && matches!(checked(x), crate::rpki::Mode::Reject | crate::rpki::Mode::Prefer);
                if !rules.is_empty() || rpki {
                    let name = map_name(*i, outward);
                    out.push_str(&format!("  neighbor {a} route-map {name} {way}\n"));
                }
            }
        }
        out
    };
    for (a, x) in &neighbors {
        // Standarden är två minuter mellan försöken.
        out.push_str(&format!(
            " neighbor {a} remote-as {}\n neighbor {a} timers connect 5\n",
            x.remote_as
        ));
        let password = bgppol::password(x);
        if !password.is_empty() {
            out.push_str(&format!(" neighbor {a} password {password}\n"));
        }
        if x.bfd {
            out.push_str(&format!(
                " neighbor {a} bfd\n neighbor {a} bfd profile {}\n",
                crate::bfd::PROFILE
            ));
        }
    }
    out.push_str(" address-family ipv4 unicast\n");
    for (net, len) in b.networks.iter().filter_map(|x| prefix_of(x)) {
        out.push_str(&format!("  network {net}/{len}\n"));
    }
    if b.redistribute_connected {
        out.push_str("  redistribute connected\n");
    }
    if b.redistribute_ospf {
        out.push_str("  redistribute ospf\n");
    }
    for (a, x) in &neighbors {
        // En IPv6-granne bär bara IPv6.
        if a.is_ipv6() {
            out.push_str(&format!("  no neighbor {a} activate\n"));
        } else if x.next_hop_self {
            out.push_str(&format!("  neighbor {a} next-hop-self\n"));
        }
    }
    out.push_str(&maps(false));
    out.push_str(" exit-address-family\n");
    let nets6: Vec<(Ipv6Addr, u8)> = b.networks.iter().filter_map(|x| prefix6_of(x)).collect();
    if !nets6.is_empty() || neighbors.iter().any(|x| x.0.is_ipv6()) {
        out.push_str(" address-family ipv6 unicast\n");
        for (net, len) in nets6 {
            out.push_str(&format!("  network {net}/{len}\n"));
        }
        if b.redistribute_connected {
            out.push_str("  redistribute connected\n");
        }
        if b.redistribute_ospf {
            out.push_str("  redistribute ospf6\n");
        }
        for (a, x) in neighbors.iter().filter(|x| x.0.is_ipv6()) {
            out.push_str(&format!("  neighbor {a} activate\n"));
            if x.next_hop_self {
                out.push_str(&format!("  neighbor {a} next-hop-self\n"));
            }
        }
        out.push_str(&maps(true));
        out.push_str(" exit-address-family\n");
    }
    out.push_str("exit\n");
    for (i, a, x) in &listed {
        for (rules, outward) in [(&x.rules_in, false), (&x.rules_out, true)] {
            let name = map_name(*i, outward);
            let mode = match listed.iter().find(|x| x.0 == *i) {
                Some(x) if !outward => checked(x.2),
                _ => crate::rpki::Mode::Off,
            };
            out.push_str(&crate::rpki::inbound_config(
                &name,
                rules,
                a.is_ipv6(),
                b.asn,
                mode,
            ));
        }
    }
    out
}

/// Grannens adress, om den går att använda: IPv4, eller IPv6 som inte är
/// länklokal (den skulle behöva ett gränssnitt).
pub fn bgp_address(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.trim().parse().ok()?;
    match ip {
        IpAddr::V6(x) if is_link_local(x) => None,
        _ => Some(ip),
    }
}

/// `ripd.conf`, RIP version 2 på de valda gränssnitten.
pub fn ripd_conf(n: &Node, r: &Rip) -> String {
    let mut out = format!(
        "! Nätlabb: RIP på {name}.\nhostname {name}\nrouter rip\n version 2\n",
        name = host_name(&n.name)
    );
    for i in &r.ifaces {
        let name = i.iface.trim();
        if !iface_name_ok(name) {
            continue;
        }
        out.push_str(&format!(" network {name}\n"));
        if i.passive {
            out.push_str(&format!(" passive-interface {name}\n"));
        }
    }
    if r.update > 0 {
        let u = u32::from(r.update);
        out.push_str(&format!(" timers basic {u} {} {}\n", u * 6, u * 4));
    }
    out.push_str("exit\n");
    out
}

/// `ripngd.conf`, RIPng för de valda gränssnitten med IPv6.
pub fn ripngd_conf(t: &Topology, n: &Node, r: &Rip) -> String {
    let mut out = format!(
        "! Nätlabb: RIPng på {name}.\nhostname {name}\nrouter ripng\n",
        name = host_name(&n.name)
    );
    let have = v6_ifaces(t, n);
    for i in &r.ifaces {
        let name = i.iface.trim();
        if !iface_name_ok(name) || !have.iter().any(|x| x == name) {
            continue;
        }
        out.push_str(&format!(" network {name}\n"));
        if i.passive {
            out.push_str(&format!(" passive-interface {name}\n"));
        }
    }
    if r.update > 0 {
        let u = u32::from(r.update);
        out.push_str(&format!(" timers basic {u} {} {}\n", u * 6, u * 4));
    }
    out.push_str("exit\n");
    out
}

/// Demonerna som noden behöver, med sina konfigurationsfiler. Tom = ingen
/// routing. `zebra` står först.
pub fn configs(t: &Topology, n: &Node) -> Vec<(&'static str, String)> {
    if !enabled(n) {
        return Vec::new();
    }
    let mut zebra = format!(
        "! Nätlabb: zebra på {name}.\nhostname {name}\n",
        name = host_name(&n.name)
    );
    zebra.push_str(&crate::evpn_gw::zebra_conf(t, n));
    let mut out = vec![("zebra", zebra)];
    if let Some(conf) = crate::dmvpn::nhrpd_conf(t, n) {
        out.push(("nhrpd", conf));
    }
    if let Some(conf) = crate::bfd::conf(n) {
        out.push(("bfdd", conf));
    }
    let instances = vrf::instances(n);
    let ospf_ifaces: Vec<&str> = instances
        .iter()
        .filter_map(|i| i.1)
        .flat_map(|o| o.ifaces.iter().map(|i| i.iface.as_str()))
        .collect();
    if instances.iter().any(|i| i.1.is_some()) {
        let (v4, v6) = families(t, n, ospf_ifaces.into_iter());
        if v4 {
            out.push(("ospfd", ospfd_conf(t, n)));
        }
        if v6 {
            out.push(("ospf6d", ospf6d_conf(t, n)));
        }
    }
    if instances.iter().any(|i| i.2.is_some()) {
        out.push(("bgpd", bgpd_conf(t, n)));
    } else if let Some(conf) = crate::evpn::bgpd_conf(t, n).or_else(|| crate::mpls::bgpd_conf(t, n)) {
        out.push(("bgpd", conf));
    }
    if let Some(r) = &n.ns.routing.rip {
        let (v4, v6) = families(t, n, r.ifaces.iter().map(|i| i.iface.as_str()));
        if v4 {
            out.push(("ripd", ripd_conf(n, r)));
        }
        if v6 {
            out.push(("ripngd", ripngd_conf(t, n, r)));
        }
    }
    if let Some(conf) = crate::isis::conf(t, n) {
        out.push(("isisd", conf));
    }
    if let Some(conf) = crate::pim::conf(t, n) {
        out.push(("pimd", conf));
    }
    if let Some(conf) = crate::mpls::ldpd_conf(t, n) {
        out.push(("ldpd", conf));
    }
    if let Some(conf) = crate::sr::pathd_conf(t, n) {
        out.push(("pathd", conf));
    }
    if let Some(conf) = crate::sr::staticd_conf(t, n) {
        out.push(("staticd", conf));
    }
    out
}

/// Katalogen för noden.
pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` katalogen för en nod (`RUN_DIR/<nod>`)? Används av `allow`.
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Är `p` pid-filen för en routingdemon (inte `zebra`) i en nods katalog? Används av feltestet.
pub fn pid_file_ok(p: &str) -> bool {
    p.rsplit_once('/').is_some_and(|(dir, file)| {
        dir_ok(dir)
            && file
                .strip_suffix(".pid")
                .is_some_and(|d| d != "zebra" && DAEMONS.contains(&d))
    })
}

/// Skriptet som skriver konfigurationen: `$1` är katalogen, därefter par av
/// demonnamn och base64-kodad konfiguration.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver nodens FRR-konfiguration.
set -e
d="$1"
shift
mkdir -p "$d/state"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
while [ "$#" -ge 2 ]; do
    # Konfigurationen kan ha lösenord: bara root och frr får läsa den.
    (umask 077; printf '%s' "$2" | base64 -d > "$d/$1.conf")
    chmod 640 "$d/$1.conf"
    shift 2
done
# FRR byter till användaren frr och måste få skriva sina filer här.
if id frr >/dev/null 2>&1; then
    chown frr:frr "$d" "$d/state" "$d"/*.conf
fi
"#
}

/// Skriptet som startar demonerna inuti nodens namnrymd: `$1` är katalogen,
/// därefter demonerna i den ordning de startas.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar FRR:s demoner i nodens namnrymd.
set -e
d="$1"
shift
for bin in /usr/lib/frr /usr/libexec/frr; do
    [ -x "$bin/zebra" ] && break
done
if [ ! -x "$bin/zebra" ]; then
    echo "Nätlabb: FRR är inte installerat, ingen dynamisk routing startas" | tee -a "$d/error.log" >&2
    exit 0
fi
# Saknas pimd eller pathd startas resten ändå.
for x in "$@"; do
    shift
    if [ "$x" = pimd ] && [ ! -x "$bin/pimd" ]; then
        echo "Nätlabb: pimd saknas, ingen PIM startas" | tee -a "$d/error.log" >&2
    elif [ "$x" = pathd ] && [ ! -x "$bin/pathd" ]; then
        echo "Nätlabb: pathd saknas, ingen SR-policy startas" | tee -a "$d/error.log" >&2
    else
        set -- "$@" "$x"
    fi
done
# Saknas en demon startas inte heller de andra.
for x in "$@"; do
    if [ ! -x "$bin/$x" ]; then
        echo "Nätlabb: $x saknas, ingen dynamisk routing startas" | tee -a "$d/error.log" >&2
        exit 0
    fi
done
# RPKI kräver bgpd:s modul rpki (paketet frr-rpki-rtrlib). Utan den tas allt
# mellan kommentarerna bort, och resten av BGP startar ändå.
rpki=
if grep -qx rpki "$d/bgpd.conf" 2>/dev/null; then
    for m in /usr/lib/*/frr/modules/bgpd_rpki.so /usr/lib/frr/modules/bgpd_rpki.so /usr/libexec/frr/modules/bgpd_rpki.so; do
        [ -f "$m" ] && rpki="$m" && break
    done
    if [ -z "$rpki" ]; then
        echo "Nätlabb: paketet frr-rpki-rtrlib saknas, rutterna kontrolleras inte med RPKI" | tee -a "$d/error.log" >&2
        sed -i '/^! rpki-start$/,/^! rpki-slut$/d' "$d/bgpd.conf"
    elif grep -q rpki_cache_tcp "$rpki"; then
        # FRR 10 vill ha ordet tcp före adressen.
        sed -i 's/^ rpki cache \([0-9]\)/ rpki cache tcp \1/' "$d/bgpd.conf"
    fi
fi
# nhrpd före FRR 10 kan inte kontrollera något lösenord.
if [ -f "$d/nhrpd.conf" ] && ! grep -q "nhrp authentication" "$bin/nhrpd"; then
    sed -i "/nhrp authentication/d" "$d/nhrpd.conf"
fi
# Egen mountnamnrymd: det demonerna skriver i /run/frr och /var/tmp/frr
# hamnar i nodens katalog och inte hos värdens FRR.
exec unshare -m --propagation private sh -c '
set -e
d="$1"
bin="$2"
rpki="$3"
shift 3
for dir in /run/frr /var/tmp/frr; do
    if [ -d "$dir" ]; then mount --bind "$d/state" "$dir"; fi
done
# nhrpd lyssnar på charons vici. Datorns egen ska det inte nå.
if [ -S /run/charon.vici ]; then mount --bind /dev/null /run/charon.vici; fi
# Från FRR 10 går vissa inställningar genom mgmtd, som läser demonernas filer
# ur /etc/frr (här nodens katalog).
manager() {
    if pkill -0 -F "$d/mgmtd.pid" mgmtd 2>/dev/null; then return; fi
    mount --bind "$d" /etc/frr
    "$bin/mgmtd" -d -i "$d/mgmtd.pid" --vty_socket "$d" -P 0 --log "file:$d/mgmtd.log" </dev/null >>"$d/error.log" 2>&1
}
# nhrpd i FRR 8 svarar kärnan med adressen 0.0.0.0 när den frågar efter en
# granne den saknar adress till, och i FRR 10 svarar den inte alls. Då når
# noden aldrig den grannen igen. Lägg in den registrerade adressen i stället,
# så länge nodens nhrpd kör.
mend() {
    trap "" HUP
    n=0
    until [ -s "$d/nhrpd.pid" ] || [ "$n" -ge 100 ]; do n=$((n + 1)); sleep 0.1; done
    pid=$(cat "$d/nhrpd.pid")
    while kill -0 "$pid" 2>/dev/null; do
        for f in "-4 ip" "-6 ipv6"; do
            ip ${f% *} neigh show | while read -r addr _ dev state nbma _; do
                case "$state $nbma" in
                    "lladdr 0.0.0.0"|INCOMPLETE*|FAILED*) ;;
                    *) continue ;;
                esac
                VTYSH_PAGER=cat vtysh --vty_socket "$d" -c "show ${f#* } nhrp cache" | while read -r i _ proto real _; do
                    if [ "$proto $i" = "$addr $dev" ]; then
                        ip neigh replace "$addr" lladdr "$real" dev "$dev" nud reachable || true
                    fi
                done
            done
        done
        sleep 2
    done
}
# FRR 8.4 uppdaterar inte en SR-policy när vägen till dess första segment byts,
# och en färgad BGP-rutt kan bli kvar som oåtkomlig. Ändras IGP:ns etiketter
# och står de sedan stilla läggs policyerna om.
srwatch() {
    rm -f "$d/srwatch.busy"
    applied=
    prev=
    ticks=0
    while sleep 2; do
        pkill -0 -F "$d/pathd.pid" pathd 2>/dev/null || exit 0
        # zebra kan krascha när en policys första etikett försvinner medan en
        # färgad rutt räknas om. Då startas allt om, som FRR:s watchfrr gör.
        if ! pkill -0 -F "$d/zebra.pid" zebra 2>/dev/null; then
            echo "Nätlabb: zebra avslutades oväntat, FRR startas om i enheten" >>"$d/error.log"
            revive
            applied=
            prev=
            ticks=0
            continue
        fi
        now=$(ip -f mpls route show proto ospf; ip -f mpls route show proto isis)
        # Även ett avbrott som slutar med samma etiketter räknas.
        if [ "$now" != "$prev" ]; then applied=; fi
        if [ -n "$now" ] && [ "$now" != "$applied" ] && [ "$now" = "$prev" ]; then
            # Så länge filen finns saknas policyerna, och den som läser av väntar.
            : > "$d/srwatch.busy"
            grep "^  policy color " "$d/pathd.conf" | while read -r _ _ color _ end; do
                vtysh --vty_socket "$d" -c "configure terminal" -c segment-routing \
                    -c traffic-eng -c "no policy color $color endpoint $end" || true
            done
            sleep 1
            # En rad i taget: FRR 10:s pathd kraschar om en ny policy och dess
            # namn kommer i samma ändring, som med `vtysh -f`.
            set -- -c "configure terminal"
            while IFS= read -r line; do
                set -- "$@" -c "$line"
            done < "$d/pathd.conf"
            vtysh --vty_socket "$d" "$@" || true
            rm -f "$d/srwatch.busy"
            # FRR 10 låter en redan installerad färgad BGP-rutt gå förbi
            # policyn. Sessionerna startas om så att den läggs in på nytt.
            if [ -x "$bin/mgmtd" ] && grep -q "set sr-te color" "$d/bgpd.conf" 2>/dev/null; then
                # Först när nätet har hunnit lägga sig: tidigare hjälper det inte.
                sleep 15
                vtysh --vty_socket "$d" -c "clear bgp *" || true
            fi
            applied=$now
            ticks=0
        elif [ "$now" = "$applied" ] && [ "$ticks" -lt 30 ]; then
            # Är policyn nere följer inte den färgade rutten med när vägen ändras:
            # zebra låter den stå som inaktiv, eller som inlagd fast kärnan har
            # tagit bort den. Då startas sessionerna också om.
            ticks=$((ticks + 1))
            if [ $((ticks % 5)) = 0 ] && grep -q "set sr-te color" "$d/bgpd.conf" 2>/dev/null; then
                state=
                if [ "$ticks" = 5 ]; then
                    state=$(VTYSH_PAGER=cat vtysh --vty_socket "$d" -c "show sr-te policy detail")
                fi
                state="$state $(VTYSH_PAGER=cat vtysh --vty_socket "$d" -c "show ip route vrf all bgp" -c "show ipv6 route vrf all bgp")"
                case "$state" in
                    *"Status: Inactive"*|*" inactive"*) vtysh --vty_socket "$d" -c "clear bgp *" || true ;;
                esac
            fi
        fi
        prev=$now
    done
}
# FRR 8.4 kör inte om inkommande regler för en rutt som tidigare nekats när
# ROA:erna ändras. Ändras tabellen ber vakten grannarna skicka rutterna igen,
# och en gång till en stund senare.
rpkiwatch() {
    prev=
    again=0
    while sleep 3; do
        pkill -0 -F "$d/bgpd.pid" bgpd 2>/dev/null || exit 0
        now=$(VTYSH_PAGER=cat vtysh --vty_socket "$d" -c "show rpki prefix-table" 2>/dev/null | sort | cksum)
        if [ "$now" != "$prev" ]; then
            prev=$now
            again=3
        fi
        if [ "$again" -gt 0 ]; then
            again=$((again - 1))
            if [ "$again" != 1 ]; then
                vtysh --vty_socket "$d" -c "clear bgp ipv4 unicast * soft in" -c "clear bgp ipv6 unicast * soft in" >/dev/null 2>&1 || true
            fi
        fi
    done
}
# Startas ospfd om medan grannarna har kvar dess gamla annonser raderas de, och
# ibland följer de nya med. FRR skickar dem inte igen förrän efter upp till en
# halvtimme. Raderas routerns SR-uppgifter (4.0.0.0) glömmer de andra också dess
# etikett, även om annonsen om den (7.x) ligger kvar. Efter en omstart ska
# etiketten därför vara annonserad senare än uppgifterna.
prefixstate() {
    VTYSH_PAGER=cat vtysh --vty_socket "$d" -c "show ip ospf neighbor" -c "show ip ospf database opaque-area self-originate" | {
        full= info= prefix= age=3600
        while read -r line; do
            case "$line" in
                *" Full/"*) full=1 ;;
                "LS age: "*) age=${line#LS age: } ;;
                "Link State ID: 4."*) [ "$age" -ge 3600 ] || info=$age ;;
                "Link State ID: 7."*) [ "$age" -ge 3600 ] || [ "$age" -lt "${prefix:-0}" ] || prefix=$age ;;
            esac
        done
        if [ -z "$full" ]; then echo ok
        elif [ -z "$info" ]; then echo info
        elif [ -z "$prefix" ]; then echo prefix
        # Äldre annonser förnyas av sig själva, var för sig.
        elif [ -n "$1" ] && [ "$prefix" -ge "$info" ] && [ "$prefix" -lt 600 ]; then echo prefix
        else echo ok
        fi
    }
}
ospfconf() {
    vtysh --vty_socket "$d" -c "configure terminal" -c "router ospf" -c "$1" || true
}
prefixwatch() {
    last=ok
    count=0
    while sleep 5; do
        pkill -0 -F "$d/ospfd.pid" ospfd 2>/dev/null || exit 0
        state=$(prefixstate "$1")
        if [ "$state" = "$last" ]; then count=$((count + 1)); else count=1; fi
        last=$state
        [ "$state" != ok ] && [ "$count" -ge 3 ] || continue
        count=0
        echo "Nätlabb: routerns SR-etikett annonseras på nytt" >>"$d/error.log"
        if [ "$state" = info ]; then
            # Bara router-info räcker inte: FRR skickar uppgifterna när de ändras.
            ospfconf "no router-info"
            grep -e "^ router-info " -e "^ segment-routing node-msd " "$d/ospfd.conf" | while read -r line; do
                case "$line" in *node-msd*) ospfconf "no segment-routing node-msd" ;; esac
                ospfconf "$line"
            done
            # Etiketten måste komma efter uppgifterna hos de andra.
            sleep 10
        fi
        grep "^ segment-routing prefix " "$d/ospfd.conf" | while read -r _ _ net rest; do
            ospfconf "no segment-routing prefix $net"
            sleep 1
            ospfconf "segment-routing prefix $net $rest"
        done
    done
}
# Startar en demon med dess konfiguration.
launch() {
    x="$1"
    conf="-f $d/$x.conf"
    # En gammal pid-fil får inte lura vakten.
    if [ "$x" = nhrpd ]; then rm -f "$d/nhrpd.pid"; fi
    if ! "$bin/$x" --help 2>&1 | grep -q -e --config_file; then
        # ripd och ripngd tar ingen egen fil längre.
        conf=
        manager
    elif [ "$x" = zebra ] && [ -x "$bin/mgmtd" ] && grep -q "^ vni " "$d/zebra.conf"; then
        # zebra hoppar över L3VNI:t i sin egen fil.
        manager
    fi
    # Har den redan en logg startas den om.
    again=
    if [ -s "$d/$x.log" ]; then again=1; fi
    mod=
    if [ "$x" = bgpd ] && [ -n "$rpki" ]; then mod="-M rpki"; fi
    "$bin/$x" -d $mod $conf -i "$d/$x.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 --log "file:$d/$x.log" </dev/null >>"$d/error.log" 2>&1
    # `exec`: annars håller sh kvar bygget genom sin kopia av utdatan.
    if [ "$x" = nhrpd ]; then (exec </dev/null >/dev/null 2>&1; mend) & fi
    if [ "$x" = ospfd ] && grep -q "^ segment-routing prefix " "$d/ospfd.conf"; then
        [ -f "$d/prefixwatch.pid" ] && pkill -F "$d/prefixwatch.pid" sh 2>/dev/null
        (exec </dev/null >/dev/null 2>&1; prefixwatch "$again") &
        echo $! > "$d/prefixwatch.pid"
    fi
    if [ "$x" = bgpd ] && [ -n "$rpki" ]; then
        [ -f "$d/rpkiwatch.pid" ] && pkill -F "$d/rpkiwatch.pid" sh 2>/dev/null
        (exec </dev/null >/dev/null 2>&1; rpkiwatch) &
        echo $! > "$d/rpkiwatch.pid"
    fi
}
# Stoppar det som är kvar när zebra har dött och startar alla demoner igen.
revive() {
    for y in $daemons; do
        i=0
        while [ "$y" != zebra ] && [ "$i" -lt 50 ] && pkill -0 -F "$d/$y.pid" "$y" 2>/dev/null; do
            if [ "$i" = 0 ]; then pkill -F "$d/$y.pid" "$y" || true; fi
            if [ "$i" = 49 ]; then pkill -9 -F "$d/$y.pid" "$y" || true; fi
            i=$((i + 1))
            sleep 0.1
        done
    done
    for y in $daemons; do launch "$y" || true; done
}
daemons="$*"
for x in "$@"; do
    launch "$x"
    if [ "$x" = pathd ]; then
        [ -f "$d/srwatch.pid" ] && pkill -F "$d/srwatch.pid" sh 2>/dev/null
        # exec, så att inget skalet sparar håller anroparens rör öppna.
        (exec </dev/null >/dev/null 2>&1; srwatch) &
        echo $! > "$d/srwatch.pid"
    fi
done
' frr "$d" "$bin" "$rpki" "$@"
"#
}

/// Skriptet som stoppar nodens demoner och väntar tills de har gått. `zebra`
/// stoppas sist; den tar då bort de inlärda rutterna ur kärnan.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar nodens FRR-demoner.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
d="$1"
[ -d "$d" ] || exit 0
stop() {
    f="$d/$1.pid"
    [ -f "$f" ] || return 0
    p=$(head -n 1 "$f" | tr -dc 0-9)
    b=$(born "$p")
    pkill -F "$f" "$1" || return 0
    i=0
    while [ -n "$b" ] && [ "$(born "$p")" = "$b" ]; do
        i=$((i + 1))
        if [ "$i" -ge 100 ]; then
            kill -KILL "$p" 2>/dev/null || true
            break
        fi
        sleep 0.1
    done
}
# Vakterna (SR-policyerna, SR-etiketten och RPKI) går före demonerna.
for w in srwatch prefixwatch rpkiwatch; do
    if [ -f "$d/$w.pid" ]; then
        pkill -F "$d/$w.pid" sh || true
        rm -f "$d/$w.pid"
    fi
done
for f in "$d"/*.pid; do
    x="${f##*/}"
    x="${x%.pid}"
    if [ "$x" != zebra ]; then stop "$x"; fi
done
stop zebra
"#
}

/// Skriptet som frågar nodens `ospfd` om grannarna: `$1` är katalogen.
pub fn neighbors_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser OSPF-grannarna från nodens ospfd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip ospf neighbor json"
"#
}

/// Skriptet som frågar nodens `ospf6d` om grannarna: `$1` är katalogen.
pub fn neighbors6_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser OSPFv3-grannarna från nodens ospf6d.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ipv6 ospf6 neighbor json"
"#
}

/// Skriptet som frågar nodens `ripngd` om läget: `$1` är katalogen.
pub fn ripng_status_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser RIPng-läget från nodens ripngd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ipv6 ripng status"
"#
}

/// Skriptet som frågar nodens `bgpd` om sessionerna: `$1` är katalogen.
pub fn bgp_summary_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser BGP-sessionerna från nodens bgpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show bgp summary json"
"#
}

/// Skriptet som frågar nodens `ripd` om läget: `$1` är katalogen.
pub fn rip_status_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser RIP-läget från nodens ripd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip rip status"
"#
}

pub(crate) fn script_argv(script: &str, name: &str, node: &str) -> Vec<String> {
    ["sh", "-c", script, name, &node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// argv (utan `ip netns exec`) som skriver konfigurationen. Tom = ingen routing.
pub fn setup_argv(t: &Topology, n: &Node) -> Vec<String> {
    let files = configs(t, n);
    if files.is_empty() {
        return Vec::new();
    }
    let secret = vrf::bgp_instances(n)
        .flat_map(|b| &b.neighbors)
        .any(|x| !x.password.is_empty())
        || n.ns.routing.isis.as_ref().is_some_and(|i| !i.password.is_empty())
        || n.ns.routing.mpls.as_ref().is_some_and(|m| !m.password.is_empty())
        || n.ns.dmvpn.as_ref().is_some_and(|d| !d.password.is_empty());
    let script_name = if secret { SECRET_SETUP_NAME } else { SETUP_NAME };
    let mut a = script_argv(setup_script(), script_name, &n.name);
    for (daemon, conf) in files {
        a.push(daemon.to_string());
        a.push(base64(&conf));
    }
    a
}

/// argv som startar demonerna (körs i nodens namnrymd). Tom = ingen routing.
pub fn start_argv(t: &Topology, n: &Node) -> Vec<String> {
    let files = configs(t, n);
    if files.is_empty() {
        return Vec::new();
    }
    let mut a = script_argv(start_script(), START_NAME, &n.name);
    a.extend(files.iter().map(|(d, _)| d.to_string()));
    a
}

/// argv som stoppar nodens demoner.
pub fn stop_argv(node: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, node)
}

/// argv som läser OSPF-grannarna. `vtysh` når demonen via socketen i nodens
/// katalog, så kommandot behöver inte köras i namnrymden.
pub fn neighbors_argv(node: &str) -> Vec<String> {
    script_argv(neighbors_script(), SHOW_NAME, node)
}

/// argv som läser OSPFv3-grannarna.
pub fn neighbors6_argv(node: &str) -> Vec<String> {
    script_argv(neighbors6_script(), SHOW_NAME, node)
}

/// argv som läser RIPng-läget.
pub fn ripng_status_argv(node: &str) -> Vec<String> {
    script_argv(ripng_status_script(), SHOW_NAME, node)
}

/// argv som läser BGP-sessionerna.
pub fn bgp_summary_argv(node: &str) -> Vec<String> {
    script_argv(bgp_summary_script(), SHOW_NAME, node)
}

/// Skriptet som frågar om OSPF-grannarna i alla VRF:er. `$1` är katalogen.
pub fn neighbors_vrf_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser OSPF-grannarna i alla VRF:er från nodens ospfd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip ospf vrf all neighbor json"
"#
}

/// Samma för OSPFv3.
pub fn neighbors6_vrf_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser OSPFv3-grannarna i alla VRF:er från nodens ospf6d.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ipv6 ospf6 vrf all neighbor json"
"#
}

/// Samma för BGP-sessionerna.
pub fn bgp_summary_vrf_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser BGP-sessionerna i alla VRF:er från nodens bgpd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show bgp vrf all summary json"
"#
}

/// Har noden OSPF eller BGP i någon VRF?
fn vrf_routing(n: &Node) -> bool {
    vrf::instances(n)
        .iter()
        .any(|i| !i.0.is_empty() && (i.1.is_some() || i.2.is_some()))
}

/// [`neighbors_argv`], för alla VRF:er när noden har routing i någon.
pub fn neighbors_argv_for(n: &Node) -> Vec<String> {
    if vrf_routing(n) {
        script_argv(neighbors_vrf_script(), SHOW_NAME, &n.name)
    } else {
        neighbors_argv(&n.name)
    }
}

/// [`neighbors6_argv`] med samma regel.
pub fn neighbors6_argv_for(n: &Node) -> Vec<String> {
    if vrf_routing(n) {
        script_argv(neighbors6_vrf_script(), SHOW_NAME, &n.name)
    } else {
        neighbors6_argv(&n.name)
    }
}

/// [`bgp_summary_argv`] med samma regel.
pub fn bgp_summary_argv_for(n: &Node) -> Vec<String> {
    if vrf_routing(n) {
        script_argv(bgp_summary_vrf_script(), SHOW_NAME, &n.name)
    } else {
        bgp_summary_argv(&n.name)
    }
}

/// argv som läser RIP-läget.
pub fn rip_status_argv(node: &str) -> Vec<String> {
    script_argv(rip_status_script(), SHOW_NAME, node)
}

/// En BGP-session enligt `show bgp summary json`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct BgpPeer {
    pub address: String,
    pub remote_as: u64,
    /// `Established` när sessionen är uppe, annars t.ex. `Active` eller `Idle`.
    pub state: String,
    pub uptime: String,
    /// Antal mottagna nät.
    pub prefixes: u64,
    /// Har grannen ett lösenord i ritningen? Värdet visas aldrig.
    pub password: bool,
    /// Antal regler i ritningen för det som tas emot.
    pub rules_in: usize,
    /// Antal regler i ritningen för det som skickas.
    pub rules_out: usize,
    /// VRF:en, tom för den vanliga.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

/// Lägger ritningens lösenord (ja eller nej) och regler på sessionerna.
pub fn annotate_peers(peers: &mut [BgpPeer], vrf: &str, b: &Bgp) {
    for p in peers.iter_mut().filter(|p| p.vrf == vrf) {
        let ip = bgp_address(&p.address);
        if let Some(x) = b.neighbors.iter().find(|x| bgp_address(&x.address) == ip) {
            p.password = !bgppol::password(x).is_empty();
            p.rules_in = x.rules_in.len();
            p.rules_out = x.rules_out.len();
        }
    }
}

/// Tolkar `show bgp summary json`.
pub fn parse_bgp_summary(out: &str) -> Vec<BgpPeer> {
    let mut list = Vec::new();
    for (vrf, v) in per_vrf(out, &["ipv4Unicast", "ipv6Unicast"]) {
        list.extend(
            ["ipv4Unicast", "ipv6Unicast"]
                .iter()
                .filter_map(|family| v[*family]["peers"].as_object())
                .flatten()
                .map(|(address, e)| BgpPeer {
                    vrf: vrf.clone(),
                    address: address.clone(),
                    remote_as: e["remoteAs"].as_u64().unwrap_or_default(),
                    state: e["state"].as_str().unwrap_or_default().to_string(),
                    uptime: e["peerUptime"].as_str().unwrap_or_default().to_string(),
                    prefixes: e["pfxRcd"].as_u64().unwrap_or_default(),
                    password: false,
                    rules_in: 0,
                    rules_out: 0,
                }),
        );
    }
    list.sort_by(|a, b| (&a.vrf, &a.address).cmp(&(&b.vrf, &b.address)));
    list
}

/// Grannarna under "Routing Information Sources" i `show ipv6 ripng status`.
/// Adressen står på en egen rad och siffrorna på nästa.
pub fn parse_ripng_status(out: &str) -> Vec<RipSource> {
    let mut lines = out
        .lines()
        .skip_while(|l| !l.contains("Routing Information Sources"));
    let mut list = Vec::new();
    while let Some(l) = lines.next() {
        let mut f = l.split_whitespace();
        let Some(address) = f.next().filter(|a| a.parse::<Ipv6Addr>().is_ok()) else {
            continue;
        };
        let last = f.last().or_else(|| lines.next()?.split_whitespace().last());
        list.push(RipSource {
            address: address.to_string(),
            last_update: last.unwrap_or_default().to_string(),
        });
    }
    list
}

/// Tolkar `show ipv6 ospf6 neighbor json`. Utskriften saknar grannens adress.
pub fn parse_neighbors6(out: &str) -> Vec<Neighbor> {
    let mut list = Vec::new();
    for (vrf, v) in per_vrf(out, &["neighbors"]) {
        list.extend(v["neighbors"].as_array().into_iter().flatten().map(|e| {
            let get = |k: &str| e[k].as_str().unwrap_or_default().to_string();
            let (state, role) = (get("state"), get("ifState"));
            Neighbor {
                vrf: vrf.clone(),
                router_id: get("neighborId"),
                state: if role.is_empty() {
                    state
                } else {
                    format!("{state}/{role}")
                },
                address: "IPv6 (OSPFv3)".into(),
                iface: get("interfaceName"),
            }
        }));
    }
    list.sort_by(|a, b| (&a.iface, &a.router_id).cmp(&(&b.iface, &b.router_id)));
    list
}

/// En RIP-granne: en router vars uppdateringar har tagits emot.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RipSource {
    pub address: String,
    /// Tid sedan den senaste uppdateringen.
    pub last_update: String,
}

/// Grannarna under "Routing Information Sources" i `show ip rip status`.
pub fn parse_rip_status(out: &str) -> Vec<RipSource> {
    out.lines()
        .skip_while(|l| !l.contains("Routing Information Sources"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.first()?.parse::<Ipv4Addr>().ok()?;
            Some(RipSource {
                address: f[0].to_string(),
                last_update: f.last()?.to_string(),
            })
        })
        .collect()
}

/// Delarna av en `show ... json`-utskrift, med VRF-namnet (tomt för den
/// vanliga). Med `vrf all` ligger varje VRF under sitt namn, eller så kommer
/// ett objekt per VRF efter varandra. `keys` är nycklarna som en del har.
fn per_vrf(out: &str, keys: &[&str]) -> Vec<(String, serde_json::Value)> {
    let Some(start) = out.find('{') else {
        return Vec::new();
    };
    let name = |v: &str| match v {
        "default" => String::new(),
        v => v.to_string(),
    };
    let has = |v: &serde_json::Value| keys.iter().any(|k| !v[*k].is_null());
    let mut parts = Vec::new();
    for doc in serde_json::Deserializer::from_str(&out[start..]).into_iter::<serde_json::Value>() {
        let Ok(doc) = doc else { break };
        if has(&doc) {
            let vrf = doc["vrfName"].as_str().map_or_else(String::new, name);
            parts.push((vrf, doc));
        } else if let serde_json::Value::Object(map) = doc {
            parts.extend(
                map.into_iter()
                    .filter(|(_, v)| has(v))
                    .map(|(k, v)| (name(&k), v)),
            );
        }
    }
    parts
}

/// En OSPF-granne enligt `show ip ospf neighbor json`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub router_id: String,
    /// T.ex. `Full/DR`.
    pub state: String,
    /// Grannens adress.
    pub address: String,
    /// Det egna gränssnittet.
    pub iface: String,
    /// VRF:en, tom för den vanliga.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

/// Tolkar `show ip ospf neighbor json`. Text före JSON (varningar från
/// `vtysh`) hoppas över.
pub fn parse_neighbors(out: &str) -> Vec<Neighbor> {
    let mut list = Vec::new();
    let docs = per_vrf(out, &["neighbors"]);
    for (vrf, router_id, entries) in docs.iter().flat_map(|(vrf, v)| {
        v["neighbors"]
            .as_object()
            .into_iter()
            .flatten()
            .map(move |(id, e)| (vrf, id, e))
    }) {
        for e in entries.as_array().into_iter().flatten() {
            // FRR 8 och 10 har olika namn på en del fält.
            let get = |keys: [&str; 2]| {
                keys.iter()
                    .find_map(|k| e[k].as_str())
                    .unwrap_or_default()
                    .to_string()
            };
            let iface = get(["ifaceName", "interface"]);
            list.push(Neighbor {
                vrf: vrf.clone(),
                router_id: router_id.clone(),
                state: get(["nbrState", "state"]),
                address: get(["ifaceAddress", "address"]),
                iface: iface.split(':').next().unwrap_or_default().to_string(),
            });
        }
    }
    list.sort_by(|a, b| (&a.iface, &a.router_id).cmp(&(&b.iface, &b.router_id)));
    list
}

/// OSPF med alla nodens gränssnitt som har en adress, det OSPF får när det
/// slås på.
pub fn defaults(t: &Topology, n: &Node) -> Ospf {
    Ospf {
        ifaces: interfaces(t, n)
            .into_iter()
            .filter(|(name, addrs)| iface_name_ok(name) && addrs.iter().any(|a| !a.trim().is_empty()))
            .map(|(iface, _)| OspfIface {
                iface,
                ..OspfIface::default()
            })
            .collect(),
        ..Ospf::default()
    }
}

/// Det BGP får när det slås på. Grannar och nät anger användaren själv.
pub fn bgp_defaults() -> Bgp {
    Bgp {
        asn: 65001,
        ..Bgp::default()
    }
}

/// RIP med alla nodens gränssnitt som har en adress.
pub fn rip_defaults(t: &Topology, n: &Node) -> Rip {
    Rip {
        ifaces: defaults(t, n)
            .ifaces
            .into_iter()
            .map(|i| RipIface {
                iface: i.iface,
                passive: false,
            })
            .collect(),
        ..Rip::default()
    }
}

/// Protokollen i demonlistan, för förhandsgranskningen.
fn protocols(daemons: &[&str]) -> String {
    daemons
        .iter()
        .filter_map(|d| match *d {
            "ospfd" => Some("OSPF"),
            "ospf6d" => Some("OSPFv3"),
            "bgpd" => Some("BGP"),
            "bfdd" => Some("BFD"),
            "ldpd" => Some("LDP"),
            "ripd" => Some("RIP"),
            "ripngd" => Some("RIPng"),
            "isisd" => Some("IS-IS"),
            "pathd" => Some("SR-TE"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Raden "startar dynamisk routing (OSPF) på r1" för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, _, _, daemons @ ..] if *script == start_script() => {
            Some(format!(
                "startar dynamisk routing ({}) på {ns}",
                protocols(daemons)
            ))
        }
        _ => None,
    }
}

/// Ett aktivt OSPF-gränssnitt: nod, area och hello-tid.
type End = (NodeId, Ipv4Addr, u16);
/// Ett nät: adress, prefix och L2-segment (0 utan VRF).
type Net = (IpAddr, u8, usize);

/// L2-segmentet (räknat från 1) för varje gränssnitt, bara när ritningen har
/// VRF:er.
fn segments(t: &Topology) -> BTreeMap<(NodeId, String), usize> {
    let mut out = BTreeMap::new();
    if !vrf::used(t) {
        return out;
    }
    for (i, seg) in crate::addressing::l2_segments(t).iter().enumerate() {
        for &(link, node, vid) in &seg.ends {
            let Some((me, peer)) = t.link(link).and_then(|l| l.ends_for(node)) else {
                continue;
            };
            let Some(p) = t.placement(me, peer) else { continue };
            let name = match vid {
                Some(v) => format!("{}.{v}", p.ifname),
                None => p.ifname,
            };
            out.insert((node, name), i + 1);
        }
    }
    out
}

/// ` (VRF x)` i en varning, tomt för den vanliga tabellen.
fn in_vrf(vrf: &str) -> String {
    if vrf.is_empty() {
        String::new()
    } else {
        format!(" (VRF {vrf})")
    }
}

/// Varningarna om routingen: det som inte skrivs till FRR, router-id som
/// delas, grannar som inte kan bli grannar och gränssnitt som saknas.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    // Router-id och vem som har det.
    let mut ids: Vec<(Ipv4Addr, &str)> = Vec::new();
    // Aktiva OSPF-gränssnitt per nät, och de passiva. Med VRF kan samma nät
    // finnas på flera ställen, så då skiljer segmentet dem åt.
    let mut nets: BTreeMap<Net, Vec<End>> = BTreeMap::new();
    let mut passive: Vec<(NodeId, Net, String)> = Vec::new();
    let segments = segments(t);
    for n in &t.nodes {
        if !n.ns.routing.uses_frr() {
            continue;
        }
        let name = &n.name;
        let labels = n.ns.routing.labels();
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "{labels} kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        let used: Vec<&str> = configs(t, n).iter().map(|c| c.0).collect();
        if !installed(&used) {
            let missing: Vec<&str> = used.iter().copied().filter(|d| !installed(&[d])).collect();
            warn(if installed(&[]) && !missing.is_empty() {
                format!(
                    "FRR är inte installerat fullt ut ({} saknas), så {labels} i {name} startas inte. Installera paketet frr.",
                    missing.join(", ")
                )
            } else {
                format!("FRR är inte installerat, så {labels} i {name} startas inte. Installera paketet frr.")
            });
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör {labels} men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
        for (vrf, o, _) in vrf::instances(n) {
            let Some(o) = o else { continue };
            let id = o.router_id.trim();
            if !id.is_empty() && id.parse::<Ipv4Addr>().is_err() {
                warn(format!(
                    "Router-id \"{id}\" i {name} är ingen IPv4-adress, så FRR väljer ett själv."
                ));
            }
            if let Some(id) = router_id_in(t, n, &o.router_id, vrf) {
                if let Some((_, other)) = ids.iter().find(|(x, o)| *x == id && o != name) {
                    warn(format!(
                        "{name} och {other} har samma router-id ({id}). Ge dem olika."
                    ));
                }
                ids.push((id, name));
            }
            if o.ifaces.is_empty() {
                warn(format!(
                    "OSPF i {name}{} har inga gränssnitt. Välj vilka som ska delta.",
                    in_vrf(vrf)
                ));
            }
            let have = interfaces(t, n);
            for i in &o.ifaces {
                let ifname = i.iface.trim();
                let area = area_of(&i.area);
                if area.is_none() {
                    warn(format!(
                        "Arean \"{}\" på {ifname} i {name} går inte att tolka, så gränssnittet utelämnas.",
                        i.area.trim()
                    ));
                }
                let Some((_, addrs)) = have.iter().find(|(x, _)| x == ifname) else {
                    warn(format!(
                        "OSPF i {name} pekar på gränssnittet \"{ifname}\", som inte finns."
                    ));
                    continue;
                };
                let Some(area) = area else { continue };
                if vrf::of_iface(t, n, ifname) != vrf {
                    warn(format!(
                        "OSPF i {name}{} pekar på {ifname}, som ligger i en annan VRF, så det utelämnas.",
                        in_vrf(vrf)
                    ));
                    continue;
                }
                let seg = segments.get(&(n.id, ifname.to_string())).copied();
                for a in addrs {
                    let v6 = prefix6_of(a)
                        .filter(|(ip, len)| !n.ns.disable_ipv6 && !is_link_local(*ip) && *len > 0)
                        .map(|(ip, len)| (IpAddr::V6(ip), len));
                    if let Some((ip, len)) = prefix_of(a).map(|(ip, len)| (IpAddr::V4(ip), len)).or(v6) {
                        let net = (ip, len, seg.unwrap_or(0));
                        if i.passive {
                            passive.push((n.id, net, ifname.to_string()));
                        } else {
                            nets.entry(net).or_default().push((n.id, area, o.hello));
                        }
                    }
                }
            }
        }
    }
    for ((net, p, _), ends) in &nets {
        let net = format!("{net}/{p}");
        let first = &ends[0];
        let node_name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
        for e in ends.iter().skip(1).filter(|e| e.0 != first.0) {
            if e.1 != first.1 {
                out.push((
                    e.0,
                    format!(
                        "{} och {} har olika area ({} och {}) på nätet {net}, så de blir inte grannar.",
                        node_name(first.0),
                        node_name(e.0),
                        first.1,
                        e.1
                    ),
                ));
            }
            if e.2 != first.2 {
                out.push((
                    e.0,
                    format!(
                        "{} och {} har olika hello-tid på nätet {net}, så de blir inte grannar.",
                        node_name(first.0),
                        node_name(e.0)
                    ),
                ));
            }
        }
    }
    let node_name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
    for (node, net, ifname) in passive {
        if let Some(other) = nets.get(&net).and_then(|e| e.iter().find(|e| e.0 != node)) {
            out.push((
                node,
                format!(
                    "{ifname} i {} är passivt, så den blir inte granne med {} där.",
                    node_name(node),
                    node_name(other.0)
                ),
            ));
        }
    }
    out.extend(bgp_problems(t));
    out.extend(rip_problems(t));
    out.extend(crate::isis::problems(t));
    out.extend(crate::bfd::problems(t));
    out.extend(
        crate::mpls::problems(t)
            .into_iter()
            .filter(|p| !p.0)
            .map(|p| (p.1, p.2)),
    );
    out.extend(
        crate::evpn::problems(t)
            .into_iter()
            .filter(|p| !p.0)
            .map(|p| (p.1, p.2)),
    );
    out
}

/// Noden som har adressen, med gränssnittets namn.
pub fn owner_of(t: &Topology, ip: IpAddr) -> Option<(&Node, String)> {
    t.nodes.iter().filter(|n| n.creates_netns()).find_map(|n| {
        interfaces(t, n)
            .into_iter()
            .find(|(_, addrs)| has_addr(addrs, ip))
            .map(|(name, _)| (n, name))
    })
}

/// Har listan adressen `ip`?
fn has_addr(addrs: &[String], ip: IpAddr) -> bool {
    addrs
        .iter()
        .any(|a| a.trim().split('/').next().and_then(|x| x.parse().ok()) == Some(ip))
}

fn bgp_problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let mut ids: Vec<(Ipv4Addr, &str)> = Vec::new();
    let segments = segments(t);
    let speakers = t.nodes.iter().filter(|n| n.creates_netns()).flat_map(|n| {
        vrf::instances(n)
            .into_iter()
            .filter_map(move |(vrf, _, b)| Some((n, vrf, b?)))
    });
    for (n, vrf, b) in speakers {
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if b.asn == 0 {
            warn(format!("BGP i {name} saknar AS-nummer."));
        }
        let id = b.router_id.trim();
        if !id.is_empty() && id.parse::<Ipv4Addr>().is_err() {
            warn(format!(
                "Router-id \"{id}\" i {name} är ingen IPv4-adress, så FRR väljer ett själv."
            ));
        }
        if let Some(id) = router_id_in(t, n, &b.router_id, vrf) {
            if let Some((_, other)) = ids.iter().find(|(x, o)| *x == id && *o != name) {
                warn(format!(
                    "{name} och {other} har samma BGP router-id ({id}). Ge dem olika."
                ));
            }
            ids.push((id, name));
        }
        if b.neighbors.is_empty() {
            warn(format!("BGP i {name}{} har inga grannar.", in_vrf(vrf)));
        }
        let has = |v6: bool| {
            b.neighbors
                .iter()
                .filter_map(|x| bgp_address(&x.address))
                .any(|a| a.is_ipv6() == v6)
        };
        for net in &b.networks {
            let v6 = prefix6_of(net).is_some();
            if prefix_of(net).is_none() && !v6 {
                warn(format!(
                    "Nätet \"{}\" i {name} går inte att tolka (t.ex. 10.1.0.0/24 eller fd00:1::/64), så det annonseras inte.",
                    net.trim()
                ));
            } else if !b.neighbors.is_empty() && !has(v6) {
                let family = if v6 { "IPv6" } else { "IPv4" };
                warn(format!(
                    "Nätet {} i {name} är {family} men ingen BGP-granne har en {family}-adress, så det annonseras inte till någon.",
                    net.trim()
                ));
            }
        }
        for x in &b.neighbors {
            let text = x.address.trim();
            let Some(ip) = bgp_address(text) else {
                warn(if text.parse::<Ipv6Addr>().is_ok() {
                    format!("BGP-grannen {text} i {name} är länklokal. Använd grannens vanliga IPv6-adress.")
                } else {
                    format!("BGP-grannen \"{text}\" i {name} är ingen IP-adress.")
                });
                continue;
            };
            for p in bgppol::problems(x) {
                warn(format!("BGP-grannen {ip} i {name}: {p}."));
            }
            // eBGP går bara mellan direkt anslutna.
            let connected = |a: &String| match ip {
                IpAddr::V4(v) => a.trim().split_once('/').is_some_and(|(_, len)| {
                    len.parse::<u32>().is_ok_and(|l| {
                        let mask = u32::MAX.checked_shl(32 - l.min(32)).unwrap_or(0);
                        prefix_of(a).is_some_and(|(net, _)| u32::from(v) & mask == u32::from(net))
                    })
                }),
                IpAddr::V6(v) => prefix6_of(a).is_some_and(|(net, len)| {
                    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                    u128::from(v) & mask == u128::from(net)
                }),
            };
            if x.remote_as != b.asn
                && !interfaces_in(t, n, vrf)
                    .iter()
                    .flat_map(|(_, a)| a)
                    .any(connected)
            {
                warn(format!(
                    "BGP-grannen {ip} ligger inte på något nät som {name} är direkt ansluten till, så eBGP-sessionen kommer inte upp."
                ));
            }
            // Med överlappande adresser väljs den som sitter på samma segment.
            let mine = interfaces_in(t, n, vrf);
            let ours: Vec<usize> = mine
                .iter()
                .filter_map(|(i, _)| segments.get(&(n.id, i.clone())).copied())
                .collect();
            let near = t.nodes.iter().filter(|p| p.creates_netns()).find_map(|p| {
                interfaces(t, p)
                    .into_iter()
                    .find(|(i, a)| {
                        has_addr(a, ip) && segments.get(&(p.id, i.clone())).is_some_and(|s| ours.contains(s))
                    })
                    .map(|(i, _)| (p, i))
            });
            let Some((peer, peer_iface)) = near.or_else(|| owner_of(t, ip)) else {
                warn(format!(
                    "Ingen enhet i ritningen har BGP-grannen {ip} som {name} pekar på."
                ));
                continue;
            };
            let theirs_vrf = vrf::of_iface(t, peer, &peer_iface);
            let pb = vrf::instances(peer)
                .into_iter()
                .find(|i| i.0 == theirs_vrf)
                .and_then(|i| i.2);
            let Some(pb) = pb else {
                warn(format!(
                    "{name} har {} ({ip}) som BGP-granne, men den kör inte BGP.",
                    peer.name
                ));
                continue;
            };
            if pb.asn != x.remote_as {
                warn(format!(
                    "{name} väntar sig AS {} av {} ({ip}), men den har AS {}. Sessionen kommer inte upp.",
                    x.remote_as, peer.name, pb.asn
                ));
            }
            let back = pb.neighbors.iter().find(|y| {
                let theirs = bgp_address(&y.address);
                theirs.is_some_and(|y| y.is_ipv6() == ip.is_ipv6())
                    && mine
                        .iter()
                        .flat_map(|(_, a)| a)
                        .any(|a| a.trim().split('/').next().and_then(|a| a.parse().ok()) == theirs)
            });
            match back {
                None => warn(format!(
                    "{} har inte {name} som BGP-granne, så sessionen kommer inte upp.",
                    peer.name
                )),
                // Lösenorden nämns aldrig i texten.
                Some(y) if bgppol::password(x) != bgppol::password(y) => warn(format!(
                    "{name} och {} har olika BGP-lösenord för sessionen mellan dem, så den kommer inte upp.",
                    peer.name
                )),
                Some(_) => {}
            }
        }
    }
    out
}

fn rip_problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let Some(r) = &n.ns.routing.rip else { continue };
        let name = &n.name;
        if r.ifaces.is_empty() {
            out.push((
                n.id,
                format!("RIP i {name} har inga gränssnitt. Välj vilka som ska delta."),
            ));
        }
        let have = interfaces(t, n);
        for i in &r.ifaces {
            let ifname = i.iface.trim();
            if !have.iter().any(|(x, _)| x == ifname) {
                out.push((
                    n.id,
                    format!("RIP i {name} pekar på gränssnittet \"{ifname}\", som inte finns."),
                ));
            }
        }
    }
    out
}

/// Finns zebra och demonerna i `daemons` på datorn?
pub fn installed(daemons: &[&str]) -> bool {
    PROGRAM_DIRS.iter().any(|d| {
        ["zebra"]
            .iter()
            .chain(daemons)
            .all(|p| std::path::Path::new(d).join(p).is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    fn lab() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let r1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let r2 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let l = t.add_link(r1, r2);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = "eth0".into();
        l.a.iface.addrs = vec!["10.0.12.1/30".into()];
        l.b.iface.name = "eth0".into();
        l.b.iface.addrs = vec!["10.0.12.2/30".into()];
        let n = t.node_mut(r1).unwrap();
        n.name = "r1".into();
        n.ns.routing.ospf = Some(Ospf {
            ifaces: vec![OspfIface {
                iface: "eth0".into(),
                area: "1".into(),
                cost: 5,
                passive: true,
                bfd: false,
            }],
            default_originate: true,
            hello: 2,
            ..Ospf::default()
        });
        (t, r1)
    }

    #[test]
    fn konfigurationen_har_falten() {
        let (t, r1) = lab();
        let n = t.node(r1).unwrap();
        assert_eq!(
            ospfd_conf(&t, n),
            "! Nätlabb: OSPF på r1.\nhostname r1\ninterface eth0\n ip ospf area 0.0.0.1\n \
             ip ospf cost 5\n ip ospf hello-interval 2\n ip ospf dead-interval 8\n \
             ip ospf passive\nexit\nrouter ospf\n ospf router-id 10.0.12.1\n \
             default-information originate\nexit\n"
        );
    }

    #[test]
    fn fri_text_blir_aldrig_konfigurationsrader() {
        let (mut t, r1) = lab();
        let n = t.node_mut(r1).unwrap();
        let o = n.ns.routing.ospf.as_mut().unwrap();
        o.router_id = "1.1.1.1\nline vty".into();
        o.ifaces = vec![
            OspfIface {
                iface: "eth0\n ip forwarding".into(),
                ..OspfIface::default()
            },
            OspfIface {
                iface: "eth0".into(),
                area: "0\nrouter bgp 1".into(),
                ..OspfIface::default()
            },
        ];
        let n = t.node(r1).unwrap();
        let c = ospfd_conf(&t, n);
        assert!(
            !c.contains("interface") && !c.contains("vty") && !c.contains("bgp"),
            "{c}"
        );
    }

    #[test]
    fn varningar_for_router_id_area_hello_och_saknade_granssnitt() {
        let (mut t, r1) = lab();
        let r2 = t.nodes[1].id;
        let n = t.node_mut(r1).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf.as_mut().unwrap().ifaces[0].passive = false;
        let n = t.node_mut(r2).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(Ospf {
            router_id: "10.0.12.1".into(),
            ifaces: ["eth0", "eth9"]
                .map(|i| OspfIface {
                    iface: i.into(),
                    ..OspfIface::default()
                })
                .to_vec(),
            ..Ospf::default()
        });
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        for text in [
            "samma router-id (10.0.12.1)",
            "olika area (0.0.0.1 och 0.0.0.0) på nätet 10.0.12.0/30",
            "olika hello-tid",
            "gränssnittet \"eth9\", som inte finns",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
    }

    #[test]
    fn utan_ospf_finns_inga_varningar() {
        let (mut t, r1) = lab();
        t.node_mut(r1).unwrap().ns.routing.ospf = None;
        assert!(problems(&t).is_empty());
    }

    #[test]
    fn grannarna_tolkas_for_frr_8_och_10() {
        let out = r#"% varning
        {"neighbors":{"2.2.2.2":[{"state":"Full\/Backup","address":"10.0.0.2","ifaceName":"e0:10.0.0.1"}],
        "3.3.3.3":[{"nbrState":"Init\/DROther","ifaceAddress":"10.0.1.3","ifaceName":"e1:10.0.1.1"}]}}"#;
        let n = parse_neighbors(out);
        assert_eq!(
            (n[0].router_id.as_str(), n[0].state.as_str(), n[0].iface.as_str()),
            ("2.2.2.2", "Full/Backup", "e0")
        );
        assert_eq!(
            (n[1].address.as_str(), n[1].state.as_str()),
            ("10.0.1.3", "Init/DROther")
        );
        assert!(parse_neighbors("fel").is_empty());
    }

    #[test]
    fn bgp_och_rip_konfigurationen() {
        let (mut t, r1) = lab();
        let n = t.node_mut(r1).unwrap();
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![
                    BgpNeighbor {
                        address: "10.0.12.2".into(),
                        remote_as: 65002,
                        next_hop_self: true,
                        ..BgpNeighbor::default()
                    },
                    BgpNeighbor {
                        address: "x\n redistribute kernel".into(),
                        remote_as: 1,
                        next_hop_self: false,
                        ..BgpNeighbor::default()
                    },
                ],
                networks: vec!["10.1.0.5/24".into(), "0.0.0.0/0\nline vty".into()],
                redistribute_connected: true,
                redistribute_ospf: true,
                ..Bgp::default()
            }),
            rip: Some(Rip {
                ifaces: vec![
                    RipIface {
                        iface: "eth0".into(),
                        passive: true,
                    },
                    RipIface {
                        iface: "e\nrouter".into(),
                        passive: false,
                    },
                ],
                update: 5,
            }),
            ..Routing::default()
        };
        let n = t.node(r1).unwrap();
        let c = configs(&t, n);
        assert_eq!(
            c.iter().map(|x| x.0).collect::<Vec<_>>(),
            ["zebra", "bgpd", "ripd"]
        );
        assert_eq!(
            c[1].1,
            "! Nätlabb: BGP på r1.\nhostname r1\nrouter bgp 65001\n bgp router-id 10.0.12.1\n \
             no bgp ebgp-requires-policy\n no bgp network import-check\n \
             neighbor 10.0.12.2 remote-as 65002\n neighbor 10.0.12.2 timers connect 5\n \
             address-family ipv4 unicast\n  network 10.1.0.0/24\n  redistribute connected\n  \
             redistribute ospf\n  neighbor 10.0.12.2 next-hop-self\n exit-address-family\nexit\n"
        );
        assert_eq!(
            c[2].1,
            "! Nätlabb: RIP på r1.\nhostname r1\nrouter rip\n version 2\n network eth0\n \
             passive-interface eth0\n timers basic 5 30 20\nexit\n"
        );
        let s = serde_json::to_string(&t).unwrap();
        assert_eq!(serde_json::from_str::<Topology>(&s).unwrap(), t);
    }

    #[test]
    fn bgp_losenord_och_regler_i_konfigurationen() {
        let (mut t, r1) = lab();
        let n = t.node_mut(r1).unwrap();
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![BgpNeighbor {
                    address: "10.0.12.2".into(),
                    remote_as: 65002,
                    password: "Hemlig!1".into(),
                    rules_out: vec![bgppol::Rule {
                        prepend: 1,
                        ..bgppol::Rule::default()
                    }],
                    ..BgpNeighbor::default()
                }],
                ..Bgp::default()
            }),
            ..Routing::default()
        };
        let n = t.node(r1).unwrap();
        let c = configs(&t, n)[1].1.clone();
        assert!(c.contains(" neighbor 10.0.12.2 password Hemlig!1\n"), "{c}");
        assert!(
            c.ends_with(
                "  neighbor 10.0.12.2 route-map NL-1-OUT out\n exit-address-family\nexit\n\
                 route-map NL-1-OUT permit 10\n set as-path prepend 65001\nexit\n"
            ),
            "{c}"
        );
        // Konfigurationen visas varken i förhandsgranskningen eller journalen.
        let argv = setup_argv(&t, n);
        assert_eq!(argv[3], SECRET_SETUP_NAME);
        crate::allow::check(&argv).unwrap();
        for hidden in [
            crate::plan::cmd_line(&argv),
            crate::plan::journal_argv(&argv).join(" "),
        ] {
            assert!(hidden.contains("<dolt>") && !hidden.contains(argv.last().unwrap().as_str()));
        }
        // Lösenord som inte får skrivas utelämnas, med en varning utan värdet.
        let x = &mut t.node_mut(r1).unwrap().ns.routing.bgp.as_mut().unwrap().neighbors[0];
        x.password = "a\nline vty".into();
        let n = t.node(r1).unwrap();
        let c = configs(&t, n)[1].1.clone();
        assert!(!c.contains("password") && !c.contains("vty"), "{c}");
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        assert!(all.contains("lösenordet får ha") && !all.contains("vty"), "{all}");
    }

    #[test]
    fn varningar_for_bgp_och_rip() {
        let (mut t, r1) = lab();
        let r2 = t.nodes[1].id;
        let neighbor = |address: &str, remote_as| BgpNeighbor {
            address: address.into(),
            remote_as,
            next_hop_self: false,
            ..BgpNeighbor::default()
        };
        let n = t.node_mut(r1).unwrap();
        n.ns.forwarding = true;
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![neighbor("10.0.12.2", 65009), neighbor("10.9.9.9", 1)],
                networks: vec!["fel".into()],
                ..Bgp::default()
            }),
            rip: Some(Rip {
                ifaces: vec![RipIface {
                    iface: "eth7".into(),
                    passive: false,
                }],
                update: 0,
            }),
            ..Routing::default()
        };
        let n = t.node_mut(r2).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.bgp = Some(Bgp {
            asn: 65002,
            ..Bgp::default()
        });
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        for text in [
            "väntar sig AS 65009",
            "har inte r1 som BGP-granne",
            "Ingen enhet i ritningen har BGP-grannen 10.9.9.9",
            "Nätet \"fel\"",
            "har inga grannar",
            "gränssnittet \"eth7\"",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
    }

    #[test]
    fn bgp_sessioner_och_rip_grannar_tolkas() {
        let p = parse_bgp_summary(
            r#"{"ipv4Unicast":{"as":65001,"peers":{"10.0.0.2":{"remoteAs":65002,"state":"Established","peerUptime":"00:00:05","pfxRcd":2}}}}"#,
        );
        assert_eq!(
            (
                p[0].address.as_str(),
                p[0].remote_as,
                p[0].state.as_str(),
                p[0].prefixes
            ),
            ("10.0.0.2", 65002, "Established", 2)
        );
        assert!(parse_bgp_summary("% BGP instance not found").is_empty());
        let r = parse_rip_status(
            "Routing Protocol is \"rip\"\n  Routing for Networks:\n    eth1\n  Routing Information Sources:\n    \
             Gateway          BadPackets BadRoutes  Distance Last Update\n    10.0.12.2                 0         0       120   00:00:01\n  \
             Distance: (default is 120)\n",
        );
        assert_eq!(
            (r.len(), r[0].address.as_str(), r[0].last_update.as_str()),
            (1, "10.0.12.2", "00:00:01")
        );
    }

    #[test]
    fn area_tolkas() {
        assert_eq!(area_of(""), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(area_of("51"), Some(Ipv4Addr::new(0, 0, 0, 51)));
        assert_eq!(area_of("0.0.0.2"), Some(Ipv4Addr::new(0, 0, 0, 2)));
        assert_eq!(area_of("x"), None);
        assert_eq!(area_of("4294967296"), None);
    }

    #[test]
    fn utan_routing_blir_det_inga_kommandon_och_inga_falt() {
        let mut t = Topology::default();
        let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let n = t.node(r).unwrap();
        assert!(setup_argv(&t, n).is_empty() && start_argv(&t, n).is_empty());
        assert!(!serde_json::to_string(&t).unwrap().contains("routing"));
    }

    #[test]
    fn falten_sparas_och_laddas() {
        let (t, _) = lab();
        let s = serde_json::to_string(&t).unwrap();
        let back: Topology = serde_json::from_str(&s).unwrap();
        assert_eq!(back, t);
    }

    /// Triangelns två routrar, men med IPv6 bredvid (eller i stället för) IPv4.
    fn v6_lab(dual: bool) -> (Topology, NodeId, NodeId) {
        let (mut t, r1) = lab();
        let r2 = t.nodes[1].id;
        let l = t.links[0].id;
        let l = t.link_mut(l).unwrap();
        for (end, host) in [(&mut l.a, 1), (&mut l.b, 2)] {
            if !dual {
                end.iface.addrs.clear();
            }
            end.iface.addrs.push(format!("fd00:12::{host}/64"));
            end.iface.addrs.push("fe80::99/64".into());
        }
        for id in [r1, r2] {
            let n = t.node_mut(id).unwrap();
            n.ns.disable_ipv6 = false;
            n.ns.forwarding = true;
        }
        t.node_mut(r2).unwrap().name = "r2".into();
        (t, r1, r2)
    }

    fn names(t: &Topology, id: NodeId) -> Vec<&'static str> {
        configs(t, t.node(id).unwrap()).iter().map(|c| c.0).collect()
    }

    #[test]
    fn ospfv3_och_ripng_startas_bara_nar_det_finns_ipv6() {
        let (mut t, r1) = lab();
        t.node_mut(r1).unwrap().ns.routing.rip = Some(rip_defaults(&t, t.node(r1).unwrap()));
        assert_eq!(names(&t, r1), ["zebra", "ospfd", "ripd"]);

        let (mut t, r1, _) = v6_lab(true);
        t.node_mut(r1).unwrap().ns.routing.rip = Some(rip_defaults(&t, t.node(r1).unwrap()));
        assert_eq!(names(&t, r1), ["zebra", "ospfd", "ospf6d", "ripd", "ripngd"]);
        t.node_mut(r1).unwrap().ns.disable_ipv6 = true;
        assert_eq!(names(&t, r1), ["zebra", "ospfd", "ripd"]);

        let (mut t, r1, _) = v6_lab(false);
        t.node_mut(r1).unwrap().ns.routing.rip = Some(rip_defaults(&t, t.node(r1).unwrap()));
        assert_eq!(names(&t, r1), ["zebra", "ospf6d", "ripngd"]);
    }

    #[test]
    fn ospfv3_har_samma_installningar_och_harlett_router_id() {
        let (mut t, r1, _) = v6_lab(false);
        let id = derived_router_id(t.node(r1).unwrap());
        let n = t.node(r1).unwrap();
        assert_eq!(router_id(&t, n), Some(id));
        assert_eq!(router_id_hint(&t, n), Some(id));
        assert_eq!(
            ospf6d_conf(&t, n),
            format!(
                "! Nätlabb: OSPFv3 på r1.\nhostname r1\ninterface eth0\n ipv6 ospf6 area 0.0.0.1\n \
                 ipv6 ospf6 cost 5\n ipv6 ospf6 hello-interval 2\n ipv6 ospf6 dead-interval 8\n \
                 ipv6 ospf6 passive\nexit\nrouter ospf6\n ospf6 router-id {id}\n \
                 default-information originate\nexit\n"
            )
        );
        t.node_mut(r1)
            .unwrap()
            .ns
            .routing
            .ospf
            .as_mut()
            .unwrap()
            .router_id = "1.2.3.4".into();
        let n = t.node(r1).unwrap();
        assert!(ospf6d_conf(&t, n).contains("router-id 1.2.3.4"));
    }

    #[test]
    fn bgp_ipv6_familjen_och_ripng_konfigurationen() {
        let (mut t, r1, _) = v6_lab(true);
        let neighbor = |address: &str| BgpNeighbor {
            address: address.into(),
            remote_as: 65002,
            next_hop_self: false,
            ..BgpNeighbor::default()
        };
        let n = t.node_mut(r1).unwrap();
        n.ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![neighbor("10.0.12.2"), neighbor("fd00:12::2"), neighbor("fe80::1")],
                networks: vec!["10.1.0.0/24".into(), "fd00:1::5/64".into()],
                redistribute_ospf: true,
                ..Bgp::default()
            }),
            rip: Some(Rip {
                ifaces: vec![RipIface {
                    iface: "eth0".into(),
                    passive: true,
                }],
                update: 0,
            }),
            ..Routing::default()
        };
        let n = t.node(r1).unwrap();
        let c = configs(&t, n);
        let get = |d: &str| c.iter().find(|x| x.0 == d).unwrap().1.clone();
        let bgp = get("bgpd");
        assert!(!bgp.contains("fe80"), "{bgp}");
        assert!(
            bgp.ends_with(
                " address-family ipv4 unicast\n  network 10.1.0.0/24\n  redistribute ospf\n  \
                 no neighbor fd00:12::2 activate\n exit-address-family\n address-family ipv6 unicast\n  \
                 network fd00:1::/64\n  redistribute ospf6\n  neighbor fd00:12::2 activate\n \
                 exit-address-family\nexit\n"
            ),
            "{bgp}"
        );
        assert_eq!(
            get("ripngd"),
            "! Nätlabb: RIPng på r1.\nhostname r1\nrouter ripng\n network eth0\n passive-interface eth0\nexit\n"
        );
        assert_eq!(
            protocols(&["zebra", "ospfd", "ospf6d", "ripngd"]),
            "OSPF, OSPFv3, RIPng"
        );
    }

    #[test]
    fn varningar_for_ipv6_grannar_och_nat() {
        let (mut t, r1, r2) = v6_lab(true);
        let neighbor = |address: &str, remote_as| BgpNeighbor {
            address: address.into(),
            remote_as,
            next_hop_self: false,
            ..BgpNeighbor::default()
        };
        t.node_mut(r1).unwrap().ns.routing = Routing {
            bgp: Some(Bgp {
                asn: 65001,
                neighbors: vec![
                    neighbor("fd00:12::2", 65002),
                    neighbor("fd00:99::1", 65002),
                    neighbor("fe80::1", 65002),
                ],
                networks: vec!["10.1.0.0/24".into()],
                ..Bgp::default()
            }),
            ..Routing::default()
        };
        t.node_mut(r2).unwrap().ns.routing.bgp = Some(Bgp {
            asn: 65002,
            neighbors: vec![neighbor("10.0.12.1", 65001)],
            ..Bgp::default()
        });
        let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
        for text in [
            "fe80::1 i r1 är länklokal",
            "fd00:99::1 ligger inte på något nät",
            "är IPv4 men ingen BGP-granne har en IPv4-adress",
            "r2 har inte r1 som BGP-granne",
        ] {
            assert!(all.contains(text), "{text}: {all}");
        }
    }

    #[test]
    fn ipv6_grannar_tolkas() {
        let n = parse_neighbors6(
            r#"{"neighbors":[{"neighborId":"10.255.0.2","state":"Full","ifState":"DR","interfaceName":"eth1"}]}"#,
        );
        assert_eq!(
            (n[0].router_id.as_str(), n[0].state.as_str(), n[0].iface.as_str()),
            ("10.255.0.2", "Full/DR", "eth1")
        );
        let r = parse_ripng_status(
            "  Routing Information Sources:\n    Gateway          BadPackets BadRoutes  Distance Last Update\n    \
             fe80::c84c:baff:fecc:d797 \n                        0          0        120      00:00:02\n",
        );
        assert_eq!(
            (r.len(), r[0].address.as_str(), r[0].last_update.as_str()),
            (1, "fe80::c84c:baff:fecc:d797", "00:00:02")
        );
        let p = parse_bgp_summary(
            r#"{"ipv6Unicast":{"peers":{"fd00::2":{"remoteAs":65002,"state":"Established","pfxRcd":1}}}}"#,
        );
        assert_eq!((p[0].address.as_str(), p[0].prefixes), ("fd00::2", 1));
    }
}
