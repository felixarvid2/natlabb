//! MPLS med L3VPN: hur en operatör håller sina kunder isär.
//!
//! P- och PE-routrarna delar ut etiketter till varandra med LDP (FRR:s
//! `ldpd`) över ett underlag med OSPF eller IS-IS. En PE har kundens VRF med
//! en RD (route distinguisher) och RT (route target), och PE-routrarna byter
//! kundernas rutter med VPNv4 i iBGP. Ett paket genom nätet har två
//! etiketter: den yttre för vägen till den andra PE:n (den byts hopp för hopp
//! och tas bort i näst sista routern) och den inre som säger vilken VRF det
//! hör till. Två kunder kan därför ha samma adresser.
//!
//! Kärnan behöver modulerna `mpls_router` och `mpls_iptunnel`, och i varje
//! namnrymd `net.mpls.platform_labels` och `net.mpls.conf.<kort>.input` på
//! kärnnätets gränssnitt.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::frr::{self, iface_name_ok};
use crate::model::{Node, NodeId, Topology};
use crate::vrf;

pub const DEFAULT_ASN: u32 = 65000;
/// Antalet etiketter kärnan får dela ut i en namnrymd.
pub const PLATFORM_LABELS: &str = "100000";
pub const MODULES: [&str; 2] = ["mpls_router", "mpls_iptunnel"];
const MAX_PASSWORD: usize = 64;
/// Släpper igenom kundens statiska rutter men inte VRF:ens `unreachable default`,
/// som FRR 10 annars sprider till de andra PE-routrarna.
const KERNEL_MAP: &str = "NL-VPN-STATISKA";

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// MPLS-inställningarna för en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Mpls {
    /// Loopback-adressen: LDP:s och BGP:s router-id, t.ex. `10.255.0.1`.
    #[serde(default)]
    pub loopback: String,
    /// IPv6 på loopbacken, t.ex. `2001:db8:ff::1`. Med den får IPv6 etiketter
    /// (IPv6-SID med Segment Routing och IS-IS, annars LDP för IPv6) och PE-routrarna
    /// byter även kundernas IPv6-rutter (6VPE).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub loopback6: String,
    /// Gränssnitten mot andra MPLS-routrar (kärnnätet).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<String>,
    /// MD5-lösenord för LDP- och BGP-sessionerna. Tomt = inget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// AS-numret för iBGP mellan PE (0 = 65000).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asn: u32,
    /// De andra PE-routrarnas loopbackar (tomt i en P-router).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    /// Kundernas VRF:er (tomt i en P-router).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<L3Vrf>,
    /// Segment Routing i stället för LDP (utelämnat = LDP). Se `crate::sr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sr: Option<crate::sr::Sr>,
}

/// En kunds VPN i en PE.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct L3Vrf {
    /// Nodens VRF.
    pub vrf: String,
    /// Route distinguisher, t.ex. `65000:1`: gör kundens rutter unika.
    #[serde(default)]
    pub rd: String,
    /// Route targets som tas in. Tom = RD:n.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import: Vec<String>,
    /// Route targets som sätts på kundens rutter. Tom = RD:n.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub export: Vec<String>,
}

/// MPLS i en nod, om den kan köra det.
pub fn of(n: &Node) -> Option<&Mpls> {
    n.ns.routing.mpls.as_ref().filter(|_| n.creates_netns())
}

/// Har ritningen MPLS någonstans?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| of(n).is_some())
}

pub fn loopback(m: &Mpls) -> Option<Ipv4Addr> {
    m.loopback
        .trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|a| !a.is_unspecified() && !a.is_multicast() && !a.is_loopback())
}

/// IPv6-loopbacken, när den går att använda. Den kräver IS-IS som underlag
/// (OSPFv3 delar inte ut etiketter i FRR).
pub fn loopback6(n: &Node) -> Option<Ipv6Addr> {
    let m = of(n)?;
    loopback6_text(&m.loopback6).filter(|_| crate::isis::of(n).is_some() && !n.ns.disable_ipv6)
}

/// Texten som IPv6-loopback.
pub fn loopback6_text(s: &str) -> Option<Ipv6Addr> {
    s.trim().parse::<Ipv6Addr>().ok().filter(|a| {
        !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !a.is_unicast_link_local()
    })
}

fn asn(m: &Mpls) -> u32 {
    if m.asn == 0 { DEFAULT_ASN } else { m.asn }
}

/// `AS:nummer` eller `adress:nummer`, som RD och RT skrivs.
pub fn rd_ok(s: &str) -> bool {
    let Some((left, right)) = s.split_once(':') else {
        return false;
    };
    let digits = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit());
    if !digits(right) {
        return false;
    }
    if left.parse::<Ipv4Addr>().is_ok() {
        return right.parse::<u16>().is_ok();
    }
    digits(left)
        && (left.parse::<u16>().is_ok() && right.parse::<u32>().is_ok()
            || left.parse::<u32>().is_ok() && right.parse::<u16>().is_ok())
}

/// Får lösenordet stå i konfigurationen? Synliga ASCII-tecken utan blanksteg.
pub fn password_ok(s: &str) -> bool {
    s.len() <= MAX_PASSWORD && s.chars().all(|c| c.is_ascii_graphic())
}

fn password(m: &Mpls) -> Option<&str> {
    (!m.password.is_empty() && password_ok(&m.password)).then_some(m.password.as_str())
}

/// Går MPLS att bygga? EVPN eller vanlig BGP i samma router stöds inte.
fn usable(n: &Node) -> Option<(&Mpls, Ipv4Addr)> {
    let m = of(n)?;
    if n.ns.routing.evpn.is_some() || vrf::bgp_instances(n).next().is_some() {
        return None;
    }
    Some((m, loopback(m)?))
}

/// Kärnnätets gränssnitt: de valda som finns och inte ligger i en VRF.
pub fn core_ifaces(t: &Topology, n: &Node) -> Vec<String> {
    let Some(m) = of(n) else {
        return Vec::new();
    };
    let have = frr::interfaces_in(t, n, "");
    let mut seen = BTreeSet::new();
    m.ifaces
        .iter()
        .map(|i| i.trim().to_string())
        .filter(|i| iface_name_ok(i) && have.iter().any(|h| &h.0 == i) && seen.insert(i.clone()))
        .collect()
}

/// VRF:erna som går att skriva: (val, RD).
fn l3vrfs<'a>(n: &Node, m: &'a Mpls) -> Vec<(&'a L3Vrf, &'a str)> {
    let mut seen = BTreeSet::new();
    m.vrfs
        .iter()
        .filter(|v| vrf::defined(n, &v.vrf) && seen.insert(v.vrf.as_str()))
        .map(|v| (v, v.rd.trim()))
        .filter(|(_, rd)| rd_ok(rd))
        .collect()
}

/// Skickas VRF:ens rutter över MPLS? Då ska OSPF i VRF:en ta över dem.
pub fn exports(n: &Node, vrf: &str) -> bool {
    usable(n).is_some_and(|(m, _)| l3vrfs(n, m).iter().any(|(v, _)| v.vrf == vrf))
}

/// Vägen genom operatörens nät till den PE som har målet.
#[derive(Clone, Debug, PartialEq)]
pub struct Lsp {
    pub egress: NodeId,
    /// VRF:en i den PE:n.
    pub vrf: String,
    /// En adress i PE:n på kärnnätet: vägen dit bär etiketten.
    pub target: IpAddr,
    /// Segment Routing: segmenten som återstår (tomt med LDP).
    pub stack: Vec<crate::sr::Segment>,
    /// SR-policyn vägen följer (tomt utan).
    pub policy: String,
    /// SRv6: segmenten som återstår (tomt med MPLS).
    pub srv6: Vec<crate::srv6::Segment>,
}

/// Hur hoppets text börjar i vägen när paketet får etiketter.
pub const INGRESS_NOTE: &str = "MPLS in till ";
/// Och för routrarna på vägen.
pub const TRANSIT_NOTE: &str = "MPLS mot ";

impl Lsp {
    /// `labels` är etiketterna på kabeln i SR (se [`crate::sr::wire_labels`]).
    pub fn note(&self, t: &Topology, ingress: bool, route: &str, labels: &[String]) -> String {
        let pe = t.node(self.egress).map_or("?", |n| n.name.as_str());
        // Utan stapel (LDP) delar nätet ut numren först när det körs.
        let labels = if self.stack.is_empty() {
            String::new()
        } else {
            format!(" etiketter [{}]", labels.join(", "))
        };
        if !ingress {
            format!("{TRANSIT_NOTE}{pe}{labels} via {route}")
        } else if self.policy.is_empty() {
            format!("{INGRESS_NOTE}{pe} (VRF {}){labels} via {route}", self.vrf)
        } else if self.vrf.is_empty() {
            format!(
                "{INGRESS_NOTE}{pe} (SR-policy {}){labels} via {route}",
                self.policy
            )
        } else {
            format!(
                "{INGRESS_NOTE}{pe} (VRF {}, SR-policy {}){labels} via {route}",
                self.vrf, self.policy
            )
        }
    }
}

/// Ligger `ip` på nätet `a` (`10.1.2.1/24`)? Ger prefixlängden.
fn covers(a: &str, ip: IpAddr) -> Option<u8> {
    if let IpAddr::V6(ip) = ip {
        let (net, len) = frr::prefix6_of(a)?;
        let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
        return (u128::from(ip) & mask == u128::from(net) & mask).then_some(len);
    }
    let (IpAddr::V4(ip), Some((net, len))) = (ip, frr::prefix_of(a)) else {
        return None;
    };
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    (u32::from(ip) & mask == u32::from(net)).then_some(len)
}

/// Rutten ritningens VPNv4 ger i PE:n `pe` för VRF:en `vrf`: den PE bland
/// grannarna, med en VRF vars RT tas in, som har det mest specifika nätet.
/// Anslutna nät och statiska rutter räknas.
pub fn vpn_route(t: &Topology, pe: NodeId, vrf: &str, dst: IpAddr) -> Option<Lsp> {
    let n = t.node(pe)?;
    let (m, lo) = usable(n)?;
    let local = l3vrfs(n, m).into_iter().find(|(v, _)| v.vrf == vrf)?;
    let targets = |list: &[String], rd: &str| -> BTreeSet<String> {
        if list.is_empty() {
            BTreeSet::from([rd.to_string()])
        } else {
            list.iter().map(|x| x.trim().to_string()).collect()
        }
    };
    let import = targets(&local.0.import, local.1);
    let peers: BTreeSet<Ipv4Addr> = m.peers.iter().filter_map(|p| p.trim().parse().ok()).collect();
    let mut best: Option<(u8, Lsp)> = None;
    for o in t.nodes.iter().filter(|o| o.id != pe) {
        let Some((om, olo)) = usable(o) else { continue };
        let back = om.peers.iter().any(|p| p.trim().parse() == Ok(lo));
        if !peers.contains(&olo) || !back {
            continue;
        }
        let six = dst.is_ipv6();
        if six && (loopback6(n).is_none() || loopback6(o).is_none()) {
            continue;
        }
        let core = core_ifaces(t, o);
        let Some(target) = frr::interfaces_in(t, o, "")
            .into_iter()
            .filter(|i| core.contains(&i.0))
            .flat_map(|i| i.1)
            .find_map(|a| a.trim().split('/').next()?.parse::<IpAddr>().ok())
        else {
            continue;
        };
        for (v, rd) in l3vrfs(o, om) {
            if targets(&v.export, rd).is_disjoint(&import) {
                continue;
            }
            let connected = frr::interfaces_in(t, o, &v.vrf).into_iter().flat_map(|i| i.1);
            let routed =
                o.ns.routes
                    .iter()
                    .filter(|r| r.vrf == v.vrf)
                    .map(|r| r.dest.clone());
            for len in connected.chain(routed).filter_map(|a| covers(&a, dst)) {
                if best.as_ref().is_none_or(|b| len > b.0) {
                    let (stack, policy) = crate::sr::stack(t, n, o.id, vrf, dst.is_ipv6());
                    let lsp = Lsp {
                        egress: o.id,
                        vrf: v.vrf.clone(),
                        target,
                        stack,
                        policy,
                        srv6: Vec::new(),
                    };
                    best = Some((len, lsp));
                }
            }
        }
    }
    best.map(|x| x.1)
}

/// Det MPLS får när det slås på: alla gränssnitt utanför VRF:erna med en
/// adress. Loopbacken anger användaren.
pub fn defaults(t: &Topology, n: &Node) -> Mpls {
    Mpls {
        ifaces: frr::interfaces_in(t, n, "")
            .into_iter()
            .filter(|(name, addrs)| iface_name_ok(name) && addrs.iter().any(|a| !a.trim().is_empty()))
            .map(|x| x.0)
            .collect(),
        ..Mpls::default()
    }
}

/// Kommandona för datorn själv: kärnmodulerna.
pub fn module_argv() -> Vec<Vec<String>> {
    MODULES
        .iter()
        .map(|m| vec!["modprobe".to_string(), m.to_string()])
        .collect()
}

/// Kommandona (utan `ip netns exec`) i nodens namnrymd, före FRR: loopbacken
/// och kärnans MPLS-inställningar.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let Some((_, lo)) = usable(n) else {
        return Vec::new();
    };
    let words = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let labels = format!("net.mpls.platform_labels={PLATFORM_LABELS}");
    let mut out = vec![
        words(&["ip", "addr", "replace", &format!("{lo}/32"), "dev", "lo"]),
        words(&["sysctl", "-w", &labels]),
    ];
    if let Some(lo6) = loopback6(n) {
        out.push(words(&[
            "ip",
            "-6",
            "addr",
            "replace",
            &format!("{lo6}/128"),
            "dev",
            "lo",
            "nodad",
        ]));
    }
    for i in core_ifaces(t, n) {
        // Med snedstreck, för namn som `eth0.10` har en punkt.
        out.push(words(&["sysctl", "-w", &format!("net/mpls/conf/{i}/input=1")]));
    }
    out
}

fn host_name(n: &Node) -> String {
    n.name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect()
}

/// `ldpd.conf`. Med lösenord gäller det alla andra MPLS-routrar i ritningen.
pub fn ldpd_conf(t: &Topology, n: &Node) -> Option<String> {
    let (m, lo) = usable(n)?;
    let ifaces = core_ifaces(t, n);
    if ifaces.is_empty() || m.sr.is_some() {
        return None;
    }
    let name = host_name(n);
    let mut out = format!("! Nätlabb: LDP på {name}.\nhostname {name}\nmpls ldp\n router-id {lo}\n");
    if let Some(p) = password(m) {
        let others: BTreeSet<Ipv4Addr> = t
            .nodes
            .iter()
            .filter(|o| o.id != n.id)
            .filter_map(|o| of(o).and_then(loopback))
            .collect();
        for o in others {
            out.push_str(&format!(" neighbor {o} password {p}\n"));
        }
    }
    out.push_str(&format!(
        " address-family ipv4\n  discovery transport-address {lo}\n"
    ));
    for i in &ifaces {
        out.push_str(&format!("  interface {i}\n  exit\n"));
    }
    out.push_str(" exit-address-family\n");
    if let Some(lo6) = loopback6(n) {
        out.push_str(&format!(
            " address-family ipv6\n  discovery transport-address {lo6}\n"
        ));
        for i in core_ifaces(t, n) {
            out.push_str(&format!("  interface {i}\n  exit\n"));
        }
        out.push_str(" exit-address-family\n");
    }
    out.push_str("exit\n");
    Some(out)
}

/// `bgpd.conf` för en PE: VPNv4 mot de andra PE-routrarna och en instans per
/// VRF. `None` för en P-router.
pub fn bgpd_conf(t: &Topology, n: &Node) -> Option<String> {
    let (m, lo) = usable(n)?;
    let vrfs = l3vrfs(n, m);
    let peers: BTreeSet<Ipv4Addr> = m
        .peers
        .iter()
        .filter_map(|p| p.trim().parse().ok())
        .filter(|p| *p != lo)
        .collect();
    if vrfs.is_empty() && peers.is_empty() {
        return None;
    }
    let (name, asn) = (host_name(n), asn(m));
    let imports: Vec<(String, Vec<String>)> = vrfs
        .iter()
        .map(|(v, rd)| {
            let mut ok: Vec<String> = v
                .import
                .iter()
                .map(|x| x.trim().to_string())
                .filter(|x| rd_ok(x))
                .collect();
            if ok.is_empty() {
                ok.push(rd.to_string());
            }
            (v.vrf.clone(), ok)
        })
        .collect();
    let color = crate::sr::bgp_color(t, n, &imports);
    let mut out = format!(
        "! Nätlabb: BGP VPNv4 på {name}.\nhostname {name}\nrouter bgp {asn}\n bgp router-id {lo}\n \
         no bgp default ipv4-unicast\n"
    );
    for p in &peers {
        out.push_str(&format!(
            " neighbor {p} remote-as {asn}\n neighbor {p} update-source {lo}\n neighbor {p} timers connect 5\n"
        ));
        if let Some(pw) = password(m) {
            out.push_str(&format!(" neighbor {p} password {pw}\n"));
        }
    }
    out.push_str(" address-family ipv4 vpn\n");
    for p in &peers {
        out.push_str(&format!(
            "  neighbor {p} activate\n  neighbor {p} send-community extended\n"
        ));
        if color.peers.contains(p) {
            out.push_str(&format!(
                "  neighbor {p} route-map {} in\n",
                crate::sr::BgpColor::map(*p)
            ));
        }
    }
    out.push_str(" exit-address-family\n");
    // 6VPE: kundernas IPv6-rutter (VPNv6) över samma sessioner.
    let six = loopback6(n).is_some();
    if six {
        out.push_str(" address-family ipv6 vpn\n");
        for p in &peers {
            out.push_str(&format!(
                "  neighbor {p} activate\n  neighbor {p} send-community extended\n"
            ));
            if color.peers.contains(p) {
                out.push_str(&format!(
                    "  neighbor {p} route-map {} in\n",
                    crate::sr::BgpColor::map(*p)
                ));
            }
        }
        out.push_str(" exit-address-family\n");
    }
    out.push_str("exit\n");
    for (v, rd) in &vrfs {
        let targets = |list: &[String]| {
            let ok: Vec<&str> = list.iter().map(|x| x.trim()).filter(|x| rd_ok(x)).collect();
            if ok.is_empty() {
                rd.to_string()
            } else {
                ok.join(" ")
            }
        };
        out.push_str(&format!("router bgp {asn} vrf {}\n bgp router-id {lo}\n", v.vrf));
        let ospf =
            n.ns.routing
                .vrfs
                .iter()
                .any(|r| r.vrf == v.vrf && r.ospf.is_some());
        for family in [Some("ipv4"), six.then_some("ipv6")].into_iter().flatten() {
            out.push_str(&format!(
                " address-family {family} unicast\n  redistribute connected\n  \
                 redistribute kernel route-map {KERNEL_MAP}{}\n",
                if family == "ipv6" { "6" } else { "" }
            ));
            if ospf {
                out.push_str(if family == "ipv6" {
                    "  redistribute ospf6\n"
                } else {
                    "  redistribute ospf\n"
                });
            }
            out.push_str(&format!(
                "  label vpn export auto\n  rd vpn export {rd}\n  rt vpn import {}\n  rt vpn export {}\n  \
                 export vpn\n  import vpn\n exit-address-family\n",
                targets(&v.import),
                targets(&v.export)
            ));
        }
        out.push_str("exit\n");
    }
    if !vrfs.is_empty() {
        out.push_str(&format!(
            "route-map {KERNEL_MAP} deny 10\n match ip next-hop type blackhole\nexit\n\
             route-map {KERNEL_MAP} permit 20\nexit\n"
        ));
        if six {
            out.push_str(&format!(
                "route-map {KERNEL_MAP}6 deny 10\n match ipv6 next-hop type blackhole\nexit\n\
                 route-map {KERNEL_MAP}6 permit 20\nexit\n"
            ));
        }
    }
    out.push_str(&color.global);
    Some(out)
}

/// Loopbacken som underlaget (OSPF eller IS-IS) ska annonsera.
pub fn underlay_loopback(n: &Node) -> Option<Ipv4Addr> {
    of(n).and_then(loopback)
}

/// `ip -j route` skriver en MPLS-rutt med två `dst`-nycklar (målet och sedan
/// etiketterna). Den andra döps om, så att målet inte försvinner när texten
/// tolkas.
pub fn fix_route_json(json: &str) -> Cow<'_, str> {
    if json.contains(r#""encap":"mpls","dst":"#) {
        Cow::Owned(json.replace(r#""encap":"mpls","dst":"#, r#""encap":"mpls","labels":"#))
    } else {
        Cow::Borrowed(json)
    }
}

// ------------------------------------------------------------------ live

/// Skriptet som frågar nodens `ldpd`, `zebra` och `bgpd`: `$1` är katalogen.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser MPLS-läget från nodens FRR.
show() {
    VTYSH_PAGER=cat vtysh --vty_socket "$1" -c "$2"
}
show "$1" "show mpls ldp neighbor json"
echo "--- lfib ---"
show "$1" "show mpls table json"
echo "--- vpn ---"
show "$1" "show bgp ipv4 vpn json"
show "$1" "show bgp ipv6 vpn json"
true
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    ["sh", "-c", show_script(), frr::SHOW_NAME, &frr::node_dir(node)]
        .map(String::from)
        .to_vec()
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct LdpNeighbor {
    pub router_id: String,
    /// `OPERATIONAL` när sessionen är uppe.
    pub state: String,
    pub uptime: String,
}

/// En rad i LFIB (kärnans etikettabell).
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub in_label: u64,
    /// Utgående etiketter. Tom = etiketten tas bort.
    pub out_labels: String,
    /// Nästa hopp eller VRF:ens namn.
    pub next: String,
    /// `LDP`, `BGP` ...
    pub from: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct VpnRoute {
    pub rd: String,
    pub prefix: String,
    /// Den andra PE:ns loopback, tom för en lokal rutt.
    pub next_hop: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Live {
    pub neighbors: Vec<LdpNeighbor>,
    pub lfib: Vec<Label>,
    pub routes: Vec<VpnRoute>,
    /// Segment Routing: policyerna.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<crate::sr::PolicyState>,
    /// Segment Routing: routrarnas nod-SID.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sids: Vec<crate::sr::Sid>,
}

/// Det första JSON-objektet i texten.
fn object(text: &str) -> serde_json::Value {
    text.find('{')
        .and_then(|at| {
            serde_json::Deserializer::from_str(&text[at..])
                .into_iter::<serde_json::Value>()
                .next()?
                .ok()
        })
        .unwrap_or_default()
}

/// Tolkar utskriften av [`show_script`].
pub fn parse_show(out: &str) -> Live {
    let (out, policy) = out.split_once("--- policy ---").unwrap_or((out, ""));
    let (ldp, rest) = out.split_once("--- lfib ---").unwrap_or((out, ""));
    let (lfib, vpn) = rest.split_once("--- vpn ---").unwrap_or((rest, ""));
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
    let mut live = Live {
        policies: crate::sr::parse_policies(policy),
        ..Live::default()
    };
    for x in object(ldp)["neighbors"].as_array().into_iter().flatten() {
        live.neighbors.push(LdpNeighbor {
            router_id: text(x, "neighborId"),
            state: text(x, "state"),
            uptime: text(x, "upTime"),
        });
    }
    for e in object(lfib).as_object().into_iter().flat_map(|m| m.values()) {
        let Some(in_label) = e["inLabel"].as_u64() else {
            continue;
        };
        for h in e["nexthops"].as_array().into_iter().flatten() {
            let out_labels = h["outLabelStack"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_u64())
                // 3 = implicit null: etiketten tas bort.
                .filter(|x| *x != 3)
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let next = Some(text(h, "nexthop"))
                .filter(|x| !x.is_empty())
                .unwrap_or_else(|| text(h, "interface"));
            live.lfib.push(Label {
                in_label,
                out_labels,
                next,
                from: text(h, "type"),
            });
        }
    }
    // Ett JSON-svar för IPv4 och ett för IPv6.
    let answers = vpn.match_indices("\n{").map(|(at, _)| &vpn[at..]);
    for answer in answers {
        let rds = object(answer)["routes"]["routeDistinguishers"].clone();
        for (rd, prefixes) in rds.as_object().into_iter().flatten() {
            for (prefix, paths) in prefixes.as_object().into_iter().flatten() {
                let ip = paths[0]["nexthops"][0]["ip"].as_str().unwrap_or_default();
                live.routes.push(VpnRoute {
                    rd: rd.clone(),
                    prefix: prefix.clone(),
                    next_hop: if ip == "0.0.0.0" || ip == "::" {
                        String::new()
                    } else {
                        ip.into()
                    },
                });
            }
        }
    }
    live.neighbors.sort_by(|a, b| a.router_id.cmp(&b.router_id));
    live.lfib.sort_by_key(|x| x.in_label);
    live.routes
        .sort_by(|a, b| (&a.rd, &a.prefix).cmp(&(&b.rd, &b.prefix)));
    live
}

// ------------------------------------------------------------------ kontroll

/// Fel (`true`) och varningar om MPLS.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    let mut loopbacks: BTreeMap<Ipv4Addr, &str> = BTreeMap::new();
    let mut loopbacks6: BTreeMap<Ipv6Addr, &str> = BTreeMap::new();
    let owned: BTreeSet<Ipv4Addr> = t.nodes.iter().filter_map(of).filter_map(loopback).collect();
    for n in &t.nodes {
        let Some(m) = &n.ns.routing.mpls else { continue };
        let name = &n.name;
        let mut push = |error: bool, text: String| out.push((error, n.id, text));
        if !n.creates_netns() {
            push(
                true,
                format!("MPLS kräver en router med egen namnrymd, inte `{name}`."),
            );
            continue;
        }
        if n.ns.routing.evpn.is_some() || vrf::bgp_instances(n).next().is_some() {
            push(
                true,
                format!(
                    "`{name}` har MPLS tillsammans med EVPN eller vanlig BGP, vilket inte stöds. MPLS sköter sin egen BGP."
                ),
            );
        }
        match loopback(m) {
            None => push(
                true,
                format!("MPLS i `{name}` behöver en loopback-adress, t.ex. 10.255.0.1."),
            ),
            Some(lo) => {
                if let Some(other) = loopbacks.insert(lo, name) {
                    push(
                        true,
                        format!("`{name}` och `{other}` har samma loopback-adress ({lo})."),
                    );
                }
            }
        }
        if !n.ns.forwarding {
            push(
                false,
                format!("`{name}` kör MPLS men vidarebefordrar inte trafik."),
            );
        }
        if !m.loopback6.trim().is_empty() {
            match loopback6_text(&m.loopback6) {
                None => push(
                    true,
                    format!("MPLS i `{name}`: IPv6-loopbacken ska vara en adress som 2001:db8:ff::1."),
                ),
                Some(a) => {
                    if let Some(other) = loopbacks6.insert(a, name) {
                        push(
                            true,
                            format!("`{name}` och `{other}` har samma IPv6-loopback ({a})."),
                        );
                    }
                }
            }
            if crate::isis::of(n).is_none() {
                push(
                    true,
                    format!(
                        "IPv6 med etiketter i `{name}` kräver IS-IS: OSPFv3 delar inte ut etiketter i FRR. Byt till IS-IS eller töm IPv6-loopbacken."
                    ),
                );
            }
            if n.ns.disable_ipv6 {
                push(
                    true,
                    format!("`{name}` har en IPv6-loopback men IPv6 är avstängt i enheten."),
                );
            }
        }
        if !password_ok(&m.password) {
            push(
                false,
                format!(
                    "MPLS-lösenordet i `{name}` får bara ha synliga ASCII-tecken utan blanksteg (högst {MAX_PASSWORD}), så det utelämnas."
                ),
            );
        }
        if m.ifaces.is_empty() {
            push(
                false,
                format!("MPLS i `{name}` har inga gränssnitt mot kärnnätet."),
            );
        }
        let have = frr::interfaces_in(t, n, "");
        let underlay: BTreeSet<&str> =
            n.ns.routing
                .ospf
                .iter()
                .flat_map(|o| &o.ifaces)
                .map(|i| i.iface.trim())
                .chain(
                    n.ns.routing
                        .isis
                        .iter()
                        .flat_map(|o| &o.ifaces)
                        .map(|i| i.iface.trim()),
                )
                .collect();
        for i in &m.ifaces {
            let i = i.trim();
            if !have.iter().any(|h| h.0 == i) {
                push(
                    true,
                    format!("MPLS i `{name}`: det finns inget gränssnitt {i} utanför VRF:erna."),
                );
            } else if !underlay.contains(i) && m.sr.is_some() {
                push(
                    false,
                    format!(
                        "MPLS i `{name}` använder {i}, men varken OSPF eller IS-IS gör det: Segment Routing får ingen väg till grannen."
                    ),
                );
            } else if !underlay.contains(i) {
                push(
                    false,
                    format!(
                        "MPLS i `{name}` använder {i}, men varken OSPF eller IS-IS gör det: LDP får ingen väg till grannen."
                    ),
                );
            }
        }
        for p in &m.peers {
            match p.trim().parse::<Ipv4Addr>() {
                Err(_) => push(
                    true,
                    format!("PE-grannen \"{p}\" i `{name}` är ingen IPv4-adress."),
                ),
                Ok(a) if !owned.contains(&a) => push(
                    false,
                    format!("PE-grannen {a} i `{name}` är ingen annan routers loopback."),
                ),
                Ok(_) => {}
            }
        }
        if !m.vrfs.is_empty() && m.peers.is_empty() {
            push(false, format!("`{name}` har kund-VRF:er men inga PE-grannar."));
        }
        let mut seen = BTreeSet::new();
        let mut rds = BTreeSet::new();
        for v in &m.vrfs {
            let vrf_name = &v.vrf;
            if !vrf::defined(n, vrf_name) {
                push(true, format!("MPLS i `{name}`: VRF:en `{vrf_name}` finns inte."));
            }
            if !seen.insert(vrf_name) {
                push(
                    true,
                    format!("`{name}` har VRF:en `{vrf_name}` två gånger i MPLS."),
                );
            }
            let rd = v.rd.trim();
            if !rd_ok(rd) {
                push(
                    true,
                    format!("VRF:en `{vrf_name}` i `{name}` behöver en RD som 65000:1."),
                );
            } else if !rds.insert(rd) {
                push(true, format!("`{name}` har RD {rd} två gånger."));
            }
            for x in v.import.iter().chain(&v.export) {
                if !rd_ok(x.trim()) {
                    push(true, format!("RT \"{x}\" i `{name}` ska skrivas som 65000:1."));
                }
            }
            if n.ns
                .routing
                .vrfs
                .iter()
                .any(|r| r.vrf == *vrf_name && r.bgp.is_some())
            {
                push(
                    true,
                    format!(
                        "VRF:en `{vrf_name}` i `{name}` har egen BGP, vilket inte går tillsammans med MPLS. Använd OSPF eller statiska rutter mot kunden."
                    ),
                );
            }
        }
    }
    out.extend(crate::sr::problems(t));
    out
}

#[cfg(test)]
mod tests;
