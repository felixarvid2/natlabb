//! Paketflöde: hur ett ping rör sig genom nätet, steg för steg.
//!
//! `simulate_ping` bygger på `pathtrace::trace` (som avgör routing, gatewayer,
//! vidarebefordran och var paketet stannar) och expanderar vägen till en lista
//! `Step`: ARP-fråga och ARP-svar, Ethernet-ramar med MAC-adresser, switchens
//! MAC-inlärning och flödning, 802.1Q-taggar på trunkar, routerns TTL och
//! omskrivna MAC-adresser, källNAT och portvidarebefordran (DNAT), brandväggens
//! regel eller zon i `forward`-kedjan, VXLAN-inkapsling, ICMP Echo Request och
//! Echo Reply, och om något stoppas: var och varför.
//!
//! Det här är en **pedagogisk simulering** av hur paketet bör gå enligt
//! ritningen (`Source::Simulation`). MAC-adresserna är påhittade men fasta
//! (`02:00:..`) om inte ett avläst `LiveState` har riktiga, då sätts
//! `Flow::observed_macs`. `observed_from_capture` tolkar i stället text från
//! `tcpdump -e -n -tt` (en riktig ping) till samma sorts steg med
//! `Source::Observed`, så att fönstret kan visa verklig trafik på samma sätt.
//!
//! Inget här ritar något eller kör något: allt är rena funktioner på modellen.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Result, bail};

use crate::addressing;
use crate::inspect::LiveState;
use crate::model::{
    Endpoint, FirewallAction, Iface, LinkId, NodeId, NodeKind, ServiceEngine, Topology, VlanMode, Vxlan,
};
use crate::pathtrace::{self, Finding, GreInfo, Hop, Outcome, Problem, Trace, TunnelAction};

pub const BROADCAST_MAC: &str = "ff:ff:ff:ff:ff:ff";
pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
pub const ETH_IPV6: u16 = 0x86dd;
pub const PROTO_ICMPV6: u8 = 58;
pub const ETH_VLAN: u16 = 0x8100;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_UDP: u8 = 17;
/// IP-protokollet för ESP (IPsec).
pub const PROTO_ESP: u8 = 50;
/// Ping-id och start-TTL i simuleringen.
const PING_ID: u16 = 1234;
const START_TTL: u8 = 64;

/// Är flödet påhittat av programmet eller sett i verklig trafik?
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Pedagogisk simulering utifrån ritningen.
    Simulation,
    /// Tolkad fångst från det byggda nätet.
    Observed,
}

/// Lager 2 (switchning, MAC) eller lager 3 (routing, IP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layer {
    L2,
    L3,
}

#[derive(Clone, Debug, PartialEq)]
pub enum StepKind {
    ArpRequest,
    ArpReply,
    /// Avsändaren hade redan svaret i ARP-cachen.
    ArpCached,
    /// En ram på en kabel (i simuleringen: ICMP-ramen).
    Frame,
    /// Switchen lär sig en käll-MAC.
    SwitchLearn,
    /// Switchen kan inte målets MAC (eller det är broadcast) och skickar ut på alla portar i VLAN:et.
    SwitchFlood,
    /// Switchen kan målets MAC och skickar bara ut på en port.
    SwitchForward,
    /// En 802.1Q-tagg läggs på.
    VlanTag,
    /// En 802.1Q-tagg tas bort.
    VlanUntag,
    /// Routern slår upp målet, minskar TTL och skriver om MAC-adresserna.
    Route,
    /// NAT skriver om käll- eller måladressen i IP-rubriken.
    Nat,
    /// Brandväggens regel (eller zon) i `forward`-kedjan avgör paketet.
    Firewall,
    /// Ramen kapslas in i VXLAN (UDP) över underlay.
    VxlanEncap,
    /// En MPLS-etikett läggs på, byts eller tas bort.
    Mpls,
    /// SRv6:s yttre huvud sätts på, byts eller tas bort.
    Srv6,
    /// Ramen packas upp ur VXLAN.
    VxlanDecap,
    /// Paketet kapslas in i en VPN-tunnel (WireGuard eller OpenVPN i UDP, IPsec i ESP).
    VpnEncap,
    /// Paketet packas upp ur en VPN-tunnel.
    VpnDecap,
    /// Echo Request skapas (eller syns i en fångst).
    IcmpEchoRequest,
    /// Echo Reply skapas (eller syns i en fångst).
    IcmpEchoReply,
    /// Paketet stoppas.
    Drop {
        reason: String,
    },
    /// Paketet kom fram till en dator.
    Deliver,
}

/// Var ett steg sker: i en nod eller på en kabel (dit en punkt kan animeras).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Node(NodeId),
    Link {
        link: LinkId,
        from_node: NodeId,
        to_node: NodeId,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct EthHdr {
    pub src_mac: String,
    pub dst_mac: String,
    /// 802.1Q-tagg på kabeln (med QinQ den yttre, 802.1ad).
    pub vlan: Option<u16>,
    /// Kundens egen tagg innanför den yttre (QinQ).
    pub cvlan: Option<u16>,
    /// Typen i klartext efter eventuell tagg (0x0800 IPv4, 0x0806 ARP).
    pub ethertype: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ArpHdr {
    /// 1 = request, 2 = reply.
    pub op: u16,
    pub sender_ip: IpAddr,
    pub sender_mac: String,
    pub target_ip: IpAddr,
    pub target_mac: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IpHdr {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    /// 1 = ICMP, 17 = UDP.
    pub proto: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IcmpHdr {
    /// 8 = Echo Request, 0 = Echo Reply.
    pub type_: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct VxlanHdr {
    pub vni: u32,
    pub udp_src: u16,
    pub udp_dst: u16,
}

/// UDP-rubriken som en VPN-tunnel lägger runt paketet.
#[derive(Clone, Debug, PartialEq)]
pub struct VpnHdr {
    pub engine: ServiceEngine,
    pub udp_src: u16,
    pub udp_dst: u16,
    /// GRE (IP-protokoll 47, eller ESP med IPsec) i stället för en VPN-motor.
    pub gre: Option<GreInfo>,
}

impl VpnHdr {
    /// Kapslar tunneln in i ESP (IPsec) i stället för UDP? Då är portarna 0.
    pub fn is_esp(&self) -> bool {
        self.engine == ServiceEngine::Strongswan
    }
}

/// IP-protokollet för GRE.
const PROTO_GRE: u8 = 47;

/// IP-protokollet för det yttre paketet: ESP för IPsec, annars UDP.
fn outer_proto(e: ServiceEngine) -> u8 {
    if e == ServiceEngine::Strongswan {
        PROTO_ESP
    } else {
        PROTO_UDP
    }
}

/// Motorns namn med bindestreck, som i "WireGuard-paketet".
fn tunnel_name(e: ServiceEngine) -> String {
    if e == ServiceEngine::Strongswan {
        return "IPsec (ESP)-".to_string();
    }
    format!("{}-", e.label())
}

/// Hur det yttre paketet beskrivs på kabeln: "UDP från A:p till B:q" eller
/// "ESP (IP-protokoll 50) från A till B".
fn outer_text(t: &pathtrace::Tunnel, src_port: u16) -> String {
    if let Some(g) = t.gre {
        return gre_text(g, t.local, t.remote);
    }
    if t.engine == ServiceEngine::Strongswan {
        format!(
            "ESP, IP-protokoll {PROTO_ESP}, från {} till {}",
            t.local, t.remote
        )
    } else {
        format!("UDP från {}:{src_port} till {}:{}", t.local, t.remote, t.port)
    }
}

/// Det yttre paketet för en GRE-tunnel.
fn gre_text(g: GreInfo, local: Ipv4Addr, remote: Ipv4Addr) -> String {
    let key = if g.key != 0 {
        format!(" med nyckel {}", g.key)
    } else {
        String::new()
    };
    if g.ipsec {
        format!("ESP, IP-protokoll {PROTO_ESP}, från {local} till {remote}, med GRE{key} inuti")
    } else {
        format!("GRE, IP-protokoll {PROTO_GRE}{key}, från {local} till {remote}")
    }
}

/// Protokollnumret i det yttre paketet.
fn outer_of(e: ServiceEngine, gre: Option<GreInfo>) -> u8 {
    match gre {
        Some(g) if !g.ipsec => PROTO_GRE,
        _ => outer_proto(e),
    }
}

/// De yttre rubrikerna för ett paket i en VPN-tunnel, med den inre ramen i
/// `inner`.
fn vpn_headers(t: &pathtrace::Tunnel, macs: (String, String), inner: Headers) -> Headers {
    Headers {
        eth: Some(EthHdr {
            src_mac: macs.0,
            dst_mac: macs.1,
            vlan: None,
            cvlan: None,
            ethertype: ETH_IPV4,
        }),
        ip: Some(IpHdr {
            src: t.local.into(),
            dst: t.remote.into(),
            ttl: START_TTL,
            proto: outer_of(t.engine, t.gre),
        }),
        vpn: Some(VpnHdr {
            engine: t.engine,
            udp_src: if t.engine == ServiceEngine::Strongswan || t.gre.is_some() {
                0
            } else {
                49152
            },
            udp_dst: t.port,
            gre: t.gre,
        }),
        inner: Some(Box::new(inner)),
        ..Headers::default()
    }
}

/// Rubrikerna som sitter på ramen i ett steg. Vid VXLAN är `eth`/`ip` de yttre
/// och den inkapslade ramen ligger i `inner`.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Headers {
    pub eth: Option<EthHdr>,
    pub arp: Option<ArpHdr>,
    pub ip: Option<IpHdr>,
    pub icmp: Option<IcmpHdr>,
    pub vxlan: Option<VxlanHdr>,
    pub vpn: Option<VpnHdr>,
    /// MPLS-etiketterna på ramen, den yttre först.
    pub mpls: Vec<String>,
    /// SRv6: segmenten i paketets yttre huvud, det aktiva först.
    pub srv6: Vec<String>,
    pub inner: Option<Box<Headers>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub kind: StepKind,
    pub at: Location,
    pub layer: Layer,
    pub headers: Headers,
    /// En mening på svenska om vad som händer.
    pub text: String,
    /// Switchens MAC-tabell efter steget (nod, [(mac, port, vlan)]).
    pub mac_table_after: Option<(NodeId, MacTable)>,
    /// Vid flödning: portarna ramen skickas ut på.
    pub flood_ports: Vec<String>,
    /// Tid i sekunder från första paketet (bara i observerade flöden).
    pub t_secs: Option<f64>,
}

impl Step {
    pub(crate) fn new(kind: StepKind, at: Location, layer: Layer, headers: Headers, text: String) -> Step {
        Step {
            kind,
            at,
            layer,
            headers,
            text,
            mac_table_after: None,
            flood_ports: Vec::new(),
            t_secs: None,
        }
    }

    /// Kort etikett till punkten på ritytan: `ARP`, `ICMP`, `VXLAN` ...
    pub fn packet_label(&self) -> &'static str {
        match self.kind {
            StepKind::ArpRequest | StepKind::ArpReply | StepKind::ArpCached => {
                if self.is_nd() {
                    "ND"
                } else {
                    "ARP"
                }
            }
            StepKind::Nat => "NAT",
            StepKind::Firewall => "FW",
            StepKind::VxlanEncap | StepKind::VxlanDecap => "VXLAN",
            StepKind::VpnEncap | StepKind::VpnDecap => "VPN",
            StepKind::Mpls => "MPLS",
            StepKind::Srv6 => "SRv6",
            _ if !self.headers.mpls.is_empty() => "MPLS",
            _ if self.headers.vpn.is_some() => "VPN",
            _ if self.headers.vxlan.is_some() => "VXLAN",
            _ if self.headers.arp.is_some() && self.is_nd() => "ND",
            _ if self.headers.arp.is_some() => "ARP",
            _ if self.headers.ip.as_ref().is_some_and(|ip| ip.proto == 6) => "TCP",
            _ => "ICMP",
        }
    }

    /// Gäller steget IPv6-grannupptäckten (ND) i stället för ARP?
    pub fn is_nd(&self) -> bool {
        self.headers.arp.as_ref().is_some_and(|a| a.target_ip.is_ipv6())
    }

    /// Är steget en ram som rör sig längs en kabel?
    pub fn is_on_link(&self) -> bool {
        matches!(self.at, Location::Link { .. })
    }
}

/// Ett helt flöde: stegen, varifrån det kommer och vad det blev.
#[derive(Clone, Debug, PartialEq)]
pub struct Flow {
    pub steps: Vec<Step>,
    pub source: Source,
    pub summary: String,
    pub findings: Vec<Finding>,
    /// MAC-adresserna kommer från det byggda nätet (inte påhittade).
    pub observed_macs: bool,
    pub from: NodeId,
    pub to_ip: String,
    /// Kom svaret tillbaka till avsändaren?
    pub delivered: bool,
}

impl Flow {
    /// Platsen paketet stoppades på, om det stoppades.
    pub fn dropped_at(&self) -> Option<Location> {
        self.steps
            .iter()
            .find(|s| matches!(s.kind, StepKind::Drop { .. }))
            .map(|s| s.at)
    }

    pub fn count(&self, pred: impl Fn(&StepKind) -> bool) -> usize {
        self.steps.iter().filter(|s| pred(&s.kind)).count()
    }
}

// ---------------------------------------------------------------- MAC-adresser

/// Påhittad men fast MAC-adress för (nod, gränssnitt).
pub fn fake_mac(node: NodeId, ifname: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for b in ifname.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    format!(
        "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
        (node >> 8) & 0xff,
        node & 0xff,
        (h >> 8) & 0xff,
        h & 0xff
    )
}

fn endpoint(t: &Topology, link: LinkId, node: NodeId) -> Option<&crate::model::Endpoint> {
    t.link(link)?.ends_for(node).map(|(e, _)| e)
}

/// Gränssnittets namn i kärnan på `node`s sida av länken (switchport, `eth0` ...).
fn kernel_ifname(t: &Topology, link: LinkId, node: NodeId) -> String {
    let Some(l) = t.link(link) else {
        return String::new();
    };
    let Some((ep, peer)) = l.ends_for(node) else {
        return String::new();
    };
    match t.node(node).map(|n| n.kind) {
        Some(NodeKind::Vm | NodeKind::Azure | NodeKind::Aws) => "eth0".into(),
        _ => t
            .placement(ep, peer)
            .map(|p| p.ifname)
            .unwrap_or_else(|| ep.iface.name.clone()),
    }
}

fn parse_addrs(v: &[String]) -> Vec<(IpAddr, u8)> {
    v.iter()
        .filter_map(|a| {
            let (ip, len) = a.trim().split_once('/')?;
            Some((ip.trim().parse().ok()?, len.trim().parse().ok()?))
        })
        .collect()
}

fn same_net(a: (IpAddr, u8), b: IpAddr) -> bool {
    match (a.0, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => {
            let m = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(a.1)))
                .unwrap_or(0);
            u32::from(x) & m == u32::from(y) & m
        }
        (IpAddr::V6(x), IpAddr::V6(y)) => {
            let m = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(a.1)))
                .unwrap_or(0);
            u128::from(x) & m == u128::from(y) & m
        }
        _ => false,
    }
}

/// Mål-MAC för en grannfråga: ARP går som broadcast, IPv6-grannupptäckten
/// (ND) till målets "solicited-node"-multicast.
fn resolve_mac(target: IpAddr) -> String {
    match target {
        IpAddr::V4(_) => BROADCAST_MAC.into(),
        IpAddr::V6(a) => {
            let o = a.octets();
            format!("33:33:ff:{:02x}:{:02x}:{:02x}", o[13], o[14], o[15])
        }
    }
}

/// Skickas ramen ut på alla portar oavsett MAC-tabell (broadcast och IPv6-multicast)?
fn floods(mac: &str) -> bool {
    mac == BROADCAST_MAC || mac.starts_with("33:33:")
}

/// "ARP" för IPv4, "ND" för IPv6.
pub fn resolve_name(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() { "ND" } else { "ARP" }
}

/// ICMP-rubrikens typ: echo request/reply i ICMP (8/0) eller ICMPv6 (128/129).
fn echo_type(dst: IpAddr, request: bool) -> u8 {
    match (dst.is_ipv6(), request) {
        (false, true) => 8,
        (false, false) => 0,
        (true, true) => 128,
        (true, false) => 129,
    }
}

fn icmp_proto(dst: IpAddr) -> u8 {
    if dst.is_ipv6() { PROTO_ICMPV6 } else { PROTO_ICMP }
}

fn ip_ethertype(ip: IpAddr) -> u16 {
    if ip.is_ipv6() { ETH_IPV6 } else { ETH_IPV4 }
}

/// En kabeländes L3-gränssnitt i simuleringen.
#[derive(Clone, Debug)]
struct End {
    vid: Option<u16>,
    addrs: Vec<(IpAddr, u8)>,
    mac: String,
}

// ---------------------------------------------------------------- ramar

#[derive(Clone, Debug)]
enum Payload {
    Arp(ArpHdr),
    Icmp { ip: IpHdr, icmp: IcmpHdr },
}

#[derive(Clone, Debug)]
struct Encap {
    vni: u32,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    port: u16,
}

/// VPN-tunneln som ramen kapslas in i (WireGuard eller OpenVPN).
#[derive(Clone, Debug)]
struct VpnTunnel {
    engine: ServiceEngine,
    /// Den egna adressen på kabeln (yttre IP).
    local: Ipv4Addr,
    /// Den andra sidans adress på kabeln (yttre IP).
    remote: Ipv4Addr,
    /// Motorns port (UDP-målport).
    port: u16,
    /// Den här sidans UDP-källport.
    src_port: u16,
    gre: Option<GreInfo>,
}

/// Ramen som just nu skickas.
#[derive(Clone, Debug)]
struct Frame {
    kind: StepKind,
    src_mac: String,
    dst_mac: String,
    /// Taggen på kabeln just nu.
    tag: Option<u16>,
    /// Kundens tagg medan ramen går genom operatörsnätet.
    ctag: Option<u16>,
    payload: Payload,
    encap: Option<Encap>,
    vpn: Option<VpnTunnel>,
}

impl Frame {
    fn inner_headers(&self, tag: Option<u16>) -> Headers {
        let mut h = Headers {
            eth: Some(EthHdr {
                src_mac: self.src_mac.clone(),
                dst_mac: self.dst_mac.clone(),
                vlan: tag,
                cvlan: self.ctag,
                ethertype: match &self.payload {
                    Payload::Arp(a) if a.target_ip.is_ipv6() => ETH_IPV6,
                    Payload::Arp(_) => ETH_ARP,
                    Payload::Icmp { ip, .. } => ip_ethertype(ip.dst),
                },
            }),
            ..Headers::default()
        };
        match &self.payload {
            Payload::Arp(a) => h.arp = Some(a.clone()),
            Payload::Icmp { ip, icmp } => {
                h.ip = Some(ip.clone());
                h.icmp = Some(icmp.clone());
            }
        }
        h
    }

    /// Rubrikerna inuti en VPN-tunnel: bara IP-paketet, utan en inre
    /// Ethernet-ram (en tunnel bär IP, inte Ethernet).
    fn payload_headers(&self) -> Headers {
        let mut h = Headers::default();
        match &self.payload {
            Payload::Arp(a) => h.arp = Some(a.clone()),
            Payload::Icmp { ip, icmp } => {
                h.ip = Some(ip.clone());
                h.icmp = Some(icmp.clone());
            }
        }
        h
    }

    /// Rubrikerna på kabeln. Med VXLAN eller VPN: yttre rubriker med den
    /// inre ramen i `inner`.
    fn wire_headers(&self, outer_macs: Option<(String, String)>) -> Headers {
        match (&self.vpn, &self.encap, outer_macs) {
            (Some(v), _, Some((src, dst))) => Headers {
                eth: Some(EthHdr {
                    src_mac: src,
                    dst_mac: dst,
                    vlan: None,
                    cvlan: None,
                    ethertype: ETH_IPV4,
                }),
                ip: Some(IpHdr {
                    src: v.local.into(),
                    dst: v.remote.into(),
                    ttl: START_TTL,
                    proto: outer_of(v.engine, v.gre),
                }),
                vpn: Some(VpnHdr {
                    engine: v.engine,
                    udp_src: v.src_port,
                    udp_dst: v.port,
                    gre: v.gre,
                }),
                inner: Some(Box::new(self.payload_headers())),
                ..Headers::default()
            },
            (None, Some(e), Some((src, dst))) => Headers {
                eth: Some(EthHdr {
                    src_mac: src,
                    dst_mac: dst,
                    vlan: None,
                    cvlan: None,
                    ethertype: ETH_IPV4,
                }),
                ip: Some(IpHdr {
                    src: e.local.into(),
                    dst: e.remote.into(),
                    ttl: START_TTL,
                    proto: PROTO_UDP,
                }),
                vxlan: Some(VxlanHdr {
                    vni: e.vni,
                    udp_src: 49152 + (e.vni % 1000) as u16,
                    udp_dst: e.port,
                }),
                inner: Some(Box::new(self.inner_headers(None))),
                ..Headers::default()
            },
            _ => self.inner_headers(self.tag),
        }
    }

    /// Är ramen inkapslad (VXLAN eller VPN) just nu?
    fn is_encapsulated(&self) -> bool {
        self.encap.is_some() || self.vpn.is_some()
    }
}

// ---------------------------------------------------------------- portar

#[derive(Clone, Debug, PartialEq)]
enum PortMode {
    /// Linuxbrygga utan VLAN-inställning eller värdens brygga: ingen
    /// VLAN-hantering, ramen går som den är.
    Bridge,
    Access(u16),
    /// Kundport på en operatörsswitch (QinQ): allt får det yttre VLAN:et.
    Tunnel(u16),
    Trunk(Vec<u16>),
    /// Trunk i en Linuxbrygga med ett otaggat (native) VLAN.
    TrunkNative {
        ids: Vec<u16>,
        native: u16,
    },
    /// Open vSwitch utan inställning: alla VLAN taggade.
    OvsAll,
    /// Inte en bryggport (L3-gränssnitt, underlay).
    Routed,
}

#[derive(Clone, Debug)]
struct Port {
    name: String,
    mode: PortMode,
}

fn ingress_dom(mode: &PortMode, wire: Option<u16>) -> std::result::Result<Option<u16>, String> {
    match mode {
        PortMode::Access(v) => match wire {
            Some(t) => Err(format!(
                "porten är access i VLAN {v} och tar inte emot taggade ramar (den här bär VLAN {t})"
            )),
            None => Ok(Some(*v)),
        },
        PortMode::Tunnel(v) => Ok(Some(*v)),
        PortMode::Trunk(ids) => match wire {
            Some(t) if !ids.contains(&t) => Err(format!(
                "VLAN {t} är inte tillåtet på trunken (tillåtna: {})",
                join_ids(ids)
            )),
            other => Ok(other),
        },
        PortMode::TrunkNative { ids, native } => match wire {
            None => Ok(Some(*native)),
            Some(t) if !ids.contains(&t) => Err(format!(
                "VLAN {t} är inte tillåtet på trunken (tillåtna: {})",
                join_ids(ids)
            )),
            other => Ok(other),
        },
        PortMode::Bridge | PortMode::OvsAll | PortMode::Routed => Ok(wire),
    }
}

fn egress_tag(mode: &PortMode, dom: Option<u16>) -> std::result::Result<Option<u16>, String> {
    match mode {
        PortMode::Access(v) | PortMode::Tunnel(v) => {
            if dom == Some(*v) {
                Ok(None)
            } else {
                Err(format!(
                    "ramen tillhör {} men porten är access i VLAN {v}, så ramen släpps inte ut där",
                    dom.map(|d| format!("VLAN {d}"))
                        .unwrap_or_else(|| "inget VLAN (otaggad)".into())
                ))
            }
        }
        PortMode::Trunk(ids) => match dom {
            Some(d) if !ids.contains(&d) => Err(format!(
                "VLAN {d} finns inte bland trunkens tillåtna VLAN ({})",
                join_ids(ids)
            )),
            other => Ok(other),
        },
        PortMode::TrunkNative { ids, native } => match dom {
            Some(d) if d == *native => Ok(None),
            Some(d) if !ids.contains(&d) => Err(format!(
                "VLAN {d} finns inte bland trunkens tillåtna VLAN ({})",
                join_ids(ids)
            )),
            other => Ok(other),
        },
        PortMode::Bridge | PortMode::OvsAll | PortMode::Routed => Ok(dom),
    }
}

fn join_ids(ids: &[u16]) -> String {
    ids.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
}

fn vlan_text(v: Option<u16>) -> String {
    v.map(|v| format!("VLAN {v}")).unwrap_or_else(|| "otaggat".into())
}

// ---------------------------------------------------------------- segment av vägen

#[derive(Clone, Copy, Debug)]
enum Seg {
    Link {
        link: LinkId,
        from: NodeId,
        to: NodeId,
    },
    /// En VXLAN-tunnel mellan två switchar (underlay ritas inte).
    Tunnel {
        from: NodeId,
        to: NodeId,
    },
}

impl Seg {
    fn reversed(self) -> Seg {
        match self {
            Seg::Link { link, from, to } => Seg::Link {
                link,
                from: to,
                to: from,
            },
            Seg::Tunnel { from, to } => Seg::Tunnel { from: to, to: from },
        }
    }
}

/// Gör om hopets kablar till en kedja från `start`. Om två kablar inte hänger
/// ihop (en VXLAN-tunnel mellan switchar) läggs en tunnel in.
fn chain(t: &Topology, start: NodeId, links: &[LinkId]) -> (Vec<Seg>, NodeId) {
    let mut segs = Vec::new();
    let mut cur = start;
    for &id in links {
        let Some(l) = t.link(id) else { continue };
        if l.a.node != cur && l.b.node != cur {
            let has_vx = |n: NodeId| {
                t.node(n).is_some_and(|x| {
                    !x.switch.vxlans.is_empty() || !x.ns.vxlans.is_empty() || crate::evpn::of(x).is_some()
                })
            };
            let exit = if has_vx(l.a.node) || !has_vx(l.b.node) {
                l.a.node
            } else {
                l.b.node
            };
            segs.push(Seg::Tunnel { from: cur, to: exit });
            cur = exit;
        }
        let to = l.other(cur);
        segs.push(Seg::Link {
            link: id,
            from: cur,
            to,
        });
        cur = to;
    }
    (segs, cur)
}

// ---------------------------------------------------------------- simulatorn

#[derive(Clone, Debug)]
struct Pkt {
    req: bool,
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    seq: u16,
}

#[derive(PartialEq, Eq)]
enum PathEnd {
    Arrived,
    Dropped,
}

/// En switchs MAC-tabell: (mac, port, vlan).
pub type MacTable = Vec<(String, String, Option<u16>)>;

struct Sim<'a> {
    t: &'a Topology,
    live: Option<&'a LiveState>,
    steps: Vec<Step>,
    /// (nod, IP) som noden redan har i ARP-cachen.
    arp: HashSet<(NodeId, IpAddr)>,
    tables: BTreeMap<NodeId, MacTable>,
    observed_macs: bool,
    /// Adresserna på PPPoE-sessionernas gränssnitt, per (nod, gränssnitt).
    sessions: HashMap<(NodeId, String), IpAddr>,
}

impl<'a> Sim<'a> {
    fn name(&self, id: NodeId) -> String {
        self.t
            .node(id)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    }

    fn mac_of(&mut self, node: NodeId, ifname: &str) -> String {
        let parent = ifname.split('.').next().unwrap_or(ifname);
        if let (Some(live), Some(n)) = (self.live, self.t.node(node)) {
            let key = match n.kind {
                NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => {
                    n.netns().unwrap_or("").to_string()
                }
                _ => String::new(),
            };
            let found = live.ns.get(&key).and_then(|s| {
                s.links
                    .iter()
                    .find(|l| l.name == ifname || l.name == parent)
                    .map(|l| l.mac.trim().to_lowercase())
                    .filter(|m| m.len() == 17 && m != "00:00:00:00:00:00")
            });
            if let Some(m) = found {
                self.observed_macs = true;
                return m;
            }
        }
        if let Some(n) = self.t.node(node)
            && n.kind == NodeKind::Vm
            && !n.vm.mac.trim().is_empty()
        {
            return n.vm.mac.trim().to_lowercase();
        }
        fake_mac(node, parent)
    }

    fn make_end(&mut self, node: NodeId, link: LinkId, hint: &str) -> End {
        // EVPN:s anycast-gateway finns inte på kabeln och har samma MAC överallt.
        if let Some((addrs, mac)) = crate::evpn_gw::end_of(self.t, node, hint) {
            return End {
                vid: None,
                addrs,
                mac,
            };
        }
        let parent = kernel_ifname(self.t, link, node);
        let vid = hint
            .rsplit_once('.')
            .and_then(|(_, v)| v.parse::<u16>().ok())
            .filter(|v| {
                endpoint(self.t, link, node).is_some_and(|ep| ep.iface.vlans.iter().any(|s| s.vid == *v))
            });
        // En PPPoE-sessions adress finns inte på kabeln.
        let addrs = match self.sessions.get(&(node, hint.to_string())) {
            Some(a) => vec![(*a, 32)],
            None => parse_addrs(&addressing::end_addrs_vid(self.t, link, node, vid)),
        };
        let mac = self.mac_of(node, &parent);
        End { vid, addrs, mac }
    }

    fn push(&mut self, s: Step) {
        self.steps.push(s);
    }

    fn drop_at(&mut self, node: NodeId, layer: Layer, headers: Headers, reason: String) {
        let text = format!("{}: paketet stoppas. {reason}", self.name(node));
        self.push(Step::new(
            StepKind::Drop { reason },
            Location::Node(node),
            layer,
            headers,
            text,
        ));
    }

    // ----- switchar

    fn port_of(&self, node: NodeId, link: LinkId) -> Port {
        let name = kernel_ifname(self.t, link, node);
        let qinq = self.t.node(node).is_some_and(crate::qinq::applies);
        let mode = match (self.t.node(node).map(|n| n.kind), endpoint(self.t, link, node)) {
            (
                _,
                Some(Endpoint {
                    iface:
                        Iface {
                            vlan: VlanMode::Access(v),
                            ..
                        },
                    ..
                }),
            ) if qinq => PortMode::Tunnel(*v),
            (Some(NodeKind::Switch), None) => PortMode::Bridge,
            (Some(NodeKind::Switch), Some(ep)) => match &ep.iface.vlan {
                VlanMode::Access(v) => PortMode::Access(*v),
                VlanMode::Trunk(ids) => match ep.iface.native_vlan {
                    Some(n) => PortMode::TrunkNative {
                        ids: ids.clone(),
                        native: n,
                    },
                    None => PortMode::Trunk(ids.clone()),
                },
                VlanMode::None => PortMode::Bridge,
            },
            (Some(NodeKind::OvsSwitch), Some(ep)) => match &ep.iface.vlan {
                VlanMode::Access(v) => PortMode::Access(*v),
                VlanMode::Trunk(ids) => PortMode::Trunk(ids.clone()),
                VlanMode::None => PortMode::OvsAll,
            },
            (Some(NodeKind::Host), Some(ep)) if ep.iface.bridged => PortMode::Bridge,
            _ => PortMode::Routed,
        };
        Port { name, mode }
    }

    fn vxlan_of(&self, node: NodeId) -> Option<(Port, Vxlan)> {
        let n = self.t.node(node)?;
        let v = match n.kind {
            NodeKind::Host => n.ns.vxlans.iter().find(|v| v.bridged),
            k if k.is_switch() => n.switch.vxlans.first(),
            _ => None,
        }?;
        let mode = match (n.kind, &v.vlan) {
            (NodeKind::OvsSwitch, VlanMode::Access(a)) => PortMode::Access(*a),
            (NodeKind::OvsSwitch, VlanMode::Trunk(ids)) => PortMode::Trunk(ids.clone()),
            (NodeKind::OvsSwitch, VlanMode::None) => PortMode::OvsAll,
            _ => PortMode::Bridge,
        };
        Some((
            Port {
                name: v.name.clone(),
                mode,
            },
            v.clone(),
        ))
    }

    /// Lär in `mac` på `port` i `dom`. Sant om tabellen ändrades.
    fn learn(&mut self, node: NodeId, mac: &str, port: &str, dom: Option<u16>) -> bool {
        let tab = self.tables.entry(node).or_default();
        if let Some(e) = tab.iter_mut().find(|e| e.0 == mac && e.2 == dom) {
            if e.1 == port {
                return false;
            }
            e.1 = port.to_string();
            return true;
        }
        tab.push((mac.to_string(), port.to_string(), dom));
        true
    }

    fn table(&self, node: NodeId) -> MacTable {
        self.tables.get(&node).cloned().unwrap_or_default()
    }

    fn flood_ports(&self, node: NodeId, in_port: &str, dom: Option<u16>) -> Vec<String> {
        let mut v = Vec::new();
        for l in self.t.links_of(node) {
            let p = self.port_of(node, l.id);
            let up = endpoint(self.t, l.id, node).is_some_and(|e| e.iface.up);
            if p.name != in_port && up && p.mode != PortMode::Routed && egress_tag(&p.mode, dom).is_ok() {
                v.push(p.name);
            }
        }
        if let Some((p, _)) = self.vxlan_of(node)
            && p.name != in_port
            && egress_tag(&p.mode, dom).is_ok()
        {
            v.push(p.name);
        }
        v
    }

    /// En switch (eller värdens brygga) tar emot ramen på `inp` och skickar ut den på `out`.
    fn bridge_step(
        &mut self,
        node: NodeId,
        inp: &Port,
        out: &Port,
        f: &mut Frame,
    ) -> std::result::Result<(), ()> {
        let name = self.name(node);
        let at = Location::Node(node);
        let dom = match ingress_dom(&inp.mode, f.tag) {
            Ok(d) => d,
            Err(why) => {
                self.drop_at(
                    node,
                    Layer::L2,
                    f.wire_headers(None),
                    format!("port {}: {why}.", inp.name),
                );
                return Err(());
            }
        };
        let vl = match inp.mode {
            PortMode::Access(v) => format!(
                " Porten {} är access i VLAN {v}, så ramen hör till VLAN {v}.",
                inp.name
            ),
            PortMode::Tunnel(v) => format!(
                " Porten {} är en kundport (QinQ): ramen{} hör till det yttre VLAN {v}.",
                inp.name,
                f.tag
                    .map(|c| format!(" med kundens egen tagg VLAN {c}"))
                    .unwrap_or_default()
            ),
            PortMode::TrunkNative { native, .. } if f.tag.is_none() => format!(
                " Porten {} har VLAN {native} otaggat, så ramen hör till VLAN {native}.",
                inp.name
            ),
            PortMode::Trunk(_) | PortMode::TrunkNative { .. } | PortMode::OvsAll if dom.is_some() => {
                format!(
                    " Ramen kom taggad med VLAN {} på trunken {}.",
                    dom.unwrap_or(0),
                    inp.name
                )
            }
            _ => String::new(),
        };
        if self.learn(node, &f.src_mac, &inp.name, dom) {
            let mut s = Step::new(
                StepKind::SwitchLearn,
                at,
                Layer::L2,
                f.wire_headers(None),
                format!(
                    "{name} lär sig att {} finns på port {} ({}).{vl}",
                    f.src_mac,
                    inp.name,
                    vlan_text(dom)
                ),
            );
            s.mac_table_after = Some((node, self.table(node)));
            self.push(s);
        }
        let known = !floods(&f.dst_mac)
            && self
                .tables
                .get(&node)
                .is_some_and(|tab| tab.iter().any(|e| e.0 == f.dst_mac && e.2 == dom));
        let tag_out = match egress_tag(&out.mode, dom) {
            Ok(t) => t,
            Err(why) => {
                self.drop_at(
                    node,
                    Layer::L2,
                    f.wire_headers(None),
                    format!("port {}: {why}.", out.name),
                );
                return Err(());
            }
        };
        if known {
            let mut s = Step::new(
                StepKind::SwitchForward,
                at,
                Layer::L2,
                f.wire_headers(None),
                format!(
                    "{name} känner {} (port {}, {}) och skickar ramen bara ut på port {}.",
                    f.dst_mac,
                    out.name,
                    vlan_text(dom),
                    out.name
                ),
            );
            s.mac_table_after = Some((node, self.table(node)));
            self.push(s);
        } else {
            let mut ports = self.flood_ports(node, &inp.name, dom);
            if !ports.contains(&out.name) {
                ports.push(out.name.clone());
            }
            let why = if f.dst_mac == BROADCAST_MAC {
                "Broadcast skickas ut på alla portar".to_string()
            } else if floods(&f.dst_mac) {
                "Multicast (grannfråga i IPv6) skickas ut på alla portar".to_string()
            } else {
                format!(
                    "{} är okänd i tabellen, så ramen skickas ut på alla portar",
                    f.dst_mac
                )
            };
            let mut s = Step::new(
                StepKind::SwitchFlood,
                at,
                Layer::L2,
                f.wire_headers(None),
                format!(
                    "{name}: {why} i {} utom {}: {}.",
                    vlan_text(dom),
                    inp.name,
                    ports.join(", ")
                ),
            );
            s.flood_ports = ports;
            s.mac_table_after = Some((node, self.table(node)));
            self.push(s);
        }
        // En kundports tagg sparas undan: operatören behandlar den som last.
        if matches!(inp.mode, PortMode::Tunnel(_)) {
            f.ctag = f.tag.take();
        }
        let to_customer = matches!(out.mode, PortMode::Tunnel(_));
        if f.tag.is_none() && tag_out.is_some() {
            f.tag = tag_out;
            let v = tag_out.unwrap_or(0);
            let text = match (f.ctag, matches!(inp.mode, PortMode::Tunnel(_))) {
                (Some(c), true) => format!(
                    "{name} lägger på den yttre 802.1ad-taggen VLAN {v} utanpå kundens tagg VLAN {c} när ramen går ut på trunken {}.",
                    out.name
                ),
                (None, true) => format!(
                    "{name} lägger på den yttre 802.1ad-taggen VLAN {v} när ramen går ut på trunken {}.",
                    out.name
                ),
                _ => format!(
                    "{name} lägger på 802.1Q-taggen VLAN {v} när ramen går ut på trunken {} (taggen ligger mellan MAC-adresserna och typfältet).",
                    out.name
                ),
            };
            self.push(Step::new(
                StepKind::VlanTag,
                at,
                Layer::L2,
                f.wire_headers(None),
                text,
            ));
        } else if f.tag.is_some() && tag_out.is_none() {
            f.tag = None;
            let text = if to_customer {
                f.tag = f.ctag.take();
                format!(
                    "{name} tar bort den yttre 802.1ad-taggen när ramen går ut på kundporten {}{}.",
                    out.name,
                    f.tag
                        .map(|c| format!("; kundens tagg VLAN {c} följer med"))
                        .unwrap_or_default()
                )
            } else {
                format!(
                    "{name} tar bort 802.1Q-taggen när ramen går ut på {} (porten skickar otaggat).",
                    out.name
                )
            };
            self.push(Step::new(
                StepKind::VlanUntag,
                at,
                Layer::L2,
                f.wire_headers(None),
                text,
            ));
        } else {
            f.tag = tag_out;
            if to_customer {
                f.tag = f.ctag.take();
            }
        }
        Ok(())
    }

    /// Ramen passerar en mellannod: switch, bryggan i en värd (med VXLAN mot underlay) eller rakt igenom.
    fn through(&mut self, node: NodeId, inp: Port, out: Port, f: &mut Frame) -> std::result::Result<(), ()> {
        let kind = self.t.node(node).map(|n| n.kind);
        match kind {
            Some(NodeKind::Switch | NodeKind::OvsSwitch) => self.bridge_step(node, &inp, &out, f),
            Some(NodeKind::Host) => match (&inp.mode, &out.mode) {
                (PortMode::Bridge, PortMode::Bridge) => self.bridge_step(node, &inp, &out, f),
                (PortMode::Bridge, _) => {
                    let Some((vp, vx)) = self.vxlan_of(node) else {
                        return self.bridge_step(node, &inp, &out, f);
                    };
                    self.bridge_step(node, &inp, &vp, f)?;
                    self.encap(node, &vx, f);
                    Ok(())
                }
                (_, PortMode::Bridge) => {
                    let Some((vp, vx)) = self.vxlan_of(node) else {
                        return self.bridge_step(node, &inp, &out, f);
                    };
                    self.decap(node, &vx, f);
                    self.bridge_step(node, &vp, &out, f)
                }
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }

    fn encap(&mut self, node: NodeId, vx: &Vxlan, f: &mut Frame) {
        let enc = Encap {
            vni: vx.vni,
            local: vx.local.trim().parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            remote: vx.remote.trim().parse().unwrap_or(Ipv4Addr::UNSPECIFIED),
            port: vx.dstport,
        };
        f.encap = Some(enc.clone());
        let h = f.wire_headers(Some((fake_mac(node, &vx.dev), BROADCAST_MAC.into())));
        self.push(Step::new(
            StepKind::VxlanEncap,
            Location::Node(node),
            Layer::L2,
            h,
            format!(
                "{} kapslar in ramen i VXLAN: VNI {}, UDP {}, yttre IP {} -> {}. Underlay-nätet ser bara ett vanligt UDP-paket.",
                self.name(node),
                enc.vni,
                enc.port,
                enc.local,
                enc.remote
            ),
        ));
    }

    fn decap(&mut self, node: NodeId, vx: &Vxlan, f: &mut Frame) {
        let h = f.wire_headers(Some((fake_mac(node, &vx.dev), fake_mac(node, &vx.dev))));
        f.encap = None;
        self.push(Step::new(
            StepKind::VxlanDecap,
            Location::Node(node),
            Layer::L2,
            h,
            format!(
                "{} packar upp VXLAN (VNI {}) och släpper in den ursprungliga Ethernet-ramen i bryggan.",
                self.name(node),
                vx.vni
            ),
        ));
    }

    fn outer_macs(&mut self, link: LinkId, from: NodeId, to: NodeId) -> (String, String) {
        let a = kernel_ifname(self.t, link, from);
        let b = kernel_ifname(self.t, link, to);
        (self.mac_of(from, &a), self.mac_of(to, &b))
    }

    /// Kör ramen längs kedjan. `stop`: noden där den ska stoppas (och varför).
    fn deliver(
        &mut self,
        f: &mut Frame,
        segs: &[Seg],
        stop: Option<(NodeId, &str)>,
    ) -> std::result::Result<(), ()> {
        let n = segs.len();
        for (idx, seg) in segs.iter().enumerate() {
            match *seg {
                Seg::Link { link, from, to } => {
                    let outer = if f.is_encapsulated() {
                        Some(self.outer_macs(link, from, to))
                    } else {
                        None
                    };
                    let mut desc = self.describe(f, from, to, idx == 0);
                    if self
                        .t
                        .link(link)
                        .is_some_and(|l| crate::macsec::of(self.t, l).is_some())
                    {
                        desc.push_str(" På kabeln är ramen krypterad med MACsec.");
                    }
                    let h = f.wire_headers(outer);
                    self.push(Step::new(
                        f.kind.clone(),
                        Location::Link {
                            link,
                            from_node: from,
                            to_node: to,
                        },
                        Layer::L2,
                        h,
                        desc,
                    ));
                    if let Some((at, why)) = stop
                        && at == to
                    {
                        self.drop_at(to, Layer::L2, f.wire_headers(None), why.to_string());
                        return Err(());
                    }
                    if idx + 1 == n {
                        return Ok(());
                    }
                    let inp = self.port_of(to, link);
                    let out = match segs[idx + 1] {
                        Seg::Link { link: l2, .. } => self.port_of(to, l2),
                        Seg::Tunnel { .. } => match self.vxlan_of(to) {
                            Some((p, _)) => p,
                            None => Port {
                                name: "vxlan".into(),
                                mode: PortMode::Bridge,
                            },
                        },
                    };
                    self.through(to, inp, out, f)?;
                }
                Seg::Tunnel { from, to } => {
                    let a = self.vxlan_of(from).map(|x| x.1);
                    let b = self.vxlan_of(to);
                    if let Some(vx) = a {
                        self.encap(from, &vx, f);
                        f.encap = None;
                    }
                    if let Some((bp, vx)) = b {
                        self.decap(to, &vx, f);
                        if let Some(Seg::Link { link: l2, .. }) = segs.get(idx + 1) {
                            let out = self.port_of(to, *l2);
                            self.through(to, bp, out, f)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn describe(&self, f: &Frame, from: NodeId, to: NodeId, first: bool) -> String {
        let (a, b) = (self.name(from), self.name(to));
        match &f.payload {
            Payload::Arp(arp) if arp.op == 1 && arp.target_ip.is_ipv6() => {
                if first {
                    format!(
                        "{a} skickar en grannfråga (ND, Neighbor Solicitation) som multicast till {b}: \"vem har {}? berätta för {}\".",
                        arp.target_ip, arp.sender_ip
                    )
                } else {
                    format!("Grannfrågan (multicast) går vidare {a} -> {b}.")
                }
            }
            Payload::Arp(arp) if arp.target_ip.is_ipv6() => {
                if first {
                    format!(
                        "{a} svarar {b} med ett grannsvar (Neighbor Advertisement): \"{} finns på {}\".",
                        arp.sender_ip, arp.sender_mac
                    )
                } else {
                    format!("Grannsvaret (unicast) går vidare {a} -> {b}.")
                }
            }
            Payload::Arp(arp) if arp.op == 1 => {
                if first {
                    format!(
                        "{a} skickar ARP-fråga som broadcast till {b}: \"vem har {}? berätta för {}\".",
                        arp.target_ip, arp.sender_ip
                    )
                } else {
                    format!("ARP-frågan (broadcast) går vidare {a} -> {b}.")
                }
            }
            Payload::Arp(arp) => {
                if first {
                    format!(
                        "{a} svarar {b} (unicast): \"{} finns på {}\".",
                        arp.sender_ip, arp.sender_mac
                    )
                } else {
                    format!("ARP-svaret (unicast) går vidare {a} -> {b}.")
                }
            }
            Payload::Icmp { ip, icmp } => {
                let what = if matches!(icmp.type_, 8 | 128) {
                    "Echo Request"
                } else {
                    "Echo Reply"
                };
                format!(
                    "Ramen {a} -> {b}: Ethernet {} -> {}, {} {what} {} -> {}, TTL {}.",
                    f.src_mac,
                    f.dst_mac,
                    if ip.dst.is_ipv6() { "ICMPv6" } else { "ICMP" },
                    ip.src,
                    ip.dst,
                    ip.ttl
                )
            }
        }
    }

    // ----- vägen

    fn reason_for(&self, findings: &[Finding], node: NodeId, fallback: &str) -> String {
        findings
            .iter()
            .find(|f| f.node == Some(node))
            .or_else(|| findings.first())
            .map(|f| f.message.clone())
            .unwrap_or_else(|| fallback.to_string())
    }

    fn icmp_headers(&self, pkt: &Pkt, eth: Option<EthHdr>) -> Headers {
        Headers {
            eth,
            ip: Some(IpHdr {
                src: pkt.src,
                dst: pkt.dst,
                ttl: pkt.ttl,
                proto: icmp_proto(pkt.dst),
            }),
            icmp: Some(IcmpHdr {
                type_: echo_type(pkt.dst, pkt.req),
                code: 0,
                id: PING_ID,
                seq: pkt.seq,
            }),
            ..Headers::default()
        }
    }

    /// Följer en `Trace` med ett paket. `who` är "" (förfrågan) eller "Svaret: ".
    fn run_path(&mut self, tr: &Trace, pkt: &mut Pkt) -> PathEnd {
        let findings = &tr.findings;
        let hops = &tr.hops;
        // GRE-tunneln paketet är inkapslat i, över underlagets hopp.
        let mut outer: Option<VpnTunnel> = None;
        for (i, hop) in hops.iter().enumerate() {
            let cur = hop.node;
            let cname = self.name(cur);
            // Kom paketet hit genom en VPN-tunnel? Då packas det upp innan
            // routern slår upp målet.
            if let Some(t) = &hop.tunnel
                && t.action == TunnelAction::Decap
            {
                let prev = i
                    .checked_sub(1)
                    .and_then(|j| hops.get(j))
                    .map(|h| (h.node, h.out_iface.clone()));
                let src = prev
                    .map(|(p, i)| self.mac_of(p, &i))
                    .unwrap_or_else(|| fake_mac(cur, &hop.in_iface));
                let dst = self.mac_of(cur, &hop.in_iface);
                outer = None;
                let h = vpn_headers(t, (src, dst), self.icmp_headers(pkt, None));
                let text = match t.gre {
                    Some(g) => format!(
                        "{cname} packar upp GRE-paketet ({}) och släpper in det vanliga IP-paketet ur \
                         tunneln {}.",
                        gre_text(g, t.local, t.remote),
                        t.iface
                    ),
                    None => format!(
                        "{cname} packar upp {}paketet ({}) och släpper in det vanliga \
                         IP-paketet. Kabeln ser bara ett {}-paket.",
                        tunnel_name(t.engine),
                        outer_text(t, 49152),
                        if t.engine == ServiceEngine::Strongswan {
                            "ESP"
                        } else {
                            "UDP"
                        },
                    ),
                };
                self.push(Step::new(
                    StepKind::VpnDecap,
                    Location::Node(cur),
                    Layer::L3,
                    h,
                    text,
                ));
            }
            // NAT skriver om adressen innan ramen går vidare.
            if let Some(nat) = &hop.nat {
                let (old_src, old_dst) = (pkt.src, pkt.dst);
                if let Some(s) = nat.src {
                    pkt.src = s;
                }
                if let Some(d) = nat.dst {
                    pkt.dst = d;
                }
                if pkt.dst.is_ipv6() != old_dst.is_ipv6() {
                    let back = if pkt.req { "" } else { " tillbaka" };
                    let (from, to) = if old_dst.is_ipv6() {
                        ("IPv6", "IPv4")
                    } else {
                        ("IPv4", "IPv6")
                    };
                    self.push(Step::new(
                        StepKind::Nat,
                        Location::Node(cur),
                        Layer::L3,
                        self.icmp_headers(pkt, None),
                        format!(
                            "{cname} översätter{back} (NAT64): {from}-paketet {old_src} -> {old_dst} blir \
                             {to}-paketet {} -> {}.",
                            pkt.src, pkt.dst
                        ),
                    ));
                } else if pkt.src != old_src && !pkt.req && nat.port != 0 {
                    self.push(Step::new(
                        StepKind::Nat,
                        Location::Node(cur),
                        Layer::L3,
                        self.icmp_headers(pkt, None),
                        format!(
                            "{cname} skriver tillbaka källadressen på svaret från den vidarebefordrade porten {}: IP {old_src} -> {}.",
                            nat.port, pkt.src
                        ),
                    ));
                } else if pkt.src != old_src {
                    self.push(Step::new(
                        StepKind::Nat,
                        Location::Node(cur),
                        Layer::L3,
                        self.icmp_headers(pkt, None),
                        format!(
                            "{cname} maskerar källadressen (källNAT) ut genom {}: IP {old_src} -> {}. Utanför ser man bara WAN-adressen.",
                            hop.out_iface, pkt.src
                        ),
                    ));
                } else if pkt.dst != old_dst {
                    let what = if nat.port == 0 {
                        "NAT".to_string()
                    } else {
                        format!("DNAT för den vidarebefordrade porten {}", nat.port)
                    };
                    self.push(Step::new(
                        StepKind::Nat,
                        Location::Node(cur),
                        Layer::L3,
                        self.icmp_headers(pkt, None),
                        format!(
                            "{cname} skriver om måladressen ({what}): IP {old_dst} -> {}. Paketet går vidare till den interna adressen.",
                            pkt.dst
                        ),
                    ));
                }
            }
            // Brandväggens regel (eller zon) som avgjorde i `forward`-kedjan.
            if let Some(fw) = &hop.firewall {
                let text = if fw.action == FirewallAction::Allow {
                    format!("{cname}: {}. Paketet går vidare.", fw.label())
                } else {
                    format!("{cname}: {}. Paketet stoppas.", fw.label())
                };
                self.push(Step::new(
                    StepKind::Firewall,
                    Location::Node(cur),
                    Layer::L3,
                    self.icmp_headers(pkt, None),
                    text,
                ));
            }
            // Slutpunkt utan utgång: framme eller stoppat här.
            if hop.out_iface.is_empty() {
                if hop.note.starts_with("målet") {
                    return PathEnd::Arrived;
                }
                let why = self.reason_for(findings, cur, &hop.note);
                let h = self.icmp_headers(pkt, None);
                self.drop_at(cur, Layer::L3, h, why);
                return PathEnd::Dropped;
            }
            // Ingen kabel når fram: stoppas här.
            if hop.links.is_empty() {
                let nh = hop
                    .note
                    .split("ingen svarar på ")
                    .nth(1)
                    .and_then(|s| s.split(' ').next()?.parse::<IpAddr>().ok());
                let why = self.reason_for(findings, cur, &hop.note);
                if let Some(nh) = nh
                    && let Some(link) = self
                        .t
                        .links_of(cur)
                        .find(|l| kernel_ifname(self.t, l.id, cur) == hop.out_iface)
                        .map(|l| l.id)
                {
                    let end = self.make_end(cur, link, &hop.out_iface);
                    let sip = end
                        .addrs
                        .iter()
                        .find(|a| same_net(**a, nh))
                        .or(end.addrs.iter().find(|a| a.0.is_ipv6() == nh.is_ipv6()))
                        .map(|a| a.0);
                    if let Some(sip) = sip {
                        let route = self.route_step(i, hop, pkt, &hop.out_iface, Some(nh), &cname);
                        self.push(route);
                        let arp = ArpHdr {
                            op: 1,
                            sender_ip: sip,
                            sender_mac: end.mac.clone(),
                            target_ip: nh,
                            target_mac: "00:00:00:00:00:00".into(),
                        };
                        let fr = Frame {
                            kind: StepKind::ArpRequest,
                            src_mac: end.mac.clone(),
                            dst_mac: resolve_mac(nh),
                            tag: end.vid,
                            ctag: None,
                            payload: Payload::Arp(arp),
                            encap: None,
                            vpn: None,
                        };
                        self.push(Step::new(
                            StepKind::ArpRequest,
                            Location::Node(cur),
                            Layer::L2,
                            fr.wire_headers(None),
                            format!(
                                "{cname} frågar efter {nh} med {} men ingen svarar.",
                                resolve_name(nh)
                            ),
                        ));
                        self.drop_at(cur, Layer::L2, fr.wire_headers(None), why);
                        return PathEnd::Dropped;
                    }
                }
                let h = self.icmp_headers(pkt, None);
                self.drop_at(cur, Layer::L3, h, why);
                return PathEnd::Dropped;
            }

            // Vanligt hopp: ut på kabeln mot nästa L3-nod.
            let (segs, end_node) = chain(self.t, cur, &hop.links);
            let last_link = *hop.links.last().unwrap_or(&hop.links[0]);
            let next_hint = hops.get(i + 1).map(|h| h.in_iface.clone()).unwrap_or_default();
            let me = self.make_end(cur, hop.links[0], &hop.out_iface);
            let mut nx = self.make_end(end_node, last_link, &next_hint);
            // Adresser: ett par i samma nät; helst målet i nästa ände, sedan
            // gatewayen (som kan vara en virtuell adress med VRRP).
            let gw = self.t.node(cur).and_then(|n| {
                let gw = if pkt.dst.is_ipv6() {
                    &n.ns.gateway6
                } else {
                    &n.ns.gateway
                };
                gw.trim().parse::<IpAddr>().ok()
            });
            let vips: Vec<(IpAddr, u8)> = self.t.node(end_node).map_or_else(Vec::new, |n| {
                n.ns.vrrp
                    .iter()
                    .filter_map(|v| crate::vrrp::parse_address(&v.address))
                    .chain(crate::hsrp::virtual_addrs_all(n))
                    .collect()
            });
            let v6 = pkt.dst.is_ipv6();
            let pair = me
                .addrs
                .iter()
                .filter(|a| a.0.is_ipv6() == v6)
                .find_map(|a| {
                    nx.addrs
                        .iter()
                        .find(|b| b.0 == pkt.dst && same_net(*a, b.0))
                        .or_else(|| vips.iter().find(|b| Some(b.0) == gw && same_net(*a, b.0)))
                        .or_else(|| nx.addrs.iter().find(|b| same_net(*a, b.0)))
                        .map(|b| (a.0, b.0))
                })
                .or_else(|| {
                    let mine = me.addrs.iter().find(|a| a.0.is_ipv6() == v6)?;
                    let next = nx.addrs.iter().find(|a| a.0.is_ipv6() == v6)?;
                    Some((mine.0, next.0))
                });
            let Some((my_ip, nh)) = pair else {
                let h = self.icmp_headers(pkt, None);
                self.drop_at(
                    cur,
                    Layer::L3,
                    h,
                    "gränssnittet saknar adress i nätet mot nästa hopp".into(),
                );
                return PathEnd::Dropped;
            };
            // Den virtuella adressen i HSRP har gruppens virtuella MAC.
            if let Some(mac) = self.t.node(end_node).and_then(|n| crate::hsrp::mac_of(n, nh)) {
                nx.mac = mac;
            }
            if i == 0 {
                pkt.src = if pkt.req { my_ip } else { pkt.src };
            }
            // Routern minskar TTL. I underlaget minskar bara det yttre
            // paketets TTL.
            if i > 0
                && hop
                    .tunnel
                    .as_ref()
                    .is_none_or(|t| t.action != TunnelAction::Transit)
            {
                pkt.ttl = pkt.ttl.saturating_sub(1);
                if pkt.ttl == 0 {
                    let h = self.icmp_headers(pkt, None);
                    self.drop_at(
                        cur,
                        Layer::L3,
                        h,
                        "TTL har gått ut (0), så routern kastar paketet.".into(),
                    );
                    return PathEnd::Dropped;
                }
            }
            let via = (nh != pkt.dst).then_some(nh);
            let rt = self.route_step(i, hop, pkt, &hop.out_iface, via, &cname);
            self.push(rt);

            // ARP (IPv4) eller grannupptäckt, ND (IPv6).
            let cache = if nh.is_ipv6() {
                "grannlistan (ND)"
            } else {
                "ARP-cachen"
            };
            let cur_l2 = Location::Node(cur);
            let nx_name = self.name(end_node);
            if self.sessions.contains_key(&(cur, hop.out_iface.clone())) {
                self.push(Step::new(
                    StepKind::ArpCached,
                    cur_l2,
                    Layer::L2,
                    Headers::default(),
                    format!(
                        "{cname} skickar paketet i PPPoE-sessionen ({}) till {nx_name}: en punkt-till-punkt-länk, \
                         så ingen ARP behövs.",
                        hop.out_iface
                    ),
                ));
            } else if self.arp.contains(&(cur, nh)) {
                self.push(Step::new(
                    StepKind::ArpCached,
                    cur_l2,
                    Layer::L2,
                    Headers::default(),
                    format!(
                        "{cname} har redan {nh} i {cache} ({}), så ingen {}-fråga behövs.",
                        nx.mac,
                        resolve_name(nh)
                    ),
                ));
            } else {
                let mut req = Frame {
                    kind: StepKind::ArpRequest,
                    src_mac: me.mac.clone(),
                    dst_mac: resolve_mac(nh),
                    tag: me.vid,
                    ctag: None,
                    payload: Payload::Arp(ArpHdr {
                        op: 1,
                        sender_ip: my_ip,
                        sender_mac: me.mac.clone(),
                        target_ip: nh,
                        target_mac: "00:00:00:00:00:00".into(),
                    }),
                    encap: None,
                    vpn: None,
                };
                let stop = self.stop_for(tr, hop, &segs, end_node);
                let stop_ref = stop.as_ref().map(|(n, s)| (*n, s.as_str()));
                if self.deliver(&mut req, &segs, stop_ref).is_err() {
                    return PathEnd::Dropped;
                }
                self.arp.insert((end_node, my_ip));
                let rev: Vec<Seg> = segs.iter().rev().map(|s| s.reversed()).collect();
                let mut rep = Frame {
                    kind: StepKind::ArpReply,
                    src_mac: nx.mac.clone(),
                    dst_mac: me.mac.clone(),
                    tag: nx.vid,
                    ctag: None,
                    payload: Payload::Arp(ArpHdr {
                        op: 2,
                        sender_ip: nh,
                        sender_mac: nx.mac.clone(),
                        target_ip: my_ip,
                        target_mac: me.mac.clone(),
                    }),
                    encap: None,
                    vpn: None,
                };
                if self.deliver(&mut rep, &rev, None).is_err() {
                    return PathEnd::Dropped;
                }
                self.arp.insert((cur, nh));
                self.push(Step::new(
                    StepKind::ArpCached,
                    cur_l2,
                    Layer::L2,
                    Headers::default(),
                    format!(
                        "{cname} sparar {nh} = {} i {cache}. {nx_name} sparade {my_ip} = {} när frågan kom.",
                        nx.mac, me.mac
                    ),
                ));
            }

            // Själva ICMP-ramen.
            let ip = IpHdr {
                src: pkt.src,
                dst: pkt.dst,
                ttl: pkt.ttl,
                proto: icmp_proto(pkt.dst),
            };
            let icmp = IcmpHdr {
                type_: echo_type(pkt.dst, pkt.req),
                code: 0,
                id: PING_ID,
                seq: pkt.seq,
            };
            let mut fr = Frame {
                kind: StepKind::Frame,
                src_mac: me.mac.clone(),
                dst_mac: nx.mac.clone(),
                tag: me.vid,
                ctag: None,
                payload: Payload::Icmp { ip, icmp },
                encap: None,
                vpn: outer.clone(),
            };
            // Går ramen ut genom en tunnel? Då kapslas den in i ett nytt paket
            // till den andra änden innan den lämnar kabeln.
            if let Some(t) = &hop.tunnel
                && t.action == TunnelAction::Encap
            {
                let src_port = if t.engine == ServiceEngine::Strongswan || t.gre.is_some() {
                    0
                } else {
                    49152
                };
                let wrap = VpnTunnel {
                    engine: t.engine,
                    local: t.local,
                    remote: t.remote,
                    port: t.port,
                    src_port,
                    gre: t.gre,
                };
                fr.vpn = Some(wrap.clone());
                if t.gre.is_some() {
                    outer = Some(wrap);
                }
                let h = fr.wire_headers(Some((me.mac.clone(), nx.mac.clone())));
                let text = match t.gre {
                    Some(g) if g.ipsec => format!(
                        "{cname} kapslar in paketet i GRE ({}) och krypterar det med IPsec. Kabeln ser \
                         bara ett ESP-paket ({}).",
                        t.iface,
                        gre_text(g, t.local, t.remote)
                    ),
                    Some(g) => format!(
                        "{cname} kapslar in paketet i GRE ({}): ett nytt IP-huvud ({}) runt det \
                         vanliga paketet, som underlaget skickar vidare.",
                        t.iface,
                        gre_text(g, t.local, t.remote)
                    ),
                    None if t.engine == ServiceEngine::Strongswan => format!(
                        "{cname} krypterar och kapslar in ramen i IPsec ({}). Kabeln ser bara \
                         ett ESP-paket, inte det vanliga IP-paketet.",
                        outer_text(t, 0),
                    ),
                    None => format!(
                        "{cname} kapslar in ramen i {} ({}). Kabeln ser bara ett vanligt \
                         UDP-paket.",
                        t.engine.label(),
                        outer_text(t, 49152),
                    ),
                };
                self.push(Step::new(
                    StepKind::VpnEncap,
                    Location::Node(cur),
                    Layer::L3,
                    h,
                    text,
                ));
            }
            let stop = self.stop_for(tr, hop, &segs, end_node);
            let stop_ref = stop.as_ref().map(|(n, s)| (*n, s.as_str()));
            if self.deliver(&mut fr, &segs, stop_ref).is_err() {
                return PathEnd::Dropped;
            }
            // Slutade kedjan hos en nod som trace inte tog med (stoppad där)?
            if hops.get(i + 1).is_none() {
                let why = self.reason_for(findings, end_node, "paketet stoppas här");
                let h = self.icmp_headers(pkt, None);
                self.drop_at(end_node, Layer::L3, h, why);
                return PathEnd::Dropped;
            }
        }
        PathEnd::Dropped
    }

    /// Stoppas ramen mitt på kedjan (en avstängd switchport) syns det som ett fynd om en switch.
    fn stop_for(&self, tr: &Trace, hop: &Hop, segs: &[Seg], end_node: NodeId) -> Option<(NodeId, String)> {
        let Outcome::Stopped { at } = &tr.outcome else {
            return None;
        };
        if *at != hop.node || tr.hops.last().map(|h| h.node) != Some(hop.node) {
            return None;
        }
        let f = tr.findings.iter().find(|f| {
            f.problem == Problem::IfaceDown
                && f.node.is_some_and(|n| {
                    n != end_node
                        && segs.iter().any(|s| matches!(s, Seg::Link { to, .. } if *to == n))
                        && self.t.node(n).is_some_and(|x| x.kind.is_switch())
                })
        })?;
        Some((f.node?, f.message.clone()))
    }

    fn route_step(
        &self,
        i: usize,
        hop: &Hop,
        pkt: &Pkt,
        out: &str,
        via: Option<IpAddr>,
        cname: &str,
    ) -> Step {
        let via_t = via.map(|v| format!(" mot {v}")).unwrap_or_default();
        let vid_t = out
            .rsplit_once('.')
            .and_then(|(_, v)| v.parse::<u16>().ok())
            .map(|v| format!(" (taggar ramen med VLAN {v})"))
            .unwrap_or_default();
        let note = if hop.note.is_empty() {
            String::new()
        } else {
            format!(" ({})", hop.note)
        };
        let text = if i == 0 {
            format!(
                "{cname} slår upp {} i routingtabellen{note}: skicka ut på {out}{via_t}{vid_t}, TTL {}.",
                pkt.dst, pkt.ttl
            )
        } else {
            let ips = if hop.nat.is_some() {
                "IP-adresserna är desamma sedan NAT"
            } else {
                "IP-adresserna är kvar"
            };
            format!(
                "{cname} slår upp {} i routingtabellen{note}: skicka ut på {out}{via_t}{vid_t}, TTL {} -> {}. Routern gör en ny ram: MAC-adresserna byts, {ips}.",
                pkt.dst,
                pkt.ttl.saturating_add(1),
                pkt.ttl
            )
        };
        Step::new(
            StepKind::Route,
            Location::Node(hop.node),
            Layer::L3,
            self.icmp_headers(pkt, None),
            text,
        )
    }
}

/// Simulerar ett ping från `from` till `to` (nodnamn eller IPv4-adress): hela vägen
/// dit och tillbaka, med ARP, switchinlärning, VLAN-taggar, routing och VXLAN.
/// Med `live` används avlästa MAC-adresser och fynden jämförs med verkligheten.
pub fn simulate_ping(t: &Topology, from: NodeId, to: &str, live: Option<&LiveState>) -> Result<Flow> {
    let view = crate::voip::analysis(t);
    let t: &Topology = &view;
    // Trådlösa datorer går via den accesspunkt de är anslutna till.
    let moved = live.map(|l| crate::wifi_roam::associated(t, &l.wifi));
    let t: &Topology = moved.as_deref().unwrap_or(t);
    let Some(src) = t.node(from) else {
        bail!("Avsändaren finns inte.");
    };
    if let Some(target) = crate::k8s::flow::target(t, from, to) {
        return crate::k8s::flow::simulate(t, from, &target, live);
    }
    let fwd = pathtrace::trace(t, from, to, live)?;
    let mut sim = Sim {
        t,
        live,
        steps: Vec::new(),
        arp: HashSet::new(),
        tables: BTreeMap::new(),
        observed_macs: false,
        sessions: pathtrace::session_addresses(t, live),
    };
    let dst_ip: IpAddr = fwd.to_ip.parse()?;
    let unspecified: IpAddr = if dst_ip.is_ipv6() {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    };
    let mut pkt = Pkt {
        req: true,
        src: unspecified,
        dst: dst_ip,
        ttl: START_TTL,
        seq: 1,
    };
    // Källadressen från första hoppet, innan något skickas.
    if let Some(h) = fwd.hops.first()
        && let Some(&l) = h.links.first()
    {
        let mut e = sim.make_end(from, l, &h.out_iface);
        e.addrs.retain(|a| a.0.is_ipv6() == dst_ip.is_ipv6());
        let pick = h.links.last().map(|ll| {
            let (_, end) = chain(t, from, &h.links);
            sim.make_end(end, *ll, "")
        });
        pkt.src = pick
            .and_then(|nx| {
                e.addrs
                    .iter()
                    .find(|a| nx.addrs.iter().any(|b| same_net(**a, b.0)))
                    .map(|a| a.0)
            })
            .or_else(|| e.addrs.first().map(|a| a.0))
            .unwrap_or(unspecified);
    } else if let Some(h) = fwd.hops.first() {
        // Pingar sig själv eller stoppas direkt: använd första adressen på noden.
        let ifs = t.links_of(from).next().map(|l| (l.id, h.out_iface.clone()));
        if let Some((l, name)) = ifs {
            let e = sim.make_end(from, l, &name);
            pkt.src = e
                .addrs
                .iter()
                .find(|a| a.0.is_ipv6() == dst_ip.is_ipv6())
                .map(|a| a.0)
                .unwrap_or(dst_ip);
        }
    }
    let sname = src.name.clone();
    let loc = Location::Node(from);
    sim.push(Step::new(
        StepKind::IcmpEchoRequest,
        loc,
        Layer::L3,
        sim.icmp_headers(&pkt, None),
        format!(
            "{sname} skapar {} Echo Request (ping) till {dst_ip}: IP {} -> {dst_ip}, TTL {START_TTL}, id {PING_ID}, seq 1.",
            if dst_ip.is_ipv6() { "ICMPv6" } else { "ICMP" },
            pkt.src
        ),
    ));

    // Källadressen innan källNAT skrev om den (för svaret tillbaka).
    let orig_src = pkt.src;
    let sent = sim.steps.len();
    let end = sim.run_path(&fwd, &mut pkt);
    crate::packetflow_mpls::annotate(t, &fwd.hops, &mut sim.steps, sent);
    crate::packetflow_mpls::annotate_srv6(t, &fwd.hops, &mut sim.steps, sent);
    let mut delivered = false;
    let mut findings = fwd.findings.clone();
    // Routern som maskerade (källNAT): svaret går först till WAN-adressen.
    let masq = fwd.hops.iter().find_map(|h| h.nat.as_ref()?.src.map(|_| h.node));
    let reached_dst = end == PathEnd::Arrived;
    if reached_dst {
        let dnode = fwd.hops.last().map(|h| h.node).unwrap_or(from);
        let dname = sim.name(dnode);
        sim.push(Step::new(
            StepKind::Deliver,
            Location::Node(dnode),
            Layer::L3,
            sim.icmp_headers(&pkt, None),
            format!(
                "{dname} tar emot Echo Request (TTL {} när den kom fram) och svarar.",
                pkt.ttl
            ),
        ));
        // En DNAT:ad förfrågan svarar den interna adressen ifrån.
        let mut rep = Pkt {
            req: false,
            src: pkt.dst,
            dst: pkt.src,
            ttl: START_TTL,
            seq: pkt.seq,
        };
        sim.push(Step::new(
            StepKind::IcmpEchoReply,
            Location::Node(dnode),
            Layer::L3,
            sim.icmp_headers(&rep, None),
            format!(
                "{dname} skapar ICMP Echo Reply: IP {} -> {}, nytt TTL {START_TTL}. Svaret är ett eget paket och kan ta en annan väg.",
                rep.src, rep.dst
            ),
        ));
        let back_ok = if dnode == from {
            true
        } else {
            match pathtrace::trace_reply(t, dnode, &pkt.src.to_string(), live) {
                Ok(mut bt) => {
                    if matches!(bt.outcome, Outcome::Stopped { .. })
                        && !findings.iter().any(|f| f.message.starts_with("Svarsvägen"))
                    {
                        for mut f in bt.findings.clone() {
                            f.message = format!("Svarsvägen: {}", f.message);
                            findings.push(f);
                        }
                    }
                    // KällNAT: conntrack skickar svaret vidare till den
                    // privata adressen när det når WAN-adressen.
                    if let Some(router) = masq
                        && bt.hops.last().is_some_and(|h| h.node == router)
                        && let Ok(more) = pathtrace::trace_reply(t, router, &orig_src.to_string(), live)
                        && more.hops.len() > 1
                        && let Some(first) = more.hops.first()
                        && let Some(last) = bt.hops.last_mut()
                    {
                        last.out_iface = first.out_iface.clone();
                        last.links = first.links.clone();
                        last.note = format!("{} (conntrack till {orig_src})", first.note);
                        last.nat = Some(pathtrace::Nat {
                            dst: Some(orig_src),
                            ..pathtrace::Nat::default()
                        });
                        bt.hops.extend(more.hops.into_iter().skip(1));
                    }
                    // Access-listan ut där svaret lämnar NAT-routern.
                    let in_iface = fwd
                        .hops
                        .iter()
                        .find(|h| Some(h.node) == masq)
                        .map(|h| h.in_iface.clone());
                    if let (Some(router), Some(iface)) = (masq, in_iface)
                        && let Some((what, f)) =
                            pathtrace::reply_blocked_after_nat(t, router, &iface, rep.src, orig_src)
                        && let Some(at) = bt.hops.iter().position(|h| h.node == router)
                    {
                        bt.hops.truncate(at + 1);
                        let hop = &mut bt.hops[at];
                        (hop.out_iface, hop.note) = (String::new(), what);
                        hop.links.clear();
                        bt.findings.insert(0, f.clone());
                        findings.push(f);
                    }
                    // DNAT utan maskering (IPv6): conntrack skriver tillbaka
                    // den adress som frågan gick till på svarets källa.
                    if let Some(h) = fwd
                        .hops
                        .iter()
                        .find(|h| h.nat.as_ref().is_some_and(|n| n.dst.is_some()))
                        && let Some(port) = h.nat.as_ref().map(|n| n.port)
                        && let Some(back) = bt.hops.iter_mut().find(|b| b.node == h.node)
                        && back.nat.as_ref().is_none_or(|n| n.src.is_none())
                    {
                        back.nat = Some(pathtrace::Nat {
                            src: Some(dst_ip),
                            port,
                            ..back.nat.clone().unwrap_or_default()
                        });
                    }
                    let sent = sim.steps.len();
                    let end = sim.run_path(&bt, &mut rep);
                    crate::packetflow_mpls::annotate(t, &bt.hops, &mut sim.steps, sent);
                    crate::packetflow_mpls::annotate_srv6(t, &bt.hops, &mut sim.steps, sent);
                    end == PathEnd::Arrived
                }
                Err(e) => {
                    let h = sim.icmp_headers(&rep, None);
                    sim.drop_at(dnode, Layer::L3, h, format!("svaret kan inte skickas: {e}"));
                    false
                }
            }
        };
        if back_ok {
            sim.push(Step::new(
                StepKind::Deliver,
                loc,
                Layer::L3,
                sim.icmp_headers(&rep, None),
                format!("{sname} tar emot Echo Reply från {dst_ip}: pingen lyckades."),
            ));
            delivered = true;
        }
    }
    let summary = summarize(&sim, &fwd.to_ip, &sname, delivered);
    Ok(Flow {
        steps: sim.steps,
        source: Source::Simulation,
        summary,
        findings,
        observed_macs: sim.observed_macs,
        from,
        to_ip: fwd.to_ip,
        delivered,
    })
}

fn summarize(sim: &Sim, to_ip: &str, from: &str, delivered: bool) -> String {
    let arps = sim
        .steps
        .iter()
        .filter(|s| s.kind == StepKind::ArpRequest)
        .count();
    let routes = sim
        .steps
        .iter()
        .filter(|s| s.kind == StepKind::Route && s.text.contains("->"))
        .count();
    if delivered {
        format!(
            "Ping från {from} till {to_ip} lyckas: {} steg, {arps} {}-fråga(or), {routes} routing(ar) som minskar TTL, svaret kommer tillbaka.",
            sim.steps.len(),
            if to_ip.contains(':') { "ND" } else { "ARP" }
        )
    } else if let Some(s) = sim.steps.iter().find(|s| matches!(s.kind, StepKind::Drop { .. })) {
        format!("Ping från {from} till {to_ip} når inte fram. {}", s.text)
    } else {
        format!("Ping från {from} till {to_ip} når inte fram.")
    }
}

// ---------------------------------------------------------------- fångster

/// Text från `tcpdump -e -n -tt` på en länk.
#[derive(Clone, Debug)]
pub struct LinkCapture {
    pub link: LinkId,
    pub text: String,
}

/// En tolkad tcpdump-rad.
#[derive(Clone, Debug, PartialEq)]
pub struct CapturedFrame {
    pub t_secs: f64,
    pub headers: Headers,
}

fn parse_mac(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches(',');
    (s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())))
    .then(|| s.to_lowercase())
}

fn after<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.find(key).map(|i| &s[i + key.len()..])
}

fn num_after<T: std::str::FromStr>(s: &str, key: &str) -> Option<T> {
    let r = after(s, key)?;
    let end = r.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(r.len());
    r[..end].parse().ok()
}

/// Tolkar en rad från `tcpdump -e -n -tt` (ARP, ICMP echo, med eller utan VLAN-tagg).
/// Rader som inte är ARP eller ICMP echo ger `None`. Fortsättningsrader från
/// `-v` (indragna) ska vara ihopfogade med raden före (`parse_capture` gör det).
pub fn parse_tcpdump_line(line: &str) -> Option<CapturedFrame> {
    let line = line.trim();
    let (ts, rest) = line.split_once(' ')?;
    let t_secs: f64 = ts.parse().ok()?;
    let (src, rest) = rest.split_once(" > ")?;
    let src_mac = parse_mac(src)?;
    let (dst, rest) = rest.split_once(' ')?;
    let dst_mac = parse_mac(dst)?;
    let vlan = after(rest, "vlan ").and_then(|r| {
        let end = r.find(|c: char| !c.is_ascii_digit())?;
        r[..end].parse::<u16>().ok()
    });
    // Med QinQ visar tcpdump den yttre taggen först och kundens efter den.
    let cvlan = after(rest, "vlan ")
        .and_then(|r| after(r, "vlan "))
        .and_then(|r| r[..r.find(|c: char| !c.is_ascii_digit())?].parse::<u16>().ok());
    // Efter längdfältet kommer innehållet.
    let body = rest.split_once("length ").map(|(_, r)| r)?;
    let body = body.split_once(": ").map(|(_, r)| r).unwrap_or(body);
    let mut eth = EthHdr {
        src_mac,
        dst_mac,
        vlan,
        cvlan,
        ethertype: ETH_IPV4,
    };
    let mut h = Headers {
        mpls: crate::packetflow_mpls::labels_in(rest),
        ..Headers::default()
    };
    // Med MPLS har etiketterna egna TTL före IP-huvudets.
    let ttl: u8 = num_after(rest.split_once("IP (").map_or(rest, |x| x.1), "ttl ").unwrap_or(0);
    if let Some(r) = after(rest, "Request who-has ") {
        let (target, tell) = r.split_once(" tell ")?;
        let sender = tell.split([',', ' ']).next()?;
        eth.ethertype = ETH_ARP;
        h.arp = Some(ArpHdr {
            op: 1,
            sender_ip: sender.parse().ok()?,
            sender_mac: eth.src_mac.clone(),
            target_ip: target.trim().parse().ok()?,
            target_mac: "00:00:00:00:00:00".into(),
        });
    } else if let Some(r) = after(rest, "Reply ") {
        let (ip, is_at) = r.split_once(" is-at ")?;
        let mac = parse_mac(is_at.split([',', ' ']).next()?)?;
        eth.ethertype = ETH_ARP;
        h.arp = Some(ArpHdr {
            op: 2,
            sender_ip: ip.trim().parse().ok()?,
            sender_mac: mac,
            target_ip: Ipv4Addr::UNSPECIFIED.into(),
            target_mac: eth.dst_mac.clone(),
        });
    } else if body.contains("ICMP echo") || rest.contains("ICMP echo") {
        let (pair, tail) = rest.split_once("ICMP echo")?;
        let pair = pair.trim_end().trim_end_matches(':').trim_end();
        let (s, d) = pair.rsplit_once(" > ")?;
        let s = s.rsplit([' ', ')']).next()?.trim();
        let d = d.trim();
        let req = tail.trim_start().starts_with("request");
        h.ip = Some(IpHdr {
            src: s.parse().ok()?,
            dst: d.parse().ok()?,
            ttl,
            proto: PROTO_ICMP,
        });
        h.icmp = Some(IcmpHdr {
            type_: if req { 8 } else { 0 },
            code: 0,
            id: num_after(tail, "id ").unwrap_or(0),
            seq: num_after(tail, "seq ").unwrap_or(0),
        });
    } else {
        return None;
    }
    h.eth = Some(eth);
    Some(CapturedFrame { t_secs, headers: h })
}

/// Tolkar hela texten (en rad per ram; indragna rader hör till raden före).
pub fn parse_capture(text: &str) -> Vec<CapturedFrame> {
    let mut joined: Vec<String> = Vec::new();
    for l in text.lines() {
        if l.trim().is_empty() {
            continue;
        }
        if (l.starts_with(' ') || l.starts_with('\t'))
            && let Some(last) = joined.last_mut()
        {
            last.push(' ');
            last.push_str(l.trim());
        } else {
            joined.push(l.to_string());
        }
    }
    joined.iter().filter_map(|l| parse_tcpdump_line(l)).collect()
}

fn node_dist(t: &Topology, from: NodeId) -> BTreeMap<NodeId, u32> {
    let mut d = BTreeMap::from([(from, 0)]);
    let mut q = std::collections::VecDeque::from([from]);
    while let Some(n) = q.pop_front() {
        let dn = d[&n];
        for l in t.links_of(n) {
            let o = l.other(n);
            if let std::collections::btree_map::Entry::Vacant(e) = d.entry(o) {
                e.insert(dn + 1);
                q.push_back(o);
            }
        }
    }
    d
}

/// Gör fångster (en per länk, från `tcpdump -e -n -tt` under en riktig ping) till
/// ett flöde med `Source::Observed`. Stegen sorteras efter tid. Riktningen på en
/// kabel avgörs av vem som äger avsändar-IP-adressen: ramen går från den sida
/// som ligger närmast ägaren.
pub fn observed_from_capture(t: &Topology, from: NodeId, to_ip: &str, captures: &[LinkCapture]) -> Flow {
    let mut owner_of: BTreeMap<IpAddr, NodeId> = BTreeMap::new();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            for a in parse_addrs(&addressing::end_addrs_vid(t, l.id, ep.node, None)) {
                owner_of.entry(a.0).or_insert(ep.node);
            }
            for s in &ep.iface.vlans {
                for a in parse_addrs(&addressing::end_addrs_vid(t, l.id, ep.node, Some(s.vid))) {
                    owner_of.entry(a.0).or_insert(ep.node);
                }
            }
        }
    }
    let mut dists: BTreeMap<NodeId, BTreeMap<NodeId, u32>> = BTreeMap::new();
    let mut frames: Vec<(f64, LinkId, Headers)> = Vec::new();
    for c in captures {
        for f in parse_capture(&c.text) {
            frames.push((f.t_secs, c.link, f.headers));
        }
    }
    frames.sort_by(|a, b| a.0.total_cmp(&b.0));
    // En ram som syns i båda ändarnas fångst på samma länk räknas en gång.
    frames.dedup_by(|b, a| a.1 == b.1 && a.2 == b.2 && (b.0 - a.0).abs() < 0.001);
    let t0 = frames.first().map(|f| f.0).unwrap_or(0.0);
    let mut steps = Vec::new();
    for (ts, link, h) in frames {
        let Some(l) = t.link(link) else { continue };
        let sender =
            h.ip.as_ref()
                .map(|i| i.src)
                .or_else(|| h.arp.as_ref().map(|a| a.sender_ip))
                .and_then(|ip| owner_of.get(&ip).copied())
                .unwrap_or(from);
        let d = dists.entry(sender).or_insert_with(|| node_dist(t, sender));
        let da = d.get(&l.a.node).copied().unwrap_or(u32::MAX);
        let db = d.get(&l.b.node).copied().unwrap_or(u32::MAX);
        let (fnode, tnode) = if da <= db {
            (l.a.node, l.b.node)
        } else {
            (l.b.node, l.a.node)
        };
        let (kind, text) = match (&h.arp, &h.icmp) {
            (Some(a), _) if a.op == 1 => (
                StepKind::ArpRequest,
                format!(
                    "Observerat: ARP-fråga \"vem har {}? berätta för {}\".",
                    a.target_ip, a.sender_ip
                ),
            ),
            (Some(a), _) => (
                StepKind::ArpReply,
                format!(
                    "Observerat: ARP-svar \"{} finns på {}\".",
                    a.sender_ip, a.sender_mac
                ),
            ),
            (_, Some(i)) if i.type_ == 8 => (
                StepKind::IcmpEchoRequest,
                format!(
                    "Observerat: Echo Request {} -> {}{}.",
                    h.ip.as_ref().map(|x| x.src.to_string()).unwrap_or_default(),
                    h.ip.as_ref().map(|x| x.dst.to_string()).unwrap_or_default(),
                    h.ip.as_ref()
                        .filter(|x| x.ttl > 0)
                        .map(|x| format!(", TTL {}", x.ttl))
                        .unwrap_or_default()
                ),
            ),
            _ => (
                StepKind::IcmpEchoReply,
                format!(
                    "Observerat: Echo Reply {} -> {}{}.",
                    h.ip.as_ref().map(|x| x.src.to_string()).unwrap_or_default(),
                    h.ip.as_ref().map(|x| x.dst.to_string()).unwrap_or_default(),
                    h.ip.as_ref()
                        .filter(|x| x.ttl > 0)
                        .map(|x| format!(", TTL {}", x.ttl))
                        .unwrap_or_default()
                ),
            ),
        };
        let name = |n: NodeId| t.node(n).map(|x| x.name.clone()).unwrap_or_default();
        let mut s = Step::new(
            kind,
            Location::Link {
                link,
                from_node: fnode,
                to_node: tnode,
            },
            Layer::L2,
            h,
            format!(
                "{} Kabeln {} – {}, t = +{:.6} s.",
                text,
                name(fnode),
                name(tnode),
                ts - t0
            ),
        );
        s.t_secs = Some(ts - t0);
        steps.push(s);
    }
    let got_reply = steps.iter().any(|s| s.kind == StepKind::IcmpEchoReply);
    let n = steps.len();
    Flow {
        summary: if n == 0 {
            "Ingen trafik syntes i fångsterna.".into()
        } else if got_reply {
            format!("Verklig trafik: {n} ramar fångades och ett Echo Reply kom tillbaka.")
        } else {
            format!("Verklig trafik: {n} ramar fångades men inget Echo Reply syntes.")
        },
        steps,
        source: Source::Observed,
        findings: Vec::new(),
        observed_macs: true,
        from,
        to_ip: to_ip.to_string(),
        delivered: got_reply,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{LinkInfo, NsState, RouteEntry, RouteKind};
    use crate::model::{FirewallAction, FirewallRule, FirewallZone};
    use crate::templates;

    fn lab(id: &str) -> Topology {
        (templates::all().into_iter().find(|t| t.id == id).unwrap().build)()
    }

    fn id(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    /// En dator bakom NAT (pc1), en Linux-router (r1) och en server utanför
    /// (srv1). WAN är `eth1`, alltså den andra kabeln till routern.
    /// Ger (topologi, pc, r, srv, kabel pc-r, kabel r-srv).
    fn nat_net() -> (Topology, NodeId, NodeId, NodeId, LinkId, LinkId) {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let srv = t.add_node(NodeKind::Pc, [2.0, 0.0]);
        let r = t.add_node(NodeKind::Router, [1.0, 0.0]);
        t.node_mut(pc).unwrap().name = "pc1".into();
        t.node_mut(srv).unwrap().name = "srv1".into();
        t.node_mut(r).unwrap().name = "r1".into();
        let l1 = t.add_link(pc, r);
        t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.91.1.10/24".into()];
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.91.1.1/24".into()];
        let l2 = t.add_link(r, srv);
        t.link_mut(l2).unwrap().a.iface.addrs = vec!["203.0.113.1/24".into()];
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["203.0.113.10/24".into()];
        t.node_mut(pc).unwrap().ns.gateway = "10.91.1.1".into();
        t.node_mut(srv).unwrap().ns.gateway = "203.0.113.1".into();
        let rn = t.node_mut(r).unwrap();
        rn.ns.forwarding = true;
        rn.ns.nat_iface = "eth1".into();
        rn.ns.firewall = true;
        (t, pc, r, srv, l1, l2)
    }

    fn kinds(f: &Flow) -> Vec<&StepKind> {
        f.steps.iter().map(|s| &s.kind).collect()
    }

    fn drop_step(f: &Flow) -> &Step {
        f.steps
            .iter()
            .find(|s| matches!(s.kind, StepKind::Drop { .. }))
            .expect("ett Drop-steg")
    }

    fn eth(s: &Step) -> &EthHdr {
        s.headers.eth.as_ref().unwrap()
    }

    #[test]
    fn lab_01a_arp_then_echo() {
        let t = lab("01a");
        let (a, b, br) = (id(&t, "a"), id(&t, "b"), id(&t, "br0"));
        let f = simulate_ping(&t, a, "b", None).unwrap();
        assert_eq!(f.source, Source::Simulation);
        assert!(f.delivered && !f.observed_macs);
        assert!(f.summary.contains("lyckas"), "{}", f.summary);
        assert_eq!(f.steps[0].kind, StepKind::IcmpEchoRequest);
        assert_eq!(f.steps.last().unwrap().kind, StepKind::Deliver);
        assert_eq!(f.steps.last().unwrap().at, Location::Node(a));
        // ARP: a frågar en gång (första länken), svaret kommer tillbaka.
        let asks = f
            .steps
            .iter()
            .filter(|s| {
                s.kind == StepKind::ArpRequest
                    && matches!(s.at, Location::Link { from_node, .. } if from_node == a)
            })
            .count();
        assert_eq!(asks, 1);
        assert!(kinds(&f).contains(&&StepKind::ArpReply));
        // Första ARP-frågan är broadcast och flödas av switchen.
        let flood = f.steps.iter().find(|s| s.kind == StepKind::SwitchFlood).unwrap();
        assert_eq!(flood.at, Location::Node(br));
        assert_eq!(flood.flood_ports, vec!["v-b".to_string()]);
        let arp_req = f.steps.iter().find(|s| s.kind == StepKind::ArpRequest).unwrap();
        assert_eq!(eth(arp_req).dst_mac, BROADCAST_MAC);
        assert_eq!(eth(arp_req).ethertype, ETH_ARP);
        let arp = arp_req.headers.arp.as_ref().unwrap();
        assert_eq!(
            (arp.op, arp.target_ip.to_string()),
            (1, "192.168.10.2".to_string())
        );
        // Switchen lär sig a, sedan b, och MAC-tabellen visas.
        let learns: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| s.kind == StepKind::SwitchLearn)
            .collect();
        assert_eq!(learns.len(), 2);
        let (sw, tab) = learns[1].mac_table_after.clone().unwrap();
        assert_eq!(sw, br);
        assert_eq!(tab.len(), 2);
        assert!(tab.iter().any(|e| e.1 == "v-a") && tab.iter().any(|e| e.1 == "v-b"));
        // ICMP-ramen vidarebefordras (inte flödas) eftersom MAC:en nu är känd, och svaret återanvänder ARP-cachen.
        let first_echo = f.steps.iter().position(|s| s.kind == StepKind::Frame).unwrap();
        assert_eq!(f.steps[first_echo + 1].kind, StepKind::SwitchForward);
        assert_eq!(f.count(|k| *k == StepKind::SwitchFlood), 1);
        assert_eq!(f.count(|k| *k == StepKind::ArpRequest), 2); // a->br0 och br0->b: en fråga
        let reply_idx = f
            .steps
            .iter()
            .position(|s| s.kind == StepKind::IcmpEchoReply)
            .unwrap();
        assert!(f.steps[reply_idx..].iter().any(|s| s.kind == StepKind::ArpCached));
        assert!(
            f.steps[reply_idx..]
                .iter()
                .all(|s| s.kind != StepKind::ArpRequest)
        );
        // Rubriker på ramen: MAC-adresser skiljer sig från varandra och IP är ICMP.
        let fr = &f.steps[first_echo];
        assert_eq!(fr.headers.icmp.as_ref().unwrap().type_, 8);
        assert_eq!(fr.headers.ip.as_ref().unwrap().ttl, 64);
        assert_ne!(eth(fr).src_mac, eth(fr).dst_mac);
        assert_eq!(eth(fr).vlan, None);
        // Ingen routing: bara källans Route-steg, utan TTL-minskning.
        assert!(
            f.steps
                .iter()
                .filter(|s| s.kind == StepKind::Route)
                .all(|s| s.headers.ip.as_ref().unwrap().ttl == 64)
        );
        assert!(f.steps.iter().any(|s| s.layer == Layer::L2) && f.steps.iter().any(|s| s.layer == Layer::L3));
        let _ = b;
    }

    #[test]
    fn ping_by_ip_gives_same_flow_as_by_name() {
        let t = lab("01a");
        let a = id(&t, "a");
        let x = simulate_ping(&t, a, "b", None).unwrap();
        let y = simulate_ping(&t, a, "192.168.10.2", None).unwrap();
        assert_eq!(x.steps, y.steps);
        assert!(simulate_ping(&t, a, "finns-inte", None).is_err());
        assert!(simulate_ping(&t, 9999, "b", None).is_err());
    }

    #[test]
    fn lab_01b_routing_rewrites_macs_and_decrements_ttl() {
        let t = lab("01b");
        let (fil, eko, r, sw) = (id(&t, "fil"), id(&t, "eko"), id(&t, "r"), id(&t, "sw0"));
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let routes: Vec<&Step> = f.steps.iter().filter(|s| s.kind == StepKind::Route).collect();
        assert_eq!(routes.len(), 4); // fil, r, eko, r
        let at_r: Vec<&&Step> = routes.iter().filter(|s| s.at == Location::Node(r)).collect();
        assert_eq!(at_r.len(), 2);
        assert!(
            at_r.iter()
                .all(|s| s.text.contains("TTL 64 -> 63") && s.layer == Layer::L3)
        );
        assert!(at_r.iter().all(|s| s.text.contains("MAC-adresserna byts")));
        // Frames: före r har TTL 64, efter r 63, IP oförändrat, MAC omskrivna.
        let frames: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| s.kind == StepKind::Frame && s.headers.icmp.as_ref().is_some_and(|i| i.type_ == 8))
            .collect();
        assert_eq!(frames.len(), 4);
        let (before, after) = (frames[0], frames[3]);
        assert_eq!(before.headers.ip.as_ref().unwrap().ttl, 64);
        assert_eq!(after.headers.ip.as_ref().unwrap().ttl, 63);
        assert_eq!(
            before.headers.ip.as_ref().unwrap().src,
            after.headers.ip.as_ref().unwrap().src
        );
        assert_ne!(eth(before).src_mac, eth(after).src_mac);
        assert_ne!(eth(before).dst_mac, eth(after).dst_mac);
        // Access-portar: otaggat på kablarna, VLAN-flödning begränsad till VLAN:et.
        assert!(
            f.steps
                .iter()
                .all(|s| s.headers.eth.as_ref().is_none_or(|e| e.vlan.is_none()))
        );
        let floods: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| s.kind == StepKind::SwitchFlood)
            .collect();
        assert_eq!(floods.len(), 2);
        assert_eq!(floods[0].flood_ports, vec!["v-r110".to_string()]);
        assert_eq!(floods[1].flood_ports, vec!["v-eko".to_string()]);
        assert!(floods[0].text.contains("VLAN 110") && floods[1].text.contains("VLAN 120"));
        // Switchens tabell har separata poster per VLAN.
        let last_tab = f
            .steps
            .iter()
            .rev()
            .find_map(|s| s.mac_table_after.clone())
            .unwrap();
        assert_eq!(last_tab.0, sw);
        assert!(last_tab.1.iter().any(|e| e.2 == Some(110)) && last_tab.1.iter().any(|e| e.2 == Some(120)));
        assert_eq!(f.steps.last().unwrap().at, Location::Node(fil));
        let _ = eko;
    }

    #[test]
    fn nordvik_trunk_tags_and_untags() {
        let t = lab("nordvik");
        let (fil, r, gbg) = (id(&t, "fil"), id(&t, "r"), id(&t, "nv-gbg"));
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        assert!(f.count(|k| *k == StepKind::VlanTag) >= 2);
        assert!(f.count(|k| *k == StepKind::VlanUntag) >= 2);
        let tag = f.steps.iter().find(|s| s.kind == StepKind::VlanTag).unwrap();
        assert_eq!(tag.at, Location::Node(gbg));
        assert!(tag.text.contains("802.1Q"));
        // På trunken mot r bär ramerna taggen, på access-portarna inte.
        let on_trunk: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| matches!(s.at, Location::Link { link: 16, .. }) && s.kind == StepKind::Frame)
            .collect();
        assert_eq!(on_trunk.len(), 4);
        let vids: Vec<Option<u16>> = on_trunk.iter().map(|s| eth(s).vlan).collect();
        assert_eq!(vids, vec![Some(110), Some(120), Some(120), Some(110)]);
        for s in f
            .steps
            .iter()
            .filter(|s| matches!(s.at, Location::Link { link: 11 | 13, .. }) && s.kind == StepKind::Frame)
        {
            assert_eq!(eth(s).vlan, None);
        }
        // Routern på en pinne routar mellan subgränssnitten.
        let rt = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::Route && s.at == Location::Node(r))
            .unwrap();
        assert!(
            rt.text.contains("trunk.120") && rt.text.contains("VLAN 120"),
            "{}",
            rt.text
        );
    }

    #[test]
    fn linux_switch_trunk_tags_and_untags_vlans() {
        let mut t = Topology::default();
        let add = |t: &mut Topology, kind, name: &str| {
            let n = t.add_node(kind, [0.0, 0.0]);
            t.node_mut(n).unwrap().name = name.into();
            n
        };
        let br1 = add(&mut t, NodeKind::Switch, "br1");
        let br2 = add(&mut t, NodeKind::Switch, "br2");
        let a = add(&mut t, NodeKind::Pc, "a");
        let b = add(&mut t, NodeKind::Pc, "b");
        let c = add(&mut t, NodeKind::Pc, "c");
        let trunk = t.add_link(br1, br2);
        t.link_mut(trunk).unwrap().a.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        t.link_mut(trunk).unwrap().b.iface.vlan = VlanMode::Trunk(vec![10, 20]);
        for (pc, vlan, ip) in [
            (a, 10, "10.80.0.1/24"),
            (b, 10, "10.80.0.2/24"),
            (c, 20, "10.80.0.3/24"),
        ] {
            let sw = if pc == b { br2 } else { br1 };
            let l = t.add_link(sw, pc);
            let e = t.link_mut(l).unwrap();
            let port = if e.a.node == sw { &mut e.a } else { &mut e.b };
            port.iface.vlan = VlanMode::Access(vlan);
            let e = t.link_mut(l).unwrap();
            let host = if e.a.node == pc { &mut e.a } else { &mut e.b };
            host.iface.addrs = vec![ip.into()];
            host.iface.up = true;
        }
        let f = simulate_ping(&t, a, "b", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        // Taggen läggs på på trunken och tas bort på accessporten.
        assert!(f.count(|k| *k == StepKind::VlanTag) >= 2);
        assert!(f.count(|k| *k == StepKind::VlanUntag) >= 2);
        let on_trunk: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| {
                matches!(s.at, Location::Link { link, .. } if link == trunk) && s.kind == StepKind::Frame
            })
            .collect();
        assert!(on_trunk.iter().all(|s| eth(s).vlan == Some(10)), "{on_trunk:?}");
        // Olika VLAN når inte varandra.
        let g = simulate_ping(&t, a, "10.80.0.3", None).unwrap();
        assert!(!g.delivered, "{}", g.summary);
    }

    #[test]
    fn nordvik_vxlan_between_switch_and_host() {
        let t = lab("nordvik");
        let (fil, bos) = (id(&t, "fil"), id(&t, "bos"));
        let f = simulate_ping(&t, fil, "bos", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let enc = f.steps.iter().find(|s| s.kind == StepKind::VxlanEncap).unwrap();
        assert_eq!(enc.headers.vxlan.as_ref().unwrap().vni, 110);
        assert_eq!(enc.headers.ip.as_ref().unwrap().proto, PROTO_UDP);
        assert!(enc.headers.inner.is_some());
        assert!(f.count(|k| *k == StepKind::VxlanDecap) >= 2);
        assert_eq!(f.steps.last().unwrap().at, Location::Node(fil));
        assert!(
            f.steps
                .iter()
                .any(|s| s.kind == StepKind::IcmpEchoReply && s.at == Location::Node(bos))
        );
    }

    #[test]
    fn lab_02a_vxlan_encapsulation() {
        let t = lab("02a");
        let (a, b, va, vb) = (id(&t, "vm-a"), id(&t, "vm-b"), id(&t, "vard-a"), id(&t, "vard-b"));
        let f = simulate_ping(&t, a, "vm-b", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let first_enc = f
            .steps
            .iter()
            .position(|s| s.kind == StepKind::VxlanEncap)
            .unwrap();
        assert_eq!(f.steps[first_enc].at, Location::Node(va));
        // Nästa ram på underlay-kabeln har yttre rubriker och den inre ramen inuti.
        let under = f.steps[first_enc + 1..]
            .iter()
            .find(|s| matches!(s.at, Location::Link { from_node, to_node, .. } if from_node == va && to_node == vb))
            .unwrap();
        let h = &under.headers;
        assert_eq!(h.vxlan.as_ref().unwrap().udp_dst, 4789);
        assert_eq!(h.ip.as_ref().unwrap().src.to_string(), "10.0.0.1");
        assert_eq!(h.ip.as_ref().unwrap().dst.to_string(), "10.0.0.2");
        let inner = h.inner.as_ref().unwrap();
        assert_eq!(inner.arp.as_ref().unwrap().target_ip.to_string(), "10.10.110.20");
        // Decap hos mottagande värd direkt efter.
        let dec = f.steps[first_enc..]
            .iter()
            .find(|s| s.kind == StepKind::VxlanDecap)
            .unwrap();
        assert_eq!(dec.at, Location::Node(vb));
        // ICMP-ramen på underlay bär ICMP inuti.
        let icmp_under = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::Frame && s.headers.vxlan.is_some())
            .unwrap();
        assert_eq!(
            icmp_under
                .headers
                .inner
                .as_ref()
                .unwrap()
                .icmp
                .as_ref()
                .unwrap()
                .type_,
            8
        );
        assert_eq!(icmp_under.packet_label(), "VXLAN");
        assert_eq!(f.steps.last().unwrap().at, Location::Node(a));
        let _ = b;
    }

    #[test]
    fn trunk_between_two_switches_tags_on_the_wire() {
        let mut t = Topology::default();
        let s1 = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        let s2 = t.add_node(NodeKind::OvsSwitch, [1.0, 0.0]);
        let p1 = t.add_node(NodeKind::Pc, [0.0, 1.0]);
        let p2 = t.add_node(NodeKind::Pc, [1.0, 1.0]);
        let (l1, l2, lt) = (t.add_link(s1, p1), t.add_link(s2, p2), t.add_link(s1, s2));
        let set_vlan = |t: &mut Topology, l: LinkId, n: NodeId, v: VlanMode| {
            let link = t.link_mut(l).unwrap();
            if link.a.node == n {
                link.a.iface.vlan = v
            } else {
                link.b.iface.vlan = v
            }
        };
        set_vlan(&mut t, l1, s1, VlanMode::Access(10));
        set_vlan(&mut t, l2, s2, VlanMode::Access(10));
        set_vlan(&mut t, lt, s1, VlanMode::Trunk(vec![10, 20]));
        set_vlan(&mut t, lt, s2, VlanMode::Trunk(vec![10, 20]));
        for (l, n, ip) in [(l1, p1, "10.0.0.1/24"), (l2, p2, "10.0.0.2/24")] {
            let link = t.link_mut(l).unwrap();
            let ep = if link.a.node == n {
                &mut link.a
            } else {
                &mut link.b
            };
            ep.iface.addrs = vec![ip.into()];
        }
        let f = simulate_ping(&t, p1, "10.0.0.2", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let on_trunk: Vec<Option<u16>> = f
            .steps
            .iter()
            .filter(|s| matches!(s.at, Location::Link { link, .. } if link == lt))
            .map(|s| eth(s).vlan)
            .collect();
        assert!(!on_trunk.is_empty() && on_trunk.iter().all(|v| *v == Some(10)));
        // s1 taggar, s2 tar bort, och tvärtom på tillbakavägen.
        let tags: Vec<(StepKind, NodeId)> = f
            .steps
            .iter()
            .filter(|s| matches!(s.kind, StepKind::VlanTag | StepKind::VlanUntag))
            .map(|s| {
                (
                    s.kind.clone(),
                    match s.at {
                        Location::Node(n) => n,
                        _ => 0,
                    },
                )
            })
            .collect();
        assert_eq!(tags.first(), Some(&(StepKind::VlanTag, s1)));
        assert!(tags.contains(&(StepKind::VlanUntag, s2)));
        assert!(tags.contains(&(StepKind::VlanTag, s2)));
        assert!(tags.contains(&(StepKind::VlanUntag, s1)));
        // Trunken släpper bara igenom tillåtna VLAN: ta bort 10 från s2:s sida.
        set_vlan(&mut t, lt, s2, VlanMode::Trunk(vec![20]));
        let g = simulate_ping(&t, p1, "10.0.0.2", None).unwrap();
        assert!(!g.delivered);
        let _ = drop_step(&g);
    }

    // ---- NAT ----

    #[test]
    fn nat_kallnat_visar_wan_adressen() {
        let (t, pc, r, srv, l1, l2) = nat_net();
        let f = simulate_ping(&t, pc, "srv1", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let nat = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::Nat && s.at == Location::Node(r))
            .expect("NAT-steget saknas");
        assert_eq!(nat.headers.ip.as_ref().unwrap().src.to_string(), "203.0.113.1");
        assert!(nat.text.contains("källNAT"), "{}", nat.text);
        // Före routern syns den privata adressen, efter routern WAN-adressen.
        let reqs = |link: LinkId| -> Vec<IpAddr> {
            f.steps
                .iter()
                .filter(|s| {
                    s.kind == StepKind::Frame
                        && s.headers.icmp.as_ref().is_some_and(|i| i.type_ == 8)
                        && matches!(s.at, Location::Link { link: l, .. } if l == link)
                })
                .map(|s| s.headers.ip.as_ref().unwrap().src)
                .collect()
        };
        assert!(!reqs(l1).is_empty() && reqs(l1).iter().all(|ip| ip.to_string() == "10.91.1.10"));
        assert!(!reqs(l2).is_empty() && reqs(l2).iter().all(|ip| ip.to_string() == "203.0.113.1"));
        // Svaret kommer tillbaka till datorn på dess privata adress.
        assert_eq!(f.steps.last().unwrap().at, Location::Node(pc));
        assert_eq!(
            f.steps
                .last()
                .unwrap()
                .headers
                .ip
                .as_ref()
                .unwrap()
                .dst
                .to_string(),
            "10.91.1.10"
        );
        let _ = srv;
    }

    #[test]
    fn nat66_och_ipv6_vidarebefordran_skriver_om_bada_vagarna() {
        let (mut t, pc, r, srv, l1, l2) = nat_net();
        for (l, a, b) in [
            (l1, "fd00:91:1::10/64", "fd00:91:1::1/64"),
            (l2, "fd00:91:2::1/64", "fd00:91:2::10/64"),
        ] {
            let l = t.link_mut(l).unwrap();
            l.a.iface.addrs = vec![a.into()];
            l.b.iface.addrs = vec![b.into()];
        }
        for n in &mut t.nodes {
            n.ns.disable_ipv6 = false;
            n.ns.gateway.clear();
        }
        t.node_mut(pc).unwrap().ns.gateway6 = "fd00:91:1::1".into();
        t.node_mut(r).unwrap().ns.nat66 = true;
        let f = simulate_ping(&t, pc, "fd00:91:2::10", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        assert!(
            f.steps
                .iter()
                .any(|s| s.kind == StepKind::Nat && s.text.contains("källNAT"))
        );
        assert_eq!(
            f.steps
                .last()
                .unwrap()
                .headers
                .ip
                .as_ref()
                .unwrap()
                .dst
                .to_string(),
            "fd00:91:1::10"
        );

        // Portvidarebefordran utan NAT66: svarets källa skrivs tillbaka.
        t.node_mut(srv).unwrap().ns.gateway6 = "fd00:91:2::1".into();
        let rn = t.node_mut(r).unwrap();
        rn.ns.nat66 = false;
        rn.ns.forwards = vec![crate::model::ForwardPort {
            proto: crate::model::ForwardProto::Tcp,
            external: 8080,
            to: "fd00:91:1::10".into(),
            internal: 80,
        }];
        let f = simulate_ping(&t, srv, "fd00:91:2::1", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let nat: Vec<_> = f
            .steps
            .iter()
            .filter(|s| s.kind == StepKind::Nat && s.at == Location::Node(r))
            .collect();
        assert_eq!(nat.len(), 2, "{nat:?}");
        assert!(nat[1].text.contains("skriver tillbaka"), "{}", nat[1].text);
        assert_eq!(
            nat[1].headers.ip.as_ref().unwrap().src.to_string(),
            "fd00:91:2::1"
        );
    }

    #[test]
    fn nat_dnat_visar_intern_adress() {
        let (mut t, pc, r, srv, l1, l2) = nat_net();
        t.node_mut(r).unwrap().ns.forwards = vec![crate::model::ForwardPort {
            proto: crate::model::ForwardProto::Tcp,
            external: 8080,
            to: "10.91.1.10".into(),
            internal: 80,
        }];
        let f = simulate_ping(&t, srv, "203.0.113.1", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let nat = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::Nat && s.at == Location::Node(r))
            .expect("DNAT-steget saknas");
        assert_eq!(nat.headers.ip.as_ref().unwrap().dst.to_string(), "10.91.1.10");
        assert!(nat.text.contains("DNAT"), "{}", nat.text);
        // Före routern står WAN-adressen, efter routern den interna adressen.
        let dsts = |link: LinkId| -> Vec<IpAddr> {
            f.steps
                .iter()
                .filter(|s| {
                    s.kind == StepKind::Frame
                        && s.headers.icmp.as_ref().is_some_and(|i| i.type_ == 8)
                        && matches!(s.at, Location::Link { link: l, .. } if l == link)
                })
                .map(|s| s.headers.ip.as_ref().unwrap().dst)
                .collect()
        };
        assert!(!dsts(l2).is_empty() && dsts(l2).iter().all(|ip| ip.to_string() == "203.0.113.1"));
        assert!(!dsts(l1).is_empty() && dsts(l1).iter().all(|ip| ip.to_string() == "10.91.1.10"));
        // Den interna datorn tar emot förfrågan, och svaret når servern.
        assert!(
            f.steps
                .iter()
                .any(|s| s.kind == StepKind::Deliver && s.at == Location::Node(pc))
        );
        assert_eq!(f.steps.last().unwrap().at, Location::Node(srv));
    }

    #[test]
    fn brandvaggens_regel_syns_i_flodet() {
        let (mut t, pc, r, srv, _l1, _l2) = nat_net();
        // Linux-routern blir en brandvägg med zoner och regler i stället.
        let rn = t.node_mut(r).unwrap();
        rn.ns.firewall = false;
        rn.ns.nat_iface.clear();
        rn.ns.firewall_zones = vec![
            FirewallZone {
                name: "inside".into(),
                ifaces: vec!["eth0".into()],
                policy: FirewallAction::Allow,
            },
            FirewallZone {
                name: "outside".into(),
                ifaces: vec!["eth1".into()],
                policy: FirewallAction::Deny,
            },
        ];
        rn.ns.firewall_rules = vec![
            FirewallRule {
                in_zone: "inside".into(),
                out_zone: "outside".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "outside".into(),
                out_zone: "inside".into(),
                action: FirewallAction::Deny,
                log: true,
                ..FirewallRule::default()
            },
        ];
        let f = simulate_ping(&t, pc, "srv1", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let fw = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::Firewall && s.at == Location::Node(r))
            .expect("brandväggssteget saknas");
        assert!(fw.text.contains("brandväggsregel 1 tillåter"), "{}", fw.text);
        // Från WAN stoppas paketet av regel 2, efter brandväggssteget.
        let g = simulate_ping(&t, srv, "10.91.1.10", None).unwrap();
        assert!(!g.delivered, "{}", g.summary);
        let StepKind::Drop { reason } = &drop_step(&g).kind else {
            panic!("ett Drop-steg")
        };
        assert!(reason.contains("brandväggsregel 2"), "{reason}");
        assert!(
            g.steps.iter().any(|s| s.kind == StepKind::Firewall
                && s.at == Location::Node(r)
                && s.text.contains("brandväggsregel 2 nekar")),
            "{:?}",
            g.steps.iter().map(|s| &s.text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn access_listan_stoppar_svaret_och_namnges() {
        let (mut t, pc, r, _srv, _l1, _l2) = nat_net();
        let lan = crate::frr::interfaces(&t, t.node(r).unwrap())[0].0.clone();
        let rn = t.node_mut(r).unwrap();
        rn.ns.firewall = false;
        let mut list = crate::acl::Acl {
            name: "WEBB".into(),
            extended: true,
            entries: Vec::new(),
        };
        list.insert(crate::acl::parse_entry("permit tcp any any", true).unwrap())
            .unwrap();
        rn.ns.acls = vec![list];
        rn.ns.acl_bind = vec![crate::acl::AclBind {
            iface: lan.clone(),
            out: false,
            acl: "WEBB".into(),
        }];
        let text = |g: &Flow| match &drop_step(g).kind {
            StepKind::Drop { reason } => reason.clone(),
            _ => panic!("ett Drop-steg"),
        };
        let g = simulate_ping(&t, pc, "srv1", None).unwrap();
        assert!(
            !g.delivered && text(&g).contains("access-listan WEBB in på"),
            "{}",
            text(&g)
        );
        // Ut på LAN: svaret stoppas efter av-NAT.
        t.node_mut(r).unwrap().ns.acl_bind[0].out = true;
        let g = simulate_ping(&t, pc, "srv1", None).unwrap();
        assert!(
            !g.delivered && text(&g).contains("access-listan WEBB out på"),
            "{}",
            text(&g)
        );
    }

    #[test]
    fn router_without_forwarding_drops_at_router() {
        let mut t = lab("01b");
        let (fil, r) = (id(&t, "fil"), id(&t, "r"));
        t.node_mut(r).unwrap().ns.forwarding = false;
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(!f.delivered);
        let d = drop_step(&f);
        assert_eq!(d.at, Location::Node(r));
        let StepKind::Drop { reason } = &d.kind else {
            unreachable!()
        };
        assert!(reason.contains("vidarebefordrar inte"), "{reason}");
        assert_eq!(f.steps.last().unwrap(), d);
        assert!(f.count(|k| *k == StepKind::IcmpEchoReply) == 0);
        assert!(f.summary.contains("inte fram"));
        assert!(f.findings.iter().any(|x| x.problem == Problem::ForwardingOff));
        assert_eq!(f.dropped_at(), Some(Location::Node(r)));
    }

    #[test]
    fn missing_gateway_drops_at_source() {
        let mut t = lab("01b");
        let fil = id(&t, "fil");
        t.node_mut(fil).unwrap().ns.gateway.clear();
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(!f.delivered);
        let d = drop_step(&f);
        assert_eq!(d.at, Location::Node(fil));
        assert!(f.steps.iter().all(|s| s.kind != StepKind::ArpRequest));
    }

    #[test]
    fn missing_return_route_drops_the_reply() {
        let mut t = lab("01b");
        let (fil, eko) = (id(&t, "fil"), id(&t, "eko"));
        t.node_mut(eko).unwrap().ns.gateway.clear();
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(!f.delivered);
        // Begäran kom fram, svaret skapades och stoppades hos eko.
        assert!(
            f.steps
                .iter()
                .any(|s| s.kind == StepKind::Deliver && s.at == Location::Node(eko))
        );
        let reply = f
            .steps
            .iter()
            .position(|s| s.kind == StepKind::IcmpEchoReply)
            .unwrap();
        let d = drop_step(&f);
        assert_eq!(d.at, Location::Node(eko));
        assert!(
            f.steps[reply..]
                .iter()
                .any(|s| matches!(s.kind, StepKind::Drop { .. }))
        );
        assert!(f.findings.iter().any(|x| x.message.starts_with("Svarsvägen")));
    }

    #[test]
    fn vlan_mismatch_stops_the_packet() {
        let mut t = lab("01b");
        let (fil, eko) = (id(&t, "fil"), id(&t, "eko"));
        // Flytta eko:s port till VLAN 130: routern når den inte längre.
        let l = t.links_of(eko).next().unwrap().id;
        let link = t.link_mut(l).unwrap();
        let sw_end = if link.a.node == eko {
            &mut link.b
        } else {
            &mut link.a
        };
        sw_end.iface.vlan = VlanMode::Access(130);
        let f = simulate_ping(&t, fil, "eko", None).unwrap();
        assert!(!f.delivered);
        let _ = drop_step(&f);
        assert!(
            f.findings.iter().any(|x| matches!(
                x.problem,
                Problem::VlanMismatch | Problem::WrongGateway | Problem::NoPath
            )),
            "{:?}",
            f.findings
                .iter()
                .map(|x| (&x.problem, &x.message))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn nobody_answers_arp() {
        let t = lab("01a");
        let a = id(&t, "a");
        let f = simulate_ping(&t, a, "192.168.10.99", None).unwrap();
        assert!(!f.delivered);
        let n = f.steps.len();
        assert!(matches!(f.steps[n - 1].kind, StepKind::Drop { .. }));
        assert_eq!(f.steps[n - 2].kind, StepKind::ArpRequest);
        assert_eq!(
            f.steps[n - 2].headers.arp.as_ref().unwrap().target_ip.to_string(),
            "192.168.10.99"
        );
    }

    #[test]
    fn disabled_switch_port_drops_at_switch() {
        let mut t = lab("01a");
        let (a, br) = (id(&t, "a"), id(&t, "br0"));
        let l = t.links_of(id(&t, "b")).next().unwrap().id;
        let link = t.link_mut(l).unwrap();
        let sw_end = if link.a.node == br {
            &mut link.a
        } else {
            &mut link.b
        };
        sw_end.iface.up = false;
        let f = simulate_ping(&t, a, "b", None).unwrap();
        assert!(!f.delivered);
        let _ = drop_step(&f);
        assert!(f.findings.iter().any(|x| x.problem == Problem::IfaceDown));
    }

    #[test]
    fn live_macs_are_used_and_flagged() {
        let t = lab("01a");
        let a = id(&t, "a");
        let mut live = LiveState::default();
        for (name, mac, ip) in [
            ("a", "AA:BB:CC:00:00:01", "192.168.10.1/24"),
            ("b", "aa:bb:cc:00:00:02", "192.168.10.2/24"),
        ] {
            live.ns.insert(
                name.into(),
                NsState {
                    links: vec![LinkInfo {
                        link_local: Vec::new(),
                        name: "eth0".into(),
                        admin_up: true,
                        oper_up: true,
                        addrs: vec![ip.into()],
                        mtu: 1500,
                        mac: mac.into(),
                        master: String::new(),
                    }],
                    routes: vec![RouteEntry {
                        dst: "192.168.10.0/24".into(),
                        via: String::new(),
                        dev: "eth0".into(),
                        proto: "kernel".into(),
                        kind: RouteKind::Connected,
                        src: ip.split('/').next().unwrap().into(),
                        metric: None,
                        table: "main".into(),
                    }],
                    forwarding: Some(false),
                    ..NsState::default()
                },
            );
        }
        live.ns.insert(String::new(), NsState::default());
        let f = simulate_ping(&t, a, "b", Some(&live)).unwrap();
        assert!(f.delivered, "{}", f.summary);
        assert!(f.observed_macs);
        let arp = f.steps.iter().find(|s| s.kind == StepKind::ArpRequest).unwrap();
        assert_eq!(eth(arp).src_mac, "aa:bb:cc:00:00:01");
        // Utan avläst läge: påhittade MAC-adresser.
        let g = simulate_ping(&t, a, "b", None).unwrap();
        assert!(!g.observed_macs);
        assert!(
            eth(g.steps.iter().find(|s| s.kind == StepKind::ArpRequest).unwrap())
                .src_mac
                .starts_with("02:00:")
        );
    }

    #[test]
    fn fake_macs_are_stable_and_distinct() {
        assert_eq!(fake_mac(3, "eth0"), fake_mac(3, "eth0"));
        assert_ne!(fake_mac(3, "eth0"), fake_mac(3, "eth1"));
        assert_ne!(fake_mac(3, "eth0"), fake_mac(4, "eth0"));
        assert!(fake_mac(3, "eth0").starts_with("02:00:00:03:"));
        assert_eq!(fake_mac(3, "eth0").len(), 17);
        // Simuleringen är deterministisk.
        let t = lab("01b");
        let x = simulate_ping(&t, id(&t, "fil"), "eko", None).unwrap();
        let y = simulate_ping(&t, id(&t, "fil"), "eko", None).unwrap();
        assert_eq!(x, y);
    }

    #[test]
    fn port_modes_decide_vlan_membership() {
        assert_eq!(ingress_dom(&PortMode::Access(10), None), Ok(Some(10)));
        assert!(ingress_dom(&PortMode::Access(10), Some(10)).is_err());
        assert_eq!(
            ingress_dom(&PortMode::Trunk(vec![10, 20]), Some(20)),
            Ok(Some(20))
        );
        assert!(ingress_dom(&PortMode::Trunk(vec![10]), Some(20)).is_err());
        assert_eq!(egress_tag(&PortMode::Access(10), Some(10)), Ok(None));
        assert!(egress_tag(&PortMode::Access(10), Some(20)).is_err());
        assert_eq!(egress_tag(&PortMode::Trunk(vec![10, 20]), Some(10)), Ok(Some(10)));
        assert!(egress_tag(&PortMode::Trunk(vec![10]), Some(20)).is_err());
        assert_eq!(egress_tag(&PortMode::Bridge, None), Ok(None));
        // Native-VLAN på en trunk i en Linuxbrygga: otaggat in och ut, men
        // bara VLAN:et självt.
        let native = PortMode::TrunkNative {
            ids: vec![10, 20],
            native: 20,
        };
        assert_eq!(ingress_dom(&native, None), Ok(Some(20)));
        assert_eq!(ingress_dom(&native, Some(10)), Ok(Some(10)));
        assert!(ingress_dom(&native, Some(30)).is_err());
        assert_eq!(egress_tag(&native, Some(20)), Ok(None));
        assert_eq!(egress_tag(&native, Some(10)), Ok(Some(10)));
        assert!(egress_tag(&native, Some(30)).is_err());
    }

    const ARP_REQ: &str = "1700000000.000000 02:00:00:02:97:24 > ff:ff:ff:ff:ff:ff, ethertype ARP (0x0806), length 42: Request who-has 192.168.10.2 tell 192.168.10.1, length 28";
    const ARP_REP: &str = "1700000000.000200 02:00:00:03:97:24 > 02:00:00:02:97:24, ethertype ARP (0x0806), length 42: Reply 192.168.10.2 is-at 02:00:00:03:97:24, length 28";
    const ECHO_REQ: &str = "1700000000.000400 02:00:00:02:97:24 > 02:00:00:03:97:24, ethertype IPv4 (0x0800), length 98: 192.168.10.1 > 192.168.10.2: ICMP echo request, id 77, seq 1, length 64";
    const ECHO_REP: &str = "1700000000.000700 02:00:00:03:97:24 > 02:00:00:02:97:24, ethertype IPv4 (0x0800), length 98: 192.168.10.2 > 192.168.10.1: ICMP echo reply, id 77, seq 1, length 64";
    const VLAN_REQ: &str = "1700000001.500000 02:00:00:07:6e:7d > 02:00:00:04:97:24, ethertype 802.1Q (0x8100), length 102: vlan 120, p 0, ethertype IPv4, 10.10.110.10 > 10.10.120.10: ICMP echo request, id 5, seq 3, length 64";
    const VLAN_ARP: &str = "1700000001.000000 02:00:00:07:6e:7d > ff:ff:ff:ff:ff:ff, ethertype 802.1Q (0x8100), length 46: vlan 120, p 0, ethertype ARP, Request who-has 10.10.120.10 tell 10.10.120.1, length 28";

    #[test]
    fn parses_tcpdump_lines() {
        let f = parse_tcpdump_line(ARP_REQ).unwrap();
        assert_eq!(f.t_secs, 1_700_000_000.0);
        let e = f.headers.eth.as_ref().unwrap();
        assert_eq!(
            (e.dst_mac.as_str(), e.ethertype, e.vlan),
            (BROADCAST_MAC, ETH_ARP, None)
        );
        let a = f.headers.arp.as_ref().unwrap();
        assert_eq!(
            (a.op, a.sender_ip.to_string(), a.target_ip.to_string()),
            (1, "192.168.10.1".into(), "192.168.10.2".into())
        );

        let r = parse_tcpdump_line(ARP_REP).unwrap();
        let a = r.headers.arp.as_ref().unwrap();
        assert_eq!((a.op, a.sender_mac.as_str()), (2, "02:00:00:03:97:24"));
        assert_eq!(a.sender_ip.to_string(), "192.168.10.2");

        let q = parse_tcpdump_line(ECHO_REQ).unwrap();
        let (ip, ic) = (q.headers.ip.as_ref().unwrap(), q.headers.icmp.as_ref().unwrap());
        assert_eq!(
            (ip.src.to_string(), ip.dst.to_string()),
            ("192.168.10.1".into(), "192.168.10.2".into())
        );
        assert_eq!((ic.type_, ic.id, ic.seq), (8, 77, 1));
        let p = parse_tcpdump_line(ECHO_REP).unwrap();
        assert_eq!(p.headers.icmp.as_ref().unwrap().type_, 0);

        let v = parse_tcpdump_line(VLAN_REQ).unwrap();
        assert_eq!(v.headers.eth.as_ref().unwrap().vlan, Some(120));
        assert_eq!(v.headers.eth.as_ref().unwrap().ethertype, ETH_IPV4);
        assert_eq!(v.headers.icmp.as_ref().unwrap().seq, 3);
        let va = parse_tcpdump_line(VLAN_ARP).unwrap();
        assert_eq!(va.headers.eth.as_ref().unwrap().vlan, Some(120));
        assert_eq!(va.headers.arp.as_ref().unwrap().op, 1);

        // Annat (t.ex. STP, IPv6) och skräp hoppas över.
        assert!(parse_tcpdump_line("tcpdump: listening on v-a").is_none());
        assert!(parse_tcpdump_line("").is_none());
        assert!(
            parse_tcpdump_line("1700000000.0 02:00:00:02:97:24 > 01:80:c2:00:00:00, 802.3, length 38: LLC")
                .is_none()
        );
    }

    #[test]
    fn parses_verbose_continuation_lines_with_ttl() {
        let text = "1700000000.000400 02:00:00:02:97:24 > 02:00:00:03:97:24, ethertype IPv4 (0x0800), length 98: (tos 0x0, ttl 63, id 1, offset 0, flags [DF], proto ICMP (1), length 84)\n    192.168.10.1 > 192.168.10.2: ICMP echo request, id 77, seq 1, length 64\n";
        let v = parse_capture(text);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].headers.ip.as_ref().unwrap().ttl, 63);
        assert_eq!(v[0].headers.ip.as_ref().unwrap().src.to_string(), "192.168.10.1");
    }

    #[test]
    fn observed_flow_orders_by_time_and_sets_direction() {
        let t = lab("01a");
        let (a, b, br) = (id(&t, "a"), id(&t, "b"), id(&t, "br0"));
        let la = t.links_of(a).next().unwrap().id;
        let lb = t.links_of(b).next().unwrap().id;
        let caps = vec![
            LinkCapture {
                link: lb,
                text: format!("{ARP_REQ}\n{ARP_REP}\n{ECHO_REQ}\n{ECHO_REP}\n"),
            },
            LinkCapture {
                link: la,
                text: format!("{ARP_REQ}\n{ARP_REP}\n{ECHO_REQ}\n{ECHO_REP}\n"),
            },
        ];
        let f = observed_from_capture(&t, a, "192.168.10.2", &caps);
        assert_eq!(f.source, Source::Observed);
        assert!(f.observed_macs && f.delivered);
        assert!(f.summary.starts_with("Verklig trafik"));
        assert_eq!(f.steps.len(), 8);
        let ts: Vec<f64> = f.steps.iter().filter_map(|s| s.t_secs).collect();
        assert!(ts.windows(2).all(|w| w[0] <= w[1]) && ts[0] == 0.0);
        // Ekot går från a:s sida mot b på båda kablarna, svaret tillbaka.
        let req_a = f
            .steps
            .iter()
            .find(|s| {
                s.kind == StepKind::IcmpEchoRequest
                    && matches!(s.at, Location::Link { link, .. } if link == la)
            })
            .unwrap();
        assert_eq!(
            req_a.at,
            Location::Link {
                link: la,
                from_node: a,
                to_node: br
            }
        );
        let req_b = f
            .steps
            .iter()
            .find(|s| {
                s.kind == StepKind::IcmpEchoRequest
                    && matches!(s.at, Location::Link { link, .. } if link == lb)
            })
            .unwrap();
        assert_eq!(
            req_b.at,
            Location::Link {
                link: lb,
                from_node: br,
                to_node: b
            }
        );
        let rep_b = f
            .steps
            .iter()
            .find(|s| {
                s.kind == StepKind::IcmpEchoReply && matches!(s.at, Location::Link { link, .. } if link == lb)
            })
            .unwrap();
        assert_eq!(
            rep_b.at,
            Location::Link {
                link: lb,
                from_node: b,
                to_node: br
            }
        );
        assert!(req_a.text.starts_with("Observerat"));
        // Ingen fångst = tom men giltig.
        let e = observed_from_capture(&t, a, "192.168.10.2", &[]);
        assert!(e.steps.is_empty() && !e.delivered);
    }

    #[test]
    fn observed_without_reply_is_not_delivered() {
        let t = lab("01a");
        let a = id(&t, "a");
        let la = t.links_of(a).next().unwrap().id;
        let f = observed_from_capture(
            &t,
            a,
            "192.168.10.2",
            &[LinkCapture {
                link: la,
                text: format!("{ARP_REQ}\n"),
            }],
        );
        assert!(!f.delivered);
        assert!(f.summary.contains("inget Echo Reply"));
    }

    /// pc1 - gw1 ==tunnel== gw2 - pc2, med samma motor på båda gatewayerna.
    fn vpn_net(engine: ServiceEngine) -> (Topology, NodeId, NodeId, NodeId, NodeId, LinkId) {
        let mut t = Topology::default();
        let mut node = |name: &str, kind: NodeKind| {
            let id = t.add_node(kind, [0.0, 0.0]);
            t.node_mut(id).unwrap().name = name.into();
            id
        };
        let pc1 = node("pc1", NodeKind::Pc);
        let gw1 = node("gw1", NodeKind::Router);
        let gw2 = node("gw2", NodeKind::Router);
        let pc2 = node("pc2", NodeKind::Pc);
        t.node_mut(pc1).unwrap().ns.gateway = "10.20.0.1".into();
        t.node_mut(pc2).unwrap().ns.gateway = "10.30.0.1".into();
        for (id, addr, net) in [
            (gw1, "10.99.0.1/24", "10.20.0.0/24"),
            (gw2, "10.99.0.2/24", "10.30.0.0/24"),
        ] {
            let n = t.node_mut(id).unwrap();
            n.ns.forwarding = true;
            n.ns.services = vec![crate::model::Service {
                kind: crate::model::ServiceKind::Vpn,
                engine,
                vpn_address: addr.into(),
                vpn_networks: vec![net.into()],
                ..Default::default()
            }];
        }
        let l1 = t.add_link(pc1, gw1);
        t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.20.0.10/24".into()];
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.20.0.1/24".into()];
        let l2 = t.add_link(gw1, gw2);
        t.link_mut(l2).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        let l3 = t.add_link(gw2, pc2);
        t.link_mut(l3).unwrap().a.iface.addrs = vec!["10.30.0.1/24".into()];
        t.link_mut(l3).unwrap().b.iface.addrs = vec!["10.30.0.10/24".into()];
        (t, pc1, gw1, gw2, pc2, l2)
    }

    #[test]
    fn vpn_tunneln_visar_inkapslingen_och_avkapslingen() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (t, pc1, gw1, gw2, _, l2) = vpn_net(engine);
            let f = simulate_ping(&t, pc1, "pc2", None).unwrap();
            assert!(f.delivered, "{engine:?}: {}", f.summary);
            let enc = f
                .steps
                .iter()
                .find(|s| s.kind == StepKind::VpnEncap)
                .unwrap_or_else(|| panic!("{engine:?}: ingen inkapsling: {:#?}", f.steps));
            assert_eq!(enc.at, Location::Node(gw1));
            let v = enc.headers.vpn.as_ref().unwrap();
            assert_eq!(v.engine, engine);
            assert_eq!(v.udp_dst, engine.port());
            let ip = enc.headers.ip.as_ref().unwrap();
            assert_eq!(
                (ip.src, ip.dst),
                ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap())
            );
            assert_eq!(ip.proto, PROTO_UDP);
            let inner = enc.headers.inner.as_ref().unwrap();
            assert!(inner.ip.as_ref().is_some_and(|i| i.proto == PROTO_ICMP));
            let dec = f
                .steps
                .iter()
                .find(|s| s.kind == StepKind::VpnDecap)
                .unwrap_or_else(|| panic!("{engine:?}: ingen avkapsling: {:#?}", f.steps));
            assert_eq!(dec.at, Location::Node(gw2));
            assert_eq!(dec.headers.vpn.as_ref().map(|v| v.engine), Some(engine));
            // På kabeln mellan gatewayerna syns bara det yttre UDP-paketet.
            let wire = f
                .steps
                .iter()
                .find(|s| {
                    matches!(s.at, Location::Link { link, .. } if link == l2) && s.kind == StepKind::Frame
                })
                .unwrap();
            assert!(wire.headers.vpn.is_some(), "{:#?}", wire.headers);
            assert!(wire.headers.vxlan.is_none());
        }
    }

    #[test]
    fn ipsec_tunneln_visar_esp_pa_kabeln() {
        let (t, pc1, gw1, gw2, _, l2) = vpn_net(ServiceEngine::Strongswan);
        let f = simulate_ping(&t, pc1, "pc2", None).unwrap();
        assert!(f.delivered, "{}", f.summary);
        let enc = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::VpnEncap)
            .unwrap_or_else(|| panic!("ingen inkapsling: {:#?}", f.steps));
        assert_eq!(enc.at, Location::Node(gw1));
        // Det yttre paketet är ESP (IP-protokoll 50), inte UDP.
        let ip = enc.headers.ip.as_ref().unwrap();
        assert_eq!(ip.proto, PROTO_ESP);
        assert_eq!(
            (ip.src, ip.dst),
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap())
        );
        let v = enc.headers.vpn.as_ref().unwrap();
        assert!(v.is_esp());
        assert_eq!((v.udp_src, v.udp_dst), (0, 0));
        assert!(enc.text.contains("ESP"), "{}", enc.text);
        assert!(!enc.text.contains("UDP"), "{}", enc.text);
        // Det vanliga ICMP-paketet ligger krypterat inuti.
        let inner = enc.headers.inner.as_ref().unwrap();
        assert!(inner.ip.as_ref().is_some_and(|i| i.proto == PROTO_ICMP));
        let dec = f
            .steps
            .iter()
            .find(|s| s.kind == StepKind::VpnDecap)
            .unwrap_or_else(|| panic!("ingen avkapsling: {:#?}", f.steps));
        assert_eq!(dec.at, Location::Node(gw2));
        assert!(dec.text.contains("ESP"), "{}", dec.text);
        // På kabeln mellan gatewayerna syns bara ESP.
        let wire = f
            .steps
            .iter()
            .find(|s| matches!(s.at, Location::Link { link, .. } if link == l2) && s.kind == StepKind::Frame)
            .unwrap();
        assert_eq!(wire.headers.ip.as_ref().map(|i| i.proto), Some(PROTO_ESP));
        assert!(wire.headers.vpn.as_ref().is_some_and(|v| v.is_esp()));
    }

    #[test]
    fn gre_visar_yttre_och_inre_huvud_over_underlaget() {
        let (t, ..) = crate::pathtrace::tunnel::tests::lab_with_routes();
        let from = t.nodes.iter().find(|n| n.name.starts_with("pc")).unwrap().id;
        let f = simulate_ping(&t, from, "10.2.0.10", None).unwrap();
        assert!(f.delivered, "{:#?}", f.steps);
        let outer: Vec<&Step> = f
            .steps
            .iter()
            .filter(|s| s.kind == StepKind::Frame && s.headers.vpn.is_some())
            .collect();
        // Två kablar i underlaget, fram och tillbaka.
        assert!(outer.len() >= 4, "{outer:#?}");
        for s in outer {
            assert_eq!(s.headers.ip.as_ref().unwrap().proto, 47);
            let inner = s.headers.inner.as_ref().unwrap().ip.as_ref().unwrap();
            assert_eq!(inner.ttl, 63);
        }
        assert_eq!(f.count(|k| *k == StepKind::VpnEncap), 2);
        assert_eq!(f.count(|k| *k == StepKind::VpnDecap), 2);
    }
}
