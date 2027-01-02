//! Följer vägen ett paket tar genom nätet och letar efter felet när det inte kommer fram.
//!
//! `trace` simulerar IPv4-vidarebefordran från en källnod mot en adress (eller
//! en nod) med modellen: källans adresser och rutter, lager 2-segmenten
//! (`addressing::segments`, med VLAN), gatewayer, routrars rutter och
//! vidarebefordran. Med ett `LiveState` (nätet är byggt) jämförs varje steg
//! också med verkligheten: gränssnitt som är nere, rutter som saknas i
//! kärnan, vidarebefordran avstängd, brandväggsregler. Svaret är vägen (för
//! att markera den i ritningen) och, om paketet stannar, var och varför.
//!
//! NAT förstås också: en Linux-router maskerar källadressen (källNAT) ut
//! genom WAN, och en vidarebefordrad port skriver om målet (DNAT) innan
//! paketet går vidare till den interna adressen. Hoppet visar den nya adressen
//! i [`Nat`], och ett fynd pekar på en port som inte vidarebefordras eller på
//! standardbrandväggens nej till direkt trafik från WAN.
//!
//! Den virtuella brandväggens zoner och regler (se `crate::firewall`) prövas
//! också: den första regeln i `forward`-kedjan som matchar avgör, annars gäller
//! zonens standardpolicy. Hoppets [`Hop::firewall`] anger regeln eller zonen,
//! och ett fynd på en nekande regel eller policy är verifierat. Fritexten i
//! `nft` går inte att tolka och blir därför bara en hypotes.
//!
//! Varje fynd säger om det är **verifierat** (syns i modellen eller i det
//! avlästa tillståndet) eller en **hypotes** (rimlig förklaring som inte går
//! att bevisa härifrån, t.ex. att en brandväggsregel kan blockera). Fynd kan
//! ha ett förslag på åtgärd som ändringar (`control::Edit`), som användaren
//! godkänner innan de görs.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};

use crate::addressing::{self, L2Segment};
use crate::control::Edit;
use crate::firewall;
use crate::inspect::{LiveState, NsState, RouteEntry, RouteKind};
use crate::ipsec;
use crate::model::{
    Auto6, FirewallAction, FirewallProto, LinkId, Node, NodeId, NodeKind, PortSecurity, PortSecurityAction,
    RaServer, ServiceEngine, Topology, VlanMode, is_v6, mac_normalized,
};
use crate::portsecurity;
use crate::routing;
use crate::vpn;

mod anycast;
mod ppp;
mod sdwan;
pub(crate) mod tunnel;
mod waf;
mod zt;
pub use ppp::session_addresses;

/// Hur säkert ett fynd är.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certainty {
    /// Syns i modellen eller i det avlästa tillståndet.
    Verified,
    /// En rimlig förklaring som inte går att bevisa härifrån.
    Hypothesis,
}

/// Sorts fel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Ingen adress på källan eller ett gränssnitt på vägen.
    NoAddress,
    /// Ingen rutt till målet (och ingen standardrutt).
    MissingRoute,
    /// Gatewayen finns inte i något anslutet nät, eller ingen svarar på den adressen.
    WrongGateway,
    /// Ett gränssnitt på vägen är nere (i modellen eller på riktigt).
    IfaceDown,
    /// Två ändar i samma segment har olika nätmask, eller adressen ligger i fel nät.
    WrongMask,
    /// VLAN stämmer inte (access-VLAN, trunk som saknar VLAN:et, subgränssnitt).
    VlanMismatch,
    /// En router på vägen vidarebefordrar inte (ip_forward = 0).
    ForwardingOff,
    /// IPv6 är avstängt i en enhet som behöver det.
    Ipv6Off,
    /// Brandväggsregler i en namnrymd på vägen kan stoppa trafiken.
    Firewall,
    /// Ingen port vidarebefordras (DNAT) till en intern adress bakom routern.
    NotForwarded,
    /// Ingen kabel/inget segment når målet.
    NoPath,
    /// Svarsvägen saknas (målet har ingen rutt tillbaka).
    NoReturnRoute,
    /// Nätet är inte byggt, eller skiljer sig från ritningen.
    NotBuilt,
    /// Port security har stängt av en switchport efter en överträdelse.
    PortSecurity,
    /// VPN-tunneln är inte uppe (gränssnittet saknas, eller adresserna räcker inte).
    VpnDown,
    /// Två VPN-gateways har olika motorer, så nycklarna matchar inte.
    VpnKey,
    /// En loop utan spanning tree: broadcaststorm i lager 2.
    Loop,
    /// Annat.
    Other,
}

/// Ett fynd.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub certainty: Certainty,
    pub problem: Problem,
    pub node: Option<NodeId>,
    pub link: Option<LinkId>,
    /// Vad som är fel, på svenska, en eller två meningar.
    pub message: String,
    /// Underlaget: konkreta rader ur modellen eller tillståndet
    /// ("pc1: standardgateway 10.0.1.1, men eth0 har 10.0.2.10/24").
    pub evidence: Vec<String>,
    /// Förslag på åtgärd i klartext. Tom = inget förslag.
    pub fix_text: String,
    /// Förslaget som ändringar, om det går att uttrycka så.
    pub fix: Vec<Edit>,
}

/// En adress som NAT skriver om i ett hopp.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nat {
    /// Den nya källadressen, när routern maskerar (källNAT) ut genom WAN.
    pub src: Option<IpAddr>,
    /// Den nya måladressen, när en vidarebefordrad port skriver om målet (DNAT).
    pub dst: Option<IpAddr>,
    /// Den vidarebefordrade porten på WAN-sidan. 0 = ingen port.
    pub port: u16,
}

/// Vad ett hopp gör med en VPN-tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelAction {
    /// Gatewayn kapslar in paketet i tunneln (UDP till den andra sidan).
    Encap,
    /// Gatewayn packar upp paketet ur tunneln.
    Decap,
    /// En router i underlaget skickar det inkapslade paketet vidare.
    Transit,
}

/// GRE-tunnelns egenskaper, när tunneln inte är en VPN-motor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GreInfo {
    /// GRE-nyckeln, 0 = ingen.
    pub key: u32,
    /// Krypterad med IPsec (ESP i transportläge)?
    pub ipsec: bool,
}

/// VPN-tunneln som ett hopp använder, så att paketflödet kan visa
/// inkapslingen och avkapslingen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub engine: ServiceEngine,
    /// Gränssnittet i noden: `wg0` eller `tun0`.
    pub iface: String,
    /// Den egna adressen på kabeln (tunnelns ändpunkt).
    pub local: Ipv4Addr,
    /// Den andra sidans adress på kabeln.
    pub remote: Ipv4Addr,
    /// Porten motorn lyssnar på.
    pub port: u16,
    pub action: TunnelAction,
    /// GRE i stället för en VPN-motor (då gäller varken `engine` eller `port`).
    pub gre: Option<GreInfo>,
}

/// Ett steg på vägen.
#[derive(Clone, Debug, PartialEq)]
pub struct Hop {
    pub node: NodeId,
    /// Gränssnittet paketet kom in på (tomt för källan).
    pub in_iface: String,
    /// Gränssnittet det går ut på (tomt för målet).
    pub out_iface: String,
    /// Kablar det passerar till nästa L3-nod (även via switchar).
    pub links: Vec<LinkId>,
    /// Kort beskrivning, t.ex. "rutt 10.0.2.0/24 via 10.0.1.2 (statisk)".
    pub note: String,
    /// NAT som hoppet gör: den nya käll- eller måladressen.
    pub nat: Option<Nat>,
    /// Brandväggens avgörande i hoppet: regeln eller zonen som släppte
    /// igenom eller stoppade paketet (i `forward`-kedjan).
    pub firewall: Option<firewall::Verdict>,
    /// VPN-tunneln som hoppet kapslar in i eller packar upp ur.
    pub tunnel: Option<Tunnel>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// Paketet kommer fram (och svaret hittar tillbaka).
    Reached,
    /// Paketet stannar vid `at`.
    Stopped { at: NodeId },
}

/// Resultatet av `trace`.
#[derive(Clone, Debug, PartialEq)]
pub struct Trace {
    pub from: NodeId,
    pub to_ip: String,
    pub to_node: Option<NodeId>,
    pub hops: Vec<Hop>,
    pub outcome: Outcome,
    /// Fynd längs vägen, viktigast först.
    pub findings: Vec<Finding>,
    /// Om ett avläst tillstånd användes.
    pub live: bool,
}

// ---------------------------------------------------------------- hjälpare

fn unspecified(v6: bool) -> IpAddr {
    if v6 {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    }
}

type Key = (LinkId, NodeId, Option<u16>);

fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.trim().parse().ok()?;
    let len: u8 = len.trim().parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

fn net_of(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX
                .checked_shl(32u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = u128::MAX
                .checked_shl(128u32.saturating_sub(u32::from(len)))
                .unwrap_or(0);
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

/// Ligger `ip` i nätet? Olika adressfamiljer ger alltid falskt.
fn contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    net.is_ipv4() == ip.is_ipv4() && net_of(ip, len) == net_of(net, len)
}

fn cidr(ip: IpAddr, len: u8) -> String {
    format!("{ip}/{len}")
}

fn net_str(net: IpAddr, len: u8) -> String {
    format!("{}/{len}", net_of(net, len))
}

/// Den första IPv4-adressen (NAT, DHCP och tunnlar finns bara i IPv4).
fn first_v4(addrs: &[(IpAddr, u8)]) -> Option<Ipv4Addr> {
    addrs.iter().find_map(|a| match a.0 {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    })
}

/// Ett L3-gränssnitt (eller en gästs enda gränssnitt) i modellen.
#[derive(Clone, Debug)]
struct If3 {
    node: NodeId,
    link: LinkId,
    vid: Option<u16>,
    /// Namnet i kärnan: `eth0` eller `eth0.10`.
    name: String,
    /// VRF:en, tom för den vanliga tabellen.
    vrf: String,
    /// Gränssnittet i modellen (föräldern för ett subgränssnitt).
    parent: String,
    addrs: Vec<(IpAddr, u8)>,
    up: bool,
    /// Avläst: gränssnittet är nere i kärnan trots att det är på i ritningen.
    live_down: Option<String>,
    dhcp: bool,
    /// IPv6-adressen kommer från routern. `Off` när IPv6 är avstängt.
    auto6: Auto6,
    /// Adressen är antagen från DHCP-poolen.
    assumed: bool,
    /// EVPN:s anycast-gateway för detta VNI (bryggan finns inte på någon kabel).
    gw: Option<u32>,
}

impl If3 {
    fn key(&self) -> Key {
        // Gatewayn delar kabel med en port, så den får en egen nyckel.
        let vid = self.gw.map_or(self.vid, |v| Some(0x8000 | (v & 0x7fff) as u16));
        (self.link, self.node, vid)
    }
}

fn parse_addrs(v: &[String]) -> Vec<(IpAddr, u8)> {
    v.iter().filter_map(|a| parse_cidr(a)).collect()
}

fn model_ifs(t: &Topology) -> Vec<If3> {
    let mut out = Vec::new();
    for l in &t.links {
        if l.a.node == l.b.node {
            continue;
        }
        for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            let (Some(n), Some(_)) = (t.node(ep.node), t.node(peer.node)) else {
                continue;
            };
            match n.kind {
                // Ett nätverkssystem är en router: ett gränssnitt per kabel.
                NodeKind::Vm if n.system().is_some() => {
                    let i = crate::vmsys::ports(t, n.id)
                        .iter()
                        .position(|p| p.0 == l.id)
                        .unwrap_or_default();
                    let name = n.system().map_or_else(String::new, |s| s.port_name(i));
                    out.push(If3 {
                        node: n.id,
                        link: l.id,
                        vid: None,
                        name: name.clone(),
                        vrf: String::new(),
                        parent: name,
                        addrs: parse_addrs(&ep.iface.addrs),
                        up: ep.iface.up,
                        live_down: None,
                        dhcp: false,
                        auto6: Auto6::Off,
                        assumed: false,
                        gw: None,
                    })
                }
                NodeKind::Vm | NodeKind::Azure | NodeKind::Aws => out.push(If3 {
                    node: n.id,
                    link: l.id,
                    vid: None,
                    name: "eth0".into(),
                    vrf: String::new(),
                    parent: "eth0".into(),
                    addrs: parse_addrs(n.cloud().map_or(&n.vm.addrs[..], |c| c.addrs)),
                    up: true,
                    live_down: None,
                    dhcp: false,
                    auto6: Auto6::Off,
                    assumed: false,
                    gw: None,
                }),
                NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => {
                    if n.kind == NodeKind::Host && ep.iface.bridged {
                        continue;
                    }
                    let pname = t
                        .placement(ep, peer)
                        .map(|p| p.ifname)
                        .unwrap_or_else(|| ep.iface.name.clone());
                    out.push(If3 {
                        node: n.id,
                        link: l.id,
                        vid: None,
                        name: pname.clone(),
                        vrf: crate::vrf::effective(n, &ep.iface.vrf).to_string(),
                        parent: pname.clone(),
                        addrs: parse_addrs(&ep.iface.addrs),
                        up: ep.iface.up,
                        live_down: None,
                        dhcp: ep.iface.dhcp,
                        auto6: if n.ns.disable_ipv6 {
                            Auto6::Off
                        } else {
                            ep.iface.auto6
                        },
                        assumed: false,
                        gw: None,
                    });
                    for sub in &ep.iface.vlans {
                        out.push(If3 {
                            node: n.id,
                            link: l.id,
                            vid: Some(sub.vid),
                            name: sub.name(&pname),
                            vrf: crate::vrf::effective(n, &sub.vrf).to_string(),
                            parent: pname.clone(),
                            addrs: parse_addrs(&sub.addrs),
                            up: ep.iface.up,
                            live_down: None,
                            dhcp: false,
                            auto6: Auto6::Off,
                            assumed: false,
                            gw: None,
                        });
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// En ritning där varje VRF i en nod är en egen router, och vilken virtuell
/// nod varje (nod, VRF) blev. Routingen räknas då ut som vanligt. `None` när
/// ingen nod har VRF:er.
fn split_vrfs(t: &Topology) -> (Option<Topology>, HashMap<(NodeId, String), NodeId>) {
    let mut ids = HashMap::new();
    if !crate::vrf::used(t) {
        return (None, ids);
    }
    let mut vt = t.clone();
    let mut next = NodeId::MAX;
    for n in t.nodes.iter().filter(|n| !crate::vrf::tables(n).is_empty()) {
        for (vrf, _) in crate::vrf::tables(n) {
            let mut copy = n.clone();
            copy.id = next;
            copy.ns.vrfs.clear();
            copy.ns.routing = crate::frr::Routing::default();
            if let Some(x) = n.ns.routing.vrfs.iter().find(|x| x.vrf == vrf) {
                // Router-id väljs bland VRF:ens egna adresser.
                let fixed = |id: &str| {
                    crate::frr::router_id_in(t, n, id, vrf).map_or_else(String::new, |a| a.to_string())
                };
                copy.ns.routing.ospf = x.ospf.clone().map(|mut o| {
                    o.router_id = fixed(&o.router_id);
                    o
                });
                copy.ns.routing.bgp = x.bgp.clone().map(|mut b| {
                    b.router_id = fixed(&b.router_id);
                    b
                });
            }
            vt.nodes.push(copy);
            ids.insert((n.id, vrf.to_string()), next);
            next -= 1;
        }
    }
    // Den vanliga tabellen har kvar sina id:n, utan VRF-delen.
    for n in &mut vt.nodes {
        n.ns.routing.vrfs.clear();
    }
    (Some(vt), ids)
}

/// VPN-tunnlar i modellen: för varje gateway med plats-till-plats och en
/// kabel till en annan gateway med samma motor. Kabelns adresser är tunnelns
/// ändpunkter, och den andra sidans `vpn_networks` blir rutter här.
fn vpn_links(t: &Topology, ifs: &[If3]) -> Vec<VpnLink> {
    let mut out: Vec<VpnLink> = Vec::new();
    for n in &t.nodes {
        for s in &n.ns.services {
            if !vpn::is_vpn(s) || !s.vpn_mode.is_site_to_site() {
                continue;
            }
            if vpn::local_address(s).is_none() {
                continue;
            }
            let iface = vpn::iface(s).to_string();
            if out.iter().any(|v| v.node == n.id && v.iface == iface) {
                continue;
            }
            for l in t.links_of(n.id) {
                let Some((_, other)) = l.ends_for(n.id) else {
                    continue;
                };
                let Some(pn) = t.node(other.node) else { continue };
                let Some(ps) = pn.ns.services.iter().find(|x| {
                    vpn::is_vpn(x)
                        && x.vpn_mode.is_site_to_site()
                        && x.engine == s.engine
                        && vpn::local_address(x).is_some()
                }) else {
                    continue;
                };
                let own_if = ifs
                    .iter()
                    .position(|f| f.node == n.id && f.link == l.id && f.vid.is_none());
                let other_if = ifs
                    .iter()
                    .position(|f| f.node == pn.id && f.link == l.id && f.vid.is_none());
                let (Some(egress), Some(oi)) = (own_if, other_if) else {
                    continue;
                };
                let (Some(local), Some(remote)) = (first_v4(&ifs[egress].addrs), first_v4(&ifs[oi].addrs))
                else {
                    continue;
                };
                let networks = vpn::networks(&ps.vpn_networks)
                    .iter()
                    .filter_map(|x| parse_cidr(x))
                    .map(|(ip, len)| (net_of(ip, len), len))
                    .collect();
                out.push(VpnLink {
                    node: n.id,
                    peer: pn.id,
                    engine: s.engine,
                    iface: iface.clone(),
                    egress,
                    local,
                    remote,
                    port: vpn::port(s),
                    networks,
                });
            }
        }
    }
    out
}

/// IPsec-tunnlar i modellen: för varje gateway med plats-till-plats och en
/// kabel till en annan IPsec-gateway. Tunneln är policy-baserad, så det finns
/// inget tunnelgränssnitt (`iface` är tomt) och inget UDP-paket: kabeln bär ESP.
/// Den andra sidans `vpn_networks` blir rutter här.
fn ipsec_links(t: &Topology, ifs: &[If3]) -> Vec<VpnLink> {
    let mut out: Vec<VpnLink> = Vec::new();
    for n in &t.nodes {
        if ipsec::service_index(n).is_none() {
            continue;
        }
        for l in t.links_of(n.id) {
            let Some((_, other)) = l.ends_for(n.id) else {
                continue;
            };
            let Some(pn) = t.node(other.node) else { continue };
            let Some(pi) = ipsec::service_index(pn) else {
                continue;
            };
            let own = ipsec::service_index(n).map(|i| &n.ns.services[i]);
            if own.is_some_and(|s| {
                crate::ipsec_cert::auth_problem((&n.name, s), (&pn.name, &pn.ns.services[pi])).is_some()
            }) {
                continue;
            }
            if out.iter().any(|v| v.node == n.id && v.peer == pn.id) {
                continue;
            }
            let own_if = ifs
                .iter()
                .position(|f| f.node == n.id && f.link == l.id && f.vid.is_none());
            let other_if = ifs
                .iter()
                .position(|f| f.node == pn.id && f.link == l.id && f.vid.is_none());
            let (Some(egress), Some(oi)) = (own_if, other_if) else {
                continue;
            };
            let (Some(local), Some(remote)) = (first_v4(&ifs[egress].addrs), first_v4(&ifs[oi].addrs)) else {
                continue;
            };
            let networks = vpn::networks(&pn.ns.services[pi].vpn_networks)
                .iter()
                .filter_map(|x| parse_cidr(x))
                .map(|(ip, len)| (net_of(ip, len), len))
                .collect();
            out.push(VpnLink {
                node: n.id,
                peer: pn.id,
                engine: ServiceEngine::Strongswan,
                iface: String::new(),
                egress,
                local,
                remote,
                port: 0,
                networks,
            });
        }
    }
    out
}

fn finding(certainty: Certainty, problem: Problem, node: Option<NodeId>, message: String) -> Finding {
    Finding {
        certainty,
        problem,
        node,
        link: None,
        message,
        evidence: Vec::new(),
        fix_text: String::new(),
        fix: Vec::new(),
    }
}

fn verified(problem: Problem, node: Option<NodeId>, message: String) -> Finding {
    finding(Certainty::Verified, problem, node, message)
}

impl Finding {
    fn with(mut self, evidence: Vec<String>, fix_text: &str, fix: Vec<Edit>) -> Finding {
        self.evidence = evidence;
        self.fix_text = fix_text.to_string();
        self.fix = fix;
        self
    }
}

fn set_device(
    name: &str,
    gateway: Option<String>,
    forwarding: Option<bool>,
    vm_gateway: Option<String>,
) -> Edit {
    Edit::SetDevice {
        vrfs: None,
        vrf_routing: None,
        vrf_routes: None,
        wan: None,
        policy: None,
        route_maps: None,
        ip_policy: None,
        domain_name: None,
        isis: None,
        evpn: None,
        bfd: None,
        mpls: None,
        srv6: None,
        srv6_off: None,
        pd_server: None,
        pd_client: None,
        flow_export: None,
        ssh: Default::default(),
        service_zero_trust: None,
        service_tacacs: None,
        service_waf: None,
        service_dns_tls: None,
        dns_via: None,
        dns_policy: None,
        metrics: None,
        metrics_probes: None,
        prometheus: None,
        grafana: None,
        lldp: None,
        pim: None,
        multicast: None,
        name: name.into(),
        gateway,
        gateway6: None,
        ipv6: None,
        router_advertisements: None,
        forwarding,
        nft: None,
        nat_iface: None,
        firewall: None,
        nat66: None,
        forward_ports: None,
        firewall_zones: None,
        firewall_rules: None,
        vm_system: None,
        vm_image: None,
        vm_addrs: None,
        vm_gateway,
        vm_netboot: None,
        azure_vm: None,
        azure_addrs: None,
        azure_routes: None,
        azure_port: None,
        aws_instance: None,
        aws_addrs: None,
        aws_routes: None,
        aws_port: None,
        engine: None,
        image: None,
        command: None,
        container_name: None,
        existing: None,
        kubernetes: None,
        k8s_cluster: None,
        service_engine: None,
        service_port: None,
        service_page: None,
        service_zones: None,
        service_records: None,
        service_forwarders: None,
        service_listen: None,
        nat64: None,
        service_dns64: None,
        service_backends: None,
        service_algorithm: None,
        service_health_check: None,
        service_database: None,
        service_db_user: None,
        service_db_password: None,
        service_allowed_networks: None,
        service_blocked_domains: None,
        service_sql: None,
        service_mail_domain: None,
        service_realm: None,
        service_netbios: None,
        service_admin_password: None,
        service_ous: None,
        service_ad_realm: None,
        ad_realm: None,
        service_accounts: None,
        service_base_dn: None,
        service_groups: None,
        service_shares: None,
        service_radius_secret: None,
        service_mac_accounts: None,
        service_ring_group: None,
        phone_number: None,
        phone_name: None,
        phone_password: None,
        phone_pbx: None,
        service_roas: None,
        suggest_roas: None,
        iot_kind: None,
        iot_broker: None,
        iot_user: None,
        iot_password: None,
        iot_topic: None,
        iot_interval: None,
        zone: None,
        plc: None,
        hmi: None,
        modbus_filter: None,
        mqtt_anonymous: None,
        mqtt_acl: None,
        mqtt_rules: None,
        dot1x_address: None,
        dot1x_server: None,
        dot1x_secret: None,
        dot1x_vlan: None,
        mirrors: None,
        snooping: None,
        snooping_trusted: None,
        snooping_rate_limit: None,
        ra_guard: None,
        dhcp6_guard: None,
        service_ids_mode: None,
        service_ids_iface: None,
        service_ids_rules: None,
        service_vpn_mode: None,
        service_vpn_address: None,
        service_vpn_networks: None,
        service_vpn_gateway: None,
        ipsec_psk: None,
        ipsec_proposal: None,
        ipsec_auth: None,
        ipsec_cert: None,
        service_https: None,
        service_web_cert: None,
        service_dnssec_sign: None,
        service_dnssec_broken: None,
        service_dnssec_validate: None,
        ospf: None,
        ospf_router_id: None,
        ospf_ifaces: None,
        ospf_default_originate: None,
        ospf_hello: None,
        vrrp: None,
        eigrp: None,
        hsrp: None,
        pppoe: None,
        pppoe_server: None,
        gre: None,
        dmvpn: None,
        ap: None,
        bgp: None,
        bgp_asn: None,
        bgp_router_id: None,
        bgp_neighbors: None,
        bgp_networks: None,
        bgp_redistribute_connected: None,
        bgp_redistribute_ospf: None,
        bgp_rpki: None,
        bgp_rpki_servers: None,
        rip: None,
        rip_ifaces: None,
        rip_update: None,
        nameservers: None,
        ntp_servers: None,
        syslog_server: None,
        syslog_tcp: None,
        service_community: None,
        service_targets: None,
        service_siem_rules: None,
    }
}

fn edit_gateway(n: &Node, gw: &str) -> Option<Edit> {
    match n.kind {
        NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container if is_v6(gw) => {
            let mut e = set_device(&n.name, None, None, None);
            if let Edit::SetDevice { gateway6, .. } = &mut e {
                *gateway6 = Some(gw.to_string());
            }
            Some(e)
        }
        NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => {
            Some(set_device(&n.name, Some(gw.to_string()), None, None))
        }
        NodeKind::Vm => Some(set_device(&n.name, None, None, Some(gw.to_string()))),
        _ => None,
    }
}

/// Slår på IPv6 i enheten (ta bort "Stäng av IPv6").
fn edit_ipv6(name: &str) -> Edit {
    let mut e = set_device(name, None, None, None);
    if let Edit::SetDevice { ipv6, .. } = &mut e {
        *ipv6 = Some(true);
    }
    e
}

fn edit_forwarding(name: &str) -> Edit {
    set_device(name, None, Some(true), None)
}

fn edit_iface(
    device: &str,
    iface: &str,
    addrs: Option<Vec<String>>,
    up: Option<bool>,
    vlan: Option<VlanMode>,
) -> Edit {
    Edit::SetInterface {
        vrf: None,
        device: device.into(),
        iface: iface.into(),
        addrs,
        mtu: None,
        up,
        vlan,
        bridged: None,
        auto6: None,
        description: None,
        port_security: None,
        port_security_max_macs: None,
        port_security_allowed: None,
        port_security_sticky: None,
        port_security_action: None,
        dot1x: None,
        dot1x_identity: None,
        dot1x_password: None,
        mab: None,
        mab_wait: None,
        guest_vlan: None,
        fail_vlan: None,
        mac: None,
        wifi: None,
        wifi_password: None,
        wifi_ssid: None,
        wifi_user: None,
        stp_cost: None,
        stp_priority: None,
        voice_vlan: None,
        qos: None,
    }
}

fn edit_stp(device: &str) -> Edit {
    Edit::SetSwitch {
        name: device.into(),
        stp: Some(true),
        rstp: None,
        mstp: None,
        qinq: None,
        priority: None,
        forward_delay: None,
        vlan_names: None,
    }
}

/// Fyndet om en oskyddad loop, med rättningen att slå på STP.
fn loop_finding(t: &Topology) -> Finding {
    let loops = crate::stp::unprotected_loops(t);
    let switches: Vec<&Node> = crate::stp::switches_of(t, &loops)
        .into_iter()
        .filter_map(|n| t.node(n))
        .filter(|n| n.kind.is_switch())
        .collect();
    let names = switches
        .iter()
        .map(|n| n.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    verified(
        Problem::Loop,
        switches.first().map(|n| n.id),
        format!(
            "Kablarna mellan {names} bildar en loop utan spanning tree: en broadcaststorm dränker nätet."
        ),
    )
    .with(
        switches
            .iter()
            .map(|n| {
                format!(
                    "{}: spanning tree är {}",
                    n.name,
                    if n.switch.stp { "på" } else { "av" }
                )
            })
            .collect(),
        "Slå på spanning tree (STP) på switcharna eller ta bort en av kablarna.",
        switches
            .iter()
            .filter(|n| !n.switch.stp)
            .map(|n| edit_stp(&n.name))
            .collect(),
    )
}

fn edit_up(device: &str, iface: &str) -> Edit {
    edit_iface(device, iface, None, Some(true), None)
}

/// Lägg `mac` bland portens tillåtna adresser (och höj högsta antalet om det
/// behövs), så att en avstängd port kan öppnas igen utan att stängas av på nytt.
fn edit_ps_allowed(device: &str, iface: &str, cfg: &PortSecurity, mac: &str) -> Edit {
    let mut allowed: Vec<String> = cfg.allowed.iter().filter_map(|a| mac_normalized(a)).collect();
    if !allowed.iter().any(|a| a.as_str() == mac) {
        allowed.push(mac.to_string());
    }
    let max = cfg.max_macs.max(allowed.len() as u16);
    Edit::SetInterface {
        vrf: None,
        device: device.into(),
        iface: iface.into(),
        addrs: None,
        mtu: None,
        up: None,
        vlan: None,
        bridged: None,
        auto6: None,
        description: None,
        port_security: None,
        port_security_max_macs: (max != cfg.max_macs).then_some(max),
        port_security_allowed: Some(allowed),
        port_security_sticky: None,
        port_security_action: None,
        dot1x: None,
        dot1x_identity: None,
        dot1x_password: None,
        mab: None,
        mab_wait: None,
        guest_vlan: None,
        fail_vlan: None,
        mac: None,
        wifi: None,
        wifi_password: None,
        wifi_ssid: None,
        wifi_user: None,
        stp_cost: None,
        stp_priority: None,
        voice_vlan: None,
        qos: None,
    }
}

/// Några rader ur en nft-regeluppsättning som säger något om vad som stoppas.
fn nft_lines(nft: &str) -> Vec<String> {
    // Nätlabbs egen PPPoE-tabell (NAT och MSS) stoppar ingenting.
    let header = format!("table ip {} {{", crate::pppoe::TABLE);
    let mut own = false;
    nft.lines()
        .filter(|l| {
            own |= l.trim_end() == header;
            let skip = own;
            own &= l.trim_end() != "}";
            !skip
        })
        .map(str::trim)
        .filter(|l| l.contains("drop") || l.contains("reject") || l.contains("policy"))
        .take(4)
        .map(String::from)
        .collect()
}

struct Rt {
    net: IpAddr,
    len: u8,
    via: Option<IpAddr>,
    /// Index i `Ctx::ifs`.
    egress: usize,
    label: String,
    connected: bool,
    /// Tunneln rutten går genom, om det är en VPN-tunnel.
    tunnel: Option<VpnLink>,
    /// Protokollet (`ospf`, `rip`, `bgp`) för en rutt som ritningens routing ger.
    learned: Option<&'static str>,
    /// VRF:en rutten finns i, tom för den vanliga tabellen.
    vrf: String,
}

/// En VPN-tunnel mellan två gateways, med kabeln som bär den.
#[derive(Clone, Debug, PartialEq, Eq)]
struct VpnLink {
    node: NodeId,
    peer: NodeId,
    engine: ServiceEngine,
    /// Gränssnittet i noden (`wg0`/`tun0`).
    iface: String,
    /// Kabelns gränssnitt på den här noden (index i `Ctx::ifs`).
    egress: usize,
    /// Den egna adressen på kabeln.
    local: Ipv4Addr,
    /// Den andra sidans adress på kabeln (nästa hopp).
    remote: Ipv4Addr,
    /// Porten motorn lyssnar på.
    port: u16,
    /// Nät (nätverk och prefix) som den andra sidan routar genom tunneln.
    networks: Vec<(IpAddr, u8)>,
}

/// (protokoll, källport, målport) för trafiken; ett svar går åt andra hållet.
fn flow_ports(f: crate::wan::policy::Flow, reply: bool) -> (u8, u16, u16) {
    let proto = if f.udp { 17 } else { 6 };
    let own = 49152;
    if reply {
        (proto, f.port, own)
    } else {
        (proto, own, f.port)
    }
}

struct Ctx<'a> {
    t: &'a Topology,
    /// Protokollet och porten, för policyreglerna.
    flow: Option<crate::wan::policy::Flow>,
    live: Option<&'a LiveState>,
    ifs: Vec<If3>,
    segs: Vec<L2Segment>,
    seg_of: HashMap<Key, usize>,
    /// Skillnader mellan modell och verklighet och antagna DHCP-adresser.
    extra: Vec<Finding>,
    /// Standardgateway från DHCP-servern, per gränssnitt (index i `ifs`).
    dhcp_gw: HashMap<usize, Ipv4Addr>,
    /// IPv6-standardgateway från routerns annonser, per gränssnitt.
    auto6_gw: HashMap<usize, Ipv6Addr>,
    /// VPN-tunnlar mellan gateways, en per riktning och kabel.
    vpns: Vec<VpnLink>,
    /// Rutter som OSPF, RIP och BGP ger i ritningen, per nod.
    learned: HashMap<NodeId, Vec<routing::Learned>>,
    /// PPPoE-sessionernas gränssnitt (index i `ifs`) och motpartens adress.
    ppp_peer: HashMap<usize, Ipv4Addr>,
    /// Kunder vars session inte kom upp, och varför.
    ppp_fail: HashMap<NodeId, Finding>,
    /// Leverantörer som nekat en inloggning.
    ppp_refused: HashMap<NodeId, Finding>,
    /// GRE-tunnlarnas gränssnitt (index i `ifs`).
    tunnels: HashMap<usize, tunnel::TunIf>,
    /// Över 0 medan underlaget under en tunnel spåras.
    depth: std::cell::Cell<u8>,
}

impl<'a> Ctx<'a> {
    fn new(t: &'a Topology, live: Option<&'a LiveState>) -> Ctx<'a> {
        let segs = addressing::l2_segments(t);
        let mut seg_of = HashMap::new();
        for (i, s) in segs.iter().enumerate() {
            for e in &s.ends {
                seg_of.insert(*e, i);
            }
        }
        let ifs = model_ifs(t);
        let mut vpns = vpn_links(t, &ifs);
        vpns.extend(ipsec_links(t, &ifs));
        let mut c = Ctx {
            t,
            flow: None,
            live,
            ifs,
            segs,
            seg_of,
            extra: Vec::new(),
            dhcp_gw: HashMap::new(),
            auto6_gw: HashMap::new(),
            vpns,
            learned: HashMap::new(),
            ppp_peer: HashMap::new(),
            ppp_fail: HashMap::new(),
            ppp_refused: HashMap::new(),
            tunnels: HashMap::new(),
            depth: std::cell::Cell::new(0),
        };
        let live_vips = c.apply_live();
        c.assume_pppoe();
        c.assume_dhcp();
        c.assume_auto6();
        c.assume_tunnels();
        c.assume_sdwan();
        c.assume_anycast();
        c.elect_vrrp(&live_vips);
        c.assume_routing();
        c
    }

    /// Räknar ut vad routingprotokollen ger, när något av dem är påslaget.
    fn assume_routing(&mut self) {
        let none = |n: &crate::model::Node| !n.ns.routing.uses_frr() && n.ns.eigrp.is_none();
        if self.t.nodes.iter().all(none) {
            return;
        }
        let (vt, virtual_of) = split_vrfs(self.t);
        let ports: Vec<routing::Port> = self
            .ifs
            .iter()
            .map(|f| {
                let peer_up = self
                    .t
                    .link(f.link)
                    .and_then(|l| l.ends_for(f.node))
                    .is_none_or(|(_, peer)| peer.iface.up);
                routing::Port {
                    node: virtual_of
                        .get(&(f.node, f.vrf.clone()))
                        .copied()
                        .unwrap_or(f.node),
                    name: f.name.clone(),
                    addrs: f
                        .addrs
                        .iter()
                        .copied()
                        .filter(|a| match a.0 {
                            IpAddr::V4(_) => true,
                            IpAddr::V6(x) => !x.is_unicast_link_local() && !self.v6_off(f.node),
                        })
                        .collect(),
                    up: f.up && f.live_down.is_none() && peer_up,
                    seg: self.seg_of.get(&f.key()).copied(),
                }
            })
            .collect();
        let mut base: HashMap<NodeId, Vec<routing::Base>> = HashMap::new();
        for n in self.t.nodes.iter().filter(|n| n.creates_netns()) {
            for r in self.model_table(n.id).0 {
                if r.tunnel.is_none() && ports[r.egress].up {
                    let id = virtual_of.get(&(n.id, r.vrf.clone())).copied().unwrap_or(n.id);
                    base.entry(id).or_default().push(routing::Base {
                        net: r.net,
                        len: r.len,
                        via: r.via,
                        port: r.egress,
                    });
                }
            }
        }
        let learned = routing::learned(vt.as_ref().unwrap_or(self.t), &ports, &base);
        for (id, routes) in learned {
            let real = virtual_of.iter().find(|x| *x.1 == id).map_or(id, |x| x.0.0);
            self.learned.entry(real).or_default().extend(routes);
        }
    }

    fn name(&self, n: NodeId) -> String {
        self.t.node(n).map(|n| n.name.clone()).unwrap_or_default()
    }

    fn ns_state(&self, n: NodeId) -> Option<&'a NsState> {
        let node = self.t.node(n)?;
        if !matches!(
            node.kind,
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
        ) {
            return None;
        }
        self.live?.ns.get(node.netns().unwrap_or(""))
    }

    fn ns_missing(&self, n: NodeId) -> bool {
        let Some(node) = self.t.node(n) else { return false };
        node.creates_netns()
            && self
                .live
                .is_some_and(|l| l.missing_ns.iter().any(|m| m == &node.name))
    }

    /// Avläst nsdata som faktiskt innehåller något (annars gick avläsningen inte).
    fn live_ns(&self, n: NodeId) -> Option<&'a NsState> {
        self.ns_state(n).filter(|s| !s.links.is_empty())
    }

    /// Väljer vem som svarar på varje virtuell adress (VRRP) och lägger
    /// adressen på dess gränssnitt. Bara routrar vars gränssnitt (och bevakade
    /// gränssnitt) är uppe kan vinna. Har nätet byggts vinner den som har
    /// adressen i kärnan, annars högst prioritet och sedan högst adress.
    fn elect_vrrp(&mut self, live: &HashSet<(usize, IpAddr)>) {
        let up = |f: &If3| f.up && f.live_down.is_none();
        // (segment, VRRP-id, IPv6) -> (kärnans adress, prioritet, egen adress, gränssnitt, adressen)
        type Best = (bool, u8, IpAddr, usize, (IpAddr, u8));
        let mut groups: BTreeMap<(usize, u8, bool), Best> = BTreeMap::new();
        for node in self.t.nodes.iter().filter(|n| crate::vrrp::enabled(n)) {
            if self.ns_missing(node.id) {
                continue;
            }
            for v in node.ns.vrrp.iter().filter(|v| crate::vrrp::check(v).is_ok()) {
                let Some(vip) = crate::vrrp::parse_address(&v.address) else {
                    continue;
                };
                let find = |name: &str| {
                    (0..self.ifs.len()).find(|&i| self.ifs[i].node == node.id && self.ifs[i].name == name)
                };
                let Some(i) = find(v.iface.trim()) else { continue };
                let track = v.track.trim();
                let tracked_up = track.is_empty() || find(track).is_some_and(|t| up(&self.ifs[t]));
                let v6 = vip.0.is_ipv6();
                if !up(&self.ifs[i]) || !tracked_up || (v6 && self.v6_off(node.id)) {
                    continue;
                }
                let Some(&seg) = self.seg_of.get(&self.ifs[i].key()) else {
                    continue;
                };
                let own = self.ifs[i]
                    .addrs
                    .iter()
                    .find(|a| a.0.is_ipv6() == v6)
                    .map_or(unspecified(v6), |a| a.0);
                let cand = (live.contains(&(i, vip.0)), v.priority, own, i, vip);
                groups
                    .entry((seg, v.vrid, v6))
                    .and_modify(|best| {
                        if (cand.0, cand.1, cand.2) > (best.0, best.1, best.2) {
                            *best = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
        // HSRP: samma val, men med egna grupper och prioriteten efter de
        // bevakade gränssnitten.
        let mut hsrp: BTreeMap<(usize, u16), Best> = BTreeMap::new();
        for node in self.t.nodes.iter().filter(|n| crate::hsrp::enabled(n)) {
            if self.ns_missing(node.id) {
                continue;
            }
            for (_, g) in crate::hsrp::groups(node) {
                let Some((ip, len)) = crate::hsrp::parse_address(&g.address) else {
                    continue;
                };
                let vip = (IpAddr::V4(ip), len);
                let find = |name: &str| {
                    (0..self.ifs.len()).find(|&i| self.ifs[i].node == node.id && self.ifs[i].name == name)
                };
                let Some(i) = find(g.iface.trim()) else { continue };
                if !up(&self.ifs[i]) {
                    continue;
                }
                let lost: u32 = g
                    .track
                    .iter()
                    .filter(|t| !find(t.iface.trim()).is_some_and(|t| up(&self.ifs[t])))
                    .map(|t| u32::from(t.decrement))
                    .sum();
                let priority = u32::from(g.priority).saturating_sub(lost) as u8;
                let Some(&seg) = self.seg_of.get(&self.ifs[i].key()) else {
                    continue;
                };
                let own = self.ifs[i]
                    .addrs
                    .iter()
                    .find(|a| a.0.is_ipv4())
                    .map_or(unspecified(false), |a| a.0);
                let cand = (live.contains(&(i, vip.0)), priority, own, i, vip);
                hsrp.entry((seg, g.group))
                    .and_modify(|best| {
                        if (cand.0, cand.1, cand.2) > (best.0, best.1, best.2) {
                            *best = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
        for (_, _, _, i, vip) in groups.into_values().chain(hsrp.into_values()) {
            if !self.ifs[i].addrs.iter().any(|a| a.0 == vip.0) {
                self.ifs[i].addrs.push(vip);
            }
        }
    }

    /// Ger de virtuella adresser som fanns i kärnan, per gränssnitt.
    fn apply_live(&mut self) -> HashSet<(usize, IpAddr)> {
        let mut vips = HashSet::new();
        let mut extra = Vec::new();
        for i in 0..self.ifs.len() {
            let f = self.ifs[i].clone();
            let Some(ns) = self.live_ns(f.node) else { continue };
            let nodename = self.name(f.node);
            let Some(li) = ns.links.iter().find(|l| l.name == f.name) else {
                extra.push(
                    verified(
                        Problem::NotBuilt,
                        Some(f.node),
                        format!(
                            "{nodename}: gränssnittet {} finns i ritningen men inte i kärnan.",
                            f.name
                        ),
                    )
                    .with(vec![], "Bygg nätet igen (Bygg), så skapas det.", vec![]),
                );
                continue;
            };
            let mut live_addrs = parse_addrs(&li.addrs);
            // HSRP:s adress sitter på macvlan-gränssnittet hos den aktiva.
            if let Some(n) = self.t.node(f.node) {
                for (vif, g) in crate::hsrp::groups(n) {
                    if g.iface.trim() == f.name
                        && let Some((ip, _)) = crate::hsrp::parse_address(&g.address)
                        && ns.links.iter().any(|l| {
                            l.name == vif && parse_addrs(&l.addrs).iter().any(|a| a.0 == IpAddr::V4(ip))
                        })
                    {
                        vips.insert((i, ip.into()));
                    }
                }
            }
            // En virtuell adress (VRRP) är ingen främmande adress.
            let virtual_addrs = self
                .t
                .node(f.node)
                .map(|n| crate::vrrp::virtual_addrs(n, &f.name))
                .unwrap_or_default();
            live_addrs.retain(|a| {
                let is_vip = virtual_addrs.contains(a) && !f.addrs.contains(a);
                if is_vip {
                    vips.insert((i, a.0));
                }
                !is_vip
            });
            let me = &mut self.ifs[i];
            if !(li.admin_up && li.oper_up) {
                me.live_down = Some(if li.admin_up {
                    format!("{}: state DOWN (ingen bärare)", f.name)
                } else {
                    format!("{}: state DOWN", f.name)
                });
            } else {
                me.live_down = None;
                me.up = true;
            }
            if f.dhcp {
                if !live_addrs.is_empty() {
                    me.addrs = live_addrs;
                }
            } else {
                let off = self.t.node(f.node).is_some_and(|n| n.ns.disable_ipv6);
                // Adresser som routern ger finns bara i kärnan.
                let auto = !f.auto6.is_off();
                let mut a: Vec<_> = f
                    .addrs
                    .iter()
                    .copied()
                    .filter(|x| !((off || auto) && x.0.is_ipv6()))
                    .collect();
                let mut b: Vec<_> = live_addrs
                    .iter()
                    .copied()
                    .filter(|x| !(auto && x.0.is_ipv6()))
                    .collect();
                a.sort();
                b.sort();
                if a != b {
                    extra.push(
                        verified(
                            Problem::NotBuilt,
                            Some(f.node),
                            format!(
                                "{nodename} {}: adressen i kärnan skiljer sig från ritningen.",
                                f.name
                            ),
                        )
                        .with(
                            vec![
                                format!("ritningen: {}", join_cidrs_t(&f.addrs)),
                                format!("kärnan: {}", join_cidrs_t(&live_addrs)),
                            ],
                            "Bygg nätet igen (Bygg) så att kärnan får samma adresser som ritningen.",
                            vec![],
                        ),
                    );
                    me.addrs = live_addrs.clone();
                }
                if auto {
                    for &(ip, len) in live_addrs.iter().filter(|x| x.0.is_ipv6()) {
                        // DHCPv6 ger /128; nätet i övrigt kommer från annonsen.
                        let len = if len == 128 { 64 } else { len };
                        if !me.addrs.iter().any(|a| a.0 == ip) {
                            me.addrs.push((ip, len));
                        }
                    }
                }
            }
        }
        self.extra.extend(extra);
        vips
    }

    /// Routern som annonserar på gränssnittet `i`s nät, med dess adress där.
    fn advertiser(&self, i: usize, dhcp6: Option<bool>) -> Option<(NodeId, RaServer, Ipv6Addr)> {
        let f = &self.ifs[i];
        let seg = *self.seg_of.get(&f.key())?;
        for e in &self.segs[seg].ends {
            let Some(sif) = self.ifs.iter().find(|x| x.key() == *e && x.node != f.node) else {
                continue;
            };
            let Some(sn) = self.t.node(sif.node).filter(|n| !n.ns.disable_ipv6) else {
                continue;
            };
            let Some(ra) = sn
                .ns
                .ra
                .iter()
                .find(|r| r.iface == sif.name && dhcp6.is_none_or(|d| r.dhcp6 == d))
            else {
                continue;
            };
            let ip = sif.addrs.iter().find_map(|a| match a.0 {
                IpAddr::V6(x) if !x.is_unicast_link_local() => Some(x),
                _ => None,
            });
            // Switchens RA Guard eller DHCPv6 Guard kan stoppa den.
            let blocked =
                crate::snoop::guard_blocks(self.t, sif.node, &sif.name, f.node, &f.name, dhcp6 == Some(true));
            if let Some(ip) = ip.filter(|_| blocked.is_none()) {
                return Some((sif.node, ra.clone(), ip));
            }
        }
        None
    }

    /// Varför gränssnittet `i` inte får någon IPv6-adress, när det är en
    /// switch som stoppar routern eller servern.
    fn guarded_away(&self, i: usize) -> Option<Finding> {
        let f = &self.ifs[i];
        let dhcp6 = f.auto6 == Auto6::Dhcp6;
        let seg = *self.seg_of.get(&f.key())?;
        self.segs[seg].ends.iter().find_map(|e| {
            let sif = self.ifs.iter().find(|x| x.key() == *e && x.node != f.node)?;
            let sn = self.t.node(sif.node)?;
            sn.ns
                .ra
                .iter()
                .find(|r| r.iface == sif.name && r.dhcp6 == dhcp6)?;
            let (sw, port) = crate::snoop::guard_blocks(self.t, sif.node, &sif.name, f.node, &f.name, dhcp6)?;
            let what = if dhcp6 { "DHCPv6 Guard" } else { "RA Guard" };
            Some(
                finding(
                    Certainty::Hypothesis,
                    Problem::Other,
                    Some(f.node),
                    format!(
                        "{} {} får ingen IPv6-adress av {}: {sw} kastar det på porten {port} ({what}).",
                        self.name(f.node),
                        f.name,
                        self.name(sif.node),
                    ),
                )
                .with(
                    vec![],
                    "Gör porten betrodd bara om enheten ska få dela ut adresser.",
                    vec![],
                ),
            )
        })
    }

    /// Antar adresser för gränssnitt som får IPv6 av en router men inte har
    /// någon (nätet är inte byggt).
    fn assume_auto6(&mut self) {
        let mut extra = Vec::new();
        let mut used: HashMap<(NodeId, String), u128> = HashMap::new();
        for i in 0..self.ifs.len() {
            let f = self.ifs[i].clone();
            if f.auto6.is_off() {
                continue;
            }
            let Some((router, ra, gw)) = self.advertiser(i, Some(f.auto6 == Auto6::Dhcp6)) else {
                extra.extend(self.guarded_away(i));
                continue;
            };
            // Gatewayen lärs av routerannonsen, som RA Guard kan stoppa.
            if crate::snoop::guard_blocks(self.t, router, &ra.iface, f.node, &f.name, false).is_none() {
                self.auto6_gw.insert(i, gw);
            }
            if f.addrs.iter().any(|a| a.0.is_ipv6()) {
                continue;
            }
            let k = used.entry((router, ra.iface.clone())).or_insert(0);
            // Med SLAAC beror adressen på kortets MAC, så en påhittad får duga.
            let first = if f.auto6 == Auto6::Dhcp6 {
                match ra.pool_start.trim().parse::<Ipv6Addr>() {
                    Ok(a) => u128::from(a),
                    Err(_) => continue,
                }
            } else {
                u128::from(crate::dhcp::prefix6(gw, 64)) | 0x1000
            };
            let ip = IpAddr::V6(Ipv6Addr::from(first + *k));
            *k += 1;
            self.ifs[i].addrs.push((ip, 64));
            self.ifs[i].assumed = true;
            extra.push(
                finding(
                    Certainty::Hypothesis,
                    Problem::Other,
                    Some(f.node),
                    format!(
                        "{} {} får sin adress med {} av {}. Jag antar {}.",
                        self.name(f.node),
                        f.name,
                        f.auto6.label(),
                        self.name(router),
                        cidr(ip, 64),
                    ),
                )
                .with(
                    vec![],
                    "Bygg nätet och läs av för att se den riktiga adressen.",
                    vec![],
                ),
            );
        }
        self.extra.extend(extra);
    }

    /// DHCP-server som svarar en klient: (servernod, server, prefix, via relä).
    fn dhcp_server_for(&self, i: usize) -> Option<(NodeId, crate::model::DhcpServer, u8)> {
        let f = &self.ifs[i];
        let seg = *self.seg_of.get(&f.key())?;
        for e in &self.segs[seg].ends {
            let Some(sif) = self.ifs.iter().find(|x| x.key() == *e) else {
                continue;
            };
            if sif.node == f.node {
                continue;
            }
            let Some(sn) = self.t.node(sif.node) else { continue };
            for srv in &sn.ns.dhcp_servers {
                if srv.iface == sif.name {
                    let len = sif.addrs.iter().find(|a| a.0.is_ipv4()).map_or(24, |a| a.1);
                    return Some((sif.node, srv.clone(), len));
                }
            }
            if let Some(relay) = &sn.ns.dhcp_relay
                && relay.ifaces.iter().any(|x| x == &sif.name)
                && let Ok(srv_ip) = relay.server.trim().parse::<Ipv4Addr>()
                && let Some(giaddr) = sif.addrs.iter().find(|a| a.0.is_ipv4())
            {
                for owner in self
                    .ifs
                    .iter()
                    .filter(|x| x.addrs.iter().any(|a| a.0 == IpAddr::V4(srv_ip)))
                {
                    let Some(on) = self.t.node(owner.node) else {
                        continue;
                    };
                    for srv in &on.ns.dhcp_servers {
                        let Ok(start) = srv.pool_start.trim().parse::<Ipv4Addr>() else {
                            continue;
                        };
                        // Reläet väljer pool efter sin egen adress: poolen ska ligga i reläets nät.
                        if contains(giaddr.0, giaddr.1, start.into()) {
                            return Some((owner.node, srv.clone(), giaddr.1));
                        }
                    }
                }
            }
        }
        None
    }

    fn assume_dhcp(&mut self) {
        let mut used: HashMap<(NodeId, String), u32> = HashMap::new();
        let mut extra = Vec::new();
        for i in 0..self.ifs.len() {
            if !self.ifs[i].dhcp || first_v4(&self.ifs[i].addrs).is_some() {
                continue;
            }
            let f = self.ifs[i].clone();
            let Some((sn, srv, len)) = self.dhcp_server_for(i) else {
                continue;
            };
            let Ok(start) = srv.pool_start.trim().parse::<Ipv4Addr>() else {
                continue;
            };
            let k = used.entry((sn, srv.iface.clone())).or_insert(0);
            let ip = Ipv4Addr::from(u32::from(start) + *k);
            *k += 1;
            self.ifs[i].addrs.insert(0, (ip.into(), len));
            self.ifs[i].assumed = true;
            if let Ok(g) = srv.gateway.trim().parse::<Ipv4Addr>() {
                self.dhcp_gw.insert(i, g);
            }
            extra.push(
                finding(
                    Certainty::Hypothesis,
                    Problem::Other,
                    Some(f.node),
                    format!(
                        "{} {} får sin adress med DHCP. Jag antar {} (första lediga i poolen på {}).",
                        self.name(f.node),
                        f.name,
                        cidr(ip.into(), len),
                        self.name(sn)
                    ),
                )
                .with(
                    vec![],
                    "Bygg nätet och läs av lånen för att se den riktiga adressen.",
                    vec![],
                ),
            );
        }
        self.extra.extend(extra);
    }

    fn if_of(&self, key: Key) -> Option<usize> {
        self.ifs.iter().position(|x| x.key() == key)
    }

    /// Tunneln med gränssnittet `iface` i `node`.
    fn vpn_of(&self, node: NodeId, iface: &str) -> Option<&VpnLink> {
        self.vpns.iter().find(|v| v.node == node && v.iface == iface)
    }

    /// Tunneln som tar emot i `node` från `peer`, på gränssnittet `in_name`.
    fn vpn_from(&self, node: NodeId, peer: NodeId, in_name: &str) -> Option<&VpnLink> {
        self.vpns.iter().find(|v| {
            v.node == node && v.peer == peer && self.ifs.get(v.egress).is_some_and(|f| f.name == in_name)
        })
    }

    /// Texten som beskriver en tunnel, t.ex. "tunneln till vpn-gw2 (WireGuard)".
    fn vpn_text(&self, v: &VpnLink) -> String {
        format!("tunneln till {} ({})", self.name(v.peer), v.engine.label())
    }

    /// Ligger `dst` i ett nät som `n` är direkt ansluten till?
    /// Har noden bara IPv6-adresser?
    fn only_v6(&self, n: NodeId) -> bool {
        let mut all = self
            .node_ifs(n)
            .into_iter()
            .flat_map(|i| self.ifs[i].addrs.iter());
        self.has_v6(n) && all.all(|a| a.0.is_ipv6())
    }

    /// Har noden en IPv6-adress som inte är länklokal?
    fn has_v6(&self, n: NodeId) -> bool {
        self.node_ifs(n)
            .into_iter()
            .flat_map(|i| self.ifs[i].addrs.iter())
            .any(|a| matches!(a.0, IpAddr::V6(a) if !a.is_unicast_link_local()))
    }

    fn net_of_node(&self, n: NodeId, dst: IpAddr) -> bool {
        self.node_ifs(n)
            .iter()
            .any(|i| self.ifs[*i].addrs.iter().any(|a| contains(a.0, a.1, dst)))
    }

    /// Finns det en maskin (inte en router eller switch) i nätet förutom `n`?
    /// Bara sådana nät är värda en rutt genom tunneln.
    fn net_has_guest(&self, n: NodeId, net: IpAddr, len: u8) -> bool {
        self.ifs.iter().any(|f| {
            f.node != n
                && self.t.node(f.node).is_some_and(|x| {
                    matches!(
                        x.kind,
                        NodeKind::Pc
                            | NodeKind::Host
                            | NodeKind::Container
                            | NodeKind::Vm
                            | NodeKind::Azure
                            | NodeKind::Aws
                    )
                })
                && f.addrs.iter().any(|a| net_of(a.0, a.1) == net && a.1 == len)
        })
    }

    fn node_ifs(&self, n: NodeId) -> Vec<usize> {
        (0..self.ifs.len()).filter(|i| self.ifs[*i].node == n).collect()
    }

    fn owns(&self, n: NodeId, ip: IpAddr) -> bool {
        self.ifs
            .iter()
            .any(|f| f.node == n && f.addrs.iter().any(|a| a.0 == ip))
    }

    /// Är IPv6 avstängt i noden (så att inga IPv6-paket går genom den)?
    fn v6_off(&self, n: NodeId) -> bool {
        self.t
            .node(n)
            .is_some_and(|x| x.creates_netns() && x.ns.disable_ipv6)
    }

    fn forwards(&self, n: NodeId, v6: bool) -> bool {
        let Some(node) = self.t.node(n) else { return false };
        if node.system().is_some() {
            return true;
        }
        if !matches!(
            node.kind,
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
        ) {
            return false;
        }
        self.live_ns(n)
            .and_then(|s| if v6 { s.forwarding6 } else { s.forwarding })
            .unwrap_or(node.ns.forwarding)
    }

    /// Den vanliga IPv6-adressen hos den granne på `i`s nät som har den
    /// länklokala adressen `ll` i det byggda nätet.
    fn link_local_owner(&self, i: usize, ll: Ipv6Addr) -> Option<Ipv6Addr> {
        let f = &self.ifs[i];
        let seg = *self.seg_of.get(&f.key())?;
        let owner = self.segs[seg].ends.iter().find_map(|e| {
            let o = self.ifs.iter().find(|x| x.key() == *e && x.node != f.node)?;
            let ns = self.live_ns(o.node)?;
            ns.links
                .iter()
                .find(|l| l.name == o.name)?
                .link_local
                .iter()
                .any(|a| a.parse() == Ok(ll))
                .then_some(o)
        })?;
        // Adressen i samma nät som den egna.
        owner.addrs.iter().find_map(|a| match a.0 {
            IpAddr::V6(x) if f.addrs.iter().any(|m| contains(m.0, m.1, a.0)) => Some(x),
            _ => None,
        })
    }

    /// Rutter i noden: de avlästa om nätet är byggt, annars från ritningen.
    /// Andra värdet: rutter i ritningen vars gateway inte går att nå.
    fn routes(&self, n: NodeId) -> (Vec<Rt>, Vec<(String, IpAddr)>) {
        let mine = self.node_ifs(n);
        let on_link = |via: IpAddr, dev: Option<&str>| -> Option<usize> {
            mine.iter()
                .copied()
                .filter(|i| dev.is_none_or(|d| self.ifs[*i].name == d))
                .find(|i| self.ifs[*i].addrs.iter().any(|a| contains(a.0, a.1, via)))
        };
        let mut rts = Vec::new();
        let bad = Vec::new();
        if let Some(ns) = self.live_ns(n) {
            let mut routes = ns.routes.clone();
            crate::vrf::label_routes(self.t.node(n), &mut routes);
            for r in &routes {
                let vrf = match r.table.as_str() {
                    "main" => String::new(),
                    t => t.to_string(),
                };
                let mut via = r.via.parse::<IpAddr>().ok();
                let (net, len) = if r.dst == "default" {
                    (unspecified(via.is_some_and(|v| v.is_ipv6())), 0)
                } else if let Some((ip, len)) = parse_cidr(&r.dst) {
                    (net_of(ip, len), len)
                } else if let Ok(ip) = r.dst.parse::<IpAddr>() {
                    (ip, if ip.is_ipv4() { 32 } else { 128 })
                } else {
                    continue;
                };
                let dev = (!r.dev.is_empty()).then_some(r.dev.as_str());
                // Rutter ur en annons pekar på routerns länklokala adress;
                // byt till dess vanliga adress i nätet, som går att följa.
                // En granne som ett routingprotokoll lärt ut hittas på sin
                // länklokala adress.
                if let Some(IpAddr::V6(v)) = via
                    && v.is_unicast_link_local()
                    && let Some(i) = mine
                        .iter()
                        .copied()
                        .find(|i| Some(self.ifs[*i].name.as_str()) == dev)
                    && let Some(gw) = self
                        .link_local_owner(i, v)
                        .or_else(|| self.advertiser(i, None).map(|x| x.2))
                {
                    via = Some(gw.into());
                }
                // En rutt genom en VPN-tunnel går ut på kabeln till den andra
                // gatewayn, oavsett vad kärnan kallar gränssnittet (`wg0`/`tun0`).
                // Välj den tunnel vars nät rutten gäller, när en gateway har
                // flera tunnlar på samma gränssnitt.
                let vpn = dev.and_then(|d| {
                    self.vpns
                        .iter()
                        .filter(|v| v.node == n && v.iface == d)
                        .find(|v| v.networks.iter().any(|&(vn, vl)| vn == net && vl == len))
                        .or_else(|| self.vpn_of(n, d))
                });
                if let Some(v) = vpn {
                    rts.push(Rt {
                        net,
                        len,
                        via: Some(v.remote.into()),
                        egress: v.egress,
                        label: format!("rutt {} via {}", r.dst, self.vpn_text(v)),
                        connected: false,
                        tunnel: Some(v.clone()),
                        learned: None,
                        vrf,
                    });
                    continue;
                }
                // NHRP:s värdrutter är bara grannlistan i DMVPN; nätet på
                // tunneln bär dem.
                if r.proto == "nhrp" && via.is_none() {
                    continue;
                }
                let egress = match via {
                    Some(v) => on_link(v, dev).or_else(|| {
                        mine.iter().copied().find(|i| {
                            self.ppp_peer.get(i).is_some_and(|p| IpAddr::V4(*p) == v)
                                && Some(self.ifs[*i].name.as_str()) == dev
                        })
                    }),
                    None => mine
                        .iter()
                        .copied()
                        .find(|i| Some(self.ifs[*i].name.as_str()) == dev),
                };
                let Some(egress) = egress else { continue };
                // Kärnans rutt ut genom en PPP-session har ingen gateway: nästa
                // hopp är motparten.
                if let Some(peer) = self.ppp_peer.get(&egress)
                    && via.is_none()
                    && len < 32
                {
                    via = Some((*peer).into());
                }
                let connected = r.kind == RouteKind::Connected || via.is_none();
                let label = match (r.dst.as_str(), via) {
                    ("default", Some(v)) => format!("standardrutt via {v} (kärnan)"),
                    (_, Some(v)) => format!("rutt {} via {v} ({})", r.dst, r.kind.label()),
                    (_, None) => format!("ansluten {} ({})", r.dst, r.dev),
                };
                rts.push(Rt {
                    net,
                    len,
                    via,
                    egress,
                    label,
                    connected,
                    tunnel: None,
                    learned: None,
                    vrf,
                });
            }
            self.sdwan_routes(n, &mut rts);
            return (rts, bad);
        }
        let (mut rts, bad) = self.model_table(n);
        for l in self.learned.get(&n).into_iter().flatten() {
            let net = l.net;
            let dst = if l.len == 0 {
                "default".to_string()
            } else {
                net_str(net, l.len)
            };
            rts.push(Rt {
                net,
                len: l.len,
                via: Some(l.via),
                egress: l.port,
                label: format!("rutt {dst} via {} ({})", l.via, l.proto.to_ascii_uppercase()),
                connected: false,
                tunnel: None,
                learned: Some(l.proto),
                vrf: self.ifs[l.port].vrf.clone(),
            });
        }
        (rts, bad)
    }

    /// Anslutna och statiska rutter (och tunnlarnas) enligt ritningen.
    fn model_table(&self, n: NodeId) -> (Vec<Rt>, Vec<(String, IpAddr)>) {
        let mine = self.node_ifs(n);
        let off = self.v6_off(n);
        let on_link = |via: IpAddr, dev: Option<&str>, vrf: &str| -> Option<usize> {
            mine.iter()
                .copied()
                .filter(|i| self.ifs[*i].vrf == vrf)
                .filter(|i| dev.is_none_or(|d| self.ifs[*i].name == d))
                .find(|i| self.ifs[*i].addrs.iter().any(|a| contains(a.0, a.1, via)))
        };
        let mut rts = Vec::new();
        let mut bad = Vec::new();
        let Some(node) = self.t.node(n) else {
            return (rts, bad);
        };
        // SRv6: rutterna till de andra routrarnas locatorer.
        let srv6 = crate::srv6::locator_routes(self.t, n);
        for &i in &mine {
            for a in self.ifs[i].addrs.iter().filter(|a| !(off && a.0.is_ipv6())) {
                rts.push(Rt {
                    net: net_of(a.0, a.1),
                    len: a.1,
                    via: None,
                    egress: i,
                    label: format!(
                        "ansluten {} ({})",
                        net_str(net_of(a.0, a.1), a.1),
                        self.ifs[i].name
                    ),
                    connected: true,
                    tunnel: None,
                    learned: None,
                    vrf: self.ifs[i].vrf.clone(),
                });
            }
        }
        let mut add = |dst: &str, via: Option<IpAddr>, dev: Option<&str>, what: &str, vrf: &str| {
            let (net, len) = if dst == "default" {
                (unspecified(via.is_some_and(|v| v.is_ipv6())), 0)
            } else if let Some((ip, len)) = parse_cidr(dst) {
                (net_of(ip, len), len)
            } else {
                return;
            };
            if off && net.is_ipv6() {
                return;
            }
            let egress = match via {
                Some(v) => on_link(v, dev, vrf),
                None => mine
                    .iter()
                    .copied()
                    .filter(|i| self.ifs[*i].vrf == vrf)
                    .find(|i| Some(self.ifs[*i].name.as_str()) == dev),
            };
            match (egress, via) {
                (Some(egress), _) => {
                    let label = match via {
                        Some(v) if len == 0 => format!("standardrutt via {v} ({what})"),
                        Some(v) => format!("rutt {dst} via {v} ({what})"),
                        None => format!("rutt {dst} dev {} ({what})", self.ifs[egress].name),
                    };
                    rts.push(Rt {
                        net,
                        len,
                        via,
                        egress,
                        label,
                        connected: via.is_none(),
                        tunnel: None,
                        learned: None,
                        vrf: vrf.to_string(),
                    });
                }
                (None, Some(v)) => bad.push((dst.to_string(), v)),
                _ => {}
            }
        };
        for (dst, via, dev) in &srv6 {
            add(dst, Some((*via).into()), Some(dev), "SRv6", "");
        }
        match node.kind {
            NodeKind::Vm => {
                if let Ok(g) = node.vm.gateway.trim().parse() {
                    add("default", Some(g), None, "gateway", "");
                }
            }
            NodeKind::Azure | NodeKind::Aws => {
                for r in node.cloud().map_or(&[][..], |c| c.routes) {
                    let mut it = r.split_whitespace();
                    let (Some(d), Some("via"), Some(g)) = (it.next(), it.next(), it.next()) else {
                        continue;
                    };
                    if let Ok(g) = g.parse() {
                        add(d, Some(g), None, "statisk", "");
                    }
                }
            }
            _ => {
                for g in [&node.ns.gateway, &node.ns.gateway6] {
                    if let Ok(g) = g.trim().parse() {
                        add("default", Some(g), None, "gateway", "");
                    }
                }
                // Med internetlänkar går standardrutten genom den första vars
                // gränssnitt är uppe.
                let links = crate::wan::uplinks(node);
                for six in [false, true] {
                    let live = links.iter().find(|u| {
                        mine.iter()
                            .any(|i| self.ifs[*i].name == u.iface.trim() && self.ifs[*i].up)
                    });
                    let gw = live.map(|u| if six { &u.gateway6 } else { &u.gateway });
                    if let Some(g) = gw.and_then(|g| g.trim().parse().ok()) {
                        add("default", Some(g), None, "internetlänk", "");
                    }
                }
                for r in &node.ns.routes {
                    let via = r.via.trim().parse().ok();
                    let dev = (!r.dev.trim().is_empty()).then_some(r.dev.trim());
                    if !r.vrf.is_empty() && !crate::vrf::defined(node, &r.vrf) {
                        continue;
                    }
                    add(r.dest.trim(), via, dev, "statisk", &r.vrf);
                }
                for &i in &mine {
                    if let Some(g) = self.dhcp_gw.get(&i)
                        && node.ns.gateway.trim().is_empty()
                    {
                        add(
                            "default",
                            Some(IpAddr::V4(*g)),
                            Some(&self.ifs[i].name.clone()),
                            "DHCP, antagen",
                            &self.ifs[i].vrf,
                        );
                    }
                    if let Some(g) = self.auto6_gw.get(&i)
                        && node.ns.gateway6.trim().is_empty()
                    {
                        add(
                            "default",
                            Some(IpAddr::V6(*g)),
                            Some(&self.ifs[i].name.clone()),
                            "routerns annons, antagen",
                            &self.ifs[i].vrf,
                        );
                    }
                }
            }
        }
        // PPPoE: motparten nås genom sessionen, och kunden får sin standardrutt
        // där om den inte redan har en.
        for &i in &mine {
            let Some(&peer) = self.ppp_peer.get(&i) else {
                continue;
            };
            let name = &self.ifs[i].name;
            let mut session = |net: IpAddr, len: u8, via: Option<IpAddr>, label: String| {
                rts.push(Rt {
                    net,
                    len,
                    via,
                    egress: i,
                    label,
                    connected: via.is_none(),
                    tunnel: None,
                    learned: None,
                    vrf: self.ifs[i].vrf.clone(),
                });
            };
            session(
                peer.into(),
                32,
                None,
                format!("PPPoE-session till {peer} ({name})"),
            );
            let dials = crate::pppoe::client(node).is_some_and(|c| c.iface.trim() == self.ifs[i].parent);
            if dials && !rts.iter().any(|r| r.len == 0 && r.net.is_ipv4()) {
                rts.push(Rt {
                    net: unspecified(false),
                    len: 0,
                    via: Some(peer.into()),
                    egress: i,
                    label: format!("standardrutt via {peer} (PPPoE, {name})"),
                    connected: false,
                    tunnel: None,
                    learned: None,
                    vrf: self.ifs[i].vrf.clone(),
                });
            }
        }
        // Tunnlarna lägger till en rutt för varje nät som den andra sidan
        // routar genom tunneln, som `wg-quick` och OpenVPN gör när tunneln är uppe.
        for v in self.vpns.iter().filter(|v| v.node == n) {
            for &(net, len) in &v.networks {
                if rts.iter().any(|r| r.net == net && r.len == len) {
                    continue;
                }
                rts.push(Rt {
                    net,
                    len,
                    via: Some(v.remote.into()),
                    egress: v.egress,
                    label: format!("rutt {} via {}", net_str(net, len), self.vpn_text(v)),
                    connected: false,
                    tunnel: Some(v.clone()),
                    learned: None,
                    vrf: String::new(),
                });
            }
        }
        self.sdwan_routes(n, &mut rts);
        (rts, bad)
    }

    /// Rutter i ritningen som saknas i kärnan.
    fn missing_in_kernel(&self, n: NodeId) -> Vec<String> {
        let Some(ns) = self.live_ns(n) else {
            return Vec::new();
        };
        let Some(node) = self.t.node(n) else {
            return Vec::new();
        };
        let mut kernel = ns.routes.clone();
        crate::vrf::label_routes(Some(node), &mut kernel);
        let has = |dst: &str, via: &str| {
            kernel
                .iter()
                .any(|r: &RouteEntry| r.table == "main" && r.dst == dst && r.via == via)
        };
        let mut out = Vec::new();
        let off = self.v6_off(n);
        for gw in [node.ns.gateway.trim(), node.ns.gateway6.trim()] {
            if !gw.is_empty() && !(off && is_v6(gw)) && !has("default", gw) {
                out.push(format!("default via {gw}"));
            }
        }
        for r in &node.ns.routes {
            let dst = r.dest.trim();
            if dst.is_empty() || (off && (is_v6(dst) || is_v6(&r.via))) {
                continue;
            }
            let table = match crate::vrf::effective(node, &r.vrf) {
                "" => "main",
                v => v,
            };
            let ok = kernel.iter().any(|k: &RouteEntry| {
                k.table == table
                    && (k.dst == dst || (dst == "default" && k.dst == "default"))
                    && (r.via.trim().is_empty() || k.via == r.via.trim())
            });
            if !ok {
                out.push(format!("{dst} via {}", r.via.trim()));
            }
        }
        out
    }

    fn describe_if(&self, i: usize) -> String {
        let f = &self.ifs[i];
        format!("{} {} {}", self.name(f.node), f.name, join_cidrs_t(&f.addrs))
    }

    /// Switchar som en kabel i segmentet går direkt till.
    fn seg_switches(&self, seg: usize) -> BTreeSet<NodeId> {
        let mut out = BTreeSet::new();
        for (l, n, _) in &self.segs[seg].ends {
            if let Some(link) = self.t.link(*l) {
                let o = link.other(*n);
                if self.t.node(o).is_some_and(|x| x.kind.is_switch()) {
                    out.insert(o);
                }
            }
        }
        out
    }

    /// VLAN-läget på switchporten som en kabeländes kabel går till.
    fn port_vlan(&self, link: LinkId, node: NodeId) -> Option<(NodeId, String, VlanMode)> {
        let l = self.t.link(link)?;
        let (_, peer) = l.ends_for(node)?;
        let sw = self.t.node(peer.node)?;
        sw.kind
            .is_switch()
            .then(|| (sw.id, peer.iface.name.clone(), peer.iface.vlan.clone()))
    }

    fn vlan_text(&self, link: LinkId, node: NodeId) -> String {
        match self.port_vlan(link, node) {
            Some((sw, port, vlan)) => {
                let swn = self.t.node(sw).unwrap();
                let v = if swn.kind == NodeKind::OvsSwitch {
                    match vlan {
                        VlanMode::Access(v) => format!("VLAN {v} (access)"),
                        VlanMode::None => "trunk för alla VLAN".to_string(),
                        VlanMode::Trunk(ids) => format!("trunk för VLAN {}", join_ids(&ids)),
                    }
                } else {
                    "ingen VLAN-hantering".to_string()
                };
                format!("port {port} på {}: {v}", swn.name)
            }
            None => "ingen switch".to_string(),
        }
    }

    /// Kablar från `from`s ände `e_link` genom switchar till `to`s länk `to_link`.
    fn l2_path(&self, from: NodeId, e_link: LinkId, to: NodeId, to_link: LinkId) -> Vec<LinkId> {
        // Först förbi avstängda portar, så att en loop får gå den andra vägen.
        self.l2_path_over(from, e_link, to, to_link, true)
            .or_else(|| self.l2_path_over(from, e_link, to, to_link, false))
            .unwrap_or_else(|| vec![e_link, to_link])
    }

    fn l2_path_over(
        &self,
        from: NodeId,
        e_link: LinkId,
        to: NodeId,
        to_link: LinkId,
        only_up: bool,
    ) -> Option<Vec<LinkId>> {
        let Some(first) = self.t.link(e_link) else {
            return Some(vec![e_link]);
        };
        let start = first.other(from);
        if start == to {
            return Some(vec![e_link]);
        }
        let mut prev: HashMap<NodeId, (NodeId, LinkId)> = HashMap::new();
        let mut q = VecDeque::from([start]);
        let mut seen = BTreeSet::from([from, start]);
        while let Some(n) = q.pop_front() {
            if !self
                .t
                .node(n)
                .is_some_and(|x| x.kind.is_switch() || x.kind == NodeKind::Host)
            {
                continue;
            }
            for l in self.t.links_of(n) {
                if only_up && !(l.a.iface.up && l.b.iface.up) {
                    continue;
                }
                let o = l.other(n);
                if o == to && l.id == to_link {
                    let mut path = vec![l.id];
                    let mut cur = n;
                    while cur != start {
                        let (p, lk) = prev[&cur];
                        path.push(lk);
                        cur = p;
                    }
                    path.push(e_link);
                    path.reverse();
                    return Some(path);
                }
                if seen.insert(o) {
                    prev.insert(o, (n, l.id));
                    q.push_back(o);
                }
            }
        }
        None
    }
}

fn join_cidrs_t(v: &[(IpAddr, u8)]) -> String {
    if v.is_empty() {
        "(ingen adress)".into()
    } else {
        v.iter().map(|a| cidr(a.0, a.1)).collect::<Vec<_>>().join(", ")
    }
}

fn join_ids(v: &[u16]) -> String {
    v.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
}

// ---------------------------------------------------------------- vandring

struct Walk {
    hops: Vec<Hop>,
    findings: Vec<Finding>,
    stopped: Option<NodeId>,
    reached: Option<NodeId>,
    /// Källadressen på första gränssnittet (för svarsvägen).
    src_ip: Option<IpAddr>,
    /// Källadressen just nu, som källNAT kan skriva om på vägen ut.
    src_now: Option<IpAddr>,
    /// VRF:en paketet är i just nu (tom = den vanliga tabellen).
    vrf: String,
    /// Routern som översatte paketet från IPv6 till IPv4 (NAT64), om någon.
    nat64: Option<NodeId>,
}

impl<'a> Ctx<'a> {
    fn down_finding(&self, i: usize) -> Option<Finding> {
        let f = &self.ifs[i];
        let nm = self.name(f.node);
        if let Some(d) = &f.live_down {
            return Some(
                verified(
                    Problem::IfaceDown,
                    Some(f.node),
                    format!("Gränssnittet {} i {nm} är nere i kärnan.", f.name),
                )
                .with(
                    vec![d.clone()],
                    &format!("Slå på {} i {nm}.", f.name),
                    vec![edit_up(&nm, &f.parent)],
                ),
            );
        }
        if !f.up {
            return Some(
                verified(
                    Problem::IfaceDown,
                    Some(f.node),
                    format!("Gränssnittet {} i {nm} är avstängt.", f.name),
                )
                .with(
                    vec![format!("{nm} {}: av i ritningen (up = false)", f.name)],
                    &format!("Slå på {} i {nm} (Gränssnitt i panelen till höger).", f.name),
                    vec![edit_up(&nm, &f.parent)],
                ),
            );
        }
        None
    }

    /// Routern i segmentet (om det finns en) vars adress kan vara gateway för `i`.
    fn router_gateway_for(&self, i: usize, v6: bool) -> Option<(NodeId, IpAddr)> {
        let f = &self.ifs[i];
        let seg = *self.seg_of.get(&f.key())?;
        let (a, len) = *f.addrs.iter().find(|a| a.0.is_ipv6() == v6)?;
        for e in &self.segs[seg].ends {
            let Some(o) = self.ifs.iter().find(|x| x.key() == *e) else {
                continue;
            };
            if o.node == f.node || !self.t.node(o.node).is_some_and(|n| n.kind == NodeKind::Router) {
                continue;
            }
            if let Some(ra) = o.addrs.iter().find(|ra| contains(a, len, ra.0)) {
                return Some((o.node, ra.0));
            }
        }
        None
    }

    /// Adressen som `e` maskerar till (källNAT), om gränssnittet är nodens WAN.
    /// IPv6 maskeras bara när NAT66 är påslaget, och då till en adress som inte
    /// är länklokal.
    fn masquerade(&self, n: NodeId, e: usize, v6: bool) -> Option<IpAddr> {
        let node = self.t.node(n)?;
        let listed = crate::wan::nat_ifaces(node).contains(&self.ifs[e].name.as_str());
        if !(listed || (!v6 && self.ppp_masquerade(n, e))) || (v6 && !node.ns.nat66) {
            return None;
        }
        self.ifs[e].addrs.iter().map(|a| a.0).find(|a| match a {
            IpAddr::V4(_) => !v6,
            IpAddr::V6(a) => v6 && !a.is_unicast_link_local(),
        })
    }

    /// En vidarebefordrad port (DNAT) som gäller när paketet kommer in på
    /// `in_name` till adressen `dst`: (intern adress, WAN-port, intern port).
    fn dnat(&self, n: NodeId, dst: IpAddr, in_name: &str) -> Option<(IpAddr, u16, u16)> {
        let node = self.t.node(n)?;
        let wan = crate::nat::wan_iface(node)?;
        if in_name != wan {
            return None;
        }
        // Bara routerns egen WAN-adress skrivs om, inte en adress på LAN-sidan.
        let on_wan = self
            .ifs
            .iter()
            .any(|f| f.node == n && f.name == wan && f.addrs.iter().any(|a| a.0 == dst));
        if !on_wan {
            return None;
        }
        node.ns
            .forwards
            .iter()
            .filter(|f| f.external != 0)
            // Med känd trafik räknas bara raden för just den porten.
            .filter(|f| {
                self.flow.is_none_or(|w| {
                    w.port == f.external && w.udp == (f.proto == crate::model::ForwardProto::Udp)
                })
            })
            .filter_map(|f| {
                let a = if dst.is_ipv6() {
                    f.addr6().map(IpAddr::V6)
                } else {
                    f.addr().map(IpAddr::V4)
                };
                a.map(|a| (a, f.external, f.port()))
            })
            .find(|(a, _, _)| *a != dst)
    }

    /// Kom paketet in på `n`s WAN-sida?
    fn comes_from_wan(&self, n: NodeId, in_name: &str) -> bool {
        !in_name.is_empty()
            && self
                .t
                .node(n)
                .is_some_and(|n| crate::wan::nat_ifaces(n).contains(&in_name))
    }

    /// Stoppar gästportalen på `in_name` paket till `dst`?
    fn portal_blocks(&self, n: NodeId, in_name: &str, dst: IpAddr) -> bool {
        let Some(node) = self.t.node(n) else {
            return false;
        };
        crate::gastportal::active(node)
            .into_iter()
            .filter(|p| p.iface == in_name)
            .any(|p| !crate::gastportal::is_open(p, dst))
    }

    /// Har `n` standardbrandväggen på, och kommer paketet in från WAN?
    fn wan_firewall(&self, n: NodeId, in_name: &str) -> bool {
        self.t
            .node(n)
            .is_some_and(|x| x.ns.firewall && self.comes_from_wan(n, in_name))
    }

    /// Ett fynd om en WAN-adress som ingen port vidarebefordrar.
    fn not_forwarded(&self, n: NodeId, dst: IpAddr) -> Finding {
        let nm = self.name(n);
        let mut ev: Vec<String> = self
            .t
            .node(n)
            .map(|node| {
                node.ns
                    .forwards
                    .iter()
                    .map(|f| {
                        let to = f.to.trim();
                        let port = if f.internal == 0 {
                            String::new()
                        } else {
                            format!(":{}", f.internal)
                        };
                        format!("{nm}: {} {} -> {to}{port}", f.proto.program(), f.external)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if ev.is_empty() {
            ev.push(format!("{nm}: inga rader i portvidarebefordran"));
        }
        finding(
            Certainty::Hypothesis,
            Problem::NotForwarded,
            Some(n),
            format!(
                "Paketet gick till {nm}s WAN-adress {dst}, men ingen port vidarebefordras till en intern adress, så bara routern svarar."
            ),
        )
        .with(
            ev,
            &format!("Lägg till en portvidarebefordran i {nm} om en tjänst bakom routern ska nås."),
            vec![],
        )
    }

    /// Fyndet som pekar på brandväggsregeln (eller zonen) som stoppar paketet.
    fn firewall_denied(
        &self,
        n: NodeId,
        v: &firewall::Verdict,
        in_name: &str,
        out_name: &str,
        src: IpAddr,
        dst: IpAddr,
    ) -> Finding {
        let nm = self.name(n);
        let between = format!("{src} -> {dst} in på {in_name} och ut på {out_name}");
        let (message, evidence) = match (v.rule, &v.zone) {
            (Some(nr), _) => {
                let mut ev = vec![format!("{nm}: {between}")];
                if let Some(r) = self.t.node(n).and_then(|x| x.ns.firewall_rules.get(nr - 1)) {
                    ev.push(firewall::describe(r, nr));
                }
                (
                    format!(
                        "{nm}: brandväggsregel {nr} {} trafiken ({between}), så paketet stannar där.",
                        v.verb()
                    ),
                    ev,
                )
            }
            (None, Some(z)) => (
                format!(
                    "{nm}: zonen \"{z}\" har standardpolicyn {} och ingen regel släpper igenom trafiken ({between}), så paketet stannar där.",
                    v.action.label()
                ),
                vec![format!(
                    "{nm}: zonen \"{z}\" har standardpolicyn {} för trafik inifrån",
                    v.action.label()
                )],
            ),
            (None, None) => (
                format!(
                    "{nm}: {in_name} hör inte till någon zon och tabellens policy nekar, så paketet till {dst} stannar där."
                ),
                vec![format!(
                    "{nm}: {in_name} finns inte i någon zon (tabellens policy nekar)"
                )],
            ),
        };
        verified(Problem::Firewall, Some(n), message).with(
            evidence,
            "Lägg till en regel som tillåter trafiken (tillåt), eller ändra rätt zon, om den ska gå fram.",
            vec![],
        )
    }

    /// Access-listan på `iface` i riktningen, när den stoppar paketet: (listan,
    /// raden). Utan trafik prövas en ping, annars en anslutning till porten.
    /// Tillståndslöst, så svaren prövas också.
    fn acl_stops(
        &self,
        n: NodeId,
        iface: &str,
        out: bool,
        src: IpAddr,
        dst: IpAddr,
        reply: bool,
    ) -> Option<String> {
        if let (IpAddr::V6(src), IpAddr::V6(dst)) = (src, dst) {
            let list = crate::acl::v6::bound(self.t.node(n)?, iface, out)?;
            let packet = match self.flow {
                Some(f) => {
                    let (proto, sport, dport) = flow_ports(f, reply);
                    let mut p = crate::acl::v6::Packet6::ports(proto, src, sport, dst, dport);
                    p.ack_or_rst = reply && !f.udp;
                    p
                }
                None => crate::acl::v6::Packet6::icmp(src, dst, if reply { 129 } else { 128 }),
            };
            let hit = list.check(&packet);
            return (!hit.permit).then(|| crate::acl::v6::blocked(list, iface, out, hit));
        }
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst) else {
            return None;
        };
        let list = crate::acl::bound(self.t.node(n)?, iface, out)?;
        let packet = match self.flow {
            Some(f) => {
                let (proto, sport, dport) = flow_ports(f, reply);
                let mut p = crate::acl::Packet::ports(proto, src, sport, dst, dport);
                p.ack_or_rst = reply && !f.udp;
                p
            }
            None => crate::acl::Packet::icmp(src, dst, if reply { 0 } else { 8 }),
        };
        let hit = list.check(&packet);
        (!hit.permit).then(|| crate::acl::blocked(list, iface, out, hit))
    }

    /// Listan ut på `iface` för svaret som just översatts tillbaka från NAT.
    fn acl_reply_out(
        &self,
        router: NodeId,
        iface: &str,
        src: IpAddr,
        dst: IpAddr,
    ) -> Option<(String, Finding)> {
        let what = self.acl_stops(router, iface, true, src, dst, true)?;
        let mut f = self.acl_denied(router, &what, src, dst, true);
        f.message = format!("Svarsvägen: {}", f.message);
        Some((what, f))
    }

    /// Fyndet om listan som stoppar paketet.
    fn acl_denied(&self, n: NodeId, what: &str, src: IpAddr, dst: IpAddr, reply: bool) -> Finding {
        let nm = self.name(n);
        let advice = if reply {
            "Access-listor är tillståndslösa: tillåt svaren också (permit icmp med echo-reply, eller established för TCP)."
        } else {
            "Lägg till en permit-rad före den som stoppar, eller flytta listan."
        };
        verified(
            Problem::Firewall,
            Some(n),
            format!("{nm}: {what} stoppar {src} -> {dst}."),
        )
        .with(vec![format!("{nm}: {what}")], advice, vec![])
    }

    /// VRF:en ett paket från noden själv slås upp i: den med den mest
    /// specifika rutten, den vanliga tabellen först.
    fn start_vrf(&self, n: NodeId, dst: IpAddr) -> String {
        let (rts, _) = self.routes(n);
        rts.iter()
            .filter(|r| contains(r.net, r.len, dst))
            .max_by_key(|r| (r.len, r.vrf.is_empty(), r.connected))
            .map(|r| r.vrf.clone())
            .unwrap_or_default()
    }

    /// Har noden adressen i VRF:en `vrf`?
    fn owns_in(&self, n: NodeId, ip: IpAddr, vrf: &str) -> bool {
        self.ifs
            .iter()
            .any(|f| f.node == n && f.vrf == vrf && f.addrs.iter().any(|a| a.0 == ip))
    }

    /// `vrf` är den VRF paketet börjar i; `None` väljer den efter målet.
    fn walk(
        &self,
        start: NodeId,
        dst: IpAddr,
        dst_node: Option<NodeId>,
        ret: bool,
        vrf: Option<String>,
    ) -> Walk {
        let mut w = Walk {
            hops: Vec::new(),
            findings: Vec::new(),
            stopped: None,
            reached: None,
            src_ip: None,
            src_now: None,
            vrf: vrf.unwrap_or_else(|| self.start_vrf(start, dst)),
            nat64: None,
        };
        // En MPLS-väg mot en annan PE, när paketet går genom operatörens nät.
        let mut lsp: Option<crate::mpls::Lsp> = None;
        let mut cur = start;
        let mut prev: Option<NodeId> = None;
        let mut in_name = String::new();
        let mut dst = dst;
        let mut v6 = dst.is_ipv6();
        // En portvidarebefordran skriver bara om målet en gång.
        let mut translated = false;
        // Trafiken som brandväggen ser den: porten byts av en portvidarebefordran.
        let mut flow = self.flow;
        let mut ttl = 32;
        // Avkapslingen som nästa hopp ska göra, efter en tunnel.
        let mut unpack: Option<Tunnel> = None;
        loop {
            ttl -= 1;
            let nm = self.name(cur);
            // Brandväggens avgörande i det här hoppet (fylls i efter
            // routingtabellen, när utgången är känd).
            let mut fw: Option<firewall::Verdict> = None;
            if ttl == 0 {
                w.findings.push(verified(
                    Problem::Other,
                    Some(cur),
                    format!(
                        "Paketet gick i en slinga (TTL tog slut vid {nm}). Två routrar pekar på varandra."
                    ),
                ));
                w.stopped = Some(cur);
                return w;
            }
            if self.ns_missing(cur) {
                w.findings.push(
                    verified(
                        Problem::NotBuilt,
                        Some(cur),
                        format!("Namnrymden {nm} finns inte i kärnan, så nätet är inte byggt."),
                    )
                    .with(
                        vec![format!("{nm}: saknas i `ip netns list`")],
                        "Bygg nätet (Bygg).",
                        vec![],
                    ),
                );
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: "namnrymden saknas".into(),
                    nat: None,
                    firewall: fw.clone(),
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            if v6 && self.v6_off(cur) {
                w.findings.push(
                    verified(
                        Problem::Ipv6Off,
                        Some(cur),
                        format!("IPv6 är avstängt i {nm}, så trafiken till {dst} stannar där."),
                    )
                    .with(
                        vec![format!("{nm}: \"Stäng av IPv6\" är ikryssat")],
                        &format!("Slå på IPv6 i {nm}."),
                        vec![edit_ipv6(&nm)],
                    ),
                );
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: "IPv6 är avstängt".into(),
                    nat: None,
                    firewall: fw.clone(),
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            // En vidarebefordrad port (DNAT) skriver om målet innan routern
            // skickar vidare paketet inåt.
            let mut nat: Option<Nat> = None;
            let mut nat_note = String::new();
            // Framme vid den andra PE:n: etiketten säger vilken VRF.
            let popped = lsp.as_ref().filter(|l| l.egress == cur).map(|l| l.vrf.clone());
            if let Some(vrf) = popped {
                w.vrf = vrf;
                lsp = None;
            }
            // Access-listan in prövas före NAT, också för paket till routern.
            if cur != start
                && let Some(src) = w.src_now
                && let Some(what) = self.acl_stops(cur, &in_name, false, src, dst, ret)
            {
                w.findings.push(self.acl_denied(cur, &what, src, dst, ret));
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: what,
                    nat: None,
                    firewall: None,
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            if (cur == start && self.owns(cur, dst)) || self.owns_in(cur, dst, &w.vrf) {
                // Ett svar (`ret`) går till den som frågade och vidarebefordras
                // inte, även om det kommer in på WAN.
                if !translated
                    && !ret
                    && let Some((to, wan_port, int_port)) = self.dnat(cur, dst, &in_name)
                {
                    nat_note = if v6 {
                        format!("DNAT [{dst}]:{wan_port} -> [{to}]:{int_port}")
                    } else {
                        format!("DNAT {dst}:{wan_port} -> {to}:{int_port}")
                    };
                    nat = Some(Nat {
                        src: None,
                        dst: Some(to),
                        port: wan_port,
                    });
                    dst = to;
                    if let Some(f) = &mut flow {
                        f.port = int_port;
                    }
                    translated = true;
                } else {
                    // WAN-adressen svarar routern själv när ingen port
                    // vidarebefordras till en intern adress.
                    if !ret && self.comes_from_wan(cur, &in_name) {
                        w.findings.push(self.not_forwarded(cur, dst));
                    }
                    w.hops.push(Hop {
                        node: cur,
                        in_iface: in_name.clone(),
                        out_iface: String::new(),
                        links: vec![],
                        note: format!("målet: {dst}"),
                        nat: None,
                        firewall: fw.clone(),
                        tunnel: None,
                    });
                    w.reached = Some(cur);
                    return w;
                }
            }
            // Mellanled måste vidarebefordra.
            if cur != start && !self.forwards(cur, v6) {
                let is_guest = self.t.node(cur).is_some_and(|n| n.kind.is_single_iface());
                let mut f = if is_guest {
                    verified(
                        Problem::Other,
                        Some(cur),
                        format!(
                            "{nm} är en maskin med bara ett gränssnitt och kan inte vidarebefordra till {dst}."
                        ),
                    )
                } else {
                    verified(
                        Problem::ForwardingOff,
                        Some(cur),
                        format!(
                            "{nm} vidarebefordrar inte paket (ip_forward är 0), så trafiken till {dst} stannar där."
                        ),
                    )
                };
                if !is_guest {
                    let live = self
                        .live_ns(cur)
                        .and_then(|s| if v6 { s.forwarding6 } else { s.forwarding })
                        .is_some();
                    let key = if v6 {
                        "net.ipv6.conf.all.forwarding"
                    } else {
                        "net.ipv4.ip_forward"
                    };
                    f = f.with(
                        vec![if live {
                            format!("{key} = 0 (avläst)")
                        } else {
                            format!("{nm}: vidarebefordran är av i ritningen")
                        }],
                        &format!("Slå på vidarebefordran i {nm}."),
                        vec![edit_forwarding(&nm)],
                    );
                }
                w.findings.push(f);
                let note = if nat_note.is_empty() {
                    "vidarebefordrar inte".to_string()
                } else {
                    format!("{nat_note}, vidarebefordrar inte")
                };
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note,
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            // Gästportalen: en gäst som inte har loggat in kommer bara till
            // undantagen. Ritningen räknar med att ingen har loggat in.
            if self.portal_blocks(cur, &in_name, dst) {
                w.findings.push(
                    finding(
                        Certainty::Hypothesis,
                        Problem::Firewall,
                        Some(cur),
                        format!(
                            "{nm}: gästportalen på {in_name} stoppar paketet. En gäst som inte har loggat in når bara DHCP, DNS, portalen och undantagen."
                        ),
                    )
                    .with(
                        vec![format!("{nm}: gästportalen på {in_name} (tabellen inet natlabb_portal)")],
                        "Logga in i portalen (öppna en webbsida på gästdatorn), eller lägg adressen bland portalens undantag.",
                        vec![],
                    ),
                );
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: "gästportalen stoppar".into(),
                    nat: None,
                    firewall: fw.clone(),
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            // Standardbrandväggen släpper bara in etablerade förbindelser och
            // trafik inifrån, eller det som portvidarebefordran skrev om.
            if !ret && nat.is_none() && self.wan_firewall(cur, &in_name) {
                let wan = self
                    .t
                    .node(cur)
                    .and_then(crate::nat::wan_iface)
                    .unwrap_or_default();
                w.findings.push(
                    verified(
                        Problem::Firewall,
                        Some(cur),
                        format!(
                            "{nm} har standardbrandväggen på och släpper bara in portvidarebefordrad trafik från WAN, så {dst} nås inte härifrån."
                        ),
                    )
                    .with(
                        vec![format!(
                            "{nm}: iifname \"{wan}\" ct status dnat accept (allt annat från WAN nekas)"
                        )],
                        "Lägg till en portvidarebefordran till den interna adressen, eller anslut källan på LAN-sidan.",
                        vec![],
                    ),
                );
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: "brandväggen nekar".into(),
                    nat: None,
                    firewall: fw.clone(),
                    tunnel: None,
                });
                w.stopped = Some(cur);
                return w;
            }
            // Kom paketet hit genom en tunnel? Då packas det upp här, innan
            // routern slår upp målet i routingtabellen. Bara ett hopp som
            // kapslade in paketet har en tunnel; annars går det vanliga
            // paketet på kabeln.
            let encapsulated = w
                .hops
                .last()
                .and_then(|h| h.tunnel.as_ref())
                .is_some_and(|t| t.action == TunnelAction::Encap);
            let decap = if let Some(t) = unpack.take() {
                Some(t)
            } else if encapsulated {
                prev.and_then(|p| self.vpn_from(cur, p, &in_name))
                    .map(|v| Tunnel {
                        engine: v.engine,
                        iface: v.iface.clone(),
                        local: v.local,
                        remote: v.remote,
                        port: v.port,
                        action: TunnelAction::Decap,
                        gre: None,
                    })
            } else {
                None
            };
            // NAT64: målet i prefixet blir IPv4-adressen i det, och källan
            // en adress ur routerns pool (och sedan den utgående adressen).
            let mut translating = false;
            if cur != start
                && w.nat64.is_none()
                && let IpAddr::V6(d) = dst
                && let Some((prefix, _)) = self.t.node(cur).and_then(crate::nat64::config_of)
                && let Some(v4) = crate::nat64::extract(prefix, d)
            {
                nat_note = format!("NAT64 {d} -> {v4}");
                nat = Some(Nat {
                    src: None,
                    dst: Some(v4.into()),
                    port: 0,
                });
                dst = v4.into();
                v6 = false;
                w.nat64 = Some(cur);
                translating = true;
            }
            if let Some(l) = &mut lsp {
                crate::sr::advance(self.t, cur, l);
                crate::srv6::advance(cur, l);
            }
            let (rts, bad) = self.routes(cur);
            let local = rts
                .iter()
                .any(|r| r.vrf == w.vrf && r.len > 0 && contains(r.net, r.len, dst));
            let entered = lsp.is_none();
            if entered {
                // SRv6:s inkapslande rutter går före de vanliga.
                lsp = crate::srv6::lookup(self.t, cur, &w.vrf, dst);
                if let Some(l) = &mut lsp {
                    crate::srv6::advance(cur, l);
                }
                // Ett nät i en SR-policy går före routingtabellen.
                if lsp.is_none() && w.vrf.is_empty() {
                    lsp = crate::sr::prefix_lsp(self.t, cur, dst);
                }
                if lsp.is_none() && !local {
                    lsp = crate::mpls::vpn_route(self.t, cur, &w.vrf, dst);
                }
                if let Some(l) = lsp.as_mut().filter(|l| l.srv6.is_empty()) {
                    crate::sr::advance(self.t, cur, l);
                }
            }
            // Med etiketter slås vägen till den andra PE:n upp, inte målet.
            let (table, target) = match &lsp {
                Some(l) => ("", l.target),
                None => (w.vrf.as_str(), dst),
            };
            let best = rts
                .iter()
                .filter(|r| r.vrf == table && contains(r.net, r.len, target))
                .max_by_key(|r| (r.len, r.connected));
            // En regel går före standardrutten, men inte före andra rutter. En
            // kastregel gäller oavsett rutt.
            let decision = self.t.node(cur).filter(|_| w.vrf.is_empty()).map(|n| {
                let p = crate::wan::policy::Packet {
                    src: w.src_now,
                    dst,
                    iif: &in_name,
                    flow: self.flow,
                    reply: ret,
                };
                (crate::wan::policy::decide(n, &p), n.ns.forwarding)
            });
            if let Some((d, _)) = &decision
                && !d.could.is_empty()
            {
                let numbers = &d.could;
                w.findings.push(finding(
                    Certainty::Hypothesis,
                    Problem::Other,
                    Some(cur),
                    format!(
                        "Policyregel {} i {} kan gälla i stället, beroende på port eller DSCP. Ange trafiken \
                         efter målet, t.ex. `tcp/80`.",
                        numbers.join(", "),
                        self.name(cur)
                    ),
                ));
            }
            if let Some((d, forwarding)) = &decision
                && let Some(hit) = &d.rule
                && hit.action == crate::wan::RuleAction::Drop
                && *forwarding != in_name.is_empty()
            {
                let nr = &hit.label;
                let message = format!("{} kastar paketet: policyregel {nr} säger kasta.", self.name(cur));
                w.findings.push(verified(Problem::Firewall, Some(cur), message));
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note: format!("regel {nr}: kasta"),
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            }
            let ruled = decision
                .and_then(|(d, _)| d.rule)
                .filter(|h| h.overrides || best.is_none_or(|r| r.len == 0))
                .and_then(|h| {
                    let (via, table) = (h.via?, h.table);
                    let egress = self
                        .node_ifs(cur)
                        .into_iter()
                        .find(|i| self.ifs[*i].addrs.iter().any(|a| contains(a.0, a.1, via)))?;
                    Some(Rt {
                        net: unspecified(v6),
                        len: 0,
                        via: Some(via),
                        egress,
                        label: format!("regel (tabell {table}): default via {via}"),
                        connected: false,
                        tunnel: None,
                        learned: None,
                        vrf: String::new(),
                    })
                });
            let best = ruled.as_ref().or(best);
            // SD-WAN: klassen väljer tunneln.
            let picked = best
                .filter(|_| w.vrf.is_empty())
                .and_then(|r| self.sdwan_pick(cur, r, w.src_now, dst));
            let best = picked.as_ref().or(best);
            let Some(rt) = best else {
                self.no_route(&mut w, cur, dst, dst_node, &bad, ret);
                let note = if nat_note.is_empty() {
                    "ingen rutt".to_string()
                } else {
                    format!("{nat_note}, ingen rutt")
                };
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note,
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            };
            let e = rt.egress;
            // Går paketet ut genom en tunnel? Då kapslas det in efter
            // routingtabellen och innan det lämnar kabeln.
            let encap = rt.tunnel.as_ref().map(|v| Tunnel {
                engine: v.engine,
                iface: v.iface.clone(),
                local: v.local,
                remote: v.remote,
                port: v.port,
                action: TunnelAction::Encap,
                gre: None,
            });
            if w.src_ip.is_none() && cur == start {
                w.src_ip = self.ifs[e]
                    .addrs
                    .iter()
                    .find(|a| a.0.is_ipv6() == v6)
                    .map(|a| a.0);
                w.src_now = w.src_ip;
            }
            let ename = self.ifs[e].name.clone();
            // Brandväggens zoner och regler i `forward`-kedjan: den första
            // regeln som matchar avgör. Paketet från noden själv går genom
            // `output`, och svaret på en förbindelse är redan etablerat
            // (`ct state established`), så de prövas inte här.
            if !ret
                && cur != start
                && let Some(src) = w.src_now
                && let Some(node) = self.t.node(cur)
                && let Some(v) = {
                    // Utan angiven trafik prövas en ping.
                    let (proto, port) = match flow {
                        Some(f) if f.udp => (FirewallProto::Udp, f.port),
                        Some(f) => (FirewallProto::Tcp, f.port),
                        None => (FirewallProto::Icmp, 0),
                    };
                    firewall::decide(node, &in_name, &ename, src, dst, proto, port)
                }
            {
                if v.action == FirewallAction::Allow {
                    fw = Some(v);
                } else {
                    w.findings
                        .push(self.firewall_denied(cur, &v, &in_name, &ename, src, dst));
                    let note = if nat_note.is_empty() {
                        v.label()
                    } else {
                        format!("{nat_note}, {}", v.label())
                    };
                    w.hops.push(Hop {
                        node: cur,
                        in_iface: in_name.clone(),
                        out_iface: String::new(),
                        links: vec![],
                        note,
                        nat: nat.clone(),
                        firewall: Some(v),
                        tunnel: decap.clone(),
                    });
                    w.stopped = Some(cur);
                    return w;
                }
            }
            // Ett översatt paket maskeras bakom routerns adress på utgången.
            if translating && let Some(out) = first_v4(&self.ifs[e].addrs) {
                let out = IpAddr::V4(out);
                if let Some(old) = w.src_now {
                    nat_note = format!("{nat_note}, källa {old} -> {out}");
                }
                if let Some(n) = &mut nat {
                    n.src = Some(out);
                }
                w.src_now = Some(out);
            }
            // KällNAT (masquerade) ut genom WAN: källadressen blir WAN-adressen.
            if let Some(wan_ip) = self.masquerade(cur, e, v6) {
                let old = w.src_now.unwrap_or(wan_ip);
                // `ip nat inside source list` översätter bara det listan tillåter.
                let unlisted = self.t.node(cur).filter(|x| {
                    let (IpAddr::V4(src), IpAddr::V4(to)) = (old, dst) else {
                        return false;
                    };
                    crate::nat::wan_iface(x) == Some(ename.as_str())
                        && !crate::acl::nat_permits(x, &crate::acl::Packet::icmp(src, to, 8))
                });
                if let Some(x) = unlisted.filter(|_| old != wan_ip) {
                    let text = format!(
                        "ingen källNAT: access-listan {} släpper inte {old}",
                        x.ns.nat_list
                    );
                    nat_note = if nat_note.is_empty() {
                        text
                    } else {
                        format!("{nat_note}, {text}")
                    };
                } else if old != wan_ip {
                    let text = format!("källNAT {old} -> {wan_ip}");
                    nat_note = if nat_note.is_empty() {
                        text
                    } else {
                        format!("{nat_note}, {text}")
                    };
                    nat = Some(Nat {
                        src: Some(wan_ip),
                        ..nat.clone().unwrap_or_default()
                    });
                    w.src_now = Some(wan_ip);
                }
            }
            // Access-listan ut prövas efter routing och käll-NAT, inte för
            // routerns egna paket.
            if cur != start
                && let Some(src) = w.src_now
                && let Some(what) = self.acl_stops(cur, &ename, true, src, dst, ret)
            {
                w.findings.push(self.acl_denied(cur, &what, src, dst, ret));
                let note = if nat_note.is_empty() {
                    what
                } else {
                    format!("{nat_note}, {what}")
                };
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: String::new(),
                    links: vec![],
                    note,
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            }
            if let Some(f) = self.down_finding(e) {
                w.findings.push(f);
                let note = if nat_note.is_empty() {
                    "gränssnittet är nere".to_string()
                } else {
                    format!("{nat_note}, gränssnittet är nere")
                };
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: ename,
                    links: vec![],
                    note,
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            }
            if self.tunnels.contains_key(&e) {
                let hop = Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: ename.clone(),
                    links: vec![],
                    note: String::new(),
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: None,
                };
                let label = if nat_note.is_empty() {
                    rt.label.clone()
                } else {
                    format!("{} ({nat_note})", rt.label)
                };
                match self.tunnel_hop(
                    &mut w,
                    cur,
                    (e, rt.via.unwrap_or(dst)),
                    hop,
                    &label,
                    decap.clone(),
                ) {
                    tunnel::Through::Stop => return w,
                    tunnel::Through::Go {
                        node,
                        in_iface,
                        vrf,
                        prev: last,
                        decap,
                    } => {
                        prev = Some(last);
                        cur = node;
                        in_name = in_iface;
                        w.vrf = vrf;
                        unpack = Some(decap);
                        continue;
                    }
                }
            }
            let nh = rt.via.unwrap_or_else(|| lsp.as_ref().map_or(dst, |l| l.target));
            let Some(&seg) = self.seg_of.get(&self.ifs[e].key()) else {
                self.no_segment(&mut w, e);
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: ename,
                    links: vec![],
                    note: if nat_note.is_empty() {
                        "ingen kabel når fram".to_string()
                    } else {
                        format!("{nat_note}, ingen kabel når fram")
                    },
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            };
            let my_key = self.ifs[e].key();
            let owners: Vec<usize> = self.segs[seg]
                .ends
                .iter()
                .filter(|k| **k != my_key)
                .filter_map(|k| {
                    self.if_of(*k)
                        .filter(|&oi| self.ifs[oi].addrs.iter().any(|a| a.0 == nh))
                })
                .collect();
            // Anycast: av flera gatewayer svarar den närmaste leafen.
            let owner = owners
                .iter()
                .copied()
                .find(|&oi| {
                    self.ifs[oi].gw.is_some() && self.reaches_leaf(cur, self.ifs[e].link, self.ifs[oi].node)
                })
                .or_else(|| owners.first().copied());
            let Some(oi) = owner else {
                self.no_neighbor(&mut w, cur, e, nh, dst, dst_node, rt);
                w.hops.push(Hop {
                    node: cur,
                    in_iface: in_name.clone(),
                    out_iface: ename,
                    links: vec![],
                    note: if nat_note.is_empty() {
                        format!("{} - ingen svarar på {nh}", rt.label)
                    } else {
                        format!("{nat_note}, {} - ingen svarar på {nh}", rt.label)
                    },
                    nat: nat.clone(),
                    firewall: fw.clone(),
                    tunnel: decap.clone(),
                });
                w.stopped = Some(cur);
                return w;
            };
            let o = self.ifs[oi].clone();
            // Nätmask: båda ändarna måste hålla med om att de är i samma nät.
            if let (Some(a), Some(b)) = (
                self.ifs[e].addrs.iter().find(|a| contains(a.0, a.1, nh)),
                o.addrs.iter().find(|b| b.0 == nh),
            ) && a.1 != b.1
                && (!contains(b.0, b.1, a.0) || !contains(a.0, a.1, b.0))
            {
                w.findings.push(
                    verified(
                        Problem::WrongMask,
                        Some(o.node),
                        format!("{} och {} ligger i samma segment men har olika nätmask, så de är oense om vilka som är grannar.", self.describe_if(e), self.describe_if(oi)),
                    )
                    .with(
                        vec![self.describe_if(e), self.describe_if(oi)],
                        &format!("Använd samma prefixlängd (/{}) på båda.", a.1),
                        {
                            let on = self.name(o.node);
                            let fixed = format!("{}/{}", b.0, a.1);
                            if self.t.node(o.node).is_some_and(|n| matches!(n.kind, NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container)) && o.vid.is_none() {
                                vec![edit_iface(&on, &o.parent, Some(vec![fixed]), None, None)]
                            } else {
                                vec![]
                            }
                        },
                    ),
                );
            }
            let links = if self.ifs[e].gw.is_some() || o.gw.is_some() {
                self.anycast_path(cur, e, &o)
            } else {
                self.l2_path(cur, self.ifs[e].link, o.node, o.link)
            };
            let mut blocked = None;
            for l in &links {
                if let Some(link) = self.t.link(*l) {
                    for ep in [&link.a, &link.b] {
                        if self.t.node(ep.node).is_some_and(|n| n.kind.is_switch()) && !ep.iface.up {
                            blocked = Some(
                                verified(
                                    Problem::IfaceDown,
                                    Some(ep.node),
                                    format!(
                                        "Porten {} på {} är avstängd, så kabeln släpper inte igenom något.",
                                        ep.iface.name,
                                        self.name(ep.node)
                                    ),
                                )
                                .with(
                                    vec![format!("{}: av i ritningen (up = false)", ep.iface.name)],
                                    &format!("Slå på porten {} på {}.", ep.iface.name, self.name(ep.node)),
                                    vec![edit_up(&self.name(ep.node), &ep.iface.name)],
                                ),
                            );
                        }
                    }
                }
            }
            if blocked.is_none() && crate::stp::storm_reaches(self.t, &links) {
                blocked = Some(loop_finding(self.t));
            }
            w.hops.push(Hop {
                node: cur,
                in_iface: in_name.clone(),
                out_iface: ename,
                links,
                note: {
                    let mut notes: Vec<String> = Vec::new();
                    if let Some(v) = &fw {
                        notes.push(v.label());
                    }
                    if !nat_note.is_empty() {
                        notes.push(nat_note.clone());
                    }
                    let label = match &lsp {
                        Some(l) if !l.srv6.is_empty() => srv6_note(self.t, l, entered, &rt.label),
                        Some(l) => l.note(self.t, entered, &rt.label, &crate::sr::wire_labels(l, o.node)),
                        None => rt.label.clone(),
                    };
                    if notes.is_empty() {
                        label
                    } else {
                        format!("{label} ({})", notes.join(", "))
                    }
                },
                nat: nat.clone(),
                firewall: fw.clone(),
                tunnel: decap.clone().or(encap.clone()),
            });
            if let Some(b) = blocked {
                w.findings.push(b);
                w.stopped = Some(cur);
                return w;
            }
            if let Some(f) = self.down_finding(oi) {
                w.findings.push(f);
                w.stopped = Some(o.node);
                return w;
            }
            prev = Some(cur);
            cur = o.node;
            in_name = o.name.clone();
            w.vrf = o.vrf.clone();
        }
    }

    fn no_segment(&self, w: &mut Walk, e: usize) {
        let f = &self.ifs[e];
        let nm = self.name(f.node);
        if let Some(vid) = f.vid {
            let mut fix = vec![];
            let mut text = format!("Släpp igenom VLAN {vid} på porten mot {nm}.");
            let ev = vec![self.vlan_text(f.link, f.node)];
            if let Some((sw, port, VlanMode::Trunk(ids))) = self.port_vlan(f.link, f.node) {
                let mut ids = ids;
                ids.push(vid);
                fix = vec![edit_iface(
                    &self.name(sw),
                    &port,
                    None,
                    None,
                    Some(VlanMode::Trunk(ids)),
                )];
                text = format!("Lägg till VLAN {vid} i trunken på {port}.");
            }
            w.findings.push(
                verified(
                    Problem::VlanMismatch,
                    Some(f.node),
                    format!(
                        "{nm} {} ligger i VLAN {vid}, men switchporten släpper inte igenom det VLAN:et.",
                        f.name
                    ),
                )
                .with(ev, &text, fix),
            );
        } else {
            w.findings.push(
                verified(
                    Problem::NoPath,
                    Some(f.node),
                    format!("{nm} {} är inte kopplat till något som leder vidare.", f.name),
                )
                .with(
                    vec![],
                    "Dra en kabel från gränssnittet till en switch eller en annan enhet.",
                    vec![],
                ),
            );
        }
    }

    /// Ett fynd om en VPN-tunnel som förklarar varför `cur` saknar rutt till
    /// `dst`: tunneln är inte uppe, nycklarna matchar inte, eller den andra
    /// sidan routar inte nätet genom tunneln.
    fn vpn_no_route(&self, cur: NodeId, dst: IpAddr) -> Option<Finding> {
        let node = self.t.node(cur)?;
        let nm = &node.name;
        for s in node.ns.services.iter() {
            if !vpn::is_vpn(s) || !s.vpn_mode.is_site_to_site() {
                continue;
            }
            for l in self.t.links_of(cur) {
                let Some((_, other)) = l.ends_for(cur) else {
                    continue;
                };
                let Some(pn) = self.t.node(other.node) else {
                    continue;
                };
                let Some(ps) = pn
                    .ns
                    .services
                    .iter()
                    .find(|x| vpn::is_gateway(x) && x.vpn_mode.is_site_to_site())
                else {
                    continue;
                };
                // Bara en adress bakom den andra gatewayn förklaras av tunneln.
                if !self.net_of_node(pn.id, dst) {
                    continue;
                }
                if ps.engine != s.engine {
                    return Some(
                        verified(
                            Problem::VpnKey,
                            Some(cur),
                            format!(
                                "{nm} ({}) och {} ({}) har olika motorer, så nycklarna matchar \
                                 inte och tunneln blir aldrig uppe.",
                                s.engine.label(),
                                pn.name,
                                ps.engine.label()
                            ),
                        )
                        .with(
                            vec![
                                format!("{nm}: {}", s.engine.label()),
                                format!("{}: {}", pn.name, ps.engine.label()),
                            ],
                            "Välj samma motor (WireGuard, OpenVPN eller IPsec) på båda gatewayerna.",
                            vec![],
                        ),
                    );
                }
                for (name, svc) in [(nm.as_str(), s), (pn.name.as_str(), ps)] {
                    if vpn::local_address(svc).is_none() {
                        return Some(
                            verified(
                                Problem::VpnDown,
                                Some(cur),
                                format!(
                                    "Tunneln mellan {nm} och {} är inte uppe: {name} har ingen \
                                     giltig tunneladress.",
                                    pn.name
                                ),
                            )
                            .with(
                                vec![format!("{name}: tunneladress \"{}\"", svc.vpn_address)],
                                &format!("Ge {name} en tunneladress med prefix, t.ex. 10.99.0.1/24."),
                                vec![],
                            ),
                        );
                    }
                }
                let iface = vpn::iface(s);
                if let Some(ns) = self.live_ns(cur)
                    && !ns.links.iter().any(|l| l.name == iface)
                {
                    return Some(
                        verified(
                            Problem::VpnDown,
                            Some(cur),
                            format!(
                                "Tunneln mellan {nm} och {} är inte uppe: gränssnittet {iface} \
                                 finns inte i {nm}.",
                                pn.name
                            ),
                        )
                        .with(
                            vec![format!(
                                "{nm}: `ip link` saknar {iface} (tunneln har inte startat)"
                            )],
                            &format!(
                                "Starta om VPN-gatewayn i {nm} (eller bygg nätet igen) så att \
                                 tunneln kommer upp."
                            ),
                            vec![],
                        ),
                    );
                }
                // Den andra sidan måste routa sitt eget nät genom tunneln.
                let behind = self.node_ifs(pn.id).into_iter().find_map(|i| {
                    let a = self.ifs[i]
                        .addrs
                        .iter()
                        .find(|a| contains(a.0, a.1, dst) && a.1 != 0)?;
                    Some((net_of(a.0, a.1), a.1))
                });
                if let Some((net, len)) = behind {
                    let routed = vpn::networks(&ps.vpn_networks)
                        .iter()
                        .filter_map(|n| parse_cidr(n))
                        .any(|(ip, l)| net_of(ip, l) == net && l == len);
                    if !routed {
                        return Some(
                            verified(
                                Problem::MissingRoute,
                                Some(pn.id),
                                format!(
                                    "{} routar inte {} genom tunneln, så {nm} har ingen rutt dit.",
                                    pn.name,
                                    net_str(net, len)
                                ),
                            )
                            .with(
                                vec![format!(
                                    "{}: nät genom tunneln = [{}]",
                                    pn.name,
                                    ps.vpn_networks.join(", ")
                                )],
                                &format!(
                                    "Lägg till {} bland näten genom tunneln på {}.",
                                    net_str(net, len),
                                    pn.name
                                ),
                                vec![],
                            ),
                        );
                    }
                    if self.live.is_some() && self.live_ns(cur).is_some() {
                        return Some(
                            verified(
                                Problem::VpnDown,
                                Some(cur),
                                format!(
                                    "Tunneln mellan {nm} och {} är inte uppe: rutten {} genom \
                                     tunneln saknas i kärnan.",
                                    pn.name,
                                    net_str(net, len)
                                ),
                            )
                            .with(
                                vec![format!(
                                    "{nm}: `ip route` saknar {} dev {iface}",
                                    net_str(net, len)
                                )],
                                &format!(
                                    "Starta om VPN-gatewayn i {nm} (eller bygg nätet igen) så att \
                                     tunneln kommer upp."
                                ),
                                vec![],
                            ),
                        );
                    }
                }
            }
        }
        None
    }

    /// Fynd för alla VPN-tunnlar i nätet: en tunnel som inte är uppe, två
    /// motorer vars nycklar inte matchar, och nät som den andra sidan inte
    /// routar genom tunneln.
    fn vpn_findings(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for n in &self.t.nodes {
            if self.ns_missing(n.id) {
                continue;
            }
            for s in
                n.ns.services
                    .iter()
                    .filter(|s| vpn::is_vpn(s) && s.vpn_mode.is_site_to_site())
            {
                if vpn::local_address(s).is_none() {
                    out.push(
                        verified(
                            Problem::VpnDown,
                            Some(n.id),
                            format!(
                                "{} har ingen giltig tunneladress, så tunneln är inte uppe.",
                                n.name
                            ),
                        )
                        .with(
                            vec![format!("{}: tunneladress \"{}\"", n.name, s.vpn_address)],
                            &format!("Ge {} en tunneladress med prefix, t.ex. 10.99.0.1/24.", n.name),
                            vec![],
                        ),
                    );
                }
                if let Some(ns) = self.live_ns(n.id) {
                    let iface = vpn::iface(s);
                    if !ns.links.iter().any(|l| l.name == iface) {
                        out.push(
                            verified(
                                Problem::VpnDown,
                                Some(n.id),
                                format!(
                                    "Tunneln i {} är inte uppe: gränssnittet {iface} finns inte.",
                                    n.name
                                ),
                            )
                            .with(
                                vec![format!(
                                    "{}: `ip link` saknar {iface} (tunneln har inte startat)",
                                    n.name
                                )],
                                &format!(
                                    "Starta om VPN-gatewayn i {} (eller bygg nätet igen) så att \
                                     tunneln kommer upp.",
                                    n.name
                                ),
                                vec![],
                            ),
                        );
                    }
                }
                let mut peer = false;
                for l in self.t.links_of(n.id) {
                    let Some((_, other)) = l.ends_for(n.id) else {
                        continue;
                    };
                    let Some(pn) = self.t.node(other.node) else {
                        continue;
                    };
                    let Some(ps) = pn
                        .ns
                        .services
                        .iter()
                        .find(|x| vpn::is_gateway(x) && x.vpn_mode.is_site_to_site())
                    else {
                        continue;
                    };
                    peer = true;
                    if ps.engine != s.engine {
                        if n.id < pn.id {
                            out.push(
                                verified(
                                    Problem::VpnKey,
                                    Some(n.id),
                                    format!(
                                        "{} ({}) och {} ({}) har olika motorer, så nycklarna \
                                         matchar inte och tunneln blir aldrig uppe.",
                                        n.name,
                                        s.engine.label(),
                                        pn.name,
                                        ps.engine.label()
                                    ),
                                )
                                .with(
                                    vec![
                                        format!("{}: {}", n.name, s.engine.label()),
                                        format!("{}: {}", pn.name, ps.engine.label()),
                                    ],
                                    "Välj samma motor (WireGuard, OpenVPN eller IPsec) på båda gatewayerna.",
                                    vec![],
                                ),
                            );
                        }
                        continue;
                    }
                    if vpn::local_address(s).is_none() || vpn::local_address(ps).is_none() {
                        continue;
                    }
                    // WireGuard: den ena sidans konfiguration måste peka på den
                    // andra sidans publika nyckel, annars handskakar de aldrig.
                    if n.id < pn.id
                        && let Some(live) = self.live
                        && let (Some(a), Some(b)) = (live.vpn.get(&n.name), live.vpn.get(&pn.name))
                        && !a.public_key.is_empty()
                        && !b.public_key.is_empty()
                    {
                        let a_ok = a.peers.iter().any(|k| k == &b.public_key);
                        let b_ok = b.peers.iter().any(|k| k == &a.public_key);
                        if !a_ok || !b_ok {
                            let mut ev = Vec::new();
                            if !a_ok {
                                ev.push(format!(
                                    "{}: peer-nycklarna saknar {}s publika nyckel {}",
                                    n.name, pn.name, b.public_key
                                ));
                            }
                            if !b_ok {
                                ev.push(format!(
                                    "{}: peer-nycklarna saknar {}s publika nyckel {}",
                                    pn.name, n.name, a.public_key
                                ));
                            }
                            out.push(
                                verified(
                                    Problem::VpnKey,
                                    Some(n.id),
                                    format!(
                                        "{} och {} har nycklar som inte matchar, så tunneln blir \
                                         aldrig uppe.",
                                        n.name, pn.name
                                    ),
                                )
                                .with(
                                    ev,
                                    "Bygg om nätet (Bygg) så att båda sidorna skriver varandras \
                                     nycklar, eller kontrollera nycklarna i tjänstens katalog.",
                                    vec![],
                                ),
                            );
                        }
                    }
                    // Varje nät bakom n som den andra sidan inte routar
                    // genom tunneln ger ingen rutt tillbaka.
                    for i in self.node_ifs(n.id) {
                        // Kabeln till den andra gatewayn är tunneln, inte ett
                        // nät bakom n.
                        let tunnel_cable = self.t.link(self.ifs[i].link).is_some_and(|l| {
                            l.other(n.id) == pn.id
                                && pn
                                    .ns
                                    .services
                                    .iter()
                                    .any(|x| vpn::is_gateway(x) && x.vpn_mode.is_site_to_site())
                        });
                        if tunnel_cable {
                            continue;
                        }
                        for a in &self.ifs[i].addrs {
                            let (net, len) = (net_of(a.0, a.1), a.1);
                            if len == 0 || !self.net_has_guest(n.id, net, len) {
                                continue;
                            }
                            let routed = vpn::networks(&s.vpn_networks)
                                .iter()
                                .filter_map(|x| parse_cidr(x))
                                .any(|(ip, l)| net_of(ip, l) == net && l == len);
                            if !routed
                                && !out
                                    .iter()
                                    .any(|f| f.node == Some(n.id) && f.message.contains(&net_str(net, len)))
                            {
                                out.push(
                                    verified(
                                        Problem::MissingRoute,
                                        Some(n.id),
                                        format!(
                                            "{} routar inte {} genom tunneln, så {} har ingen \
                                             rutt dit.",
                                            n.name,
                                            net_str(net, len),
                                            pn.name
                                        ),
                                    )
                                    .with(
                                        vec![format!(
                                            "{}: nät genom tunneln = [{}]",
                                            n.name,
                                            s.vpn_networks.join(", ")
                                        )],
                                        &format!(
                                            "Lägg till {} bland näten genom tunneln på {}.",
                                            net_str(net, len),
                                            n.name
                                        ),
                                        vec![],
                                    ),
                                );
                            }
                        }
                    }
                }
                if !peer {
                    out.push(
                        verified(
                            Problem::VpnDown,
                            Some(n.id),
                            format!(
                                "{} är en VPN-gateway för plats-till-plats men har ingen kabel \
                                 till en annan VPN-gateway, så tunneln är inte uppe.",
                                n.name
                            ),
                        )
                        .with(
                            vec![],
                            "Koppla en kabel till en annan VPN-gateway med samma motor.",
                            vec![],
                        ),
                    );
                }
            }
        }
        out
    }

    /// Är IPsec-gatewayn `cur` uppe enligt kärnan? `Some(fynd)` när charon inte
    /// svarar, ingen IKE-SA är uppe eller ingen CHILD-SA (ESP) är installerad.
    /// Utan avläst tillstånd (nätet är inte byggt) är svaret `None`.
    fn ipsec_down(&self, cur: NodeId, peer: &str) -> Option<Finding> {
        let node = self.t.node(cur)?;
        let nm = &node.name;
        let live = self.live?.ipsec.get(nm)?;
        let (mut why, evidence, fix) = if !live.running {
            (
                format!("charon i {nm} svarar inte"),
                format!("{nm}: `swanctl --list-sas` fick inget svar från vici-socketen"),
                format!("Starta om IPsec-tjänsten i {nm} (eller bygg nätet igen) och läs error.log."),
            )
        } else if live.ike == 0 {
            (
                format!("ingen IKE-SA är uppe i {nm}"),
                format!("{nm}: `swanctl --list-sas` visar ingen IKE-SA"),
                "Kontrollera att den förhandsdelade nyckeln och krypteringsförslaget är desamma på båda \
                 sidorna och att gatewayernas adresser på kabeln når varandra (UDP 500 och 4500)."
                    .to_string(),
            )
        } else if live.child == 0 {
            (
                format!("IKE-SA:n är uppe i {nm} men ingen CHILD-SA (ESP) är installerad"),
                format!("{nm}: `swanctl --list-sas` visar en IKE-SA utan CHILD-SA"),
                "Kontrollera att näten bakom gatewayerna (trafikväljarna) och ESP-förslaget stämmer \
                 överens, och att kärnan har ESP (esp4)."
                    .to_string(),
            )
        } else {
            return None;
        };
        if let Some(r) = &live.reason {
            why.push_str(&format!(" (charons logg: {r})"));
        }
        Some(
            verified(
                Problem::VpnDown,
                Some(cur),
                format!("Tunneln mellan {nm} och {peer} är inte uppe: {why}."),
            )
            .with(vec![evidence], &fix, vec![]),
        )
    }

    /// Fyndet när certifikaten eller inloggningssättet gör att tunneln aldrig
    /// kommer upp.
    fn ipsec_auth_finding(
        &self,
        a: (NodeId, &crate::model::Service),
        b: (NodeId, &crate::model::Service),
    ) -> Option<Finding> {
        let (an, bn) = (&self.t.node(a.0)?.name, &self.t.node(b.0)?.name);
        let why = crate::ipsec_cert::auth_problem((an, a.1), (bn, b.1))?;
        Some(
            verified(
                Problem::VpnKey,
                Some(a.0),
                format!("Tunneln mellan {an} och {bn} blir aldrig uppe: {why}."),
            )
            .with(
                vec![
                    format!("{an}: {}, {}", a.1.ipsec_auth.label(), a.1.ipsec_cert.label()),
                    format!("{bn}: {}, {}", b.1.ipsec_auth.label(), b.1.ipsec_cert.label()),
                ],
                "Välj samma inloggning på båda gatewayerna och ett giltigt certifikat, och bygg \
                 nätet igen.",
                vec![],
            ),
        )
    }

    /// Ett fynd om en IPsec-tunnel som förklarar varför `cur` saknar rutt till
    /// `dst`: tunneln är inte uppe, den andra sidan har en annan motor, eller
    /// nätet finns inte bland näten bakom den andra gatewayn (trafikväljarna).
    fn ipsec_no_route(&self, cur: NodeId, dst: IpAddr) -> Option<Finding> {
        let node = self.t.node(cur)?;
        let nm = &node.name;
        let si = ipsec::service_index(node)?;
        let s = &node.ns.services[si];
        for l in self.t.links_of(cur) {
            let Some((_, other)) = l.ends_for(cur) else {
                continue;
            };
            let Some(pn) = self.t.node(other.node) else {
                continue;
            };
            let Some(ps) = pn
                .ns
                .services
                .iter()
                .find(|x| vpn::is_gateway(x) && x.vpn_mode.is_site_to_site())
            else {
                continue;
            };
            if !self.net_of_node(pn.id, dst) {
                continue;
            }
            if !ipsec::is_ipsec(ps) {
                return Some(
                    verified(
                        Problem::VpnKey,
                        Some(cur),
                        format!(
                            "{nm} ({}) och {} ({}) har olika motorer, så nycklarna matchar inte \
                             och tunneln blir aldrig uppe.",
                            s.engine.label(),
                            pn.name,
                            ps.engine.label()
                        ),
                    )
                    .with(
                        vec![
                            format!("{nm}: {}", s.engine.label()),
                            format!("{}: {}", pn.name, ps.engine.label()),
                        ],
                        "Välj samma motor (WireGuard, OpenVPN eller IPsec) på båda gatewayerna.",
                        vec![],
                    ),
                );
            }
            if let Some(f) = self.ipsec_auth_finding((cur, s), (pn.id, ps)) {
                return Some(f);
            }
            // Den andra sidan måste ha nätet bland näten bakom sig, annars
            // matchar inte trafikväljarna och paketet skyddas inte.
            let behind = self.node_ifs(pn.id).into_iter().find_map(|i| {
                let a = self.ifs[i]
                    .addrs
                    .iter()
                    .find(|a| contains(a.0, a.1, dst) && a.1 != 0)?;
                Some((net_of(a.0, a.1), a.1))
            });
            if let Some((net, len)) = behind {
                let listed = vpn::networks(&ps.vpn_networks)
                    .iter()
                    .filter_map(|n| parse_cidr(n))
                    .any(|(ip, l)| net_of(ip, l) == net && l == len);
                if !listed {
                    return Some(
                        verified(
                            Problem::MissingRoute,
                            Some(pn.id),
                            format!(
                                "{} har inte {} bland näten bakom gatewayn, så IPsec-tunnelns \
                                 trafikväljare matchar inte och {nm} har ingen rutt dit.",
                                pn.name,
                                net_str(net, len)
                            ),
                        )
                        .with(
                            vec![format!(
                                "{}: nät bakom gatewayn = [{}]",
                                pn.name,
                                ps.vpn_networks.join(", ")
                            )],
                            &format!(
                                "Lägg till {} bland näten bakom gatewayn på {}.",
                                net_str(net, len),
                                pn.name
                            ),
                            vec![],
                        ),
                    );
                }
            }
            if let Some(f) = self.ipsec_down(cur, &pn.name) {
                return Some(f);
            }
        }
        None
    }

    /// Fynd för alla IPsec-tunnlar i nätet: en tunnel som inte är uppe, en
    /// annan motor på andra sidan, olika nycklar eller förslag och nät bakom
    /// gatewayn som inte skyddas av tunneln.
    fn ipsec_findings(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for n in &self.t.nodes {
            let Some(si) = ipsec::service_index(n) else {
                continue;
            };
            if self.ns_missing(n.id) {
                continue;
            }
            let s = &n.ns.services[si];
            let mut peer = false;
            for l in self.t.links_of(n.id) {
                let Some((_, other)) = l.ends_for(n.id) else {
                    continue;
                };
                let Some(pn) = self.t.node(other.node) else {
                    continue;
                };
                let Some(ps) = pn
                    .ns
                    .services
                    .iter()
                    .find(|x| vpn::is_gateway(x) && x.vpn_mode.is_site_to_site())
                else {
                    continue;
                };
                peer = true;
                if !ipsec::is_ipsec(ps) {
                    if n.id < pn.id {
                        out.push(
                            verified(
                                Problem::VpnKey,
                                Some(n.id),
                                format!(
                                    "{} ({}) och {} ({}) har olika motorer, så nycklarna matchar \
                                     inte och tunneln blir aldrig uppe.",
                                    n.name,
                                    s.engine.label(),
                                    pn.name,
                                    ps.engine.label()
                                ),
                            )
                            .with(
                                vec![
                                    format!("{}: {}", n.name, s.engine.label()),
                                    format!("{}: {}", pn.name, ps.engine.label()),
                                ],
                                "Välj samma motor (WireGuard, OpenVPN eller IPsec) på båda gatewayerna.",
                                vec![],
                            ),
                        );
                    }
                    continue;
                }
                if n.id < pn.id {
                    out.extend(self.ipsec_auth_finding((n.id, s), (pn.id, ps)));
                    let (a, b) = (s.ipsec_psk.trim(), ps.ipsec_psk.trim());
                    let psk = s.ipsec_auth.is_psk() && ps.ipsec_auth.is_psk();
                    let mut ev = Vec::new();
                    if psk && ipsec::psk_ok(a) && ipsec::psk_ok(b) && a != b {
                        ev.push("de förhandsdelade nycklarna är olika".to_string());
                    }
                    if ipsec::proposal(s) != ipsec::proposal(ps) {
                        ev.push(format!(
                            "krypteringsförslagen är olika ({} och {})",
                            ipsec::proposal(s),
                            ipsec::proposal(ps)
                        ));
                    }
                    if !ev.is_empty() {
                        out.push(
                            verified(
                                Problem::VpnKey,
                                Some(n.id),
                                format!(
                                    "{} och {} har olika IPsec-inställningar, så IKE-förhandlingen \
                                     misslyckas och tunneln blir aldrig uppe.",
                                    n.name, pn.name
                                ),
                            )
                            .with(
                                ev,
                                "Använd samma förhandsdelade nyckel och samma krypteringsförslag på \
                                 båda gatewayerna.",
                                vec![],
                            ),
                        );
                    }
                }
                if crate::ipsec_cert::auth_problem((&n.name, s), (&pn.name, ps)).is_none()
                    && let Some(f) = self.ipsec_down(n.id, &pn.name)
                {
                    out.push(f);
                }
                // Varje nät bakom n med datorer som inte är bland näten bakom
                // gatewayn skyddas inte av tunneln.
                for i in self.node_ifs(n.id) {
                    if self
                        .t
                        .link(self.ifs[i].link)
                        .is_some_and(|l| l.other(n.id) == pn.id)
                    {
                        continue;
                    }
                    for a in &self.ifs[i].addrs {
                        let (net, len) = (net_of(a.0, a.1), a.1);
                        if len == 0 || !self.net_has_guest(n.id, net, len) {
                            continue;
                        }
                        let listed = vpn::networks(&s.vpn_networks)
                            .iter()
                            .filter_map(|x| parse_cidr(x))
                            .any(|(ip, l)| net_of(ip, l) == net && l == len);
                        if !listed
                            && !out
                                .iter()
                                .any(|f| f.node == Some(n.id) && f.message.contains(&net_str(net, len)))
                        {
                            out.push(
                                verified(
                                    Problem::MissingRoute,
                                    Some(n.id),
                                    format!(
                                        "{} har inte {} bland näten bakom gatewayn, så trafiken \
                                         därifrån skyddas inte av IPsec-tunneln till {}.",
                                        n.name,
                                        net_str(net, len),
                                        pn.name
                                    ),
                                )
                                .with(
                                    vec![format!(
                                        "{}: nät bakom gatewayn = [{}]",
                                        n.name,
                                        s.vpn_networks.join(", ")
                                    )],
                                    &format!(
                                        "Lägg till {} bland näten bakom gatewayn på {}.",
                                        net_str(net, len),
                                        n.name
                                    ),
                                    vec![],
                                ),
                            );
                        }
                    }
                }
            }
            if !peer {
                out.push(
                    verified(
                        Problem::VpnDown,
                        Some(n.id),
                        format!(
                            "{} är en IPsec-gateway för plats-till-plats men har ingen kabel till \
                             en annan VPN-gateway, så tunneln är inte uppe.",
                            n.name
                        ),
                    )
                    .with(vec![], "Koppla en kabel till en annan IPsec-gateway.", vec![]),
                );
            }
        }
        out
    }

    fn no_route(
        &self,
        w: &mut Walk,
        cur: NodeId,
        dst: IpAddr,
        dst_node: Option<NodeId>,
        bad: &[(String, IpAddr)],
        ret: bool,
    ) {
        if let Some(f) = self.ppp_no_route(cur, dst) {
            w.findings.push(f);
            return;
        }
        let nm = self.name(cur);
        let mine = self.node_ifs(cur);
        let has_addr = mine.iter().any(|i| !self.ifs[*i].addrs.is_empty());
        if !has_addr {
            let dhcp = mine.iter().any(|i| self.ifs[*i].dhcp);
            let mut f = verified(
                Problem::NoAddress,
                Some(cur),
                format!(
                    "{nm} har ingen adress{}.",
                    if dhcp {
                        " ännu (DHCP har inte gett någon)"
                    } else {
                        ""
                    }
                ),
            );
            f = f.with(
                vec![],
                &format!(
                    "Ge {nm} en adress, t.ex. 192.168.1.10/24, eller använd Nät > Ge adresser automatiskt."
                ),
                vec![Edit::AutoAddress],
            );
            w.findings.push(f);
            return;
        }
        if let Some(f) = self
            .vpn_no_route(cur, dst)
            .or_else(|| self.ipsec_no_route(cur, dst))
        {
            w.findings.push(f);
            return;
        }
        let missing = self.missing_in_kernel(cur);
        if !missing.is_empty() {
            w.findings.push(
                verified(
                    Problem::NotBuilt,
                    Some(cur),
                    format!("{nm}: ritningen har rutter som inte finns i kärnan, så {dst} kan inte nås."),
                )
                .with(
                    missing
                        .iter()
                        .map(|m| format!("{nm}: `ip route` saknar {m}"))
                        .collect(),
                    "Bygg om nätet (Bygg) så att rutterna läggs in.",
                    vec![],
                ),
            );
            return;
        }
        // Samma segment men olika nät: adressen ligger i fel nät.
        if let Some(d) = dst_node {
            for &i in &mine {
                for &j in self.node_ifs(d).iter() {
                    let (a, b) = (&self.ifs[i], &self.ifs[j]);
                    if a.addrs.is_empty() || !b.addrs.iter().any(|x| x.0 == dst) {
                        continue;
                    }
                    if self.seg_of.contains_key(&a.key())
                        && self.seg_of.get(&a.key()) == self.seg_of.get(&b.key())
                    {
                        let bn = *b.addrs.iter().find(|x| x.0 == dst).unwrap();
                        let net = net_str(net_of(bn.0, bn.1), bn.1);
                        let mut fix = vec![];
                        let mut text = format!("Byt adress på {nm} {} så att den ligger i {net}.", a.name);
                        if dst.is_ipv4()
                            && let Some(sug) = addressing::suggest_in_subnet(self.t, &net, false)
                            && a.vid.is_none()
                            && self.t.node(cur).is_some_and(|n| {
                                matches!(
                                    n.kind,
                                    NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
                                )
                            })
                        {
                            text = format!("Ge {nm} {} adressen {sug}.", a.name);
                            fix = vec![edit_iface(&nm, &a.parent, Some(vec![sug]), None, None)];
                        }
                        w.findings.push(
                            verified(
                                Problem::WrongMask,
                                Some(cur),
                                format!("{nm} och {} sitter i samma segment men i olika nät, så de når inte varandra.", self.name(d)),
                            )
                            .with(vec![self.describe_if(i), self.describe_if(j)], &text, fix),
                        );
                        return;
                    }
                }
            }
        }
        if !bad.is_empty() {
            let (dest, via) = &bad[0];
            let i = mine[0];
            let mut f = verified(
                Problem::WrongGateway,
                Some(cur),
                format!(
                    "{nm} har {} {dest} via {via}, men {via} ligger inte i något nät som {nm} är ansluten till.",
                    if dest == "default" {
                        "standardrutten"
                    } else {
                        "rutten"
                    }
                ),
            );
            let mut ev: Vec<String> = mine.iter().map(|i| self.describe_if(*i)).collect();
            ev.insert(0, format!("{nm}: {dest} via {via}"));
            let mut text = "Använd en gateway i samma nät som gränssnittet.".to_string();
            let mut fix = vec![];
            for &i2 in &mine {
                if let Some((rn, ra)) = self.router_gateway_for(i2, via.is_ipv6()) {
                    text = format!("Använd routern {} ({ra}) som gateway.", self.name(rn));
                    if dest == "default" {
                        fix = self
                            .t
                            .node(cur)
                            .and_then(|n| edit_gateway(n, &ra.to_string()))
                            .into_iter()
                            .collect();
                    }
                    break;
                }
            }
            let _ = i;
            f = f.with(ev, &text, fix);
            w.findings.push(f);
            return;
        }
        let tgt = dst_node
            .map(|d| format!("{} ({dst})", self.name(d)))
            .unwrap_or_else(|| dst.to_string());
        let (rts, _) = self.routes(cur);
        let mut ev: Vec<String> = rts
            .iter()
            .filter(|r| r.vrf == w.vrf)
            .map(|r| r.label.clone())
            .collect();
        if ev.is_empty() {
            ev.push(format!("{nm}: inga rutter"));
        }
        let table = if w.vrf.is_empty() {
            String::new()
        } else {
            format!(" i VRF {}", w.vrf)
        };
        let mut f = verified(
            if ret {
                Problem::NoReturnRoute
            } else {
                Problem::MissingRoute
            },
            Some(cur),
            if ret {
                format!("{nm} har ingen rutt{table} tillbaka till {dst}, så svaret kommer aldrig fram.")
            } else {
                format!(
                    "{nm} har ingen rutt{table} till {tgt}: nätet är inte anslutet och ingen standardrutt finns."
                )
            },
        );
        let mut text = format!("Lägg till en rutt till {dst} eller en standardgateway i {nm}.");
        let mut fix = vec![];
        // Kör noden routing ska rutten komma därifrån, inte läggas för hand.
        let routed = self
            .t
            .node(cur)
            .filter(|n| n.ns.routing.uses_frr() || n.ns.eigrp.is_some());
        if let Some(n) = routed {
            ev.extend(routing_warnings(self.t).map(|(_, m)| m));
            text = format!(
                "{nm} ska lära sig vägen med {}. Kontrollera grannarna, areorna, AS-numren och passiva gränssnitt.",
                match (!n.ns.routing.uses_frr(), n.ns.eigrp.is_some()) {
                    (true, _) => "EIGRP".to_string(),
                    (false, true) => format!("{} och EIGRP", n.ns.routing.labels()),
                    (false, false) => n.ns.routing.labels(),
                }
            );
        }
        for &i in mine.iter().filter(|_| routed.is_none()) {
            if let Some((rn, ra)) = self.router_gateway_for(i, dst.is_ipv6()) {
                text = format!("Sätt {} ({ra}) som standardgateway i {nm}.", self.name(rn));
                if let Some(n) = self.t.node(cur) {
                    fix = edit_gateway(n, &ra.to_string()).into_iter().collect();
                }
                break;
            }
        }
        f = f.with(ev, &text, fix);
        w.findings.push(f);
    }

    #[allow(clippy::too_many_arguments)]
    fn no_neighbor(
        &self,
        w: &mut Walk,
        cur: NodeId,
        e: usize,
        nh: IpAddr,
        dst: IpAddr,
        dst_node: Option<NodeId>,
        rt: &Rt,
    ) {
        let nm = self.name(cur);
        let ef = &self.ifs[e];
        let my_seg = self.seg_of.get(&ef.key()).copied();
        // Vem har adressen, och var?
        let owner_if = self.ifs.iter().position(|x| x.addrs.iter().any(|a| a.0 == nh));
        let on_link = rt.via.is_none();
        if let Some(oi) = owner_if {
            let o = &self.ifs[oi];
            let oseg = self.seg_of.get(&o.key()).copied();
            let shares_switch = match (my_seg, oseg) {
                (Some(a), Some(b)) => !self.seg_switches(a).is_disjoint(&self.seg_switches(b)),
                _ => false,
            };
            if shares_switch {
                let mut fix = vec![];
                let mut text = "Lägg båda i samma VLAN.".to_string();
                if let (Some((sw1, p1, VlanMode::Access(_))), Some((_, _, v2 @ VlanMode::Access(_)))) =
                    (self.port_vlan(ef.link, ef.node), self.port_vlan(o.link, o.node))
                {
                    if let VlanMode::Access(v) = &v2 {
                        text = format!(
                            "Flytta porten {p1} till VLAN {v}, så hamnar {nm} i samma VLAN som {}.",
                            self.name(o.node)
                        );
                    }
                    fix = vec![edit_iface(&self.name(sw1), &p1, None, None, Some(v2))];
                }
                w.findings.push(
                    verified(
                        Problem::VlanMismatch,
                        Some(cur),
                        format!(
                            "{nm} och {} hör till samma nät men ligger i olika VLAN, så ramarna möts aldrig.",
                            self.name(o.node)
                        ),
                    )
                    .with(
                        vec![
                            format!("{} -> {}", self.describe_if(e), self.vlan_text(ef.link, ef.node)),
                            format!("{} -> {}", self.describe_if(oi), self.vlan_text(o.link, o.node)),
                        ],
                        &text,
                        fix,
                    ),
                );
                return;
            }
            if !on_link {
                w.findings.push(
                    verified(
                        Problem::WrongGateway,
                        Some(cur),
                        format!(
                            "Gatewayen {nh} finns, men hos {} i ett annat segment än {nm} {}.",
                            self.name(o.node),
                            ef.name
                        ),
                    )
                    .with(
                        vec![self.describe_if(e), self.describe_if(oi)],
                        "Peka ut en gateway som sitter i samma segment.",
                        vec![],
                    ),
                );
                return;
            }
        }
        if on_link {
            let msg = match dst_node {
                Some(d) => format!(
                    "Ingen kabelväg leder från {nm} till {}: de ligger i olika lager 2-segment.",
                    self.name(d)
                ),
                None => format!("Ingen enhet i {nm}s segment har adressen {dst}."),
            };
            w.findings.push(verified(Problem::NoPath, Some(cur), msg).with(
                vec![self.describe_if(e)],
                "Koppla ihop dem med kablar via en switch, eller kontrollera adressen.",
                vec![],
            ));
        } else {
            let mut text = "Använd adressen till en router i samma nät som gateway.".to_string();
            let mut fix = vec![];
            if let Some((rn, ra)) = self.router_gateway_for(e, nh.is_ipv6()) {
                text = format!("Sätt {} ({ra}) som gateway i {nm}.", self.name(rn));
                if rt.len == 0
                    && let Some(n) = self.t.node(cur)
                {
                    fix = edit_gateway(n, &ra.to_string()).into_iter().collect();
                }
            }
            w.findings.push(
                verified(Problem::WrongGateway, Some(cur), format!("Ingen enhet i {nm}s nät har gateway-adressen {nh}, så {nm} kan inte skicka vidare till {dst}{}.", if nh.is_ipv6() { " (ingen svarar på grannfrågan, ND)" } else { "" }))
                    .with(vec![format!("{nm}: {}", rt.label), self.describe_if(e)], &text, fix),
            );
        }
    }
}

/// Validatorns varningar om routingen, utom att FRR saknas på den här datorn.
fn routing_warnings(t: &Topology) -> impl Iterator<Item = (NodeId, String)> {
    crate::frr::problems(t)
        .into_iter()
        .filter(|(_, m)| !m.starts_with("FRR är inte installerat"))
}

// ---------------------------------------------------------------- publikt

fn node_by_name(t: &Topology, name: &str) -> Option<NodeId> {
    t.nodes.iter().find(|n| n.name == name).map(|n| n.id)
}

/// Tolkar ett mål: ett nodnamn (första adressen på noden, eller VM-/Azure-gästens)
/// eller en IPv4-adress. Returnerar (adress, nod om den är känd).
/// Routingtabellen som ritningen ger för noden `id`: anslutna nät (även
/// VLAN-subgränssnitt), standardgateway, egna rutter och en antagen
/// standardrutt från DHCP. Samma regler som [`trace`] använder.
pub fn model_routes(t: &Topology, id: NodeId) -> Vec<RouteEntry> {
    // Varje bond är en enda kabel.
    let logical = crate::bond::logical(t);
    let t: &Topology = &logical;
    let c = Ctx::new(t, None);
    let (rts, bad) = c.routes(id);
    let mut out: Vec<RouteEntry> = rts
        .iter()
        .map(|r| {
            let dst = if r.len == 0 {
                "default".to_string()
            } else {
                net_str(r.net, r.len)
            };
            let kind = if r.connected && r.via.is_none() {
                RouteKind::Connected
            } else if r.learned.is_some() || r.label.contains("DHCP") {
                RouteKind::Dynamic
            } else {
                RouteKind::Static
            };
            RouteEntry {
                dst,
                via: r.via.map(|v| v.to_string()).unwrap_or_default(),
                dev: c.ifs[r.egress].name.clone(),
                proto: match kind {
                    _ if r.learned.is_some() => r.learned.unwrap_or_default(),
                    RouteKind::Connected => "kernel",
                    RouteKind::Dynamic => "dhcp",
                    _ => "static",
                }
                .into(),
                kind,
                src: String::new(),
                metric: None,
                table: if r.vrf.is_empty() {
                    "main".into()
                } else {
                    r.vrf.clone()
                },
            }
        })
        .collect();
    for (dst, via) in bad {
        out.push(RouteEntry {
            dst: if dst == "0.0.0.0/0" || dst == "::/0" {
                "default".into()
            } else {
                dst
            },
            via: via.to_string(),
            dev: String::new(),
            proto: "static".into(),
            kind: RouteKind::Static,
            src: String::new(),
            metric: None,
            table: "main".into(),
        });
    }
    out
}

pub fn resolve_target(t: &Topology, target: &str) -> Result<(String, Option<NodeId>)> {
    resolve_target_live(t, target, None)
}

/// Som [`resolve_target`], men med adresserna i det avlästa nätet (t.ex. en
/// DHCP-klients riktiga lån) när `live` finns.
pub fn resolve_target_live(
    t: &Topology,
    target: &str,
    live: Option<&LiveState>,
) -> Result<(String, Option<NodeId>)> {
    // Varje bond är en enda kabel.
    let logical = crate::bond::logical(t);
    let t: &Topology = &logical;
    let target = target.trim();
    // Med DHCP-klienternas adresser (avlästa eller antagna), så att de också går att peka ut.
    let ifs = Ctx::new(t, live).ifs;
    let bare = target.split('/').next().unwrap_or(target);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let owner = ifs
            .iter()
            .find(|f| f.addrs.iter().any(|a| a.0 == ip))
            .map(|f| f.node);
        return Ok((ip.to_string(), owner));
    }
    let Some(id) = node_by_name(t, target) else {
        bail!("Hittar ingen enhet som heter `{target}`, och det är ingen IP-adress.");
    };
    // IPv4 går före när noden har båda; en IPv6-adress pekas ut med adressen.
    let mine = || {
        ifs.iter()
            .filter(|f| f.node == id)
            .flat_map(|f| f.addrs.iter().map(|a| a.0))
    };
    match mine().find(IpAddr::is_ipv4).or_else(|| mine().next()) {
        Some(ip) => Ok((ip.to_string(), Some(id))),
        None => bail!("`{target}` har ingen adress att pinga. Ge den en adress först."),
    }
}

/// Följer vägen från `from` till `to` (nodnamn eller adress).
pub fn trace(t: &Topology, from: NodeId, to: &str, live: Option<&LiveState>) -> Result<Trace> {
    // Telefonernas röst-VLAN, och datorn bakom en telefon, som de byggs, och
    // portar med nätåtkomst efter användare i det VLAN de väntas få.
    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    let t: &Topology = &view;
    // Ett program bakom en åtkomstgateway: klient, gateway och backend.
    if let Some(r) = zt::trace(t, from, to, live) {
        return r;
    }
    // En webbrandvägg: klient, webbrandvägg och server.
    if let Some(r) = waf::trace(t, from, to, live) {
        return r;
    }
    // `adress:port` till en NodePort: vägen till noden, och sedan tjänsten.
    if let Some(k) = crate::k8s::flow::nodeport(t, to)
        && let Some((ip, _)) = to.trim().rsplit_once(':')
        && let Some((app, port)) = k.app
    {
        let mut trace = trace_with(t, from, ip, live, false)?;
        let name = crate::k8s::cluster(t, &k.cluster).apps[app].name.clone();
        if let Some(h) = trace.hops.last_mut() {
            h.note = format!(
                "{}; NodePort {port}: tjänsten {name} skickar vidare till en podd, över VXLAN om den ligger på en annan nod",
                h.note
            );
        }
        return Ok(trace);
    }
    trace_with(t, from, to, live, false)
}

/// Varför en access-lista stoppar pingen från enheten `from` till `address`,
/// om det är en lista som gör det. Feltestet säger det.
pub fn acl_reason(t: &Topology, from: &str, address: &str) -> Option<String> {
    let id = t.nodes.iter().find(|n| n.name == from)?.id;
    trace(t, id, address, None)
        .ok()?
        .findings
        .into_iter()
        .find(|f| f.problem == Problem::Firewall && f.message.contains("access-listan "))
        .map(|f| f.message)
}

/// Access-listan ut för ett svar som översätts tillbaka från NAT i `router`
/// och går ut på `iface`: (listan och raden, fyndet).
pub fn reply_blocked_after_nat(
    t: &Topology,
    router: NodeId,
    iface: &str,
    src: IpAddr,
    dst: IpAddr,
) -> Option<(String, Finding)> {
    Ctx::new(t, None).acl_reply_out(router, iface, src, dst)
}

/// Som [`trace`], men paketet är svaret på en förbindelse som redan finns.
/// Brandväggens `forward`-regler släpper igenom etablerade förbindelser
/// (`ct state established`), så de prövas inte på vägen tillbaka. Svarspaketet
/// får heller ingen egen svarsväg.
pub fn trace_reply(t: &Topology, from: NodeId, to: &str, live: Option<&LiveState>) -> Result<Trace> {
    trace_with(&crate::nac::analysis(t), from, to, live, true)
}

fn trace_with(
    t: &Topology,
    from: NodeId,
    to: &str,
    live: Option<&LiveState>,
    established: bool,
) -> Result<Trace> {
    // `mål tcp/80` säger vilken trafik som spåras.
    let (to, flow) = crate::wan::policy::split_flow(to);
    // Varje bond är en enda kabel.
    let logical = crate::bond::logical(t);
    let t: &Topology = &logical;
    // Trådlösa datorer spåras via den accesspunkt de är anslutna till.
    let moved = live.map(|l| crate::wifi_roam::associated(t, &l.wifi));
    let t: &Topology = moved.as_deref().unwrap_or(t);
    if t.node(from).is_none() {
        bail!("Startnoden finns inte.");
    }
    if to.trim().parse::<IpAddr>().is_ok_and(|a| a.is_multicast()) {
        bail!(
            "Multicast spåras inte: vägen beror på vilka som har anmält sig. Prova med `natlabb multicast` \
             eller Nät, Prova multicast, och se grupper och mroutes i inspektorn."
        );
    }
    let (to_ip, to_node) = resolve_target_live(t, to, live)?;
    let mut dst: IpAddr = to_ip.parse()?;
    let mut to_ip = to_ip;
    let mut ctx = Ctx::new(t, live);
    ctx.flow = flow;
    // En dator med bara IPv6 når en server med bara IPv4 på namn: DNS64 ger
    // adressen i NAT64-prefixet.
    if to.trim().parse::<IpAddr>().is_err()
        && let IpAddr::V4(v4) = dst
        && t.nodes.iter().any(|n| crate::nat64::of(n).is_some())
        && ctx.only_v6(from)
        && to_node.is_some_and(|n| !ctx.has_v6(n))
    {
        dst = crate::nat64::embed(crate::nat64::lab_prefix(t), v4).into();
        to_ip = dst.to_string();
    }
    Ok(finish(
        &ctx,
        from,
        dst,
        to_ip,
        to_node,
        established,
        live.is_some(),
    ))
}

/// Följer paketet och svaret i ett färdigt sammanhang.
fn finish(
    ctx: &Ctx,
    from: NodeId,
    dst: IpAddr,
    to_ip: String,
    to_node: Option<NodeId>,
    established: bool,
    live: bool,
) -> Trace {
    let t = ctx.t;
    let mut walk = ctx.walk(from, dst, to_node, established, None);
    let mut findings = std::mem::take(&mut walk.findings);
    let mut hops = std::mem::take(&mut walk.hops);
    let mut outcome = match walk.stopped {
        Some(at) => Outcome::Stopped { at },
        None => Outcome::Reached,
    };
    // Svarsvägen (bara för en förfrågan, inte för ett svar).
    if !established
        && let (Some(d), Some(src)) = (walk.reached, walk.src_now.or(walk.src_ip))
        && d != from
    {
        let back = ctx.walk(d, src, Some(from), true, Some(walk.vrf.clone()));
        for mut f in back.findings {
            if f.problem == Problem::MissingRoute {
                f.problem = Problem::NoReturnRoute;
            }
            f.message = format!("Svarsvägen: {}", f.message);
            findings.push(f);
        }
        if let Some(at) = back.stopped {
            outcome = Outcome::Stopped { at };
        }
        // Ett NAT:at svar stannar i spårningen vid NAT-routern. Där översätts
        // det tillbaka och går ut där paketet kom in: pröva den listan också.
        if back.stopped.is_none()
            && let Some(orig) = walk.src_ip
            && let Some(h) = hops
                .iter()
                .find(|h| h.nat.as_ref().is_some_and(|n| n.src.is_some()) && back.reached == Some(h.node))
            && let Some((_, f)) = ctx.acl_reply_out(h.node, &h.in_iface, dst, orig)
        {
            findings.push(f);
            outcome = Outcome::Stopped { at: h.node };
        }
        // Efter NAT64 går svaret till routern, som översätter tillbaka och
        // skickar det med IPv6 till den som frågade.
        if let (Some(router), Some(orig)) = (walk.nat64, walk.src_ip) {
            let back = ctx.walk(router, orig, Some(from), true, None);
            for mut f in back.findings {
                f.message = format!("Svarsvägen: {}", f.message);
                findings.push(f);
            }
            if let Some(at) = back.stopped {
                outcome = Outcome::Stopped { at };
            }
        }
    }
    // Med VRF kan samma adress finnas på flera enheter.
    if let (Some(reached), Some(wanted)) = (walk.reached, to_node)
        && reached != wanted
        && crate::vrf::used(t)
        && ctx.owns(wanted, dst)
    {
        findings.push(verified(
            Problem::Other,
            Some(reached),
            format!(
                "Paketet till {dst} kom till {} och inte till {}: adressen finns i båda, i skilda VRF:er.",
                ctx.name(reached),
                ctx.name(wanted)
            ),
        ));
    }
    // Brandvägg: en hypotes för varje nod på vägen med regler som kan stoppa något.
    {
        let mut seen = BTreeSet::new();
        for h in &hops {
            if !seen.insert(h.node) {
                continue;
            }
            let Some(n) = ctx.t.node(h.node) else { continue };
            let nft = ctx
                .ns_state(h.node)
                .map(|s| s.nft.clone())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| n.ns.nft.clone());
            let lines = nft_lines(&nft);
            if lines.is_empty() {
                continue;
            }
            findings.push(
                finding(Certainty::Hypothesis, Problem::Firewall, Some(h.node), if matches!(outcome, Outcome::Reached) {
                    format!("Enligt ritningen går paketet fram, men {} har brandväggsregler som kan stoppa det. Titta på dem om pingen ändå inte går.", n.name)
                } else {
                    format!("{} har brandväggsregler som kan stoppa trafiken.", n.name)
                }).with(
                    lines,
                    &format!("Titta på reglerna i {} och lägg till en regel som släpper igenom trafiken (accept) om den ska tillåtas.", n.name),
                    vec![],
                ),
            );
        }
    }
    // Skillnader mot verkligheten för noder på vägen.
    let on_path: BTreeSet<NodeId> = hops.iter().map(|h| h.node).chain([from]).collect();
    for f in &ctx.extra {
        if f.node.is_some_and(|n| on_path.contains(&n)) {
            findings.push(f.clone());
        }
    }
    findings.sort_by_key(|f| f.certainty == Certainty::Hypothesis);
    if hops.is_empty() {
        hops.push(Hop {
            node: from,
            in_iface: String::new(),
            out_iface: String::new(),
            links: vec![],
            note: String::new(),
            nat: None,
            firewall: None,
            tunnel: None,
        });
    }
    // Säg till när ett hopp går över en krypterad kabel.
    for h in &mut hops {
        if h.links
            .iter()
            .any(|l| t.link(*l).is_some_and(|l| crate::macsec::of(t, l).is_some()))
        {
            if !h.note.is_empty() {
                h.note.push_str(", ");
            }
            h.note.push_str("krypterad med MACsec på kabeln");
        }
    }
    Trace {
        from,
        to_ip,
        to_node,
        hops,
        outcome,
        findings,
        live,
    }
}

/// Många spårningar i samma ritning: tabellerna och valen (VRRP, routing)
/// räknas ut en gång. Ritningen ska vara förberedd som [`trace`] gör (röst-VLAN,
/// nätåtkomst, bond och trådlösa datorer).
pub struct Tracer<'a>(Ctx<'a>);

impl<'a> Tracer<'a> {
    pub fn new(t: &'a Topology) -> Tracer<'a> {
        Tracer(Ctx::new(t, None))
    }

    /// Adresserna (utan IPv6 länklokala) på varje nod, och standardgatewayen
    /// från DHCP.
    pub fn addresses(&self, node: NodeId) -> Vec<IpAddr> {
        self.0
            .ifs
            .iter()
            .filter(|f| f.node == node)
            .flat_map(|f| f.addrs.iter().map(|a| a.0))
            .collect()
    }

    /// Lån som ritningen antar: (kabel, nod, adress med prefix, gateway).
    pub fn leases(&self) -> Vec<(LinkId, NodeId, String, Option<Ipv4Addr>)> {
        let c = &self.0;
        (0..c.ifs.len())
            .filter(|&i| c.ifs[i].dhcp && c.ifs[i].vid.is_none())
            .filter_map(|i| {
                let f = &c.ifs[i];
                let a = f.addrs.iter().find(|a| a.0.is_ipv4())?;
                Some((f.link, f.node, cidr(a.0, a.1), c.dhcp_gw.get(&i).copied()))
            })
            .collect()
    }

    /// Följer ett paket (med `flow`, annars en ping) från `from` till `ip`,
    /// som hör till `to`.
    pub fn trace(
        &mut self,
        from: NodeId,
        ip: IpAddr,
        to: Option<NodeId>,
        flow: Option<crate::wan::policy::Flow>,
    ) -> Trace {
        self.0.flow = flow;
        finish(&self.0, from, ip, ip.to_string(), to, false, false)
    }
}

/// "1 överträdelse" eller "3 överträdelser".
fn violations_text(n: u64) -> String {
    if n == 1 {
        "1 överträdelse".to_string()
    } else {
        format!("{n} överträdelser")
    }
}

/// "1 MAC-adress" eller "3 MAC-adresser".
fn max_macs_text(n: u16) -> String {
    if n == 1 {
        "1 MAC-adress".to_string()
    } else {
        format!("{n} MAC-adresser")
    }
}

/// Letar efter fel i hela nätet (utan en särskild väg): gatewayer utanför
/// sitt nät, gränssnitt nere, olika nätmasker i ett segment, routrar utan
/// vidarebefordran, VLAN som inte möts, modell och verklighet som skiljer sig.
pub fn troubleshoot(t: &Topology, live: Option<&LiveState>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    // SIP (5060/udp) och RTP mellan telefonerna och växeln.
    for (node, message) in crate::voip::blocked(t) {
        out.push(
            finding(Certainty::Hypothesis, Problem::Firewall, Some(node), message).with(
                vec![],
                "Tillåt UDP 5060 och ljudportarna 10000-10099 och 16384-16483.",
                vec![],
            ),
        );
    }
    // MQTT mellan IoT-enheterna och mäklaren.
    for (node, message) in crate::iot::blocked(t) {
        out.push(
            finding(Certainty::Hypothesis, Problem::Firewall, Some(node), message).with(
                vec![],
                "Tillåt TCP till mäklarens port (1883, eller 8883 med TLS).",
                vec![],
            ),
        );
    }
    // Modbus mellan panelerna, filtren och styrenheterna.
    for (node, message) in crate::modbus::blocked(t) {
        out.push(
            finding(Certainty::Hypothesis, Problem::Firewall, Some(node), message).with(
                vec![],
                "Tillåt TCP till styrenhetens port (502) från panelen eller filtret.",
                vec![],
            ),
        );
    }
    // Portar med nätåtkomst efter användare står i det VLAN de väntas få.
    let voice = crate::voip::analysis(t);
    let view = crate::nac::analysis(&voice);
    // Varje bond är en enda kabel.
    let logical = crate::bond::logical(&view);
    let t: &Topology = &logical;
    let ctx = Ctx::new(t, live);
    if !crate::stp::unprotected_loops(t).is_empty() {
        out.push(loop_finding(t));
    }

    // Nätet är inte byggt.
    if let Some(l) = live {
        let ns_nodes = t.nodes.iter().filter(|n| n.creates_netns()).count();
        if !l.missing_ns.is_empty() && l.missing_ns.len() >= ns_nodes && ns_nodes > 0 {
            out.push(
                verified(
                    Problem::NotBuilt,
                    None,
                    "Nätet är inte byggt: ingen av namnrymderna finns i kärnan.".into(),
                )
                .with(vec![], "Bygg nätet (Bygg).", vec![]),
            );
        } else {
            for m in &l.missing_ns {
                out.push(
                    verified(
                        Problem::NotBuilt,
                        node_by_name(t, m),
                        format!("Namnrymden {m} finns i ritningen men inte i kärnan."),
                    )
                    .with(vec![], "Bygg nätet igen (Bygg).", vec![]),
                );
            }
        }
    }

    for (node, message) in routing_warnings(t) {
        out.push(verified(Problem::Other, Some(node), message).with(
            vec![],
            "Rätta routinginställningarna (Dynamisk routing i panelen till höger).",
            vec![],
        ));
    }

    // PPPoE-sessioner som inte kommer upp.
    out.extend(ctx.ppp_findings());

    // Gränssnitt utan adress och nere.
    for i in 0..ctx.ifs.len() {
        let f = &ctx.ifs[i];
        let Some(n) = t.node(f.node) else { continue };
        if ctx.ns_missing(f.node) {
            continue;
        }
        if let Some(d) = ctx.down_finding(i) {
            out.push(d);
        }
        let _ = n;
    }
    for n in &t.nodes {
        if !matches!(n.kind, NodeKind::Pc | NodeKind::Router | NodeKind::Container) {
            continue;
        }
        let mine = ctx.node_ifs(n.id);
        if !mine.is_empty()
            && mine.iter().all(|i| ctx.ifs[*i].addrs.is_empty())
            && !mine.iter().any(|i| ctx.ifs[*i].dhcp)
        {
            out.push(
                verified(
                    Problem::NoAddress,
                    Some(n.id),
                    format!("{} har ingen adress.", n.name),
                )
                .with(
                    vec![],
                    &format!(
                        "Ge {} en adress, t.ex. 192.168.1.10/24, eller använd Nät > Ge adresser automatiskt.",
                        n.name
                    ),
                    vec![Edit::AutoAddress],
                ),
            );
        }
    }

    // Gateway utanför sitt nät / ingen svarar.
    for n in &t.nodes {
        if n.creates_netns() && n.ns.disable_ipv6 && t.uses_ipv6(n.id) {
            out.push(
                verified(
                    Problem::Ipv6Off,
                    Some(n.id),
                    format!(
                        "{} har IPv6-inställningar, men IPv6 är avstängt i enheten.",
                        n.name
                    ),
                )
                .with(
                    vec![format!("{}: \"Stäng av IPv6\" är ikryssat", n.name)],
                    &format!("Slå på IPv6 i {}.", n.name),
                    vec![edit_ipv6(&n.name)],
                ),
            );
        }
    }
    let gateways = t.nodes.iter().flat_map(|n| {
        match n.kind {
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => {
                vec![n.ns.gateway.trim(), n.ns.gateway6.trim()]
            }
            NodeKind::Vm => vec![n.vm.gateway.trim()],
            _ => vec![],
        }
        .into_iter()
        .filter_map(move |g| Some((n, g.parse::<IpAddr>().ok()?)))
    });
    for (n, g) in gateways {
        let v6 = g.is_ipv6();
        if v6 && ctx.v6_off(n.id) {
            continue;
        }
        let mine = ctx.node_ifs(n.id);
        if mine.iter().all(|i| ctx.ifs[*i].addrs.is_empty()) {
            continue;
        }
        let local = mine
            .iter()
            .copied()
            .find(|i| ctx.ifs[*i].addrs.iter().any(|a| contains(a.0, a.1, g)));
        match local {
            None => {
                let mut text = "Använd en gateway i samma nät som gränssnittet.".to_string();
                let mut fix = vec![];
                for &i in &mine {
                    if let Some((rn, ra)) = ctx.router_gateway_for(i, v6) {
                        text = format!("Använd routern {} ({ra}) som gateway.", ctx.name(rn));
                        fix = edit_gateway(n, &ra.to_string()).into_iter().collect();
                        break;
                    }
                }
                out.push(
                    verified(
                        Problem::WrongGateway,
                        Some(n.id),
                        format!(
                            "Gatewayen {g} i {} ligger inte i något nät som {} är ansluten till.",
                            n.name, n.name
                        ),
                    )
                    .with(mine.iter().map(|i| ctx.describe_if(*i)).collect(), &text, fix),
                );
            }
            Some(i) => {
                let seg = ctx.seg_of.get(&ctx.ifs[i].key()).copied();
                let owner = seg.and_then(|s| {
                    ctx.segs[s]
                        .ends
                        .iter()
                        .filter(|k| **k != ctx.ifs[i].key())
                        .find_map(|k| {
                            ctx.if_of(*k)
                                .filter(|&o| ctx.ifs[o].addrs.iter().any(|a| a.0 == g))
                        })
                });
                if owner.is_none() && !ctx.ifs[i].dhcp {
                    let mut text = "Sätt gatewayen till adressen på routern i nätet.".to_string();
                    let mut fix = vec![];
                    if let Some((rn, ra)) = ctx.router_gateway_for(i, v6) {
                        text = format!("Använd routern {} ({ra}) som gateway.", ctx.name(rn));
                        fix = edit_gateway(n, &ra.to_string()).into_iter().collect();
                    }
                    out.push(
                        verified(
                            Problem::WrongGateway,
                            Some(n.id),
                            format!("Ingen enhet i {}s nät har gateway-adressen {g}.", n.name),
                        )
                        .with(
                            vec![ctx.describe_if(i), format!("{}: standardgateway {g}", n.name)],
                            &text,
                            fix,
                        ),
                    );
                }
            }
        }
    }

    // Nätmask och nät per segment.
    // En PPPoE-session har två /32-adresser och räknas inte.
    for (seg, v6) in ctx
        .segs
        .iter()
        .filter(|s| !ppp::is_session(s))
        .flat_map(|s| [(s, false), (s, true)])
    {
        let first = |i: usize| ctx.ifs[i].addrs.iter().find(|a| a.0.is_ipv6() == v6).copied();
        let ends: Vec<usize> = seg
            .ends
            .iter()
            .filter_map(|k| ctx.if_of(*k))
            .filter(|i| first(*i).is_some())
            .collect();
        if ends.len() < 2 {
            continue;
        }
        let nets: BTreeSet<(IpAddr, u8)> = ends
            .iter()
            .filter_map(|&i| first(i))
            .map(|a| (net_of(a.0, a.1), a.1))
            .collect();
        if nets.len() > 1 {
            let nets: Vec<String> = nets.iter().map(|(n, l)| net_str(*n, *l)).collect();
            out.push(
                verified(
                    Problem::WrongMask,
                    Some(ctx.ifs[ends[0]].node),
                    format!(
                        "Ändarna i ett segment ligger i olika nät ({}), så de når inte varandra direkt.",
                        nets.join(" och ")
                    ),
                )
                .with(
                    ends.iter().map(|i| ctx.describe_if(*i)).collect(),
                    "Ge alla i segmentet adresser i samma nät och med samma prefixlängd.",
                    vec![],
                ),
            );
        }
    }

    // Routrar utan vidarebefordran.
    for n in t.nodes.iter().filter(|n| n.kind == NodeKind::Router) {
        let nets_of = |v6: bool| -> BTreeSet<(IpAddr, u8)> {
            ctx.node_ifs(n.id)
                .iter()
                .flat_map(|i| ctx.ifs[*i].addrs.iter().map(|a| (net_of(a.0, a.1), a.1)))
                .filter(|a| a.0.is_ipv6() == v6 && !(v6 && ctx.v6_off(n.id)))
                .collect()
        };
        let stopped = [false, true]
            .into_iter()
            .find(|v6| nets_of(*v6).len() >= 2 && !ctx.forwards(n.id, *v6));
        if let Some(v6) = stopped {
            let nets = nets_of(v6);
            let live_no = ctx
                .live_ns(n.id)
                .and_then(|s| if v6 { s.forwarding6 } else { s.forwarding })
                == Some(false);
            out.push(
                verified(
                    Problem::ForwardingOff,
                    Some(n.id),
                    format!(
                        "{} är en router med {} nät men vidarebefordrar inte paket.",
                        n.name,
                        nets.len()
                    ),
                )
                .with(
                    vec![if live_no {
                        if v6 {
                            "net.ipv6.conf.all.forwarding = 0 (avläst)".into()
                        } else {
                            "net.ipv4.ip_forward = 0 (avläst)".into()
                        }
                    } else {
                        format!("{}: vidarebefordran är av i ritningen", n.name)
                    }],
                    &format!("Slå på vidarebefordran i {}.", n.name),
                    vec![edit_forwarding(&n.name)],
                ),
            );
        }
    }

    // VLAN-öar: samma nät i olika segment som delar en switch.
    let mut seen_pairs = BTreeSet::new();
    for a in 0..ctx.ifs.len() {
        for b in a + 1..ctx.ifs.len() {
            let (fa, fb) = (&ctx.ifs[a], &ctx.ifs[b]);
            let (Some(&sa), Some(&sb)) = (ctx.seg_of.get(&fa.key()), ctx.seg_of.get(&fb.key())) else {
                continue;
            };
            if sa == sb || fa.addrs.is_empty() || fb.addrs.is_empty() || fa.node == fb.node {
                continue;
            }
            let same_net = fa.addrs.iter().any(|x| {
                fb.addrs
                    .iter()
                    .any(|y| x.1 == y.1 && net_of(x.0, x.1) == net_of(y.0, y.1))
            });
            if !same_net || ctx.seg_switches(sa).is_disjoint(&ctx.seg_switches(sb)) {
                continue;
            }
            if !seen_pairs.insert((sa.min(sb), sa.max(sb))) {
                continue;
            }
            out.push(
                verified(
                    Problem::VlanMismatch,
                    Some(fa.node),
                    format!(
                        "{} och {} har adresser i samma nät men ligger i olika VLAN.",
                        ctx.name(fa.node),
                        ctx.name(fb.node)
                    ),
                )
                .with(
                    vec![
                        format!("{} -> {}", ctx.describe_if(a), ctx.vlan_text(fa.link, fa.node)),
                        format!("{} -> {}", ctx.describe_if(b), ctx.vlan_text(fb.link, fb.node)),
                    ],
                    "Lägg båda på samma VLAN, eller ge dem olika nät och en router emellan.",
                    vec![],
                ),
            );
        }
    }
    // En port som port security har stängt av.
    if let Some(live) = live {
        let host = live.ns.get("");
        for n in t.nodes.iter().filter(|n| n.kind.is_switch()) {
            let Some(ps) = live.port_security.get(&n.name) else {
                continue;
            };
            for p in portsecurity::secured_ports(t, n) {
                if !p.up || p.cfg.violation != PortSecurityAction::Shutdown {
                    continue;
                }
                let Some(st) = ps.ports.get(&p.ifname) else {
                    continue;
                };
                let log = ps.log.get(&p.ifname).and_then(|v| v.last());
                let mac = log.and_then(portsecurity::logged_mac);
                let down = host.is_some_and(|s| s.links.iter().any(|l| l.name == p.ifname && !l.admin_up));
                // Utan en räknad överträdelse kan porten ha stängts av något
                // annat, och då är det inget fynd för port security.
                if !down || (st.violations == 0 && log.is_none()) {
                    continue;
                }
                let mut ev = vec![
                    format!("{}: nere i kärnan (port security har stängt av den)", p.ifname),
                    format!(
                        "{}: port security är på, högst {}, åtgärden är \"stäng av porten\"",
                        p.ifname,
                        max_macs_text(p.cfg.max_macs)
                    ),
                ];
                if st.violations > 0 {
                    ev.push(format!(
                        "{}: {} har stoppats",
                        p.ifname,
                        violations_text(st.violations)
                    ));
                }
                if let Some(l) = log {
                    ev.push(format!("{}: {}", l.time, l.text));
                }
                let message = match &mac {
                    Some(m) => format!(
                        "Port security stängde av {} i {}: MAC-adressen {m} är inte tillåten.",
                        p.ifname, n.name
                    ),
                    None => format!(
                        "Port security stängde av {} i {} efter {}.",
                        p.ifname,
                        n.name,
                        violations_text(st.violations)
                    ),
                };
                let (fix_text, fix) = match &mac {
                    Some(m) => (
                        format!(
                            "Lägg till {m} bland de tillåtna om den hör hemma på porten, och tryck \
                             Återställ port. Annars tar du bort datorn som använder adressen."
                        ),
                        vec![edit_ps_allowed(&n.name, &p.ifname, p.cfg, m)],
                    ),
                    None => (
                        "Kontrollera vilken MAC-adress som försökte använda porten, lägg till den \
                         bland de tillåtna om den hör hemma där, och tryck Återställ port."
                            .to_string(),
                        vec![],
                    ),
                };
                out.push(verified(Problem::PortSecurity, Some(n.id), message).with(ev, &fix_text, fix));
            }
        }
    }

    // Subgränssnitt vars VLAN inte släpps igenom.
    for i in 0..ctx.ifs.len() {
        let f = &ctx.ifs[i];
        if f.vid.is_some() && !ctx.seg_of.contains_key(&f.key()) {
            let mut w = Walk {
                hops: vec![],
                findings: vec![],
                stopped: None,
                reached: None,
                src_ip: None,
                src_now: None,
                vrf: String::new(),
                nat64: None,
            };
            ctx.no_segment(&mut w, i);
            out.extend(w.findings);
        }
    }

    // DHCP.
    for i in 0..ctx.ifs.len() {
        let f = &ctx.ifs[i];
        if !f.dhcp {
            continue;
        }
        if ctx.dhcp_server_for(i).is_none() {
            let nm = ctx.name(f.node);
            out.push(
                verified(Problem::NoAddress, Some(f.node), format!("{nm} {} hämtar adress med DHCP, men ingen DHCP-server finns i dess nät.", f.name))
                    .with(vec![], "Lägg till en DHCP-server (eller ett relä) på en router i samma nät, eller ge gränssnittet en fast adress.", vec![]),
            );
        }
    }
    for n in t.nodes.iter().filter(|n| !n.ns.dhcp_servers.is_empty()) {
        for srv in &n.ns.dhcp_servers {
            let sif = ctx
                .node_ifs(n.id)
                .into_iter()
                .find(|i| ctx.ifs[*i].name == srv.iface);
            let (Some(si), Ok(a), Ok(b)) = (
                sif,
                srv.pool_start.trim().parse::<Ipv4Addr>(),
                srv.pool_end.trim().parse::<Ipv4Addr>(),
            ) else {
                continue;
            };
            let Some(&(ip, len)) = ctx.ifs[si].addrs.iter().find(|x| x.0.is_ipv4()) else {
                continue;
            };
            // En server bakom ett relä väljer pool efter reläets nät.
            let relayed = t.nodes.iter().any(|rn| {
                rn.ns.dhcp_relay.as_ref().is_some_and(|r| {
                    r.server
                        .trim()
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|sip| ctx.owns(n.id, sip.into()))
                        && ctx.node_ifs(rn.id).iter().any(|&ri| {
                            let f = &ctx.ifs[ri];
                            r.ifaces.contains(&f.name)
                                && f.addrs.iter().find(|x| x.0.is_ipv4()).is_some_and(|x| {
                                    contains(x.0, x.1, a.into()) && contains(x.0, x.1, b.into())
                                })
                        })
                })
            });
            if !relayed && (!contains(ip, len, a.into()) || !contains(ip, len, b.into())) {
                out.push(
                    verified(
                        Problem::WrongMask,
                        Some(n.id),
                        format!(
                            "DHCP-poolen {a}–{b} i {} ligger utanför {}s nät.",
                            n.name, srv.iface
                        ),
                    )
                    .with(
                        vec![ctx.describe_if(si)],
                        "Välj en pool inom nätet som gränssnittet har adress i.",
                        vec![],
                    ),
                );
            }
        }
    }

    out.extend(ctx.vpn_findings());
    out.extend(ctx.ipsec_findings());
    out.extend(
        ctx.extra
            .iter()
            .filter(|f| f.certainty == Certainty::Verified)
            .cloned(),
    );
    out.extend(
        ctx.extra
            .iter()
            .filter(|f| f.certainty == Certainty::Hypothesis)
            .cloned(),
    );
    out.sort_by_key(|f| f.certainty == Certainty::Hypothesis);
    out
}

fn label(c: Certainty) -> &'static str {
    match c {
        Certainty::Verified => "verifierat",
        Certainty::Hypothesis => "hypotes",
    }
}

fn write_findings(s: &mut String, t: &Topology, findings: &[Finding]) {
    for (i, f) in findings.iter().enumerate() {
        let at = f
            .node
            .and_then(|n| t.node(n))
            .map(|n| format!(" ({})", n.name))
            .unwrap_or_default();
        s.push_str(&format!(
            "{}. [{}] {}{at}\n",
            i + 1,
            label(f.certainty),
            f.message
        ));
        for e in &f.evidence {
            s.push_str(&format!("   Underlag: {e}\n"));
        }
        if !f.fix_text.is_empty() {
            s.push_str(&format!("   Förslag: {}\n", f.fix_text));
        }
    }
}

/// Textrapport (svenska) av en väg och dess fynd, för loggen, urklipp och AI.
pub fn report(t: &Topology, trace: &Trace) -> String {
    let nm = |n: NodeId| t.node(n).map(|n| n.name.clone()).unwrap_or_default();
    let mut parts = Vec::new();
    for h in &trace.hops {
        let ifs = match (h.in_iface.is_empty(), h.out_iface.is_empty()) {
            (true, true) => String::new(),
            (true, false) => format!(" ({})", h.out_iface),
            (false, true) => format!(" ({})", h.in_iface),
            (false, false) => format!(" ({} -> {})", h.in_iface, h.out_iface),
        };
        parts.push(format!("{}{ifs}", nm(h.node)));
    }
    let mut s = format!(
        "Väg från {} till {}: {}\n",
        nm(trace.from),
        trace.to_ip,
        parts.join(" -> ")
    );
    match &trace.outcome {
        Outcome::Reached => s.push_str("Resultat: paketet kommer fram och svaret hittar tillbaka.\n"),
        Outcome::Stopped { at } => s.push_str(&format!("Resultat: det stannar vid {}.\n", nm(*at))),
    }
    s.push_str(if trace.live {
        "Underlag: ritningen jämförd med det byggda nätet.\n"
    } else {
        "Underlag: bara ritningen (nätet är inte avläst).\n"
    });
    for h in &trace.hops {
        if !h.note.is_empty() {
            s.push_str(&format!("  {}: {}\n", nm(h.node), h.note));
        }
    }
    if !trace.findings.iter().any(|f| f.certainty == Certainty::Verified)
        && matches!(trace.outcome, Outcome::Reached)
    {
        s.push_str("Inga verifierade fel hittades.\n");
    }
    if !trace.findings.is_empty() {
        s.push_str("Fynd:\n");
        write_findings(&mut s, t, &trace.findings);
    }
    s
}

/// Textrapport av fynd från `troubleshoot`.
pub fn report_findings(t: &Topology, findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "Inga fel hittades.\n".to_string();
    }
    let verified = findings
        .iter()
        .filter(|f| f.certainty == Certainty::Verified)
        .count();
    let mut s = format!(
        "{} fynd ({} verifierade, {} hypoteser):\n",
        findings.len(),
        verified,
        findings.len() - verified
    );
    write_findings(&mut s, t, findings);
    s
}

/// Hoppets text när paketet går inkapslat i SRv6.
fn srv6_note(t: &Topology, l: &crate::mpls::Lsp, ingress: bool, route: &str) -> String {
    let pe = t.node(l.egress).map_or("?", |n| n.name.as_str());
    let segments = crate::srv6::wire_segments(l);
    if !ingress {
        return format!(
            "{}{pe} segment [{segments}] via {route}",
            crate::srv6::TRANSIT_NOTE
        );
    }
    let vrf = if l.vrf.is_empty() {
        String::new()
    } else {
        format!(" (VRF {})", l.vrf)
    };
    let policy = if l.policy.is_empty() {
        String::new()
    } else {
        format!(" (väg {})", l.policy)
    };
    format!(
        "{}{pe}{vrf}{policy} segment [{segments}] via {route}",
        crate::srv6::INGRESS_NOTE
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::{LinkInfo, NsState};
    use crate::model::DhcpServer;
    use crate::model::NodeKind::*;
    use crate::model::{FirewallAction, FirewallRule, FirewallZone, ForwardPort, ForwardProto, SubIface};

    fn named(t: &mut Topology, k: NodeKind, name: &str) -> NodeId {
        let id = t.add_node(k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        id
    }

    fn id(t: &Topology, name: &str) -> NodeId {
        t.nodes.iter().find(|n| n.name == name).unwrap().id
    }

    /// Kabeln mellan `a` och `b` med adress på b-sidan (om `addr` inte är tom).
    fn cable(t: &mut Topology, a: NodeId, b: NodeId, addr: &str) -> LinkId {
        let l = t.add_link(a, b);
        if !addr.is_empty() {
            t.link_mut(l).unwrap().b.iface.addrs = vec![addr.into()];
        }
        l
    }

    fn end_mut(t: &mut Topology, l: LinkId, n: NodeId) -> &mut crate::model::Iface {
        let lk = t.link_mut(l).unwrap();
        if lk.a.node == n {
            &mut lk.a.iface
        } else {
            &mut lk.b.iface
        }
    }

    fn tpl(id: &str) -> Topology {
        (crate::templates::all()
            .into_iter()
            .find(|t| t.id == id)
            .unwrap()
            .build)()
    }

    fn has(tr: &Trace, p: Problem) -> bool {
        tr.findings.iter().any(|f| f.problem == p)
    }

    fn find(tr: &Trace, p: Problem) -> &Finding {
        tr.findings
            .iter()
            .find(|f| f.problem == p)
            .unwrap_or_else(|| panic!("saknar {p:?}: {:#?}", tr.findings))
    }

    fn no_verified(tr: &Trace) -> bool {
        !tr.findings.iter().any(|f| f.certainty == Certainty::Verified)
    }

    /// Två datorer på en switch.
    fn lan() -> (Topology, NodeId, NodeId, NodeId, LinkId, LinkId) {
        let mut t = Topology::default();
        let sw = named(&mut t, Switch, "br0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let la = cable(&mut t, sw, a, "192.168.1.10/24");
        let lb = cable(&mut t, sw, b, "192.168.1.11/24");
        (t, sw, a, b, la, lb)
    }

    /// Två nät med en router emellan: pc1 – br1 – r – br2 – pc2.
    fn routed() -> Topology {
        let mut t = Topology::default();
        let s1 = named(&mut t, Switch, "br1");
        let s2 = named(&mut t, Switch, "br2");
        let r = named(&mut t, Router, "r1");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        cable(&mut t, s1, a, "10.0.1.10/24");
        cable(&mut t, s1, r, "10.0.1.1/24");
        cable(&mut t, s2, r, "10.0.2.1/24");
        cable(&mut t, s2, b, "10.0.2.10/24");
        t.node_mut(a).unwrap().ns.gateway = "10.0.1.1".into();
        t.node_mut(b).unwrap().ns.gateway = "10.0.2.1".into();
        t
    }

    /// En dator bakom NAT (pc1), en Linux-router (r1) och en server utanför
    /// (srv1). WAN är `eth1`, alltså den andra kabeln till routern.
    fn nat_net() -> Topology {
        let mut t = Topology::default();
        let pc = named(&mut t, Pc, "pc1");
        let srv = named(&mut t, Pc, "srv1");
        let r = named(&mut t, Router, "r1");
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
        t
    }

    /// En brandvägg mellan LAN (`eth0`, zonen `inside`) och WAN (`eth1`,
    /// zonen `outside`), som `Appliance::Brandvagg` ställer in den.
    fn fw_net() -> (Topology, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let pc = named(&mut t, Pc, "pc1");
        let srv = named(&mut t, Pc, "srv1");
        let r = named(&mut t, Router, "fw1");
        let l1 = t.add_link(pc, r);
        t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.92.1.10/24".into()];
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.92.1.1/24".into()];
        let l2 = t.add_link(r, srv);
        t.link_mut(l2).unwrap().a.iface.addrs = vec!["203.0.114.1/24".into()];
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["203.0.114.10/24".into()];
        t.node_mut(pc).unwrap().ns.gateway = "10.92.1.1".into();
        t.node_mut(srv).unwrap().ns.gateway = "203.0.114.1".into();
        let rn = t.node_mut(r).unwrap();
        rn.ns.forwarding = true;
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
        (t, pc, r, srv)
    }

    /// Ett avläst tillstånd som stämmer med ritningen.
    fn live_of(t: &Topology) -> LiveState {
        let mut l = LiveState::default();
        for n in t.nodes.iter().filter(|n| n.kind.has_netns()) {
            let mut ns = NsState {
                forwarding: Some(n.ns.forwarding),
                nft: n.ns.nft.clone(),
                ..Default::default()
            };
            for f in model_ifs(t).into_iter().filter(|f| f.node == n.id) {
                ns.links.push(LinkInfo {
                    name: f.name.clone(),
                    admin_up: f.up,
                    oper_up: f.up,
                    addrs: f.addrs.iter().map(|a| cidr(a.0, a.1)).collect(),
                    ..Default::default()
                });
                for a in &f.addrs {
                    ns.routes.push(RouteEntry {
                        dst: net_str(net_of(a.0, a.1), a.1),
                        via: String::new(),
                        dev: f.name.clone(),
                        proto: "kernel".into(),
                        kind: RouteKind::Connected,
                        src: a.0.to_string(),
                        metric: None,
                        table: "main".into(),
                    });
                }
            }
            if !n.ns.gateway.is_empty() {
                let dev = ns.links.first().map(|l| l.name.clone()).unwrap_or_default();
                ns.routes.push(RouteEntry {
                    dst: "default".into(),
                    via: n.ns.gateway.clone(),
                    dev,
                    proto: "static".into(),
                    kind: RouteKind::Static,
                    src: String::new(),
                    metric: None,
                    table: "main".into(),
                });
            }
            l.ns.insert(n.netns().unwrap_or("").to_string(), ns);
        }
        l
    }

    // ---- mallarna ----

    fn hops(t: &Topology) -> Vec<String> {
        let tr = trace(t, id(t, "pc1"), "203.0.113.10", None).unwrap();
        tr.hops
            .iter()
            .map(|h| t.node(h.node).unwrap().name.clone())
            .collect()
    }

    /// Stänger av gränssnittet `iface` i noden `name`.
    fn down(t: &mut Topology, name: &str, iface: &str) {
        let n = id(t, name);
        for l in &mut t.links {
            for ep in [&mut l.a, &mut l.b] {
                if ep.node == n && ep.iface.name == iface {
                    ep.iface.up = false;
                }
            }
        }
    }

    #[test]
    fn vrrp_adressen_svarar_hos_den_med_hogst_prioritet_som_ar_uppe() {
        let t = tpl("vrrp");
        assert_eq!(hops(&t), ["pc1", "r1", "isp", "srv"]);
        for iface in ["eth0", "eth1"] {
            let mut t = tpl("vrrp");
            down(&mut t, "r1", iface);
            assert_eq!(hops(&t), ["pc1", "r2", "isp", "srv"], "{iface} nere på r1");
        }
        let mut t = tpl("vrrp");
        down(&mut t, "r1", "eth0");
        down(&mut t, "r2", "eth0");
        let tr = trace(&t, id(&t, "pc1"), "203.0.113.10", None).unwrap();
        assert!(tr.hops.len() == 1, "{tr:?}");
    }

    #[test]
    fn vrrp_adressen_i_karnan_ar_ingen_avvikelse_och_avgor_master() {
        let t = tpl("vrrp");
        let mut live = live_of(&t);
        // r2 har adressen i kärnan, t.ex. för att r1 inte tar tillbaka rollen.
        let eth0 = live
            .ns
            .get_mut("r2")
            .unwrap()
            .links
            .iter_mut()
            .find(|l| l.name == "eth0")
            .unwrap();
        eth0.addrs.push("10.50.0.254/24".into());
        let tr = trace(&t, id(&t, "pc1"), "203.0.113.10", Some(&live)).unwrap();
        assert_eq!(t.node(tr.hops[1].node).unwrap().name, "r2", "{tr:?}");
        assert!(
            !tr.findings.iter().any(|f| f.message.contains("skiljer sig")),
            "{tr:?}"
        );
    }

    #[test]
    fn templates_route_end_to_end() {
        let cases = [
            ("01a", "a", "b"),
            ("01b", "fil", "eko"),
            ("01b", "eko", "fil"),
            ("02a", "vm-a", "vm-b"),
            ("nordvik", "k10", "fil"),
            ("nordvik", "k20", "eko"),
            ("nordvik", "fil", "srv2"),
            ("nordvik", "bos", "fil"),
            ("nordvik", "fil", "bos"),
            ("nordvik", "k10", "k20"),
        ];
        for (tp, a, b) in cases {
            let t = tpl(tp);
            let tr = trace(&t, id(&t, a), b, None).unwrap();
            assert_eq!(tr.outcome, Outcome::Reached, "{tp} {a}->{b}: {}", report(&t, &tr));
            assert!(no_verified(&tr), "{tp} {a}->{b}: {:#?}", tr.findings);
            assert_eq!(tr.hops.first().unwrap().node, id(&t, a));
            assert_eq!(tr.hops.last().unwrap().node, id(&t, b));
        }
    }

    #[test]
    fn nordvik_goes_through_router_subinterfaces() {
        let t = tpl("nordvik");
        let tr = trace(&t, id(&t, "k10"), "fil", None).unwrap();
        let names: Vec<String> = tr
            .hops
            .iter()
            .map(|h| t.node(h.node).unwrap().name.clone())
            .collect();
        assert_eq!(names, ["k10", "r", "fil"]);
        let r = &tr.hops[1];
        assert_eq!(
            (r.in_iface.as_str(), r.out_iface.as_str()),
            ("trunk.10", "trunk.110")
        );
        assert!(!tr.hops[0].links.is_empty());
        let text = report(&t, &tr);
        assert!(
            text.contains("k10 (eth0) -> r (trunk.10 -> trunk.110) -> fil (eth0)"),
            "{text}"
        );
        // Brandväggen på r är en hypotes, inget bevisat fel.
        assert!(
            tr.findings
                .iter()
                .any(|f| f.problem == Problem::Firewall && f.certainty == Certainty::Hypothesis)
        );
    }

    #[test]
    fn template_traces_with_consistent_live_state() {
        for (tp, a, b) in [("01b", "fil", "eko"), ("nordvik", "k10", "fil")] {
            let t = tpl(tp);
            let live = live_of(&t);
            let tr = trace(&t, id(&t, a), b, Some(&live)).unwrap();
            assert!(tr.live);
            assert_eq!(tr.outcome, Outcome::Reached, "{tp}: {}", report(&t, &tr));
            assert!(no_verified(&tr), "{tp}: {:#?}", tr.findings);
        }
    }

    // ---- varje feltyp ----

    #[test]
    fn same_segment_reaches_and_return_works() {
        let (t, _, a, ..) = lan();
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached);
        assert_eq!(tr.to_ip, "192.168.1.11");
        assert_eq!(tr.hops.len(), 2);
        assert_eq!(
            tr.hops[0].links.len(),
            2,
            "kabel till switchen och vidare till pc2"
        );
        assert!(tr.findings.is_empty());
    }

    #[test]
    fn no_address() {
        let (mut t, _, a, _, la, _) = lan();
        t.link_mut(la).unwrap().b.iface.addrs.clear();
        let tr = trace(&t, a, "192.168.1.11", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
        let f = find(&tr, Problem::NoAddress);
        assert_eq!(f.certainty, Certainty::Verified);
        assert_eq!(f.fix, vec![Edit::AutoAddress]);
    }

    #[test]
    fn missing_route_suggests_gateway() {
        let mut t = routed();
        let a = id(&t, "pc1");
        t.node_mut(a).unwrap().ns.gateway.clear();
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
        let f = find(&tr, Problem::MissingRoute);
        assert_eq!(f.certainty, Certainty::Verified);
        assert_eq!(f.node, Some(a));
        assert!(f.fix_text.contains("10.0.1.1"), "{}", f.fix_text);
        let Edit::SetDevice { name, gateway, .. } = &f.fix[0] else {
            panic!()
        };
        assert_eq!((name.as_str(), gateway.as_deref()), ("pc1", Some("10.0.1.1")));
        // Förslaget går att tillämpa och löser felet.
        let mut fixed = t.clone();
        for e in &f.fix {
            crate::control::apply_edit(&mut fixed, e).unwrap();
        }
        assert_eq!(trace(&fixed, a, "pc2", None).unwrap().outcome, Outcome::Reached);
    }

    #[test]
    fn wrong_gateway_outside_subnet() {
        let mut t = routed();
        let a = id(&t, "pc1");
        t.node_mut(a).unwrap().ns.gateway = "10.0.9.1".into();
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::WrongGateway);
        assert!(f.message.contains("10.0.9.1"));
        assert!(f.evidence.iter().any(|e| e.contains("10.0.1.10/24")));
        let Edit::SetDevice { gateway, .. } = &f.fix[0] else {
            panic!("{:?}", f.fix)
        };
        assert_eq!(gateway.as_deref(), Some("10.0.1.1"));
    }

    #[test]
    fn wrong_gateway_nobody_home() {
        let mut t = routed();
        let a = id(&t, "pc1");
        t.node_mut(a).unwrap().ns.gateway = "10.0.1.99".into();
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::WrongGateway);
        assert!(f.message.contains("10.0.1.99"), "{}", f.message);
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
        assert!(f.fix_text.contains("10.0.1.1"));
    }

    #[test]
    fn iface_down_in_model_and_switch_port() {
        let (mut t, _, a, _, la, _) = lan();
        end_mut(&mut t, la, a).up = false;
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::IfaceDown);
        assert_eq!(f.node, Some(a));
        let Edit::SetInterface {
            device, iface, up, ..
        } = &f.fix[0]
        else {
            panic!()
        };
        assert_eq!(
            (device.as_str(), iface.as_str(), *up),
            ("pc1", "eth0", Some(true))
        );
        // Porten på switchen.
        let (mut t, sw, a, _, la, _) = lan();
        end_mut(&mut t, la, sw).up = false;
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::IfaceDown);
        assert_eq!(f.node, Some(sw));
        // Målets gränssnitt.
        let (mut t, _, a, b, _, lb) = lan();
        end_mut(&mut t, lb, b).up = false;
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert_eq!(find(&tr, Problem::IfaceDown).node, Some(b));
    }

    #[test]
    fn wrong_mask_one_sided() {
        let (mut t, _, a, _, _, lb) = lan();
        t.link_mut(lb).unwrap().b.iface.addrs = vec!["192.168.1.200/25".into()];
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::WrongMask);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(
            f.evidence.iter().any(|e| e.contains("192.168.1.200/25")),
            "{:?}",
            f.evidence
        );
        // Svaret tar en annan väg än ritningen väntar sig: pc2 når inte pc1.
        assert_eq!(
            tr.outcome,
            Outcome::Stopped { at: id(&t, "pc2") },
            "{}",
            report(&t, &tr)
        );
        assert!(tr.findings.iter().any(|f| f.message.starts_with("Svarsvägen")));
    }

    #[test]
    fn different_nets_in_one_segment() {
        let (mut t, _, a, _, _, lb) = lan();
        t.link_mut(lb).unwrap().b.iface.addrs = vec!["192.168.2.5/24".into()];
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::WrongMask);
        assert!(f.message.contains("olika nät"));
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
        assert!(
            matches!(&f.fix[0], Edit::SetInterface { addrs: Some(a), .. } if a[0].starts_with("192.168.2."))
        );
    }

    #[test]
    fn vlan_mismatch_between_access_ports() {
        let mut t = Topology::default();
        let sw = named(&mut t, OvsSwitch, "sw0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let la = cable(&mut t, sw, a, "10.0.0.1/24");
        let lb = cable(&mut t, sw, b, "10.0.0.2/24");
        end_mut(&mut t, la, sw).vlan = VlanMode::Access(10);
        end_mut(&mut t, lb, sw).vlan = VlanMode::Access(20);
        let tr = trace(&t, a, "pc2", None).unwrap();
        let f = find(&tr, Problem::VlanMismatch);
        assert!(
            f.evidence.iter().any(|e| e.contains("VLAN 10"))
                && f.evidence.iter().any(|e| e.contains("VLAN 20"))
        );
        let mut fixed = t.clone();
        for e in &f.fix {
            crate::control::apply_edit(&mut fixed, e).unwrap();
        }
        assert_eq!(trace(&fixed, a, "pc2", None).unwrap().outcome, Outcome::Reached);
    }

    #[test]
    fn trunk_lacking_vlan() {
        let mut t = tpl("nordvik");
        let sw = id(&t, "nv-gbg");
        let r = id(&t, "r");
        let l = t.links_of(r).next().unwrap().id;
        end_mut(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20, 120]);
        let tr = trace(&t, id(&t, "k10"), "fil", None).unwrap();
        let f = find(&tr, Problem::VlanMismatch);
        assert!(f.message.contains("110"), "{}", f.message);
        let mut fixed = t.clone();
        for e in &f.fix {
            crate::control::apply_edit(&mut fixed, e).unwrap();
        }
        assert_eq!(
            trace(&fixed, id(&fixed, "k10"), "fil", None).unwrap().outcome,
            Outcome::Reached
        );
    }

    #[test]
    fn forwarding_off() {
        let mut t = routed();
        let r = id(&t, "r1");
        t.node_mut(r).unwrap().ns.forwarding = false;
        let tr = trace(&t, id(&t, "pc1"), "pc2", None).unwrap();
        let f = find(&tr, Problem::ForwardingOff);
        assert_eq!(f.node, Some(r));
        assert_eq!(tr.outcome, Outcome::Stopped { at: r });
        let Edit::SetDevice { forwarding, .. } = &f.fix[0] else {
            panic!()
        };
        assert_eq!(*forwarding, Some(true));
    }

    // ---- NAT ----

    #[test]
    fn nat_maskerar_ut_genom_wan() {
        let t = nat_net();
        let pc = id(&t, "pc1");
        let r = id(&t, "r1");
        let tr = trace(&t, pc, "srv1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        let nat = hop.nat.as_ref().expect("källNAT saknas");
        assert_eq!(nat.src, Some("203.0.113.1".parse().unwrap()));
        assert_eq!(nat.dst, None);
        assert!(
            hop.note.contains("källNAT 10.91.1.10 -> 203.0.113.1"),
            "{}",
            hop.note
        );
        // Datorn själv har kvar sin privata adress i modellen.
        assert!(report(&t, &tr).contains("källNAT"), "{}", report(&t, &tr));
    }

    #[test]
    fn nat_svarsvagen_gar_till_den_maskerade_adressen() {
        // Servern har ingen gateway och ingen rutt till det privata nätet: svaret når bara
        // fram eftersom källadressen är omskriven till routerns WAN-adress.
        let mut t = nat_net();
        let (pc, srv, r) = (id(&t, "pc1"), id(&t, "srv1"), id(&t, "r1"));
        t.node_mut(srv).unwrap().ns.gateway.clear();
        let tr = trace(&t, pc, "srv1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        // Utan NAT har svaret ingen väg tillbaka till 10.91.1.10.
        let rn = t.node_mut(r).unwrap();
        rn.ns.nat_iface.clear();
        rn.ns.firewall = false;
        let tr = trace(&t, pc, "srv1", None).unwrap();
        assert!(
            matches!(tr.outcome, Outcome::Stopped { at } if at == srv),
            "{:?}",
            tr.outcome
        );
        assert!(tr.findings.iter().any(|f| f.problem == Problem::NoReturnRoute));
    }

    #[test]
    fn nat_vidarebefordrar_port_till_intern_adress() {
        let mut t = nat_net();
        let r = id(&t, "r1");
        t.node_mut(r).unwrap().ns.forwards = vec![ForwardPort {
            proto: ForwardProto::Tcp,
            external: 8080,
            to: "10.91.1.10".into(),
            internal: 80,
        }];
        let srv = id(&t, "srv1");
        let tr = trace(&t, srv, "203.0.113.1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        assert_eq!(tr.hops.last().unwrap().node, id(&t, "pc1"));
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        let nat = hop.nat.as_ref().expect("DNAT saknas");
        assert_eq!(nat.dst, Some("10.91.1.10".parse().unwrap()));
        assert_eq!(nat.port, 8080);
        assert!(
            hop.note.contains("DNAT 203.0.113.1:8080 -> 10.91.1.10:80"),
            "{}",
            hop.note
        );
    }

    /// Brandväggen ser porten efter vidarebefordran, och bara den port som
    /// vidarebefordras når in.
    #[test]
    fn brandvaggen_ser_porten_efter_vidarebefordran() {
        use crate::wan::policy::Flow;
        for (rule, port, reached) in [(80, 8080, true), (8080, 8080, false), (80, 80, false)] {
            let (mut t, pc, r, srv) = fw_net();
            let wan: IpAddr = "203.0.113.1".parse().unwrap();
            for l in &mut t.links {
                for e in [&mut l.a, &mut l.b] {
                    if e.node == r && e.iface.name == "eth1" {
                        e.iface.addrs = vec![format!("{wan}/24")];
                    } else if e.node == srv {
                        e.iface.addrs = vec!["203.0.113.10/24".into()];
                    }
                }
            }
            t.node_mut(srv).unwrap().ns.gateway = wan.to_string();
            let ns = &mut t.node_mut(r).unwrap().ns;
            ns.nat_iface = "eth1".into();
            ns.forwards = vec![ForwardPort {
                proto: ForwardProto::Tcp,
                external: 8080,
                to: "10.92.1.10".into(),
                internal: 80,
            }];
            ns.firewall_rules[1] = FirewallRule {
                in_zone: "outside".into(),
                out_zone: "inside".into(),
                proto: FirewallProto::Tcp,
                port: rule,
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            };
            let flow = Some(Flow { udp: false, port });
            let tr = Tracer::new(&t).trace(srv, wan, None, flow);
            let at_pc = tr.outcome == Outcome::Reached && tr.hops.last().unwrap().node == pc;
            assert_eq!(at_pc, reached, "regel {rule}, port {port}: {}", report(&t, &tr));
        }
    }

    #[test]
    fn nat_utan_port_vidarebefordran_pekar_pa_det() {
        let t = nat_net();
        let srv = id(&t, "srv1");
        let tr = trace(&t, srv, "203.0.113.1", None).unwrap();
        // Routern svarar själv, men ingen tjänst bakom den nås.
        assert_eq!(tr.outcome, Outcome::Reached);
        assert_eq!(tr.hops.last().unwrap().node, id(&t, "r1"));
        let f = find(&tr, Problem::NotForwarded);
        assert!(f.message.contains("ingen port vidarebefordras"), "{}", f.message);
    }

    #[test]
    fn nat_brandvaggen_nekar_direkt_fran_wan() {
        let t = nat_net();
        let srv = id(&t, "srv1");
        let tr = trace(&t, srv, "10.91.1.10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: id(&t, "r1") });
        let f = find(&tr, Problem::Firewall);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(f.evidence.iter().any(|e| e.contains("ct status dnat")));
        // Utan standardbrandvägg går trafiken fram.
        let mut t2 = nat_net();
        let r = id(&t2, "r1");
        t2.node_mut(r).unwrap().ns.firewall = false;
        let tr = trace(&t2, id(&t2, "srv1"), "10.91.1.10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t2, &tr));
    }

    /// `nat_net` med bara IPv6 och NAT66. Servern har ingen gateway.
    fn nat6_net() -> Topology {
        let mut t = nat_net();
        for l in &mut t.links {
            for i in [&mut l.a.iface, &mut l.b.iface] {
                for a in &mut i.addrs {
                    *a = match a.as_str() {
                        "10.91.1.10/24" => "fd00:91:1::10/64",
                        "10.91.1.1/24" => "fd00:91:1::1/64",
                        "203.0.113.1/24" => "fd00:91:2::1/64",
                        _ => "fd00:91:2::10/64",
                    }
                    .into();
                }
            }
        }
        for n in &mut t.nodes {
            n.ns.disable_ipv6 = false;
            n.ns.gateway.clear();
        }
        let (pc, r) = (id(&t, "pc1"), id(&t, "r1"));
        t.node_mut(pc).unwrap().ns.gateway6 = "fd00:91:1::1".into();
        t.node_mut(r).unwrap().ns.nat66 = true;
        t
    }

    #[test]
    fn nat66_maskerar_och_svaret_hittar_tillbaka() {
        let mut t = nat6_net();
        let (pc, srv, r) = (id(&t, "pc1"), id(&t, "srv1"), id(&t, "r1"));
        let tr = trace(&t, pc, "fd00:91:2::10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        assert_eq!(
            hop.nat.as_ref().expect("källNAT saknas").src,
            Some("fd00:91:2::1".parse().unwrap())
        );
        assert!(hop.note.contains("källNAT fd00:91:1::10 -> fd00:91:2::1"));
        // Utan NAT66 har servern ingen väg tillbaka.
        t.node_mut(r).unwrap().ns.nat66 = false;
        let tr = trace(&t, pc, "fd00:91:2::10", None).unwrap();
        assert!(
            matches!(tr.outcome, Outcome::Stopped { at } if at == srv),
            "{:?}",
            tr.outcome
        );
    }

    #[test]
    fn nat66_vidarebefordrar_port_till_intern_ipv6_adress() {
        let mut t = nat6_net();
        let (srv, r) = (id(&t, "srv1"), id(&t, "r1"));
        t.node_mut(r).unwrap().ns.forwards = vec![ForwardPort {
            proto: ForwardProto::Tcp,
            external: 8080,
            to: "fd00:91:1::10".into(),
            internal: 80,
        }];
        for nat66 in [true, false] {
            t.node_mut(r).unwrap().ns.nat66 = nat66;
            // Utan NAT66 svarar datorn med sin egen adress; servern når den
            // bara direkt, så svaret måste ha en rutt.
            t.node_mut(srv).unwrap().ns.gateway6 = "fd00:91:2::1".into();
            let tr = trace(&t, srv, "fd00:91:2::1", None).unwrap();
            assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
            assert_eq!(tr.hops.last().unwrap().node, id(&t, "pc1"));
            let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
            assert_eq!(
                hop.nat.as_ref().expect("DNAT saknas").dst,
                Some("fd00:91:1::10".parse().unwrap())
            );
            assert!(
                hop.note
                    .contains("DNAT [fd00:91:2::1]:8080 -> [fd00:91:1::10]:80"),
                "{}",
                hop.note
            );
        }
    }

    // ---- brandväggens zoner och regler ----

    #[test]
    fn brandvaggens_regel_slapper_igenom_och_stoppar() {
        let (t, pc, r, srv) = fw_net();
        let tr = trace(&t, pc, "srv1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        let fw = hop.firewall.as_ref().expect("brandväggens avgörande saknas");
        assert_eq!((fw.rule, fw.action), (Some(1), FirewallAction::Allow));
        assert!(hop.note.contains("brandväggsregel 1 tillåter"), "{}", hop.note);
        // Trafik från WAN nekas av regel 2.
        let tr = trace(&t, srv, "pc1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: r });
        let f = find(&tr, Problem::Firewall);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(f.message.contains("brandväggsregel 2"), "{}", f.message);
        assert!(
            f.evidence
                .iter()
                .any(|e| e == "Regel 2: outside -> inside: neka, loggar"),
            "{:?}",
            f.evidence
        );
        let hop = tr.hops.last().unwrap();
        assert_eq!(hop.node, r);
        assert_eq!(hop.firewall.as_ref().and_then(|v| v.rule), Some(2));
    }

    #[test]
    fn svaret_slapps_igenom_som_etablerat() {
        let (t, _pc, r, srv) = fw_net();
        // Svaret på en förbindelse är etablerat, så brandväggens regler för
        // nya förbindelser prövas inte: trafik från WAN går igenom.
        let tr = trace_reply(&t, srv, "10.92.1.10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        assert!(
            !tr.findings.iter().any(|f| f.problem == Problem::Firewall),
            "{:#?}",
            tr.findings
        );
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        assert!(hop.firewall.is_none());
    }

    #[test]
    fn brandvaggens_zonepolicy_avgor_utan_regel() {
        let (mut t, pc, r, srv) = fw_net();
        t.node_mut(r).unwrap().ns.firewall_rules.clear();
        // Utan regel nekar zonen "outside" trafiken inifrån WAN.
        let tr = trace(&t, srv, "pc1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: r });
        let f = find(&tr, Problem::Firewall);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(
            f.message.contains("zonen \"outside\" har standardpolicyn neka"),
            "{}",
            f.message
        );
        // Zonen "inside" tillåter trafik ut (dess policy är tillåt).
        let tr = trace(&t, pc, "srv1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let hop = tr.hops.iter().find(|h| h.node == r).unwrap();
        assert!(hop.note.contains("zonen inside tillåter"), "{}", hop.note);
    }

    #[test]
    fn trafik_utan_zon_nekas_av_tabellen() {
        let (mut t, _pc, r, srv) = fw_net();
        let rn = t.node_mut(r).unwrap();
        rn.ns.firewall_rules.clear();
        // Bara zonen "inside" finns; trafiken in på eth1 hör inte till någon zon.
        rn.ns.firewall_zones.retain(|z| z.name == "inside");
        let tr = trace(&t, srv, "pc1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: r });
        let f = find(&tr, Problem::Firewall);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(f.message.contains("hör inte till någon zon"), "{}", f.message);
    }

    #[test]
    fn firewall_is_only_a_hypothesis() {
        let mut t = routed();
        let r = id(&t, "r1");
        t.node_mut(r).unwrap().ns.nft = "table inet f {\n chain forward {\n  type filter hook forward priority 0; policy drop;\n  ct state established accept\n }\n}".into();
        let tr = trace(&t, id(&t, "pc1"), "pc2", None).unwrap();
        let f = find(&tr, Problem::Firewall);
        assert_eq!(f.certainty, Certainty::Hypothesis);
        assert!(f.evidence.iter().any(|e| e.contains("policy drop")));
        assert_eq!(f.node, Some(r));
    }

    #[test]
    fn no_path_without_connection() {
        let mut t = Topology::default();
        let s1 = named(&mut t, Switch, "br1");
        let s2 = named(&mut t, Switch, "br2");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        cable(&mut t, s1, a, "10.0.0.1/24");
        cable(&mut t, s2, b, "10.0.0.2/24");
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert!(has(&tr, Problem::NoPath));
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
        // Ingen enhet har adressen alls.
        let tr = trace(&t, a, "10.0.0.77", None).unwrap();
        assert!(has(&tr, Problem::NoPath));
    }

    #[test]
    fn no_return_route() {
        let mut t = routed();
        let b = id(&t, "pc2");
        t.node_mut(b).unwrap().ns.gateway.clear();
        let tr = trace(&t, id(&t, "pc1"), "pc2", None).unwrap();
        let f = find(&tr, Problem::NoReturnRoute);
        assert_eq!(f.node, Some(b));
        assert!(f.message.starts_with("Svarsvägen"));
        assert_eq!(tr.outcome, Outcome::Stopped { at: b });
        assert!(f.fix_text.contains("10.0.2.1"));
    }

    #[test]
    fn static_route_via_router_chain() {
        let mut t = Topology::default();
        let a = named(&mut t, Pc, "pc1");
        let r1 = named(&mut t, Router, "r1");
        let r2 = named(&mut t, Router, "r2");
        let b = named(&mut t, Pc, "pc2");
        let l1 = cable(&mut t, a, r1, "10.1.0.1/24");
        let _ = l1;
        // pc1(b-sida är r1): ge pc1-sidan adress.
        t.link_mut(l1).unwrap().a.iface.addrs = vec!["10.1.0.10/24".into()];
        cable(&mut t, r1, r2, "10.9.0.2/30");
        let m = t.links.last().unwrap().id;
        t.link_mut(m).unwrap().a.iface.addrs = vec!["10.9.0.1/30".into()];
        cable(&mut t, r2, b, "10.2.0.10/24");
        let m = t.links.last().unwrap().id;
        t.link_mut(m).unwrap().a.iface.addrs = vec!["10.2.0.1/24".into()];
        t.node_mut(a).unwrap().ns.gateway = "10.1.0.1".into();
        t.node_mut(b).unwrap().ns.gateway = "10.2.0.1".into();
        t.node_mut(r2).unwrap().ns.gateway = "10.9.0.1".into();
        // r1 saknar rutten till 10.2.0.0/24.
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert_eq!(find(&tr, Problem::MissingRoute).node, Some(r1));
        t.node_mut(r1).unwrap().ns.routes = vec![crate::model::Route {
            dest: "10.2.0.0/24".into(),
            via: "10.9.0.2".into(),
            dev: String::new(),
            vrf: String::new(),
        }];
        let tr = trace(&t, a, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        assert_eq!(tr.hops.len(), 4);
        assert!(
            tr.hops[1].note.contains("10.2.0.0/24 via 10.9.0.2"),
            "{}",
            tr.hops[1].note
        );
    }

    #[test]
    fn loop_is_detected() {
        let mut t = Topology::default();
        let r1 = named(&mut t, Router, "r1");
        let r2 = named(&mut t, Router, "r2");
        let a = named(&mut t, Pc, "pc1");
        let l = cable(&mut t, r1, r2, "10.9.0.2/30");
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.9.0.1/30".into()];
        let l2 = cable(&mut t, a, r1, "10.1.0.1/24");
        t.link_mut(l2).unwrap().a.iface.addrs = vec!["10.1.0.10/24".into()];
        t.node_mut(a).unwrap().ns.gateway = "10.1.0.1".into();
        t.node_mut(r1).unwrap().ns.gateway = "10.9.0.2".into();
        t.node_mut(r2).unwrap().ns.gateway = "10.9.0.1".into();
        let tr = trace(&t, a, "8.8.8.8", None).unwrap();
        assert!(tr.hops.len() > 4);
        assert!(tr.findings.iter().any(|f| f.message.contains("slinga")));
    }

    // ---- avläst tillstånd ----

    #[test]
    fn live_iface_down_trumps_model() {
        let (t, _, a, ..) = lan();
        let mut live = live_of(&t);
        live.ns.get_mut("pc1").unwrap().links[0].admin_up = false;
        live.ns.get_mut("pc1").unwrap().links[0].oper_up = false;
        let tr = trace(&t, a, "pc2", Some(&live)).unwrap();
        let f = find(&tr, Problem::IfaceDown);
        assert_eq!(f.certainty, Certainty::Verified);
        assert!(
            f.evidence.iter().any(|e| e == "eth0: state DOWN"),
            "{:?}",
            f.evidence
        );
        assert_eq!(tr.outcome, Outcome::Stopped { at: a });
    }

    #[test]
    fn live_missing_namespace() {
        let t = routed();
        let mut live = live_of(&t);
        live.ns.remove("r1");
        live.missing_ns.push("r1".into());
        let tr = trace(&t, id(&t, "pc1"), "pc2", Some(&live)).unwrap();
        let f = find(&tr, Problem::NotBuilt);
        assert_eq!(f.node, Some(id(&t, "r1")));
        assert_eq!(tr.outcome, Outcome::Stopped { at: id(&t, "r1") });
    }

    #[test]
    fn live_route_missing_in_kernel() {
        let t = routed();
        let mut live = live_of(&t);
        live.ns
            .get_mut("pc1")
            .unwrap()
            .routes
            .retain(|r| r.dst != "default");
        let tr = trace(&t, id(&t, "pc1"), "pc2", Some(&live)).unwrap();
        let f = find(&tr, Problem::NotBuilt);
        assert!(
            f.evidence.iter().any(|e| e.contains("default via 10.0.1.1")),
            "{:?}",
            f.evidence
        );
        assert!(!has(&tr, Problem::MissingRoute));
    }

    #[test]
    fn live_forwarding_off() {
        let t = routed();
        let mut live = live_of(&t);
        live.ns.get_mut("r1").unwrap().forwarding = Some(false);
        let tr = trace(&t, id(&t, "pc1"), "pc2", Some(&live)).unwrap();
        let f = find(&tr, Problem::ForwardingOff);
        assert!(f.evidence.iter().any(|e| e.contains("ip_forward = 0")));
    }

    #[test]
    fn live_address_differs_from_model() {
        let (t, _, a, ..) = lan();
        let mut live = live_of(&t);
        live.ns.get_mut("pc2").unwrap().links[0].addrs = vec!["192.168.1.99/24".into()];
        let tr = trace(&t, a, "192.168.1.99", Some(&live)).unwrap();
        // Verkligheten vinner: pc2 hittas på sin riktiga adress, och skillnaden är ett fynd.
        assert!(
            has(&tr, Problem::NotBuilt) || tr.outcome == Outcome::Reached,
            "{:#?}",
            tr.findings
        );
        let all = troubleshoot(&t, Some(&live));
        assert!(
            all.iter()
                .any(|f| f.problem == Problem::NotBuilt
                    && f.evidence.iter().any(|e| e.contains("192.168.1.99")))
        );
    }

    // ---- DHCP ----

    fn dhcp_net() -> Topology {
        let mut t = Topology::default();
        let sw = named(&mut t, Switch, "br0");
        let r = named(&mut t, Router, "r1");
        let a = named(&mut t, Pc, "pc1");
        let lr = cable(&mut t, sw, r, "192.168.10.1/24");
        let la = cable(&mut t, sw, a, "");
        end_mut(&mut t, la, a).dhcp = true;
        let _ = lr;
        t.node_mut(r).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: "192.168.10.100".into(),
            pool_end: "192.168.10.150".into(),
            gateway: "192.168.10.1".into(),
            ..Default::default()
        }];
        t
    }

    #[test]
    fn dhcp_client_assumes_pool_address() {
        let t = dhcp_net();
        let tr = trace(&t, id(&t, "pc1"), "r1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let f = tr
            .findings
            .iter()
            .find(|f| f.certainty == Certainty::Hypothesis && f.message.contains("DHCP"))
            .unwrap();
        assert!(f.message.contains("192.168.10.100/24"));
        // Den antagna gatewayen från servern används.
        let (ip, _) = resolve_target(&t, "r1").unwrap();
        assert_eq!(ip, "192.168.10.1");
    }

    #[test]
    fn dhcp_client_uses_live_address() {
        let t = dhcp_net();
        let mut live = live_of(&t);
        live.ns.get_mut("pc1").unwrap().links[0].addrs = vec!["192.168.10.123/24".into()];
        live.ns.get_mut("pc1").unwrap().routes.push(RouteEntry {
            dst: "192.168.10.0/24".into(),
            via: String::new(),
            dev: "eth0".into(),
            proto: "kernel".into(),
            kind: RouteKind::Connected,
            src: String::new(),
            metric: None,
            table: "main".into(),
        });
        let tr = trace(&t, id(&t, "r1"), "192.168.10.123", Some(&live)).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        assert!(!tr.findings.iter().any(|f| f.message.contains("antar")));
    }

    #[test]
    fn dhcp_client_by_name_uses_live_lease() {
        let t = dhcp_net();
        let mut live = live_of(&t);
        live.ns.get_mut("pc1").unwrap().links[0].addrs = vec!["192.168.10.123/24".into()];
        let (ip, node) = resolve_target_live(&t, "pc1", Some(&live)).unwrap();
        assert_eq!(ip, "192.168.10.123");
        assert_eq!(node, Some(id(&t, "pc1")));
        assert_ne!(resolve_target(&t, "pc1").unwrap().0, "192.168.10.123");
    }

    #[test]
    fn dhcp_without_server_is_reported() {
        let mut t = dhcp_net();
        let r = id(&t, "r1");
        t.node_mut(r).unwrap().ns.dhcp_servers.clear();
        let f = troubleshoot(&t, None);
        assert!(
            f.iter()
                .any(|f| f.problem == Problem::NoAddress && f.message.contains("DHCP")),
            "{f:#?}"
        );
    }

    // ---- troubleshoot ----

    #[test]
    fn clean_templates_have_no_verified_findings() {
        for id in ["01a", "01b", "02a", "nordvik"] {
            let t = tpl(id);
            let f = troubleshoot(&t, None);
            assert!(
                !f.iter().any(|f| f.certainty == Certainty::Verified),
                "{id}: {f:#?}"
            );
        }
    }

    #[test]
    fn troubleshoot_finds_several_problems() {
        let mut t = routed();
        let (a, r) = (id(&t, "pc1"), id(&t, "r1"));
        t.node_mut(a).unwrap().ns.gateway = "10.0.9.1".into();
        t.node_mut(r).unwrap().ns.forwarding = false;
        let l = t.links_of(id(&t, "pc2")).next().unwrap().id;
        let pc2 = id(&t, "pc2");
        end_mut(&mut t, l, pc2).up = false;
        let f = troubleshoot(&t, None);
        let kinds: Vec<Problem> = f.iter().map(|f| f.problem).collect();
        for p in [Problem::WrongGateway, Problem::ForwardingOff, Problem::IfaceDown] {
            assert!(kinds.contains(&p), "{p:?} saknas: {kinds:?}");
        }
        // Verifierade först.
        let first_hyp = f
            .iter()
            .position(|f| f.certainty == Certainty::Hypothesis)
            .unwrap_or(f.len());
        assert!(
            f[first_hyp..]
                .iter()
                .all(|f| f.certainty == Certainty::Hypothesis)
        );
    }

    #[test]
    fn troubleshoot_mask_and_vlan_island() {
        let (mut t, _, _, _, _, lb) = lan();
        t.link_mut(lb).unwrap().b.iface.addrs = vec!["192.168.2.5/24".into()];
        assert!(
            troubleshoot(&t, None)
                .iter()
                .any(|f| f.problem == Problem::WrongMask)
        );

        let mut t = Topology::default();
        let sw = named(&mut t, OvsSwitch, "sw0");
        let a = named(&mut t, Pc, "pc1");
        let b = named(&mut t, Pc, "pc2");
        let la = cable(&mut t, sw, a, "10.0.0.1/24");
        let lb = cable(&mut t, sw, b, "10.0.0.2/24");
        end_mut(&mut t, la, sw).vlan = VlanMode::Access(10);
        end_mut(&mut t, lb, sw).vlan = VlanMode::Access(20);
        assert!(
            troubleshoot(&t, None)
                .iter()
                .any(|f| f.problem == Problem::VlanMismatch)
        );
    }

    fn port_security_live(
        t: &Topology,
        sw: NodeId,
        iface: &str,
        up: bool,
        violations: u64,
        log: Option<crate::portsecurity::Violation>,
    ) -> LiveState {
        use crate::inspect::PortSecurityLive;
        use crate::portsecurity::PortState;
        let mut live = LiveState::default();
        let mut ps = PortSecurityLive::default();
        ps.ports.insert(
            iface.into(),
            PortState {
                learned: vec![],
                violations,
            },
        );
        if let Some(l) = log {
            ps.log.insert(iface.into(), vec![l]);
        }
        live.port_security.insert(t.node(sw).unwrap().name.clone(), ps);
        live.ns.insert(
            "".into(),
            NsState {
                links: vec![LinkInfo {
                    link_local: Vec::new(),
                    name: iface.into(),
                    admin_up: up,
                    oper_up: up,
                    addrs: vec![],
                    mtu: 1500,
                    mac: String::new(),
                    master: String::new(),
                }],
                ..Default::default()
            },
        );
        live
    }

    #[test]
    fn troubleshoot_reports_port_security_shutdown() {
        let (mut t, sw, _, _, la, _) = lan();
        end_mut(&mut t, la, sw).port_security = Some(PortSecurity {
            violation: PortSecurityAction::Shutdown,
            ..PortSecurity::default()
        });
        let live = port_security_live(
            &t,
            sw,
            "v-pc1",
            false,
            1,
            Some(crate::portsecurity::Violation {
                time: "12.5".into(),
                text: "natlabb ps v-pc1 IN=v-pc1 OUT=v-pc2 MACSRC=02:00:00:00:00:99".into(),
            }),
        );
        let f = troubleshoot(&t, Some(&live));
        let ps = find_in(&f, Problem::PortSecurity);
        assert_eq!(ps.certainty, Certainty::Verified);
        assert_eq!(ps.node, Some(sw));
        assert!(ps.message.contains("v-pc1") && ps.message.contains("02:00:00:00:00:99"));
        assert!(ps.evidence.iter().any(|e| e.contains("1 överträdelse")));
        // Förslaget lägger adressen bland de tillåtna.
        assert!(
            matches!(&ps.fix[0], Edit::SetInterface { port_security_allowed: Some(a), .. }
                if a == &["02:00:00:00:00:99"])
        );

        // En port som är uppe är inte stängd av port security.
        let live = port_security_live(&t, sw, "v-pc1", true, 3, None);
        assert!(
            troubleshoot(&t, Some(&live))
                .iter()
                .all(|f| f.problem != Problem::PortSecurity)
        );
        // Utan överträdelser kan porten ha stängts av något annat.
        let live = port_security_live(&t, sw, "v-pc1", false, 0, None);
        assert!(
            troubleshoot(&t, Some(&live))
                .iter()
                .all(|f| f.problem != Problem::PortSecurity)
        );
        // Åtgärden "begränsa" stänger inte av porten.
        end_mut(&mut t, la, sw).port_security = Some(PortSecurity {
            violation: PortSecurityAction::Restrict,
            ..PortSecurity::default()
        });
        let live = port_security_live(&t, sw, "v-pc1", false, 3, None);
        assert!(
            troubleshoot(&t, Some(&live))
                .iter()
                .all(|f| f.problem != Problem::PortSecurity)
        );
    }

    fn find_in(f: &[Finding], p: Problem) -> &Finding {
        f.iter()
            .find(|f| f.problem == p)
            .unwrap_or_else(|| panic!("saknar {p:?}: {f:#?}"))
    }

    #[test]
    fn troubleshoot_live_not_built() {
        let t = routed();
        let live = LiveState {
            missing_ns: t
                .nodes
                .iter()
                .filter(|n| n.creates_netns())
                .map(|n| n.name.clone())
                .collect(),
            ..Default::default()
        };
        let f = troubleshoot(&t, Some(&live));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].problem, Problem::NotBuilt);
        assert!(f[0].message.contains("inte byggt"));
    }

    #[test]
    fn troubleshoot_no_address() {
        let (mut t, _, _, _, la, _) = lan();
        t.link_mut(la).unwrap().b.iface.addrs.clear();
        let f = troubleshoot(&t, None);
        assert!(
            f.iter()
                .any(|f| f.problem == Problem::NoAddress && f.fix == vec![Edit::AutoAddress])
        );
    }

    // ---- mål och rapporter ----

    #[test]
    fn resolve_targets() {
        let t = tpl("nordvik");
        assert_eq!(
            resolve_target(&t, "fil").unwrap(),
            ("10.10.110.10".into(), Some(id(&t, "fil")))
        );
        assert_eq!(
            resolve_target(&t, " 10.10.120.10 ").unwrap(),
            ("10.10.120.10".into(), Some(id(&t, "eko")))
        );
        assert_eq!(resolve_target(&t, "8.8.8.8").unwrap(), ("8.8.8.8".into(), None));
        assert!(resolve_target(&t, "finns-inte").is_err());
        let (t2, ..) = {
            let mut t = Topology::default();
            let a = named(&mut t, Pc, "tom");
            (t, a)
        };
        assert!(
            resolve_target(&t2, "tom")
                .unwrap_err()
                .to_string()
                .contains("ingen adress")
        );
    }

    #[test]
    fn vm_and_azure_guests_are_targets() {
        let mut t = Topology::default();
        let sw = named(&mut t, Switch, "br0");
        let a = named(&mut t, Pc, "pc1");
        let v = named(&mut t, Vm, "vm1");
        cable(&mut t, sw, a, "10.0.0.1/24");
        t.add_link(sw, v);
        t.node_mut(v).unwrap().vm.addrs = vec!["10.0.0.2/24".into()];
        assert_eq!(resolve_target(&t, "vm1").unwrap().0, "10.0.0.2");
        let tr = trace(&t, a, "vm1", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let back = trace(&t, v, "pc1", None).unwrap();
        assert_eq!(back.outcome, Outcome::Reached);
    }

    #[test]
    fn reports_are_readable() {
        let mut t = routed();
        let a = id(&t, "pc1");
        t.node_mut(a).unwrap().ns.gateway.clear();
        let tr = trace(&t, a, "pc2", None).unwrap();
        let text = report(&t, &tr);
        assert!(text.contains("Väg från pc1 till 10.0.2.10: pc1\n"), "{text}");
        assert!(text.contains("stannar vid pc1"));
        assert!(text.contains("[verifierat]"));
        assert!(text.contains("Underlag:") && text.contains("Förslag:"));
        let ok = routed();
        let tr = trace(&ok, id(&ok, "pc1"), "pc2", None).unwrap();
        let text = report(&ok, &tr);
        assert!(
            text.contains("pc1 (eth0) -> r1 (eth0 -> eth1) -> pc2 (eth0)"),
            "{text}"
        );
        assert!(text.contains("kommer fram"));
        t.node_mut(a).unwrap().ns.gateway = "10.0.9.1".into();
        let f = troubleshoot(&t, None);
        let text = report_findings(&t, &f);
        assert!(
            text.contains("verifierade") && text.contains("[verifierat]"),
            "{text}"
        );
        assert_eq!(report_findings(&ok, &[]), "Inga fel hittades.\n");
    }

    #[test]
    fn dhcp_template_with_relay_traces() {
        let t = tpl("dhcp");
        for (a, b) in [("pc20a", "dhcp1"), ("pc10a", "pc20a"), ("pc10a", "r1")] {
            let tr = trace(&t, id(&t, a), b, None).unwrap();
            assert_eq!(tr.outcome, Outcome::Reached, "{a}->{b}: {}", report(&t, &tr));
            assert!(no_verified(&tr), "{a}->{b}: {:#?}", tr.findings);
        }
        let f = troubleshoot(&t, None);
        assert!(!f.iter().any(|f| f.certainty == Certainty::Verified), "{f:#?}");
    }

    #[test]
    fn router_on_a_stick_subinterface_addresses_are_used() {
        // Egen router på en pinne: två VLAN, en datorer i varje.
        let mut t = Topology::default();
        let sw = named(&mut t, OvsSwitch, "sw0");
        let r = named(&mut t, Router, "r1");
        let a = named(&mut t, Pc, "pc10");
        let b = named(&mut t, Pc, "pc20");
        let lr = t.add_link(sw, r);
        end_mut(&mut t, lr, sw).vlan = VlanMode::Trunk(vec![10, 20]);
        end_mut(&mut t, lr, r).name = "eth0".into();
        end_mut(&mut t, lr, r).vlans = vec![
            SubIface {
                down: false,
                vid: 10,
                addrs: vec!["10.0.10.1/24".into()],
                mtu: None,
                vrf: String::new(),
            },
            SubIface {
                down: false,
                vid: 20,
                addrs: vec!["10.0.20.1/24".into()],
                mtu: None,
                vrf: String::new(),
            },
        ];
        let la = cable(&mut t, sw, a, "10.0.10.10/24");
        let lb = cable(&mut t, sw, b, "10.0.20.10/24");
        end_mut(&mut t, la, sw).vlan = VlanMode::Access(10);
        end_mut(&mut t, lb, sw).vlan = VlanMode::Access(20);
        t.node_mut(a).unwrap().ns.gateway = "10.0.10.1".into();
        t.node_mut(b).unwrap().ns.gateway = "10.0.20.1".into();
        let tr = trace(&t, a, "pc20", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        assert!(report(&t, &tr).contains("r1 (eth0.10 -> eth0.20)"));
    }

    /// pc1 - gw1 ==tunnel== gw2 - pc2, med samma motor på båda gatewayerna.
    fn vpn_net(engine: ServiceEngine) -> (Topology, NodeId, NodeId, NodeId, NodeId) {
        let mut t = Topology::default();
        let pc1 = named(&mut t, Pc, "pc1");
        let gw1 = named(&mut t, Router, "gw1");
        let gw2 = named(&mut t, Router, "gw2");
        let pc2 = named(&mut t, Pc, "pc2");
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
        end_mut(&mut t, l1, pc1).addrs = vec!["10.20.0.10/24".into()];
        end_mut(&mut t, l1, gw1).addrs = vec!["10.20.0.1/24".into()];
        let l2 = t.add_link(gw1, gw2);
        end_mut(&mut t, l2, gw1).addrs = vec!["10.0.0.1/24".into()];
        end_mut(&mut t, l2, gw2).addrs = vec!["10.0.0.2/24".into()];
        let l3 = t.add_link(gw2, pc2);
        end_mut(&mut t, l3, gw2).addrs = vec!["10.30.0.1/24".into()];
        end_mut(&mut t, l3, pc2).addrs = vec!["10.30.0.10/24".into()];
        (t, pc1, gw1, gw2, pc2)
    }

    #[test]
    fn vpn_tunneln_kapslar_in_och_packar_upp() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (t, pc1, gw1, gw2, _) = vpn_net(engine);
            let tr = trace(&t, pc1, "pc2", None).unwrap();
            assert_eq!(tr.outcome, Outcome::Reached, "{engine:?}: {}", report(&t, &tr));
            let enc = tr
                .hops
                .iter()
                .find(|h| h.node == gw1)
                .and_then(|h| h.tunnel.clone())
                .unwrap_or_else(|| panic!("{engine:?}: ingen inkapsling: {:#?}", tr.hops));
            assert_eq!(enc.action, TunnelAction::Encap);
            assert_eq!(
                (enc.local, enc.remote),
                ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap())
            );
            assert_eq!(enc.port, engine.port());
            let dec = tr
                .hops
                .iter()
                .find(|h| h.node == gw2)
                .and_then(|h| h.tunnel.clone())
                .unwrap_or_else(|| panic!("{engine:?}: ingen avkapsling: {:#?}", tr.hops));
            assert_eq!(dec.action, TunnelAction::Decap);
            assert!(tr.hops.iter().any(|h| h.note.contains("tunneln till gw2")));
        }
    }

    #[test]
    fn ipsec_tunneln_kapslar_in_i_esp_och_packar_upp() {
        let (t, pc1, gw1, gw2, _) = vpn_net(ServiceEngine::Strongswan);
        let tr = trace(&t, pc1, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{}", report(&t, &tr));
        let enc = tr
            .hops
            .iter()
            .find(|h| h.node == gw1)
            .and_then(|h| h.tunnel.clone())
            .unwrap_or_else(|| panic!("ingen inkapsling: {:#?}", tr.hops));
        assert_eq!(enc.action, TunnelAction::Encap);
        assert_eq!(enc.engine, ServiceEngine::Strongswan);
        // ESP har ingen port och inget tunnelgränssnitt.
        assert_eq!((enc.port, enc.iface.as_str()), (0, ""));
        assert_eq!(
            (enc.local, enc.remote),
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap())
        );
        let dec = tr
            .hops
            .iter()
            .find(|h| h.node == gw2)
            .and_then(|h| h.tunnel.clone())
            .unwrap_or_else(|| panic!("ingen avkapsling: {:#?}", tr.hops));
        assert_eq!(dec.action, TunnelAction::Decap);
        assert!(tr.hops.iter().any(|h| h.note.contains("tunneln till gw2")));
    }

    #[test]
    fn ipsec_nat_som_inte_ar_bakom_gatewayn_pekar_pa_tunneln() {
        let (mut t, pc1, gw1, gw2, _) = vpn_net(ServiceEngine::Strongswan);
        t.node_mut(gw2).unwrap().ns.services[0].vpn_networks.clear();
        let tr = trace(&t, pc1, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: gw1 }, "{}", report(&t, &tr));
        let f = find(&tr, Problem::MissingRoute);
        assert!(
            f.message
                .contains("har inte 10.30.0.0/24 bland näten bakom gatewayn"),
            "{f:#?}"
        );
        assert_eq!(f.node, Some(gw2));
        // Den egna sidan utan nätet skyddar inte trafiken därifrån.
        let (mut t, _, gw1, _, _) = vpn_net(ServiceEngine::Strongswan);
        t.node_mut(gw1).unwrap().ns.services[0].vpn_networks.clear();
        let all = troubleshoot(&t, None);
        let f = all
            .iter()
            .find(|f| f.problem == Problem::MissingRoute && f.node == Some(gw1))
            .unwrap_or_else(|| panic!("{all:#?}"));
        assert!(f.message.contains("skyddas inte av IPsec-tunneln"), "{f:#?}");
    }

    #[test]
    fn ipsec_och_wireguard_ger_olika_motorer() {
        for flip in [false, true] {
            let (mut t, pc1, gw1, gw2, _) = vpn_net(ServiceEngine::Strongswan);
            let other = if flip { gw1 } else { gw2 };
            t.node_mut(other).unwrap().ns.services[0].engine = ServiceEngine::Wireguard;
            let tr = trace(&t, pc1, "pc2", None).unwrap();
            assert_eq!(tr.outcome, Outcome::Stopped { at: gw1 }, "flip={flip}");
            assert!(has(&tr, Problem::VpnKey), "flip={flip}: {:#?}", tr.findings);
            // Felsökningen rapporterar paret en gång.
            let all = troubleshoot(&t, None);
            let n = all.iter().filter(|f| f.problem == Problem::VpnKey).count();
            assert_eq!(n, 1, "flip={flip}: {all:#?}");
        }
    }

    #[test]
    fn ipsec_olika_nycklar_och_forslag_rapporteras() {
        let (mut t, _, gw1, gw2, _) = vpn_net(ServiceEngine::Strongswan);
        assert!(
            !troubleshoot(&t, None)
                .iter()
                .any(|f| f.problem == Problem::VpnKey)
        );
        t.node_mut(gw1).unwrap().ns.services[0].ipsec_psk = "aaaaaaaa1".into();
        t.node_mut(gw2).unwrap().ns.services[0].ipsec_psk = "bbbbbbbb1".into();
        t.node_mut(gw2).unwrap().ns.services[0].ipsec_proposal = "aes128-sha1-modp1024".into();
        let all = troubleshoot(&t, None);
        let f = all
            .iter()
            .find(|f| f.problem == Problem::VpnKey)
            .unwrap_or_else(|| panic!("{all:#?}"));
        assert_eq!(f.node, Some(gw1));
        assert!(f.message.contains("olika IPsec-inställningar"), "{f:#?}");
        assert_eq!(f.evidence.len(), 2, "{f:#?}");
    }

    #[test]
    fn ipsec_utganget_certifikat_rapporteras() {
        let (mut t, _, gw1, gw2, ..) = vpn_net(ServiceEngine::Strongswan);
        for id in [gw1, gw2] {
            t.node_mut(id).unwrap().ns.services[0].ipsec_auth = crate::model::IpsecAuth::Certificate;
        }
        t.node_mut(gw2).unwrap().ns.services[0].ipsec_cert = crate::model::IpsecCert::Expired;
        let found = troubleshoot(&t, None);
        assert!(
            found
                .iter()
                .any(|f| f.message.contains("blir aldrig uppe") && f.message.contains("gått ut")),
            "{found:#?}"
        );
    }

    #[test]
    fn ipsec_live_sa_visar_om_tunneln_ar_uppe() {
        use crate::inspect::IpsecLive;
        let (t, _, gw1, _, _) = vpn_net(ServiceEngine::Strongswan);
        let down = |state: IpsecLive| {
            let mut live = LiveState::default();
            live.ipsec.insert("gw1".into(), state.clone());
            live.ipsec.insert("gw2".into(), state);
            troubleshoot(&t, Some(&live))
                .into_iter()
                .filter(|f| f.problem == Problem::VpnDown)
                .collect::<Vec<_>>()
        };
        let f = down(IpsecLive::default());
        assert!(
            f.iter().any(|f| f.message.contains("charon i gw1 svarar inte")),
            "{f:#?}"
        );
        let f = down(IpsecLive {
            running: true,
            ike: 0,
            child: 0,
            reason: None,
        });
        assert!(
            f.iter().any(|f| f.message.contains("ingen IKE-SA är uppe")),
            "{f:#?}"
        );
        assert_eq!(f[0].node, Some(gw1));
        let f = down(IpsecLive {
            running: true,
            ike: 1,
            child: 0,
            reason: None,
        });
        assert!(f.iter().any(|f| f.message.contains("ingen CHILD-SA")), "{f:#?}");
        let f = down(IpsecLive {
            running: true,
            ike: 1,
            child: 1,
            reason: None,
        });
        assert!(f.is_empty(), "{f:#?}");
    }

    #[test]
    fn vpn_utan_rutt_pekar_pa_tunneln() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (mut t, pc1, gw1, gw2, _) = vpn_net(engine);
            t.node_mut(gw2).unwrap().ns.services[0].vpn_networks.clear();
            let tr = trace(&t, pc1, "pc2", None).unwrap();
            assert_eq!(
                tr.outcome,
                Outcome::Stopped { at: gw1 },
                "{engine:?}: {}",
                report(&t, &tr)
            );
            let f = find(&tr, Problem::MissingRoute);
            assert!(
                f.message.contains("routar inte 10.30.0.0/24 genom tunneln"),
                "{engine:?}: {f:#?}"
            );
            assert_eq!(f.node, Some(gw2));
            let all = troubleshoot(&t, None);
            assert!(
                all.iter()
                    .any(|f| f.problem == Problem::MissingRoute && f.node == Some(gw2)),
                "{engine:?}: {all:#?}"
            );
        }
    }

    #[test]
    fn vpn_olika_motorer_ger_nycklar_som_inte_matchar() {
        let (mut t, pc1, gw1, gw2, _) = vpn_net(ServiceEngine::Wireguard);
        t.node_mut(gw2).unwrap().ns.services[0].engine = ServiceEngine::Openvpn;
        let tr = trace(&t, pc1, "pc2", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Stopped { at: gw1 });
        let f = find(&tr, Problem::VpnKey);
        assert!(f.message.contains("nycklarna matchar inte"), "{f:#?}");
        let all = troubleshoot(&t, None);
        assert!(all.iter().any(|f| f.problem == Problem::VpnKey), "{all:#?}");
    }

    #[test]
    fn vpn_utan_tunneladress_ar_inte_uppe() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (mut t, pc1, gw1, _, _) = vpn_net(engine);
            t.node_mut(gw1).unwrap().ns.services[0].vpn_address = "fel".into();
            let tr = trace(&t, pc1, "pc2", None).unwrap();
            assert_eq!(tr.outcome, Outcome::Stopped { at: gw1 });
            assert!(has(&tr, Problem::VpnDown), "{engine:?}: {:#?}", tr.findings);
            let all = troubleshoot(&t, None);
            assert!(
                all.iter().any(|f| f.problem == Problem::VpnDown),
                "{engine:?}: {all:#?}"
            );
        }
    }

    fn live_link(name: &str, addr: &str) -> LinkInfo {
        LinkInfo {
            link_local: Vec::new(),
            name: name.into(),
            admin_up: true,
            oper_up: true,
            addrs: vec![addr.into()],
            mtu: 1500,
            mac: "02:00:00:00:00:01".into(),
            master: String::new(),
        }
    }

    fn live_route(dst: &str, via: &str, dev: &str, kind: RouteKind) -> RouteEntry {
        RouteEntry {
            dst: dst.into(),
            via: via.into(),
            dev: dev.into(),
            proto: "kernel".into(),
            kind,
            src: String::new(),
            metric: None,
            table: "main".into(),
        }
    }

    /// Ett avläst nät där båda tunnlarna är uppe (`wg0`/`tun0` finns).
    fn vpn_live(engine: ServiceEngine) -> LiveState {
        let iface = if engine == ServiceEngine::Openvpn {
            "tun0"
        } else {
            "wg0"
        };
        use RouteKind::{Connected, Static};
        let mut live = LiveState::default();
        live.ns.insert(
            "pc1".into(),
            NsState {
                links: vec![live_link("eth0", "10.20.0.10/24")],
                routes: vec![
                    live_route("default", "10.20.0.1", "eth0", Static),
                    live_route("10.20.0.0/24", "", "eth0", Connected),
                ],
                ..Default::default()
            },
        );
        for (name, eth0, eth1, wg, lan0, lan1, behind) in [
            (
                "gw1",
                "10.20.0.1/24",
                "10.0.0.1/24",
                "10.99.0.1/24",
                "10.20.0.0/24",
                "10.0.0.0/24",
                "10.30.0.0/24",
            ),
            (
                "gw2",
                "10.0.0.2/24",
                "10.30.0.1/24",
                "10.99.0.2/24",
                "10.0.0.0/24",
                "10.30.0.0/24",
                "10.20.0.0/24",
            ),
        ] {
            live.ns.insert(
                name.into(),
                NsState {
                    links: vec![
                        live_link("eth0", eth0),
                        live_link("eth1", eth1),
                        live_link(iface, wg),
                    ],
                    routes: vec![
                        live_route(lan0, "", "eth0", Connected),
                        live_route(lan1, "", "eth1", Connected),
                        live_route(behind, "", iface, Static),
                    ],
                    forwarding: Some(true),
                    ..Default::default()
                },
            );
        }
        live.ns.insert(
            "pc2".into(),
            NsState {
                links: vec![live_link("eth0", "10.30.0.10/24")],
                routes: vec![
                    live_route("default", "10.30.0.1", "eth0", Static),
                    live_route("10.30.0.0/24", "", "eth0", Connected),
                ],
                ..Default::default()
            },
        );
        // Bara WireGuard har publika nycklar som går att jämföra.
        if engine == ServiceEngine::Wireguard {
            use crate::inspect::VpnLive;
            for (name, key, peer) in [("gw1", "nyckel-1", "nyckel-2"), ("gw2", "nyckel-2", "nyckel-1")] {
                live.vpn.insert(
                    name.into(),
                    VpnLive {
                        public_key: key.into(),
                        peers: vec![peer.into()],
                    },
                );
            }
        }
        live
    }

    #[test]
    fn vpn_live_rutt_genom_wg0_kapslas_in() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (t, pc1, gw1, gw2, _) = vpn_net(engine);
            let live = vpn_live(engine);
            let tr = trace(&t, pc1, "pc2", Some(&live)).unwrap();
            assert_eq!(tr.outcome, Outcome::Reached, "{engine:?}: {}", report(&t, &tr));
            let enc = tr
                .hops
                .iter()
                .find(|h| h.node == gw1)
                .and_then(|h| h.tunnel.clone())
                .expect("ingen inkapsling i det avlästa nätet");
            assert_eq!(enc.action, TunnelAction::Encap);
            let dec = tr
                .hops
                .iter()
                .find(|h| h.node == gw2)
                .and_then(|h| h.tunnel.clone())
                .expect("ingen avkapsling i det avlästa nätet");
            assert_eq!(dec.action, TunnelAction::Decap);
        }
    }

    #[test]
    fn vpn_live_nycklar_som_inte_matchar() {
        let (t, _, gw1, _, _) = vpn_net(ServiceEngine::Wireguard);
        let mut live = vpn_live(ServiceEngine::Wireguard);
        if let Some(v) = live.vpn.get_mut("gw2") {
            v.peers = vec!["en-annan-nyckel".into()];
        }
        let all = troubleshoot(&t, Some(&live));
        let f = all
            .iter()
            .find(|f| f.problem == Problem::VpnKey)
            .unwrap_or_else(|| panic!("{all:#?}"));
        assert_eq!(f.node, Some(gw1));
        assert!(f.message.contains("nycklar som inte matchar"), "{f:#?}");
    }

    #[test]
    fn vpn_live_utan_tunnelgranssnitt_ar_inte_uppe() {
        for engine in [ServiceEngine::Wireguard, ServiceEngine::Openvpn] {
            let (t, _, _, _, _) = vpn_net(engine);
            let mut live = vpn_live(engine);
            if let Some(ns) = live.ns.get_mut("gw2") {
                let iface = if engine == ServiceEngine::Openvpn {
                    "tun0"
                } else {
                    "wg0"
                };
                ns.links.retain(|l| l.name != iface);
            }
            let all = troubleshoot(&t, Some(&live));
            assert!(
                all.iter().any(|f| f.problem == Problem::VpnDown),
                "{engine:?}: {all:#?}"
            );
        }
    }

    #[test]
    fn ett_bond_ar_en_kabel() {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|t| t.id == "bond")
            .unwrap()
            .build)();
        let pc = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
        let ok = |t: &Topology| trace(t, pc, "10.0.0.10", None).unwrap().outcome == Outcome::Reached;
        assert!(ok(&t));
        assert!(troubleshoot(&t, None).is_empty(), "{:?}", troubleshoot(&t, None));
        // En urdragen kabel märks inte, men utan någon går inget igenom.
        let first = t.links[0].id;
        t.link_mut(first).unwrap().a.iface.up = false;
        assert!(ok(&t));
        let second = t.links[1].id;
        t.link_mut(second).unwrap().a.iface.up = false;
        assert!(!ok(&t));
    }

    /// pc1 - r1 - pc2 med `lines` som lista 101 på r1.
    fn with_acl(lines: &[&str], iface: &str, out: bool) -> Topology {
        let mut t = routed();
        let r = id(&t, "r1");
        let mut list = crate::acl::Acl {
            name: "101".into(),
            extended: true,
            entries: Vec::new(),
        };
        for l in lines {
            list.insert(crate::acl::parse_entry(l, true).unwrap()).unwrap();
        }
        let n = t.node_mut(r).unwrap();
        n.ns.acls = vec![list];
        n.ns.acl_bind = vec![crate::acl::AclBind {
            iface: iface.into(),
            out,
            acl: "101".into(),
        }];
        t
    }

    #[test]
    fn access_listan_och_raden_namnges_at_bada_hallen() {
        // Fram: listan in på r1:s sida mot pc1.
        let base = routed();
        let r = id(&base, "r1");
        let ifaces = crate::frr::interfaces(&base, base.node(r).unwrap());
        let (to_pc1, to_pc2) = (ifaces[0].0.clone(), ifaces[1].0.clone());
        let t = with_acl(&["permit tcp any any eq 80"], &to_pc1, false);
        let to = "10.0.2.10";
        let tr = trace(&t, id(&t, "pc1"), to, None).unwrap();
        assert!(matches!(tr.outcome, Outcome::Stopped { at } if at == r), "{tr:?}");
        let f = find(&tr, Problem::Firewall);
        assert!(
            f.message.contains("access-listan 101 in på") && f.message.contains("det dolda deny any"),
            "{}",
            f.message
        );
        // Svaret: pingen får gå in, men inte svaret.
        let t = with_acl(&["permit icmp any any echo", "deny icmp any any"], &to_pc2, false);
        let tr = trace(&t, id(&t, "pc1"), to, None).unwrap();
        let f = find(&tr, Problem::Firewall);
        assert!(
            f.message.starts_with("Svarsvägen: ") && f.message.contains("rad 20 (deny icmp any any)"),
            "{}",
            f.message
        );
        // Ut efter routingen, och allt tillåtet går fram.
        let t = with_acl(&["deny icmp any any"], &to_pc2, true);
        let tr = trace(&t, id(&t, "pc1"), to, None).unwrap();
        assert!(find(&tr, Problem::Firewall).message.contains("101 out på"));
        let t = with_acl(&["permit ip any any"], &to_pc2, true);
        let tr = trace(&t, id(&t, "pc1"), to, None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{tr:?}");
    }

    #[test]
    fn ipv6_listan_stoppar_pingen_och_namnges() {
        let mut t = routed();
        let r = id(&t, "r1");
        let ifaces = crate::frr::interfaces(&t, t.node(r).unwrap());
        let to_pc2 = ifaces[1].0.clone();
        for l in &mut t.links {
            for e in [&mut l.a, &mut l.b] {
                let Some(v4) = e
                    .iface
                    .addrs
                    .first()
                    .map(|a| a.split('/').next().unwrap().to_string())
                else {
                    continue;
                };
                let w: Vec<&str> = v4.split('.').collect();
                e.iface.addrs.push(format!("2001:db8:{}::{}/64", w[2], w[3]));
            }
        }
        for n in &mut t.nodes {
            n.ns.disable_ipv6 = false;
            if let Some(g) = n.ns.gateway.split('.').nth(2).map(str::to_string) {
                n.ns.gateway6 = format!("2001:db8:{g}::1");
            }
        }
        let n = t.node_mut(r).unwrap();
        let mut list = crate::acl::v6::Acl6 {
            name: "SEX".into(),
            entries: Vec::new(),
        };
        list.insert(crate::acl::v6::parse_entry("permit tcp any any eq 80").unwrap())
            .unwrap();
        n.ns.acls6 = vec![list];
        n.ns.acl6_bind = vec![crate::acl::AclBind {
            iface: to_pc2,
            out: true,
            acl: "SEX".into(),
        }];
        let tr = trace(&t, id(&t, "pc1"), "2001:db8:2::10", None).unwrap();
        let f = find(&tr, Problem::Firewall);
        assert!(
            f.message.contains("IPv6-access-listan SEX out på")
                && f.message.contains("det dolda deny ipv6 any any"),
            "{}",
            f.message
        );
        // IPv4 går fram.
        let tr = trace(&t, id(&t, "pc1"), "10.0.2.10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{tr:?}");
    }

    #[test]
    fn nat_listan_och_svaret_ut_efter_nat() {
        let mut t = nat_net();
        let r = id(&t, "r1");
        let lan = crate::frr::interfaces(&t, t.node(r).unwrap())[0].0.clone();
        t.node_mut(r).unwrap().ns.firewall = false;
        let list = |name: &str, extended, line: &str| {
            let mut a = crate::acl::Acl {
                name: name.into(),
                extended,
                entries: Vec::new(),
            };
            a.insert(crate::acl::parse_entry(line, extended).unwrap())
                .unwrap();
            a
        };
        let pc = id(&t, "pc1");
        let n = t.node_mut(r).unwrap();
        n.ns.acls = vec![list("1", false, "permit host 10.91.9.9")];
        n.ns.nat_list = "1".into();
        let tr = trace(&t, pc, "203.0.113.10", None).unwrap();
        assert!(
            tr.hops
                .iter()
                .any(|h| h.note.contains("access-listan 1 släpper inte")),
            "{tr:?}"
        );
        assert!(tr.hops.iter().all(|h| h.nat.is_none()), "{tr:?}");
        // Översatt igen: svaret stoppas av listan ut mot LAN, efter av-NAT.
        let n = t.node_mut(r).unwrap();
        n.ns.acls = vec![list("110", true, "deny icmp any host 10.91.1.10")];
        n.ns.nat_list.clear();
        n.ns.acl_bind = vec![crate::acl::AclBind {
            iface: lan,
            out: true,
            acl: "110".into(),
        }];
        let tr = trace(&t, pc, "203.0.113.10", None).unwrap();
        let f = find(&tr, Problem::Firewall);
        assert!(
            f.message.starts_with("Svarsvägen: ") && f.message.contains("rad 10"),
            "{}",
            f.message
        );
        assert!(matches!(tr.outcome, Outcome::Stopped { at } if at == r), "{tr:?}");
    }
}
