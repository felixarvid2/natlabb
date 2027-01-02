//! Läser av nätets verkliga tillstånd: routingtabeller, MAC-adresstabeller,
//! ARP-tabeller, gränssnitt, vidarebefordran och brandväggsregler.
//!
//! Allt här är läsande. Kommandona körs som root av anroparen (GUI:t via
//! `Executor::run_blocking`, CLI:t direkt), så modulen bygger argv och tolkar
//! utdata; `collect` tar emot en körare så att den går att testa utan root.

use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::model::{Node, NodeKind, Topology};
use crate::portsecurity::{self, PortState, Violation};

/// Varifrån en rutt kommer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RouteKind {
    /// Ansluten (`proto kernel`, nätet på ett eget gränssnitt).
    Connected,
    /// Statisk (`proto static` eller `boot`: lagd av Nätlabb eller för hand).
    Static,
    /// Dynamisk (`proto ospf`, `bgp`, `rip`, `zebra`, `bird`, `dhcp` ...).
    Dynamic,
    Other,
}

impl RouteEntry {
    /// Källan som den visas: protokollets namn för rutter från FRR, annars
    /// sorten ("statisk", "ansluten" ...).
    pub fn source(&self) -> &'static str {
        match self.proto.as_str() {
            "ospf" => "OSPF",
            "bgp" => "BGP",
            "rip" => "RIP",
            "eigrp" | "192" => "EIGRP",
            "isis" => "IS-IS",
            // RIPng; en del `ip` saknar namnet och skriver numret.
            "ripng" | "190" => "RIPng",
            _ => self.kind.label(),
        }
    }
}

impl RouteKind {
    /// Kort svensk etikett: "ansluten", "statisk", "dynamisk", "annan".
    pub fn label(self) -> &'static str {
        match self {
            RouteKind::Connected => "ansluten",
            RouteKind::Static => "statisk",
            RouteKind::Dynamic => "dynamisk",
            RouteKind::Other => "annan",
        }
    }

    /// Från `proto` som `ip` skriver det. Utan `proto` (standardvärdet `boot`) räknas rutten som statisk.
    pub fn from_proto(proto: &str) -> RouteKind {
        match proto {
            "kernel" => RouteKind::Connected,
            "static" | "boot" | "" => RouteKind::Static,
            "dhcp" | "ra" | "ospf" | "bgp" | "rip" | "ripng" | "190" | "zebra" | "bird" | "babel"
            | "isis" | "eigrp" => RouteKind::Dynamic,
            _ => RouteKind::Other,
        }
    }
}

/// En rad i en routingtabell (`ip -j route show table all`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RouteEntry {
    /// Destination med prefix, `default` för standardrutten.
    pub dst: String,
    /// Nästa hopp, tomt för anslutna nät.
    pub via: String,
    /// Utgående gränssnitt.
    pub dev: String,
    /// `proto` som ip visar det (kernel, static, boot, dhcp, ospf ...).
    pub proto: String,
    pub kind: RouteKind,
    pub src: String,
    pub metric: Option<u32>,
    /// `main`, `local` ... (bara `main` visas normalt).
    pub table: String,
}

/// argv för routingtabellen i `ns` (`None` = värdens).
pub fn routes_argv(ns: Option<&str>) -> Vec<String> {
    ip_argv(ns, &["-j", "route", "show", "table", "all"])
}

/// `ip [-n NS] <args>`.
fn ip_argv(ns: Option<&str>, args: &[&str]) -> Vec<String> {
    let mut v = vec!["ip".to_string()];
    if let Some(ns) = ns {
        v.push("-n".into());
        v.push(ns.into());
    }
    v.extend(args.iter().map(|s| s.to_string()));
    v
}

fn jstr(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn json_array(json: &str, what: &str) -> Result<Vec<Value>> {
    match serde_json::from_str::<Value>(json) {
        Ok(Value::Array(a)) => Ok(a),
        Ok(_) => anyhow::bail!("{what}: väntade en lista"),
        Err(e) => anyhow::bail!("{what}: ogiltig JSON ({e})"),
    }
}

/// Tolkar `ip -j route show table all`. Bara tabellen `main` och VRF:ernas
/// tabeller behålls (och bara vanliga rutter, inte
/// `local`/`broadcast`/`multicast`). VRF:ernas tabeller har sina nummer kvar;
/// [`crate::vrf::label_routes`] ger dem namn.
pub fn parse_routes(json: &str) -> Result<Vec<RouteEntry>> {
    let mut out = Vec::new();
    let json = crate::mpls::fix_route_json(json);
    for r in json_array(&json, "routingtabell")? {
        let table = Some(jstr(&r, "table"))
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "main".into());
        let vrf_table = table
            .parse::<u32>()
            .is_ok_and(|t| (crate::vrf::FIRST_TABLE..=crate::vrf::LAST_TABLE).contains(&t));
        // VRF:ens egen spärr mot att läcka till den vanliga tabellen.
        let fence = jstr(&r, "type") == "unreachable"
            && r.get("metric").and_then(|m| m.as_u64()) == crate::vrf::UNREACHABLE_METRIC.parse().ok();
        if (table != "main" && !vrf_table) || fence {
            continue;
        }
        let typ = jstr(&r, "type");
        if matches!(typ.as_str(), "local" | "broadcast" | "multicast" | "anycast") {
            continue;
        }
        let dst = jstr(&r, "dst");
        // Länklokala och multicast-nät i IPv6 finns på varje kort och visas inte.
        if dst.is_empty() || dst.starts_with("fe80:") || dst.starts_with("ff00:") {
            continue;
        }
        let proto = Some(jstr(&r, "protocol"))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "boot".into());
        // Flera lika bra vägar (ECMP) ger en rad per nästa hopp.
        let hops = match r.get("nexthops").and_then(|h| h.as_array()) {
            Some(h) if !h.is_empty() => h.iter().collect(),
            _ => vec![&r],
        };
        for hop in hops {
            out.push(RouteEntry {
                dst: dst.clone(),
                via: jstr(hop, "gateway"),
                dev: jstr(hop, "dev"),
                kind: RouteKind::from_proto(&proto),
                proto: proto.clone(),
                src: jstr(&r, "prefsrc"),
                metric: r.get("metric").and_then(|m| m.as_u64()).map(|m| m as u32),
                table: table.clone(),
            });
        }
    }
    Ok(out)
}

/// Typ av post i en MAC-adresstabell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum FdbKind {
    /// Inlärd från trafik.
    Dynamic,
    /// Inlagd för hand.
    Static,
    /// Switchens egen adress (portens egen MAC).
    Local,
}

/// En inlärd MAC-adress i en switch.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FdbEntry {
    pub mac: String,
    pub vlan: Option<u16>,
    /// Porten (gränssnittet på switchen), t.ex. `v-pc1`.
    pub port: String,
    pub kind: FdbKind,
    /// Sekunder sedan adressen senast sågs, om det går att veta.
    pub age_secs: Option<u64>,
}

/// argv för switchens MAC-adresstabell: `bridge -j -s fdb show br <namn>`
/// för en Linuxbrygga, `ovs-appctl fdb/show <namn>` för Open vSwitch.
///
/// För Open vSwitch körs två kommandon i ett skal (`fdb/show` skriver
/// OpenFlow-portnummer, så portnamnen hämtas med `ovs-vsctl` efter en rad
/// `---`). Switchens namn skickas som argument, aldrig inbakat i skalskriptet.
pub fn fdb_argv(switch: &Node) -> Vec<String> {
    if switch.kind == NodeKind::OvsSwitch {
        let script = "ovs-appctl fdb/show \"$1\"; echo ---; ovs-vsctl --format=json -- --columns=name,ofport list Interface";
        ["sh", "-c", script, "natlabb-fdb", switch.name.as_str()]
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        ["bridge", "-j", "-s", "fdb", "show", "br", switch.name.as_str()]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }
}

/// Tolkar utdata från `fdb_argv` för `switch` (Linuxbrygga eller OVS).
/// Poster som hör till bryggan själv och multicast-adresser tas bort.
pub fn parse_fdb(switch: &Node, out: &str) -> Result<Vec<FdbEntry>> {
    if switch.kind == NodeKind::OvsSwitch {
        return parse_ovs_fdb(out);
    }
    let mut v = Vec::new();
    for e in json_array(out, "MAC-tabell")? {
        let mac = jstr(&e, "mac").to_lowercase();
        let port = jstr(&e, "ifname");
        if mac.is_empty() || port.is_empty() || port == switch.name || is_multicast_mac(&mac) {
            continue;
        }
        let flags: Vec<&str> = e
            .get("flags")
            .and_then(|f| f.as_array())
            .map(|f| f.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        // Poster utan master är enhetens egen vidarebefordran (`self`), inte bryggans tabell.
        if flags.contains(&"self") && e.get("master").is_none() {
            continue;
        }
        let state = jstr(&e, "state");
        let kind = if state.contains("permanent") {
            FdbKind::Local
        } else if state.contains("static") || flags.contains(&"static") {
            FdbKind::Static
        } else {
            FdbKind::Dynamic
        };
        v.push(FdbEntry {
            mac,
            vlan: e.get("vlan").and_then(|x| x.as_u64()).map(|x| x as u16),
            port,
            kind,
            age_secs: e.get("updated").and_then(|x| x.as_u64()),
        });
    }
    Ok(v)
}

fn is_multicast_mac(mac: &str) -> bool {
    mac.split(':')
        .next()
        .and_then(|b| u8::from_str_radix(b, 16).ok())
        .is_some_and(|b| b & 1 == 1)
}

/// `ovs-appctl fdb/show` (tabell: port VLAN MAC Age), `---` och portlistan som JSON.
fn parse_ovs_fdb(out: &str) -> Result<Vec<FdbEntry>> {
    let (table, ports) = out.split_once("\n---").unwrap_or((out, ""));
    let mut names = std::collections::HashMap::new();
    let json = ports.trim_start_matches('-').trim();
    if !json.is_empty()
        && let Ok(v) = serde_json::from_str::<Value>(json)
        && let Some(rows) = v.get("data").and_then(|d| d.as_array())
    {
        for r in rows {
            if let (Some(n), Some(p)) = (
                r.get(0).and_then(|x| x.as_str()),
                r.get(1).and_then(|x| x.as_i64()),
            ) {
                names.insert(p, n.to_string());
            }
        }
    }
    let mut v = Vec::new();
    for l in table.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        let [port, vlan, mac, age] = w.as_slice() else {
            continue;
        };
        let (Ok(port), Ok(vlan), Ok(age)) = (port.parse::<i64>(), vlan.parse::<u16>(), age.parse::<u64>())
        else {
            continue; // rubriken
        };
        let mac = mac.to_lowercase();
        if is_multicast_mac(&mac) {
            continue;
        }
        let Some(name) = names.get(&port) else { continue };
        if port == 65534 {
            continue; // switchens egen port (LOCAL)
        }
        v.push(FdbEntry {
            mac,
            // VLAN 0 betyder ingen VLAN-tagg i OVS.
            vlan: Some(vlan).filter(|v| *v != 0),
            port: name.clone(),
            kind: FdbKind::Dynamic,
            age_secs: Some(age),
        });
    }
    Ok(v)
}

/// MAC-adresser som har bytt port mellan två avläsningar: (mac, vlan, från, till).
pub fn fdb_moves(old: &[FdbEntry], new: &[FdbEntry]) -> Vec<(String, Option<u16>, String, String)> {
    let mut moves = Vec::new();
    for n in new.iter().filter(|e| e.kind == FdbKind::Dynamic) {
        let was = old
            .iter()
            .find(|o| o.kind == FdbKind::Dynamic && o.mac == n.mac && o.vlan == n.vlan);
        if let Some(o) = was
            && o.port != n.port
        {
            moves.push((n.mac.clone(), n.vlan, o.port.clone(), n.port.clone()));
        }
    }
    moves
}

/// En post i ARP-tabellen (`ip -j neigh`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct NeighEntry {
    pub ip: String,
    pub mac: String,
    pub dev: String,
    /// REACHABLE, STALE, FAILED ...
    pub state: String,
}

pub fn neigh_argv(ns: Option<&str>) -> Vec<String> {
    ip_argv(ns, &["-j", "neigh", "show"])
}

pub fn parse_neigh(json: &str) -> Result<Vec<NeighEntry>> {
    let mut v = Vec::new();
    for e in json_array(json, "ARP-tabell")? {
        let ip = jstr(&e, "dst");
        if ip.is_empty() || ip.contains(':') {
            continue;
        }
        let state = match e.get("state") {
            Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","),
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        v.push(NeighEntry {
            ip,
            mac: jstr(&e, "lladdr").to_lowercase(),
            dev: jstr(&e, "dev"),
            state,
        });
    }
    Ok(v)
}

/// Ett gränssnitt som det ser ut just nu (`ip -j addr show`).
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct LinkInfo {
    pub name: String,
    /// Administrativt uppe (`UP`-flaggan).
    pub admin_up: bool,
    /// Bärare finns (`LOWER_UP` / operstate UP eller UNKNOWN).
    pub oper_up: bool,
    /// IPv4-adresser med prefix.
    pub addrs: Vec<String>,
    /// Länklokala IPv6-adresser (utan prefix). Behövs för att följa rutter
    /// vars nästa hopp är en sådan.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub link_local: Vec<String>,
    pub mtu: u32,
    pub mac: String,
    /// Bryggan gränssnittet sitter i, om någon.
    pub master: String,
}

pub fn links_argv(ns: Option<&str>) -> Vec<String> {
    ip_argv(ns, &["-j", "addr", "show"])
}

pub fn parse_links(json: &str) -> Result<Vec<LinkInfo>> {
    let mut v = Vec::new();
    for e in json_array(json, "gränssnitt")? {
        let name = jstr(&e, "ifname");
        if name.is_empty() {
            continue;
        }
        let flags: Vec<&str> = e
            .get("flags")
            .and_then(|f| f.as_array())
            .map(|f| f.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();
        let admin_up = flags.contains(&"UP");
        let oper = jstr(&e, "operstate");
        let oper_up = admin_up && (flags.contains(&"LOWER_UP") || oper == "UP" || oper == "UNKNOWN");
        let addrs = e
            .get("addr_info")
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter(|x| match x.get("family").and_then(|f| f.as_str()) {
                        Some("inet") => true,
                        // Länklokala adresser finns av sig själva och visas inte
                        // (de står för sig i `link_local`).
                        Some("inet6") => x.get("scope").and_then(|f| f.as_str()) != Some("link"),
                        _ => false,
                    })
                    .filter_map(|x| {
                        Some(format!(
                            "{}/{}",
                            x.get("local")?.as_str()?,
                            x.get("prefixlen")?.as_u64()?
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.push(LinkInfo {
            name,
            admin_up,
            oper_up,
            addrs,
            link_local: e
                .get("addr_info")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter(|x| x.get("scope").and_then(|f| f.as_str()) == Some("link"))
                .filter(|x| x.get("family").and_then(|f| f.as_str()) == Some("inet6"))
                .filter_map(|x| Some(x.get("local")?.as_str()?.to_string()))
                .collect(),
            mtu: e.get("mtu").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            mac: jstr(&e, "address").to_lowercase(),
            master: jstr(&e, "master"),
        });
    }
    Ok(v)
}

/// Allt som lästs av i en namnrymd.
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct NsState {
    pub links: Vec<LinkInfo>,
    pub routes: Vec<RouteEntry>,
    pub neigh: Vec<NeighEntry>,
    /// `net.ipv4.ip_forward`, om det gick att läsa.
    pub forwarding: Option<bool>,
    /// `net.ipv6.conf.all.forwarding`, om det gick att läsa.
    pub forwarding6: Option<bool>,
    /// `nft list ruleset`, tom om inga regler.
    pub nft: String,
}

/// Port security i en byggd switch.
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct PortSecurityLive {
    /// Läget per port (gränssnittets namn på switchen).
    pub ports: BTreeMap<String, PortState>,
    /// De senaste överträdelserna i kärnloggen, per port. Tomt i Open vSwitch,
    /// som inte loggar dem.
    pub log: BTreeMap<String, Vec<Violation>>,
}

/// En WireGuard-tunnel i en byggd nod (`wg show`).
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct VpnLive {
    /// Gränssnittets publika nyckel (`wg show wg0 public-key`). Tom om den
    /// inte gick att läsa.
    pub public_key: String,
    /// De konfigurerade peer-nycklarna (`wg show wg0 peers`).
    pub peers: Vec<String>,
}

/// En IPsec-gateway i en byggd nod (`swanctl --list-sas`).
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct IpsecLive {
    /// Svarade charon på sin vici-socket?
    pub running: bool,
    /// Antal IKE-SA:er som är uppe.
    pub ike: u32,
    /// Antal CHILD-SA:er (ESP) som är installerade.
    pub child: u32,
    /// Senaste orsaken i charons logg till att inloggningen misslyckades.
    pub reason: Option<String>,
}

/// Nätets tillstånd just nu.
#[derive(Clone, Debug, PartialEq, Default, Serialize)]
pub struct LiveState {
    /// Nyckel: namnrymdens namn, `""` för värdens egen.
    pub ns: BTreeMap<String, NsState>,
    /// Nyckel: switchens namn.
    pub fdb: BTreeMap<String, Vec<FdbEntry>>,
    /// Namnrymder som modellen har men som inte finns (nätet är inte byggt).
    pub missing_ns: Vec<String>,
    /// Port security i switchar som har det: nyckel = switchens namn.
    pub port_security: BTreeMap<String, PortSecurityLive>,
    /// WireGuard-tunnlar som är uppe: nyckel = nodens namn.
    pub vpn: BTreeMap<String, VpnLive>,
    /// IPsec-gatewayer: nyckel = nodens namn.
    pub ipsec: BTreeMap<String, IpsecLive>,
    /// Grannarna till noder med OSPF (tom lista om inga, eller om `ospfd`
    /// inte svarar): nyckel = nodens namn.
    pub ospf: BTreeMap<String, Vec<crate::frr::Neighbor>>,
    /// BGP-sessionerna per nod, på samma sätt.
    pub bgp: BTreeMap<String, Vec<crate::frr::BgpPeer>>,
    /// IS-IS-grannarna per nod, på samma sätt.
    pub isis: BTreeMap<String, Vec<crate::isis::Neighbor>>,
    pub bfd: BTreeMap<String, Vec<crate::bfd::Session>>,
    pub mpls: BTreeMap<String, crate::mpls::Live>,
    /// EVPN:s VNI:er, VTEP:ar och MAC-adresser per nod.
    pub evpn: BTreeMap<String, Vec<crate::evpn::VniLive>>,
    /// NAT64-översättaren per router.
    pub nat64: BTreeMap<String, crate::nat64::Live>,
    /// PIM-läget per router.
    pub pim: BTreeMap<String, crate::pim::PimLive>,
    /// IGMP snooping per switch med egna inställningar.
    pub mcast: BTreeMap<String, crate::mcast::SwitchLive>,
    /// Routrarna som RIP har hört av, per nod.
    pub rip: BTreeMap<String, Vec<crate::frr::RipSource>>,
    /// Trådlösa datorer som kan byta accesspunkt: datorns namn till den
    /// accesspunkt den är ansluten till.
    pub wifi: BTreeMap<String, String>,
}

/// Kör kommandon som root och returnerar stdout (eller ett fel).
pub type Runner<'a> = dyn Fn(&[String]) -> Result<String> + 'a;

/// Läser av allt för nätet `t`: varje namnrymd som modellen skapar (och
/// värdens egen om någon nod ligger där) och varje switch. Fel i enskilda
/// kommandon ger tomma fält, inte ett fel för helheten.
pub fn collect(t: &Topology, run: &Runner) -> LiveState {
    if t.here.is_none() && crate::machines::used(t) {
        return crate::machines::collect_live(t, run);
    }
    let mut live = LiveState::default();
    let existing: Option<Vec<String>> = run(&["ip".to_string(), "netns".to_string(), "list".to_string()])
        .ok()
        .map(|o| {
            o.lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(String::from)
                .collect()
        });

    let mut spaces: Vec<Option<&str>> = Vec::new();
    for n in t.nodes.iter().filter(|n| t.is_here(n.id)) {
        match n.netns() {
            Some(ns) if !spaces.contains(&Some(ns)) => spaces.push(Some(ns)),
            None if n.kind == NodeKind::Host && !spaces.contains(&None) => spaces.push(None),
            _ => {}
        }
    }
    for ns in spaces {
        if let (Some(name), Some(have)) = (ns, &existing)
            && !have.iter().any(|h| h == name)
        {
            live.missing_ns.push(name.to_string());
            continue;
        }
        live.ns.insert(ns.unwrap_or("").to_string(), collect_ns(ns, run));
    }
    // WireGuard-tunnelns nycklar, så att felsökningen kan se om de matchar.
    for n in t.nodes.iter().filter(|n| t.is_here(n.id)).filter(|n| {
        n.ns.services
            .iter()
            .any(|s| crate::vpn::is_wireguard(s) && s.vpn_mode.is_site_to_site())
    }) {
        let Some(ns) = n.netns() else { continue };
        if live.missing_ns.iter().any(|m| m == ns) {
            continue;
        }
        let argv = |what: &str| -> Vec<String> {
            [
                "ip",
                "netns",
                "exec",
                ns,
                "wg",
                "show",
                crate::vpn::WIREGUARD_IFACE,
                what,
            ]
            .map(String::from)
            .to_vec()
        };
        let mut v = VpnLive::default();
        if let Ok(o) = run(&argv("public-key")) {
            v.public_key = o.trim().to_string();
        }
        if let Ok(o) = run(&argv("peers")) {
            v.peers = o
                .lines()
                .map(str::trim)
                .filter(|l| crate::vpn::key_ok(l))
                .map(String::from)
                .collect();
        }
        if !v.public_key.is_empty() || !v.peers.is_empty() {
            live.vpn.insert(n.name.clone(), v);
        }
    }
    // IPsec-gatewayernas SA:er, så att felsökningen kan se om tunneln är uppe.
    for n in t.nodes.iter().filter(|n| t.is_here(n.id)) {
        let Some(ns) = n.netns() else { continue };
        let Some(i) = crate::ipsec::service_index(n) else {
            continue;
        };
        if live.missing_ns.iter().any(|m| m == ns) {
            continue;
        }
        let argv = crate::ipsec::list_sas_argv(&n.name, &n.ns.services[i], i);
        let mut v = IpsecLive::default();
        if let Ok(o) = run(&argv) {
            v.running = true;
            v.reason = crate::ipsec_cert::failure_reason(&o);
            for l in o.lines().map(str::trim) {
                if l.contains("ESTABLISHED") && l.contains("IKEv") {
                    v.ike += 1;
                }
                if l.contains("INSTALLED") && l.contains("ESP") {
                    v.child += 1;
                }
            }
            if v.ike > 0 {
                v.reason = None;
            }
        }
        live.ipsec.insert(n.name.clone(), v);
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| crate::nat64::of(n).is_some() && t.is_here(n.id))
    {
        let Some(ns) = n.netns() else { continue };
        if live.missing_ns.iter().any(|m| m == ns) {
            continue;
        }
        let state = run(&crate::nat64::show_argv(&n.name))
            .map(|o| crate::nat64::parse_show(&o))
            .unwrap_or_default();
        live.nat64.insert(n.name.clone(), state);
    }
    for n in t
        .nodes
        .iter()
        .filter(|n| !n.ns.routing.is_empty() && t.is_here(n.id))
    {
        let Some(ns) = n.netns() else { continue };
        if live.missing_ns.iter().any(|m| m == ns) {
            continue;
        }
        if crate::evpn::of(n).is_some() {
            let vnis = run(&crate::evpn::show_argv(&n.name))
                .map(|o| crate::evpn::parse_show(&o))
                .unwrap_or_default();
            live.evpn.insert(n.name.clone(), vnis);
        }
        if crate::frr::runs(t, n, "pimd") {
            let pim = run(&crate::pim::show_argv(&n.name))
                .map(|o| crate::pim::parse_show(&o))
                .unwrap_or_default();
            live.pim.insert(n.name.clone(), pim);
        }
        if crate::frr::runs(t, n, "ldpd") {
            let state = run(&crate::mpls::show_argv(&n.name))
                .map(|o| crate::mpls::parse_show(&o))
                .unwrap_or_default();
            live.mpls.insert(n.name.clone(), state);
        }
        if crate::sr::of(n).is_some() && crate::frr::enabled(n) {
            let mut state = run(&crate::sr::show_argv(&n.name))
                .map(|o| crate::mpls::parse_show(&o))
                .unwrap_or_default();
            crate::sr::explain(t, n, &mut state);
            live.mpls.insert(n.name.clone(), state);
        }
        if crate::frr::runs(t, n, "bfdd") {
            let sessions = run(&crate::bfd::show_argv(&n.name))
                .map(|o| crate::bfd::parse_show(&o))
                .unwrap_or_default();
            live.bfd.insert(n.name.clone(), sessions);
        }
        if crate::frr::runs(t, n, "isisd") {
            let neighbors = run(&crate::isis::neighbors_argv(&n.name))
                .map(|o| crate::isis::parse_neighbors(&o))
                .unwrap_or_default();
            live.isis.insert(n.name.clone(), neighbors);
        }
        let instances = crate::vrf::instances(n);
        if instances.iter().any(|i| i.1.is_some()) {
            let neighbors = run(&crate::frr::neighbors_argv_for(n))
                .map(|o| crate::frr::parse_neighbors(&o))
                .unwrap_or_default();
            let mut neighbors = neighbors;
            if crate::frr::runs(t, n, "ospf6d") {
                neighbors.extend(
                    run(&crate::frr::neighbors6_argv_for(n))
                        .map(|o| crate::frr::parse_neighbors6(&o))
                        .unwrap_or_default(),
                );
            }
            live.ospf.insert(n.name.clone(), neighbors);
        }
        if instances.iter().any(|i| i.2.is_some()) {
            let mut peers = run(&crate::frr::bgp_summary_argv_for(n))
                .map(|o| crate::frr::parse_bgp_summary(&o))
                .unwrap_or_default();
            for (vrf, _, b) in instances {
                if let Some(b) = b {
                    crate::frr::annotate_peers(&mut peers, vrf, b);
                }
            }
            live.bgp.insert(n.name.clone(), peers);
        }
        if n.ns.routing.rip.is_some() {
            let sources = run(&crate::frr::rip_status_argv(&n.name))
                .map(|o| crate::frr::parse_rip_status(&o))
                .unwrap_or_default();
            let mut sources = sources;
            if crate::frr::runs(t, n, "ripngd") {
                sources.extend(
                    run(&crate::frr::ripng_status_argv(&n.name))
                        .map(|o| crate::frr::parse_ripng_status(&o))
                        .unwrap_or_default(),
                );
            }
            live.rip.insert(n.name.clone(), sources);
        }
    }
    live.wifi = crate::wifi_roam::read_associations(t, run);
    for n in t.nodes.iter().filter(|n| n.kind.is_switch() && t.is_here(n.id)) {
        if let Ok(out) = run(&fdb_argv(n))
            && let Ok(f) = parse_fdb(n, &out)
        {
            live.fdb.insert(n.name.clone(), f);
        }
    }
    // Port security läses bara för switchar som har det. Portarna ligger i
    // värdens namnrymd (switchen har ingen egen), så den läses också när
    // ingen nod annars ligger där.
    let mut secured = false;
    let mut dmesg: Option<String> = None;
    for n in t.nodes.iter().filter(|n| n.kind.is_switch() && t.is_here(n.id)) {
        let ports = portsecurity::secured_ports(t, n);
        if ports.is_empty() {
            continue;
        }
        secured = true;
        let mut ps = PortSecurityLive::default();
        if n.kind == NodeKind::OvsSwitch {
            let names = run(&portsecurity::ovs_ports_argv())
                .ok()
                .map(|o| portsecurity::parse_ovs_ports(&o))
                .unwrap_or_default();
            let dump: Vec<String> = ["ovs-ofctl", "dump-flows", n.name.as_str()]
                .map(String::from)
                .to_vec();
            if let Ok(out) = run(&dump) {
                ps.ports = portsecurity::parse_ovs(&out, &names);
            }
        } else {
            let table = portsecurity::table_name(n.id);
            let list: Vec<String> = ["nft", "-j", "list", "table", "bridge", table.as_str()]
                .map(String::from)
                .to_vec();
            if let Ok(out) = run(&list)
                && let Ok(states) = portsecurity::parse_table(&out)
            {
                for (p, st) in ports.iter().zip(states) {
                    ps.ports.insert(p.ifname.clone(), st);
                }
            }
            if dmesg.is_none() {
                dmesg = run(&["dmesg".to_string()]).ok();
            }
            if let Some(out) = &dmesg {
                for p in &ports {
                    let log = portsecurity::parse_log(out, &p.ifname);
                    if !log.is_empty() {
                        ps.log.insert(p.ifname.clone(), log);
                    }
                }
            }
        }
        live.port_security.insert(n.name.clone(), ps);
    }
    if secured && !live.ns.contains_key("") {
        let links = run(&links_argv(None))
            .ok()
            .and_then(|o| parse_links(&o).ok())
            .unwrap_or_default();
        live.ns.insert(
            String::new(),
            NsState {
                links,
                ..NsState::default()
            },
        );
    }
    // Tabellnumren blir VRF-namn.
    for n in t.nodes.iter().filter(|n| !n.ns.vrfs.is_empty()) {
        if let Some(ns) = n.netns()
            && let Some(state) = live.ns.get_mut(ns)
        {
            crate::vrf::label_routes(Some(n), &mut state.routes);
        }
    }
    live
}

fn collect_ns(ns: Option<&str>, run: &Runner) -> NsState {
    let inside = |cmd: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        if let Some(ns) = ns {
            v.extend(["ip", "netns", "exec", ns].map(String::from));
        }
        v.extend(cmd.iter().map(|s| s.to_string()));
        v
    };
    let flag = |file: &str| {
        run(&inside(&["cat", file])).ok().and_then(|o| match o.trim() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        })
    };
    NsState {
        links: run(&links_argv(ns))
            .ok()
            .and_then(|o| parse_links(&o).ok())
            .unwrap_or_default(),
        routes: run(&routes_argv(ns))
            .ok()
            .and_then(|o| parse_routes(&o).ok())
            .unwrap_or_default(),
        neigh: run(&neigh_argv(ns))
            .ok()
            .and_then(|o| parse_neigh(&o).ok())
            .unwrap_or_default(),
        forwarding: flag("/proc/sys/net/ipv4/ip_forward"),
        forwarding6: flag("/proc/sys/net/ipv6/conf/all/forwarding"),
        nft: run(&inside(&["nft", "list", "ruleset"]))
            .map(|o| o.trim().to_string())
            .unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;

    // Verkliga utdata från en byggd labb (Linuxbrygga och Open vSwitch).
    const ROUTE_FIL: &str = r#"[{"dst":"default","gateway":"10.10.110.1","dev":"eth0","flags":[]},{"dst":"10.10.110.0/24","dev":"eth0","protocol":"kernel","scope":"link","prefsrc":"10.10.110.10","flags":[]},{"type":"local","dst":"10.10.110.10","dev":"eth0","table":"local","protocol":"kernel","scope":"host","prefsrc":"10.10.110.10","flags":[]},{"type":"broadcast","dst":"10.10.110.255","dev":"eth0","table":"local","protocol":"kernel","scope":"link","prefsrc":"10.10.110.10","flags":[]},{"type":"local","dst":"127.0.0.0/8","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"local","dst":"127.0.0.1","dev":"lo","table":"local","protocol":"kernel","scope":"host","prefsrc":"127.0.0.1","flags":[]},{"type":"broadcast","dst":"127.255.255.255","dev":"lo","table":"local","protocol":"kernel","scope":"link","prefsrc":"127.0.0.1","flags":[]}]"#;
    const NEIGH_FIL: &str =
        r#"[{"dst":"10.10.110.1","dev":"eth0","lladdr":"7a:60:e3:67:c4:02","state":["REACHABLE"]}]"#;
    const ADDR_FIL: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"operstate":"UNKNOWN","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},{"ifindex":2,"link_index":28,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1500,"operstate":"UP","address":"a6:c4:25:08:ba:27","link_netnsid":0,"addr_info":[{"family":"inet","local":"10.10.110.10","prefixlen":24}]}]"#;
    const FDB_BR0: &str = r#"[{"mac":"01:00:5e:00:00:6a","ifname":"br0","flags":["self"],"state":"permanent"},{"mac":"01:00:5e:00:00:01","ifname":"br0","flags":["self"],"state":"permanent"},{"mac":"06:54:dd:d6:01:9d","ifname":"v-a","used":0,"updated":0,"flags":[],"master":"br0","state":""},{"mac":"8a:bd:21:b1:d9:23","ifname":"v-a","used":5,"updated":5,"flags":[],"master":"br0","state":"permanent"},{"mac":"01:00:5e:00:00:01","ifname":"v-a","flags":["self"],"state":"permanent"},{"mac":"06:19:23:29:84:83","ifname":"v-b","used":0,"updated":0,"flags":[],"master":"br0","state":""},{"mac":"e2:e8:41:90:0c:ae","ifname":"v-b","used":5,"updated":5,"flags":[],"master":"br0","state":"permanent"},{"mac":"01:00:5e:00:00:01","ifname":"v-b","flags":["self"],"state":"permanent"}]"#;
    const OVS_FDB: &str = " port  VLAN  MAC                Age\n    1   110  a6:c4:25:08:ba:27    1\n    3   110  7a:60:e3:67:c4:02    1\n    4   120  f6:f9:6f:05:71:e4    1\n    2   120  6a:9c:0e:13:af:c7    1";
    const OVS_PORTS: &str = r#"{"data":[["v-r120",4],["sw0",65534],["v-r110",3],["v-eko",2],["v-fil",1]],"headings":["name","ofport"]}"#;

    fn switch(kind: NodeKind, name: &str) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(kind, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        t.node(id).unwrap().clone()
    }

    #[test]
    fn routes_keep_main_table_only() {
        let r = parse_routes(ROUTE_FIL).unwrap();
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!(r[0].dst, "default");
        assert_eq!(
            (r[0].via.as_str(), r[0].dev.as_str(), r[0].kind),
            ("10.10.110.1", "eth0", RouteKind::Static)
        );
        assert_eq!(r[0].table, "main");
        assert_eq!(r[1].dst, "10.10.110.0/24");
        assert_eq!(
            (r[1].kind, r[1].src.as_str(), r[1].proto.as_str()),
            (RouteKind::Connected, "10.10.110.10", "kernel")
        );
        assert_eq!(RouteKind::Connected.label(), "ansluten");
        assert!(parse_routes("inte json").is_err());
        assert!(parse_routes("{}").is_err());
    }

    #[test]
    fn ospf_rutter_och_ecmp() {
        let j = r#"[{"dst":"10.2.0.0/16","protocol":"ospf","metric":20,"nexthops":[
            {"gateway":"10.0.0.2","dev":"eth0"},{"gateway":"10.0.1.2","dev":"eth1"}]}]"#;
        let r = parse_routes(j).unwrap();
        assert_eq!(
            r.iter()
                .map(|x| (x.via.as_str(), x.dev.as_str()))
                .collect::<Vec<_>>(),
            [("10.0.0.2", "eth0"), ("10.0.1.2", "eth1")]
        );
        assert_eq!((r[0].source(), r[0].kind), ("OSPF", RouteKind::Dynamic));
    }

    #[test]
    fn route_protocols() {
        let j = r#"[{"dst":"10.1.0.0/16","gateway":"10.0.0.2","dev":"eth0","protocol":"static","metric":5,"flags":[]},
            {"dst":"10.2.0.0/16","gateway":"10.0.0.2","dev":"eth0","protocol":"ospf","metric":20},
            {"dst":"10.3.0.0/16","gateway":"10.0.0.3","dev":"eth0","protocol":"dhcp"},
            {"dst":"10.4.0.0/16","dev":"eth0","protocol":"weird"},
            {"dst":"::/0","dev":"eth0","protocol":"ra"},
            {"type":"local","dst":"10.0.0.1","dev":"eth0","table":"local","protocol":"kernel"}]"#;
        let r = parse_routes(j).unwrap();
        let kinds: Vec<_> = r.iter().map(|x| x.kind).collect();
        assert_eq!(
            kinds,
            [
                RouteKind::Static,
                RouteKind::Dynamic,
                RouteKind::Dynamic,
                RouteKind::Other,
                // IPv6-rutter visas också, här en från en router advertisement.
                RouteKind::Dynamic
            ]
        );
        assert_eq!(r[0].metric, Some(5));
        assert_eq!(r[3].metric, None);
    }

    #[test]
    fn argv() {
        assert_eq!(routes_argv(None), ["ip", "-j", "route", "show", "table", "all"]);
        assert_eq!(routes_argv(Some("pc1"))[..3], ["ip", "-n", "pc1"]);
        assert_eq!(neigh_argv(Some("a")), ["ip", "-n", "a", "-j", "neigh", "show"]);
        assert_eq!(links_argv(None), ["ip", "-j", "addr", "show"]);
        assert_eq!(
            fdb_argv(&switch(NodeKind::Switch, "br0")),
            ["bridge", "-j", "-s", "fdb", "show", "br", "br0"]
        );
        let o = fdb_argv(&switch(NodeKind::OvsSwitch, "sw0"));
        assert_eq!(o[..2], ["sh", "-c"]);
        assert_eq!(o.last().unwrap(), "sw0");
        assert!(!o[2].contains("sw0"), "namnet ska skickas som argument");
    }

    #[test]
    fn neighbours_and_links() {
        let n = parse_neigh(NEIGH_FIL).unwrap();
        assert_eq!(
            n,
            [NeighEntry {
                ip: "10.10.110.1".into(),
                mac: "7a:60:e3:67:c4:02".into(),
                dev: "eth0".into(),
                state: "REACHABLE".into()
            }]
        );
        let failed = parse_neigh(r#"[{"dst":"10.0.0.9","dev":"eth0","state":["FAILED"]},{"dst":"fe80::1","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:ff","state":["STALE"]}]"#).unwrap();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].mac, "");
        let l = parse_links(ADDR_FIL).unwrap();
        assert_eq!(l.len(), 2);
        let eth = &l[1];
        assert_eq!(eth.name, "eth0");
        assert!(eth.admin_up && eth.oper_up);
        assert_eq!(eth.addrs, ["10.10.110.10/24"]);
        assert_eq!((eth.mtu, eth.mac.as_str()), (1500, "a6:c4:25:08:ba:27"));
        // Nere och utan bärare.
        let down = parse_links(r#"[{"ifname":"e1","flags":["BROADCAST","MULTICAST"],"mtu":1500,"operstate":"DOWN","addr_info":[]},
            {"ifname":"e2","flags":["BROADCAST","UP"],"mtu":1500,"operstate":"LOWERLAYERDOWN","master":"br0","addr_info":[]}]"#).unwrap();
        assert!(!down[0].admin_up && !down[0].oper_up);
        assert!(down[1].admin_up && !down[1].oper_up);
        assert_eq!(down[1].master, "br0");
    }

    #[test]
    fn linux_bridge_fdb() {
        let sw = switch(NodeKind::Switch, "br0");
        let f = parse_fdb(&sw, FDB_BR0).unwrap();
        // Multicast och bryggans egna poster är borta; kvar: varje ports egen MAC (lokal) och det inlärda.
        assert_eq!(f.len(), 4, "{f:?}");
        assert!(f.iter().all(|e| e.port == "v-a" || e.port == "v-b"));
        let learned: Vec<_> = f.iter().filter(|e| e.kind == FdbKind::Dynamic).collect();
        assert_eq!(learned.len(), 2);
        assert_eq!(learned[0].mac, "06:54:dd:d6:01:9d");
        assert_eq!(learned[0].age_secs, Some(0));
        assert_eq!(learned[0].vlan, None);
        assert_eq!(f.iter().filter(|e| e.kind == FdbKind::Local).count(), 2);
        let st = parse_fdb(&sw, r#"[{"mac":"02:00:00:00:00:01","ifname":"v-a","vlan":10,"flags":[],"master":"br0","state":"static"}]"#).unwrap();
        assert_eq!((st[0].kind, st[0].vlan), (FdbKind::Static, Some(10)));
        assert!(parse_fdb(&sw, "skräp").is_err());
    }

    #[test]
    fn ovs_fdb() {
        let sw = switch(NodeKind::OvsSwitch, "sw0");
        let out = format!("{OVS_FDB}\n---\n{OVS_PORTS}\n");
        let f = parse_fdb(&sw, &out).unwrap();
        assert_eq!(f.len(), 4, "{f:?}");
        let e = f.iter().find(|e| e.mac == "a6:c4:25:08:ba:27").unwrap();
        assert_eq!(
            (e.port.as_str(), e.vlan, e.kind),
            ("v-fil", Some(110), FdbKind::Dynamic)
        );
        assert_eq!(e.age_secs, Some(1));
        let e = f.iter().find(|e| e.mac == "f6:f9:6f:05:71:e4").unwrap();
        assert_eq!((e.port.as_str(), e.vlan), ("v-r120", Some(120)));
        // Utan portlistan går det inte att namnge portarna.
        assert!(parse_fdb(&sw, OVS_FDB).unwrap().is_empty());
    }

    #[test]
    fn detects_moves() {
        let e = |mac: &str, port: &str, kind| FdbEntry {
            mac: mac.into(),
            vlan: Some(10),
            port: port.into(),
            kind,
            age_secs: Some(1),
        };
        let old = [
            e("aa", "p1", FdbKind::Dynamic),
            e("bb", "p2", FdbKind::Dynamic),
            e("cc", "p3", FdbKind::Local),
        ];
        let new = [
            e("aa", "p4", FdbKind::Dynamic),
            e("bb", "p2", FdbKind::Dynamic),
            e("cc", "p9", FdbKind::Local),
            e("dd", "p1", FdbKind::Dynamic),
        ];
        assert_eq!(
            fdb_moves(&old, &new),
            [("aa".to_string(), Some(10), "p1".to_string(), "p4".to_string())]
        );
        assert!(fdb_moves(&new, &new).is_empty());
    }

    #[test]
    fn collect_reads_everything_with_a_fake_runner() {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "fil".into();
        let gone = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(gone).unwrap().name = "borta".into();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "br0".into();
        let calls = std::cell::RefCell::new(Vec::new());
        let run = |argv: &[String]| -> Result<String> {
            calls.borrow_mut().push(argv.join(" "));
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["ip", "netns", "list"] => Ok("fil (id: 0)\n".into()),
                ["ip", "-n", "fil", "-j", "route", ..] => Ok(ROUTE_FIL.into()),
                ["ip", "-n", "fil", "-j", "neigh", ..] => Ok(NEIGH_FIL.into()),
                ["ip", "-n", "fil", "-j", "addr", ..] => Ok(ADDR_FIL.into()),
                ["ip", "netns", "exec", "fil", "cat", ..] => Ok("1\n".into()),
                ["ip", "netns", "exec", "fil", "nft", ..] => anyhow::bail!("ingen nft"),
                ["bridge", ..] => Ok(FDB_BR0.into()),
                _ => anyhow::bail!("oväntat {a:?}"),
            }
        };
        let live = collect(&t, &run);
        assert_eq!(live.missing_ns, ["borta"]);
        let fil = &live.ns["fil"];
        assert_eq!((fil.routes.len(), fil.neigh.len(), fil.links.len()), (2, 1, 2));
        assert_eq!(fil.forwarding, Some(true));
        assert_eq!(fil.nft, "");
        assert_eq!(live.fdb["br0"].len(), 4);
        assert!(!live.ns.contains_key("borta") && !live.ns.contains_key(""));
        assert!(
            calls.borrow().iter().all(|c| !c.contains("borta")),
            "inget läses i en namnrymd som saknas"
        );
        // Allt går att skicka som JSON.
        assert!(serde_json::to_value(&live).is_ok());
    }

    #[test]
    fn collect_reads_wireguard_keys() {
        use crate::model::{Service, ServiceEngine, ServiceKind};
        let mut t = Topology::default();
        let gw = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(gw).unwrap().name = "gw1".into();
        t.node_mut(gw).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            vpn_address: "10.99.0.1/24".into(),
            ..Default::default()
        }];
        // En WireGuard-nyckel är base64 för 32 byte.
        let k1 = format!("{}=", "A".repeat(43));
        let k2 = format!("{}=", "B".repeat(43));
        let run = |argv: &[String]| -> Result<String> {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["ip", "netns", "list"] => Ok("gw1 (id: 0)\n".into()),
                ["ip", "-n", "gw1", "-j", ..] => Ok("[]".into()),
                ["ip", "netns", "exec", "gw1", "cat", ..] => Ok("1\n".into()),
                ["ip", "netns", "exec", "gw1", "nft", ..] => anyhow::bail!("ingen nft"),
                ["ip", "netns", "exec", "gw1", "wg", "show", "wg0", "public-key"] => Ok(format!("{k1}\n")),
                ["ip", "netns", "exec", "gw1", "wg", "show", "wg0", "peers"] => Ok(format!("{k2}\n")),
                _ => anyhow::bail!("oväntat {a:?}"),
            }
        };
        let live = collect(&t, &run);
        let v = &live.vpn["gw1"];
        assert_eq!(v.public_key, k1);
        assert_eq!(v.peers, [k2]);
    }

    #[test]
    fn collect_reads_ipsec_sas() {
        use crate::model::{Service, ServiceEngine, ServiceKind};
        let mut t = Topology::default();
        let gw = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(gw).unwrap().name = "gw1".into();
        t.node_mut(gw).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Strongswan,
            ..Default::default()
        }];
        let sas = "natlabb: #1, ESTABLISHED, IKEv2, a_i* b_r\n  till_gw2: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128\n";
        let run = |argv: &[String]| -> Result<String> {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["ip", "netns", "list"] => Ok("gw1 (id: 0)\n".into()),
                ["ip", "-n", "gw1", "-j", ..] => Ok("[]".into()),
                ["ip", "netns", "exec", "gw1", "cat", ..] => Ok("1\n".into()),
                ["ip", "netns", "exec", "gw1", "nft", ..] => anyhow::bail!("ingen nft"),
                ["sh", "-c", _, name, dir] if *name == crate::ipsec::SAS_NAME && dir.ends_with("/gw1/s0") => {
                    Ok(sas.into())
                }
                _ => anyhow::bail!("oväntat {a:?}"),
            }
        };
        let live = collect(&t, &run);
        assert_eq!(
            live.ipsec["gw1"],
            IpsecLive {
                running: true,
                ike: 1,
                child: 1,
                reason: None,
            }
        );
        // Svarar inte charon blir tillståndet "kör inte".
        let dead = |_: &[String]| -> Result<String> { anyhow::bail!("ingen") };
        let live = collect(&t, &dead);
        assert!(live.ipsec.is_empty() || !live.ipsec["gw1"].running);
    }

    #[test]
    fn collect_reads_port_security() {
        use crate::model::{PortSecurity, PortSecurityAction};
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "br0".into();
        let pc = t.add_node(NodeKind::Pc, [100.0, 0.0]);
        t.node_mut(pc).unwrap().name = "pc1".into();
        let l = t.add_link(sw, pc);
        {
            let e = &mut t.link_mut(l).unwrap().a.iface;
            e.name = "v-pc1".into();
            e.port_security = Some(PortSecurity {
                violation: PortSecurityAction::Shutdown,
                ..PortSecurity::default()
            });
        }
        let table = format!("natlabb_ps_{sw}");
        let nft = format!(
            r#"{{"nftables": [
                {{"set": {{"family": "bridge", "name": "l0", "table": "{table}",
                          "flags": ["timeout", "dynamic"], "timeout": 300, "elem": []}}}},
                {{"rule": {{"table": "{table}", "chain": "c0", "expr": [
                    {{"counter": {{"packets": 2, "bytes": 120}}}}, {{"drop": null}}]}}}}
            ]}}"#
        );
        let links = r#"[{"ifname":"v-pc1","flags":["BROADCAST","MULTICAST"],"mtu":1500,"operstate":"DOWN","addr_info":[]}]"#;
        let run = |argv: &[String]| -> Result<String> {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["ip", "netns", "list"] => Ok(String::new()),
                ["bridge", ..] => Ok("[]".into()),
                ["nft", "-j", "list", "table", "bridge", name] if *name == table.as_str() => Ok(nft.clone()),
                ["dmesg"] => Ok("[ 12.5] natlabb ps v-pc1 IN=v-pc1 OUT=sw0 MAC=02:00:00:00:00:99\n".into()),
                ["ip", "-j", "addr", "show"] => Ok(links.into()),
                _ => anyhow::bail!("oväntat {a:?}"),
            }
        };
        let live = collect(&t, &run);
        let ps = &live.port_security["br0"];
        assert_eq!(ps.ports["v-pc1"].violations, 2);
        assert!(ps.ports["v-pc1"].learned.is_empty());
        assert_eq!(ps.log["v-pc1"].len(), 1);
        assert_eq!(
            crate::portsecurity::logged_mac(&ps.log["v-pc1"][0]).as_deref(),
            Some("02:00:00:00:00:99")
        );
        // Porten ligger i värdens namnrymd, som läses för att se att den är nere.
        assert_eq!(live.ns[""].links.len(), 1);
        assert_eq!(live.ns[""].links[0].name, "v-pc1");
        assert!(!live.ns[""].links[0].admin_up);
        assert!(serde_json::to_value(&live).is_ok());
    }

    #[test]
    fn collect_includes_root_for_in_root_host() {
        let mut t = Topology::default();
        let h = t.add_node(NodeKind::Host, [0.0, 0.0]);
        t.node_mut(h).unwrap().ns.in_root = true;
        let run = |argv: &[String]| -> Result<String> {
            match argv.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
                ["ip", "netns", "list"] => Ok(String::new()),
                ["ip", "-j", "route", ..] => Ok("[]".into()),
                ["cat", ..] => Ok("0\n".into()),
                _ => anyhow::bail!("nej"),
            }
        };
        let live = collect(&t, &run);
        assert_eq!(live.ns[""].forwarding, Some(false));
        assert!(live.missing_ns.is_empty());
    }
}
