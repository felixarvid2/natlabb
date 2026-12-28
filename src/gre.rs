//! GRE-tunnlar mellan två routrar, med IPsec som val.
//!
//! En tunnel (`ns.gre`) är ett eget gränssnitt i nodens namnrymd med en inre
//! adress. Routingen ser det som vilket gränssnitt som helst: statiska rutter,
//! OSPF (punkt-till-punkt) och BGP går genom det. Det yttre paketet går från
//! den egna adressen i underlaget till den andra sidans, och får ta vilken väg
//! som helst dit, bara inte genom tunneln själv.
//!
//! Med `ipsec` krypteras GRE-paketen (IPsec i transportläge) av en `charon` i
//! nodens namnrymd, på samma sätt som `crate::ipsec` men utan tunnelläge. Varje
//! anslutning har en fälla (`trap`), så att den första trafiken tar upp den.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, NodeKind, Topology};

/// MTU utan nyckel och utan IPsec: 1500 minus yttre IP (20) och GRE (4).
pub const MTU: u16 = 1476;
/// MTU med IPsec (ESP i transportläge ovanpå GRE).
pub const MTU_IPSEC: u16 = 1400;
/// TTL i det yttre paketet.
pub const TTL: u8 = 64;
/// Numret på tjänstekatalogen för tunnlarnas `charon` (`.../<nod>/s90`).
/// Vanliga tjänster numreras från 0.
pub const IPSEC_INDEX: usize = 90;
/// Namnet på nftables-tabellen med MSS-begränsningen.
pub const TABLE: &str = "natlabb_gre";

/// En GRE-tunnel i en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Gre {
    /// Gränssnittets namn, t.ex. `tunnel0`.
    pub name: String,
    /// Den egna änden: ett gränssnitt med en fast adress, eller adressen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local: String,
    /// Den andra sidans adress i underlaget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote: String,
    /// Den inre adressen med prefix, t.ex. `10.255.0.1/30`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// Inre IPv6-adress med prefix, t.ex. `fd00:ff::1/64`. Tom = bara IPv4.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address6: String,
    /// GRE-nyckel. 0 = ingen.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub key: u32,
    /// MTU. 0 = räknas ut (`mtu`).
    #[serde(default, skip_serializing_if = "is_zero16")]
    pub mtu: u16,
    /// TTL i det yttre paketet. 0 = 64.
    #[serde(default, skip_serializing_if = "is_zero8")]
    pub ttl: u8,
    /// Kryptera med IPsec (transportläge).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipsec: bool,
    /// Förhandsdelad nyckel till IPsec, samma i båda ändar.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub psk: String,
}

fn is_zero32(v: &u32) -> bool {
    *v == 0
}

fn is_zero16(v: &u16) -> bool {
    *v == 0
}

fn is_zero8(v: &u8) -> bool {
    *v == 0
}

/// Kan noden ha tunnlar? En router, värd eller dator med egen namnrymd.
pub fn capable(n: &Node) -> bool {
    n.creates_netns() && matches!(n.kind, NodeKind::Router | NodeKind::Host | NodeKind::Pc)
}

/// Går `name` att använda som tunnelns namn? Kärnans egna enheter (`gre0`
/// med flera) är upptagna.
pub fn name_ok(name: &str) -> bool {
    crate::frr::iface_name_ok(name)
        && !name.contains(['@', ':', '.'])
        && !matches!(name, "lo" | "gre0" | "gretap0" | "erspan0" | "br0")
}

/// Adress och prefixlängd ur `a.b.c.d/n`.
pub fn parse_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, l) = s.trim().split_once('/')?;
    let len: u8 = l.parse().ok()?;
    (len <= 32).then_some((a.parse().ok()?, len))
}

/// Adress och prefixlängd ur `x::y/n`, för en adress som går att lägga på en
/// tunnel (inte länklokal, multicast eller ospecificerad).
pub fn parse_cidr6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (a, l) = s.trim().split_once('/')?;
    let len: u8 = l.parse().ok()?;
    let a: Ipv6Addr = a.parse().ok()?;
    let usable = !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !a.is_unicast_link_local();
    (usable && (1..=128).contains(&len)).then_some((a, len))
}

/// IPv6-adressen på en tunnel i noden: bara när enheten har IPv6 påslaget.
pub fn inner6(n: &Node, address6: &str) -> Option<(Ipv6Addr, u8)> {
    parse_cidr6(address6).filter(|_| !n.ns.disable_ipv6)
}

/// Ligger `ip` i nätet `net/len`?
pub fn in_net(net: Ipv4Addr, len: u8, ip: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(net) & mask == u32::from(ip) & mask
}

/// Nodens kabelgränssnitt (och VLAN-undergränssnitt) med sina adresser, utan
/// tunnlarna.
pub fn cable_ifaces(t: &Topology, n: &Node) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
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
    out
}

fn first_v4(addrs: &[String]) -> Option<Ipv4Addr> {
    addrs.iter().find_map(|a| parse_cidr(a)).map(|x| x.0)
}

/// Gränssnittet och adressen i underlaget för `local` (ett gränssnittsnamn
/// eller en av nodens adresser).
pub fn underlay(t: &Topology, n: &Node, local: &str) -> Option<(String, Ipv4Addr)> {
    let local = local.trim();
    let ifaces = cable_ifaces(t, n);
    if let Ok(ip) = local.parse::<Ipv4Addr>() {
        return ifaces
            .iter()
            .find(|(_, a)| a.iter().any(|x| parse_cidr(x).is_some_and(|x| x.0 == ip)))
            .map(|(name, _)| (name.clone(), ip));
    }
    let (name, addrs) = ifaces.into_iter().find(|x| x.0 == local)?;
    Some((name, first_v4(&addrs)?))
}

/// Tunnelns MTU.
pub fn mtu(g: &Gre) -> u16 {
    match g.mtu {
        0 if g.ipsec => MTU_IPSEC,
        // Nyckeln tar fyra byte till.
        0 if g.key != 0 => MTU - 4,
        0 => MTU,
        m => m,
    }
}

/// En tunnel som planen kan bygga, med sina adresser uträknade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub name: String,
    /// Underlagets gränssnitt och adress.
    pub iface: String,
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
    pub address: (Ipv4Addr, u8),
    pub address6: Option<(Ipv6Addr, u8)>,
    pub key: u32,
    pub mtu: u16,
    pub ttl: u8,
    pub ipsec: bool,
    pub psk: String,
}

/// Nodens tunnlar som går att bygga. De andra rapporterar valideringen.
pub fn built(t: &Topology, n: &Node) -> Vec<Built> {
    if !capable(n) {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    n.ns.gre
        .iter()
        .filter_map(|g| {
            let name = g.name.trim();
            let (iface, local) = underlay(t, n, &g.local)?;
            let remote: Ipv4Addr = g.remote.trim().parse().ok()?;
            let address = parse_cidr(&g.address)?;
            (name_ok(name) && remote != local && names.insert(name.to_string())).then(|| Built {
                name: name.to_string(),
                iface,
                local,
                remote,
                address,
                address6: inner6(n, &g.address6),
                key: g.key,
                mtu: mtu(g).clamp(576, 9000),
                ttl: if g.ttl == 0 { TTL } else { g.ttl },
                ipsec: g.ipsec && crate::ipsec::psk_ok(&g.psk),
                psk: g.psk.clone(),
            })
        })
        .collect()
}

/// Tunnlarnas gränssnitt, som routingen och resten av programmet ser dem.
pub fn tunnel_ifaces(n: &Node) -> Vec<(String, Vec<String>)> {
    if !capable(n) {
        return Vec::new();
    }
    n.ns.gre
        .iter()
        .filter(|g| name_ok(g.name.trim()) && parse_cidr(&g.address).is_some())
        .map(|g| {
            let mut addrs = vec![g.address.trim().to_string()];
            if inner6(n, &g.address6).is_some() {
                addrs.push(g.address6.trim().to_string());
            }
            (g.name.trim().to_string(), addrs)
        })
        .chain(crate::dmvpn::tunnel_iface(n))
        .collect()
}

/// Nätverksarten (`ip ospf network`) för gränssnittet, om det är en tunnel.
pub fn ospf_network(n: &Node, iface: &str) -> Option<&'static str> {
    // Ett nav har många grannar på samma gränssnitt.
    if n.ns.dmvpn.as_ref().is_some_and(|d| d.tunnel.trim() == iface) {
        return Some("point-to-multipoint");
    }
    n.ns.gre
        .iter()
        .any(|g| g.name.trim() == iface)
        .then_some("point-to-point")
}

/// Ett nytt, ledigt tunnelnamn i noden.
pub fn free_name(n: &Node) -> String {
    let used: BTreeSet<&str> = n.ns.gre.iter().map(|g| g.name.trim()).collect();
    (0..)
        .map(|i| format!("tunnel{i}"))
        .find(|x| !used.contains(x.as_str()))
        .unwrap_or_else(|| "tunnel".into())
}

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Regelverket som sänker MSS för TCP genom tunnlarna, så att stora segment
/// inte fastnar.
pub fn mss_script(table: &str, names: &[&str]) -> String {
    let rules: String = names
        .iter()
        .map(|n| format!("    oifname \"{n}\" tcp flags syn tcp option maxseg size set rt mtu\n"))
        .collect();
    format!(
        "table ip {table} {{\n  chain forward {{\n    type filter hook forward priority mangle; policy accept;\n{rules}  }}\n}}\n"
    )
}

/// Kommandona i nodens namnrymd som skapar tunnlarna, efter adresserna på
/// kablarna och före rutterna.
pub fn plan_argv(t: &Topology, n: &Node) -> Vec<Vec<String>> {
    let tunnels = built(t, n);
    let mut out = Vec::new();
    for g in &tunnels {
        let (local, remote, ttl, key) = (
            g.local.to_string(),
            g.remote.to_string(),
            g.ttl.to_string(),
            g.key.to_string(),
        );
        let mut add = strs(&[
            "ip", "link", "add", "name", &g.name, "type", "gre", "local", &local, "remote", &remote, "ttl",
            &ttl,
        ]);
        if g.key != 0 {
            add.extend(strs(&["key", &key]));
        }
        out.push(add);
        let address = format!("{}/{}", g.address.0, g.address.1);
        out.push(strs(&["ip", "addr", "add", &address, "dev", &g.name]));
        if let Some((a, len)) = g.address6 {
            let address = format!("{a}/{len}");
            out.push(strs(&[
                "ip", "-6", "addr", "add", &address, "dev", &g.name, "nodad",
            ]));
        }
        out.push(strs(&[
            "ip",
            "link",
            "set",
            &g.name,
            "mtu",
            &g.mtu.to_string(),
            "up",
        ]));
    }
    if !tunnels.is_empty() {
        let names: Vec<&str> = tunnels.iter().map(|g| g.name.as_str()).collect();
        let mut script = mss_script(TABLE, &names);
        let six: Vec<&str> = tunnels
            .iter()
            .filter(|g| g.address6.is_some())
            .map(|g| g.name.as_str())
            .collect();
        if !six.is_empty() {
            script += &mss_script(TABLE, &six).replacen("table ip ", "table ip6 ", 1);
        }
        out.push(vec!["nft".into(), script]);
    }
    out
}

/// Tjänstekatalogen för nodens `charon` till tunnlarna.
pub fn ipsec_dir(node: &str) -> String {
    format!("{}/s{IPSEC_INDEX}", crate::services::node_dir(node))
}

/// En anslutning i transportläge för GRE-paketen mot `remote` (eller `%any`).
pub fn transport_conn(name: &str, local: Ipv4Addr, remote: Option<Ipv4Addr>) -> String {
    let remote_addrs = remote.map_or_else(|| "%any".to_string(), |r| r.to_string());
    let p = crate::ipsec::DEFAULT_PROPOSAL;
    format!(
        "    {name} {{\n\
         \x20       version = 2\n\
         \x20       local_addrs = {local}\n\
         \x20       remote_addrs = {remote_addrs}\n\
         \x20       proposals = {p}\n\
         \x20       mobike = no\n\
         \x20       dpd_delay = 30s\n\
         \x20       local {{\n\
         \x20           auth = psk\n\
         \x20       }}\n\
         \x20       remote {{\n\
         \x20           auth = psk\n\
         \x20       }}\n\
         \x20       children {{\n\
         \x20           {name} {{\n\
         \x20               local_ts = dynamic[gre]\n\
         \x20               remote_ts = dynamic[gre]\n\
         \x20               esp_proposals = {p}\n\
         \x20               mode = transport\n\
         \x20               start_action = trap\n\
         \x20           }}\n\
         \x20       }}\n\
         \x20   }}\n"
    )
}

/// En förhandsdelad nyckel för paret `local`/`remote` (eller alla, utan `id`).
pub fn secret(name: &str, ids: Option<(Ipv4Addr, Ipv4Addr)>, psk: &str) -> String {
    let ids = ids.map_or_else(String::new, |(a, b)| {
        format!("        id-1 = {a}\n        id-2 = {b}\n")
    });
    format!("    ike-{name} {{\n{ids}        secret = \"{psk}\"\n    }}\n")
}

/// swanctl-konfigurationen för nodens krypterade tunnlar (GRE och DMVPN).
/// Tom = ingen kryptering.
pub fn swanctl_conf(t: &Topology, n: &Node) -> String {
    let mut conns = String::new();
    let mut secrets = String::new();
    let mut seen = BTreeSet::new();
    for g in built(t, n).iter().filter(|g| g.ipsec) {
        // Två tunnlar mot samma adress delar SA.
        if !seen.insert((g.local, g.remote)) {
            continue;
        }
        conns.push_str(&transport_conn(&g.name, g.local, Some(g.remote)));
        secrets.push_str(&secret(&g.name, Some((g.local, g.remote)), &g.psk));
    }
    // DMVPN förhandlar med vem som helst: kontoren hittar varandra först
    // när trafiken går.
    if let Some(d) = crate::dmvpn::built(t, n).filter(|d| d.ipsec) {
        conns.push_str(&transport_conn("dmvpn", d.local, None));
        secrets.push_str(&secret("dmvpn", None, &d.psk));
    }
    if conns.is_empty() {
        return String::new();
    }
    format!("# Nätlabb: IPsec för tunnlarna.\nconnections {{\n{conns}}}\nsecrets {{\n{secrets}}}\n")
}

/// argv (utan `ip netns exec`) som skriver och startar nodens `charon`. Tom när
/// ingen tunnel krypteras eller `charon` saknas.
pub fn ipsec_argv(t: &Topology, n: &Node, charon: Option<&str>) -> Option<(Vec<String>, Vec<String>)> {
    let conf = swanctl_conf(t, n);
    let charon = charon?;
    if conf.is_empty() {
        return None;
    }
    let dir = ipsec_dir(&n.name);
    let setup = strs(&[
        "sh",
        "-c",
        crate::ipsec::setup_script(),
        crate::ipsec::SETUP_NAME,
        &dir,
        &crate::services::base64(&crate::ipsec::strongswan_conf()),
        &crate::services::base64(&conf),
    ]);
    let start = strs(&[
        "sh",
        "-c",
        crate::ipsec::start_script(),
        crate::ipsec::START_NAME,
        &dir,
        charon,
    ]);
    Some((setup, start))
}

/// Krypterar någon av nodens tunnlar?
pub fn uses_ipsec(n: &Node) -> bool {
    capable(n) && (n.ns.gre.iter().any(|g| g.ipsec) || n.ns.dmvpn.as_ref().is_some_and(|d| d.ipsec))
}

/// Har noden GRE-tunnlar?
pub fn uses_gre(n: &Node) -> bool {
    capable(n) && !n.ns.gre.is_empty()
}

/// Kommandona som stoppar nodens tunnel-`charon` (tunnlarna försvinner med
/// namnrymden).
pub fn teardown_argv(n: &Node) -> Vec<Vec<String>> {
    if !uses_ipsec(n) {
        return Vec::new();
    }
    let dir = ipsec_dir(&n.name);
    vec![
        strs(&[
            "sh",
            "-c",
            crate::services::stop_script(),
            crate::services::STOP_NAME,
            &format!("{dir}/service.pid"),
        ]),
        strs(&["rm", "-rf", &dir]),
        strs(&["rmdir", &crate::services::node_dir(&n.name)]),
    ]
}

/// argv som visar nodens tunnlar (körs i nodens namnrymd).
pub fn show_argv(node: &str) -> Vec<String> {
    strs(&[
        "ip", "netns", "exec", node, "ip", "-d", "-s", "link", "show", "type", "gre",
    ])
}

/// argv som listar tunnlarnas SA:er.
pub fn sas_argv(node: &str) -> Vec<String> {
    strs(&[
        "sh",
        "-c",
        crate::ipsec::sas_script(),
        crate::ipsec::SAS_NAME,
        &ipsec_dir(node),
    ])
}

/// Noden med adressen `ip` på en kabel.
pub fn owner_of(t: &Topology, ip: Ipv4Addr) -> Option<NodeId> {
    t.nodes
        .iter()
        .find(|n| {
            cable_ifaces(t, n)
                .iter()
                .any(|(_, a)| a.iter().any(|x| parse_cidr(x).is_some_and(|x| x.0 == ip)))
        })
        .map(|n| n.id)
}

/// Tunnlarna att rita: ändarna och texten. Varje par en gång.
pub fn overlays(t: &Topology) -> Vec<(NodeId, NodeId, String)> {
    let mut out: Vec<(NodeId, NodeId, String)> = Vec::new();
    for n in &t.nodes {
        for g in built(t, n) {
            let Some(peer) = owner_of(t, g.remote) else {
                continue;
            };
            if peer == n.id || out.iter().any(|x| (x.0, x.1) == (peer, n.id)) {
                continue;
            }
            let label = if g.ipsec { "GRE + IPsec" } else { "GRE" };
            out.push((n.id, peer, label.to_string()));
        }
    }
    out.extend(crate::dmvpn::overlays(t));
    out
}

/// Fel i tunnlarna: (nod, text, är det ett fel?).
pub fn problems(t: &Topology) -> Vec<(NodeId, String, bool)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let name = &n.name;
        if n.ns.gre.is_empty() {
            continue;
        }
        if !capable(n) {
            out.push((
                n.id,
                format!("Tunnlar kan bara byggas på en router, värd eller dator med egen namnrymd, inte på `{name}`."),
                true,
            ));
            continue;
        }
        let cables = cable_ifaces(t, n);
        let mut names = BTreeSet::new();
        for g in &n.ns.gre {
            let tun = g.name.trim();
            let mut err = |m: String| out.push((n.id, m, true));
            if !g.address6.trim().is_empty() {
                if parse_cidr6(&g.address6).is_none() {
                    err(format!(
                        "Tunneln {tun} i {name}: den inre IPv6-adressen ska skrivas med prefix, t.ex. fd00:ff::1/64."
                    ));
                } else if n.ns.disable_ipv6 {
                    err(format!(
                        "Tunneln {tun} i {name} har en IPv6-adress men IPv6 är avstängt i enheten."
                    ));
                }
            }
            if !name_ok(tun) {
                err(format!(
                    "Tunneln \"{tun}\" i {name}: namnet går inte att använda."
                ));
                continue;
            }
            if !names.insert(tun) || cables.iter().any(|c| c.0 == tun) {
                err(format!(
                    "Tunneln {tun} i {name}: det finns redan ett gränssnitt med det namnet."
                ));
                continue;
            }
            let local = underlay(t, n, &g.local);
            if local.is_none() {
                err(format!(
                    "Tunneln {tun} i {name}: källan \"{}\" är varken ett gränssnitt med en fast adress eller en av nodens adresser.",
                    g.local.trim()
                ));
            }
            let remote = g.remote.trim().parse::<Ipv4Addr>().ok();
            if remote.is_none() {
                err(format!(
                    "Tunneln {tun} i {name}: ange den andra sidans IPv4-adress."
                ));
            }
            if parse_cidr(&g.address).is_none() {
                err(format!(
                    "Tunneln {tun} i {name}: den inre adressen ska skrivas med prefix, t.ex. 10.255.0.1/30."
                ));
            }
            if g.mtu != 0 && !(576..=9000).contains(&g.mtu) {
                err(format!("Tunneln {tun} i {name}: MTU ska vara 576 till 9000."));
            }
            if g.ipsec && !crate::ipsec::psk_ok(&g.psk) {
                err(format!(
                    "Tunneln {tun} i {name}: IPsec kräver en förhandsdelad nyckel med 8-64 tecken (a-z, 0-9, . _ -)."
                ));
            }
            let (Some((under, local)), Some(remote)) = (local, remote) else {
                continue;
            };
            if local == remote {
                out.push((
                    n.id,
                    format!("Tunneln {tun} i {name} går till sin egen adress."),
                    true,
                ));
                continue;
            }
            // Rutten till den andra änden får inte gå genom tunneln.
            let through = n.ns.routes.iter().any(|r| {
                let covers =
                    parse_cidr(&r.dest).is_some_and(|(net, len)| len > 0 && in_net(net, len, remote));
                let via_tunnel = r.dev.trim() == tun
                    || r.via
                        .trim()
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|v| parse_cidr(&g.address).is_some_and(|(a, len)| in_net(a, len, v)));
                covers && via_tunnel
            });
            if through {
                out.push((
                    n.id,
                    format!(
                        "Tunneln {tun} i {name}: rutten till {remote} går genom tunneln själv (rekursion). \
                         Låt den gå genom underlaget."
                    ),
                    true,
                ));
            }
            if let Some(w) = ospf_recursion(n, tun, &under, &cables, remote) {
                out.push((n.id, w, false));
            }
            if g.ipsec && crate::ipsec::service_index(n).is_some() {
                out.push((
                    n.id,
                    format!(
                        "{name} har både en IPsec-gateway och en krypterad tunnel. Bara en av dem kan använda IKE-porten."
                    ),
                    true,
                ));
            }
            // Den andra änden ska spegla den här.
            let peer = owner_of(t, remote).and_then(|id| t.node(id));
            let Some(peer) = peer else {
                continue;
            };
            let back = peer.ns.gre.iter().find(|x| x.remote.trim() == local.to_string());
            let warn = |m: String| (n.id, m, false);
            let pn = &peer.name;
            match back {
                None => out.push(warn(format!(
                    "Tunneln {tun} i {name} går till {pn}, men {pn} har ingen tunnel tillbaka till {local}."
                ))),
                Some(b) => {
                    if b.key != g.key {
                        out.push(warn(format!(
                            "Tunneln {tun} i {name}: {pn} använder en annan GRE-nyckel, så paketen kastas."
                        )));
                    }
                    if b.ipsec != g.ipsec || (g.ipsec && b.psk != g.psk) {
                        out.push(warn(format!(
                            "Tunneln {tun} i {name}: IPsec-inställningarna är inte samma som i {pn}."
                        )));
                    }
                }
            }
        }
        if uses_ipsec(n) && !crate::ipsec::installed() {
            out.push((
                n.id,
                format!("strongSwan är inte installerat, så tunnlarna i {name} krypteras inte. Installera strongswan-charon och strongswan-swanctl."),
                false,
            ));
        }
    }
    out
}

/// OSPF både på tunneln och på tunnelns underlag (`under`): rutten till den
/// andra änden kan då läras genom tunneln, så att den går upp och ner.
fn ospf_recursion(
    n: &Node,
    tun: &str,
    under: &str,
    cables: &[(String, Vec<String>)],
    remote: Ipv4Addr,
) -> Option<String> {
    let o = n.ns.routing.ospf.as_ref()?;
    o.ifaces.iter().find(|i| i.iface.trim() == tun && !i.passive)?;
    let direct = cables
        .iter()
        .flat_map(|c| &c.1)
        .filter_map(|a| parse_cidr(a))
        .any(|(net, len)| in_net(net, len, remote));
    let shared = !direct && o.ifaces.iter().any(|i| i.iface.trim() == under);
    shared.then(|| {
        format!(
            "Tunneln {tun} i {}: OSPF går både genom tunneln och underlaget. Lär sig routern vägen till \
             {remote} genom tunneln går den upp och ner (rekursion). Håll underlaget utanför tunnelns OSPF.",
            n.name
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::NodeKind;

    /// r1 (10.0.0.1) och r2 (10.0.1.1) med en router i mitten och en tunnel
    /// mellan dem.
    pub(crate) fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let r1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let core = t.add_node(NodeKind::Router, [200.0, 0.0]);
        let r2 = t.add_node(NodeKind::Router, [400.0, 0.0]);
        t.add_link(r1, core);
        t.add_link(core, r2);
        let set = |t: &mut Topology, id: NodeId, i: usize, a: &str| {
            let l = t.links_of(id).nth(i).map(|l| l.id).unwrap();
            let l = t.link_mut(l).unwrap();
            let e = if l.a.node == id { &mut l.a } else { &mut l.b };
            e.iface.addrs = vec![a.to_string()];
        };
        set(&mut t, r1, 0, "10.0.0.1/24");
        set(&mut t, core, 0, "10.0.0.2/24");
        set(&mut t, core, 1, "10.0.1.2/24");
        set(&mut t, r2, 0, "10.0.1.1/24");
        for (id, local, remote, addr, via) in [
            (r1, "eth0", "10.0.1.1", "10.255.0.1/30", "10.0.0.2"),
            (r2, "10.0.1.1", "10.0.0.1", "10.255.0.2/30", "10.0.1.2"),
        ] {
            let n = t.node_mut(id).unwrap();
            n.ns.gateway = via.into();
            n.ns.gre = vec![Gre {
                name: "tunnel0".into(),
                local: local.into(),
                remote: remote.into(),
                address: addr.into(),
                key: 42,
                ..Gre::default()
            }];
        }
        (t, r1, r2)
    }

    fn errors(t: &Topology) -> Vec<String> {
        problems(t).into_iter().filter(|p| p.2).map(|p| p.1).collect()
    }

    #[test]
    fn tunneln_byggs_med_nyckel_och_mtu() {
        let (t, r1, r2) = lab();
        let argv = plan_argv(&t, t.node(r1).unwrap());
        assert_eq!(
            argv[0].join(" "),
            "ip link add name tunnel0 type gre local 10.0.0.1 remote 10.0.1.1 ttl 64 key 42"
        );
        assert_eq!(argv[1].join(" "), "ip addr add 10.255.0.1/30 dev tunnel0");
        assert_eq!(argv[2].join(" "), "ip link set tunnel0 mtu 1472 up");
        assert!(argv[3][1].contains("oifname \"tunnel0\""));
        assert!(problems(&t).iter().all(|p| !p.2), "{:?}", problems(&t));
        assert_eq!(overlays(&t), vec![(r1, r2, "GRE".to_string())]);
        assert_eq!(mtu(&Gre::default()), 1476);
        assert_eq!(
            mtu(&Gre {
                ipsec: true,
                ..Gre::default()
            }),
            1400
        );
    }

    #[test]
    fn ipsec_far_transportlage_med_falla() {
        let (mut t, r1, r2) = lab();
        for id in [r1, r2] {
            let g = &mut t.node_mut(id).unwrap().ns.gre[0];
            g.ipsec = true;
            g.psk = "hemlig-nyckel".into();
        }
        let conf = swanctl_conf(&t, t.node(r1).unwrap());
        for x in [
            "mode = transport",
            "start_action = trap",
            "local_ts = dynamic[gre]",
            "local_addrs = 10.0.0.1",
            "remote_addrs = 10.0.1.1",
            "secret = \"hemlig-nyckel\"",
        ] {
            assert!(conf.contains(x), "{x}: {conf}");
        }
        assert_eq!(ipsec_dir("r1"), "/run/natlabb/svc/r1/s90");
        assert!(crate::services::dir_ok(&ipsec_dir("r1")));
        let (setup, start) = ipsec_argv(&t, t.node(r1).unwrap(), Some("/usr/lib/ipsec/charon")).unwrap();
        for a in [setup, start] {
            crate::allow::check(
                &["ip", "netns", "exec", "r1"]
                    .iter()
                    .map(|s| s.to_string())
                    .chain(a)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        }
        assert!(ipsec_argv(&t, t.node(r1).unwrap(), None).is_none());
    }

    #[test]
    fn fel_hittas() {
        let (mut t, r1, _) = lab();
        let n = t.node_mut(r1).unwrap();
        n.ns.routes.push(crate::model::Route {
            dest: "10.0.1.0/24".into(),
            via: "10.255.0.2".into(),
            ..Default::default()
        });
        assert!(
            errors(&t).iter().any(|e| e.contains("rekursion")),
            "{:?}",
            errors(&t)
        );
        let g = &mut t.node_mut(r1).unwrap().ns.gre[0];
        g.name = "gre0".into();
        assert!(errors(&t).iter().any(|e| e.contains("namnet går inte")));
        let g = &mut t.node_mut(r1).unwrap().ns.gre[0];
        g.name = "eth0".into();
        assert!(errors(&t).iter().any(|e| e.contains("redan ett gränssnitt")));
        let g = &mut t.node_mut(r1).unwrap().ns.gre[0];
        g.name = "tunnel0".into();
        g.local = "eth9".into();
        g.remote = "x".into();
        g.address = "10.255.0.1".into();
        g.ipsec = true;
        assert_eq!(errors(&t).len(), 4, "{:?}", errors(&t));
    }

    #[test]
    fn gamla_labb_andras_inte() {
        let (mut t, r1, _) = lab();
        for n in &mut t.nodes {
            n.ns.gre.clear();
        }
        let json = serde_json::to_string(&t).unwrap();
        assert!(!json.contains("\"gre\""));
        assert!(plan_argv(&t, t.node(r1).unwrap()).is_empty());
    }

    #[test]
    fn inre_ipv6_far_adress_och_mss() {
        let (mut t, r1, _) = lab();
        for n in &mut t.nodes {
            if let Some(g) = n.ns.gre.first_mut() {
                g.address6 = "fd00:1::1/64".into();
                n.ns.disable_ipv6 = false;
            }
        }
        let n = t.node(r1).unwrap();
        let plan: Vec<String> = plan_argv(&t, n).iter().map(|a| a.join(" ")).collect();
        assert!(
            plan.iter()
                .any(|x| x == "ip -6 addr add fd00:1::1/64 dev tunnel0 nodad"),
            "{plan:#?}"
        );
        assert!(plan.last().unwrap().contains("table ip6 natlabb_gre"));
        assert_eq!(tunnel_ifaces(n)[0].1[1], "fd00:1::1/64");
    }
}
