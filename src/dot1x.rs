//! 802.1X på switchportar (Linuxbrygga och Open vSwitch), och inloggningen på
//! datorerna.
//!
//! En switchport med `Iface::dot1x` släpper ingen trafik förrän datorn i andra
//! änden har loggat in mot RADIUS-servern (`crate::radius`). Switchen har en
//! managementadress (`SwitchConfig::dot1x`) som den frågar servern från:
//!
//! - Bryggan ligger i datorns namnrymd utan adress. Switchens management får
//!   en egen namnrymd (`nl-1x-<id>`) med ett ben (`mgmt0`) in i bryggan, så
//!   att RADIUS-trafiken går genom labbet och aldrig genom datorns nät.
//! - `hostapd` (drivrutinen `wired`) körs i den namnrymden med ett veth-par
//!   per spärrad port. `tc` flyttar portens EAPOL-ramar (ethertype 0x888e)
//!   till veth-paret och tillbaka, så att bryggan aldrig ser dem.
//! - En nftables-tabell per switch (`bridge natlabb_1x_<id>`) kastar allt annat
//!   till och från porten. En fast vaktslinga i datorns namnrymd frågar
//!   `hostapd` två gånger i sekunden vilka som är godkända och gör mängderna i
//!   tabellen likadana. Posterna har en livstid och förnyas varje varv, så en
//!   port stängs även om `hostapd` eller slingan dör. Inga filer körs från
//!   `/run`, som ofta är monterad `noexec`.
//! - Spärren ligger före port security (priority -350 mot -300), så att en
//!   dator som inte loggat in inte lärs in.
//!
//! I en Open vSwitch går trafiken förbi bryggans nftables-hakar, så spärren
//! ligger på portens eget gränssnitt:
//!
//! - En tabell i familjen `netdev` (samma namn, samma mängder `auth` och
//!   `open`) med en kedja för inkommande och en för utgående ramar per port.
//!   Utgående stoppas även sådant som Open vSwitch flödar eller har lärt sig.
//!   Tabellen ligger i kärnan och gäller även om `ovs-vswitchd` startas om.
//! - Open vSwitch i användarläge (`datapath_type=netdev`) läser ramarna före
//!   nftables, så inkommande ramar spärras dessutom med OpenFlow-flöden med en
//!   egen kaka: allt från porten kastas, och vaktslingan släpper in den
//!   godkända adressen med `hard_timeout`. Bryggan får då `fail_mode=secure`,
//!   så att en omstart av `ovs-vswitchd` inte öppnar den.
//! - `hostapd` kopplas aldrig in i bryggan: `tc` flyttar EAPOL-ramarna till
//!   och från portens veth-par precis som för en Linuxbrygga. Managementbenet
//!   är en accessport i bryggan.
//!
//! Ett bond (länkaggregat):
//!
//! - I en Linuxbrygga är bondet en egen enhet i kärnan, så det spärras som vilken
//!   port som helst. LACP sköts av bondet på kablarna, före spärren.
//! - I Open vSwitch har bondet ingen enhet. Varje kabel får sina egna kedjor och
//!   flöden, med gemensamma mängder `auth` och `open`, så att alla öppnas och
//!   stängs tillsammans. Ett veth-par och en `hostapd` per bond: EAPOL flyttas
//!   dit från alla kablar, och `hostapd`s ramar skickas ut på alla (i
//!   aktiv/reserv kastar datorn dem på reservkabeln). I ett LACP-bond släpps
//!   dessutom LACP (ethertype 0x8809 till 01:80:c2:00:00:02) fram i båda
//!   riktningarna före inloggningen, annars kommer bondet aldrig upp.
//! - Datorn kör `wpa_supplicant` på bondets gränssnitt.
//!
//! Datorn loggar in med `wpa_supplicant` (PEAP med MSCHAPv2). Serverns
//! certifikat kontrolleras inte, eftersom det skapas på nytt i labbet.

use std::net::Ipv4Addr;

use crate::bond::{self, BondMode};
use crate::model::{EapLogin, Endpoint, Iface, Node, NodeKind, Topology};
use crate::portsecurity;

/// Mappen (som root) för switcharnas och datorernas filer.
pub const RUN_DIR: &str = "/run/natlabb/dot1x";
/// Prefixet för Nätlabbs nftables-tabeller för 802.1X.
pub const TABLE_PREFIX: &str = "natlabb_1x_";
/// Prefixet för managementnamnrymderna.
pub const NS_PREFIX: &str = "nl-1x-";
/// Prefixet för veth-ändarna i datorns namnrymd.
pub const LINK_PREFIX: &str = "nl1x";

/// `$0` i skripten, så att `allow` känner igen dem.
pub const SWITCH_SETUP_NAME: &str = "natlabb-1x-switch";
pub const HOSTAPD_NAME: &str = "natlabb-1x-hostapd";
pub const WATCH_NAME: &str = "natlabb-1x-watch";
pub const STOP_NAME: &str = "natlabb-1x-stop";
/// Så länge en öppning gäller utan att vaktslingan förnyar den.
pub const LEASE_SECS: u32 = 30;
/// Kakan på OpenFlow-flödet för `NORMAL` i en brygga med `fail_mode=secure`.
pub const COOKIE_NORMAL: u64 = 0x4e41_5458_0000_0000;
/// Kakan på flödet som kastar allt från en spärrad port.
pub const COOKIE_DROP: u64 = 0x4e41_5458_0000_0001;
/// Kakan på vaktslingans flöden för godkända adresser.
pub const COOKIE_AUTH: u64 = 0x4e41_5458_0000_0002;
pub const CLIENT_SETUP_NAME: &str = "natlabb-1x-client";
pub const CLIENT_START_NAME: &str = "natlabb-1x-login";
pub const CLIENT_STOP_NAME: &str = "natlabb-1x-logoff";

/// Finns programmen för switchen och datorerna?
pub fn installed() -> bool {
    [
        "/usr/sbin/hostapd",
        "/usr/sbin/hostapd_cli",
        "/usr/sbin/wpa_supplicant",
        "/usr/sbin/wpa_cli",
    ]
    .iter()
    .all(|p| std::path::Path::new(p).is_file())
}

/// Switchens giltiga 802.1X-inställningar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config<'a> {
    /// Managementadressen och dess prefixlängd.
    pub address: (Ipv4Addr, u8),
    pub server: Ipv4Addr,
    pub secret: &'a str,
    pub vlan: Option<u16>,
}

/// Managementadressen `a.b.c.d/n`.
pub fn address(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let len: u8 = len.parse().ok()?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    (1..=30).contains(&len).then_some((ip, len))
}

/// Inställningarna för en switch, om adress och server går att läsa.
pub fn config(n: &Node) -> Option<Config<'_>> {
    if !n.kind.is_switch() {
        return None;
    }
    let c = n.switch.dot1x.as_ref()?;
    Some(Config {
        address: address(&c.address)?,
        server: c.server.trim().parse().ok()?,
        secret: crate::radius::secret_or_default(&c.secret),
        vlan: c.vlan.filter(|v| (1..=4094).contains(v)),
    })
}

/// Nodens kabeländar så som nätet ser dem: ett bond är en enda ände med bondets
/// gränssnittsnamn (och gruppen). Sist kommer änden i andra sidan av kabeln.
pub(crate) fn ends<'a>(
    t: &'a Topology,
    n: &Node,
) -> Vec<(String, &'a Iface, Option<bond::Group>, &'a Endpoint)> {
    t.links_of(n.id)
        .filter_map(|l| {
            let (me, peer) = l.ends_for(n.id)?;
            let group = bond::group_of(t, l.id);
            let name = match &group {
                Some(g) if g.primary() != l.id => return None,
                Some(g) => bond::iface_name(t, n.id, g.primary()),
                None => t.placement(me, peer)?.ifname,
            };
            Some((name, &me.iface, group, peer))
        })
        .filter(|x| iface_ok(&x.0))
        .collect()
}

/// En spärrad port och kärnenheterna den består av.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    /// Portens namn. För ett bond bondets.
    pub name: String,
    /// Enheterna som spärras: porten själv, eller kablarna i ett bond i Open
    /// vSwitch (som inte har någon egen enhet).
    pub devs: Vec<String>,
    /// Släpps LACP fram före inloggningen?
    pub lacp: bool,
}

/// Portarna med 802.1X på switchen `n`, i namnordning. `t` ska vara ritningen
/// med alla kablar, inte [`bond::logical`], annars saknas bondens kablar.
pub fn port_devices(t: &Topology, n: &Node) -> Vec<Port> {
    if !n.kind.is_switch() {
        return Vec::new();
    }
    let mut out: Vec<Port> = ends(t, n)
        .into_iter()
        .filter(|(_, iface, _, _)| iface.dot1x)
        .map(|(name, _, group, _)| match group {
            Some(g) if n.kind == NodeKind::OvsSwitch => Port {
                devs: bond::members(t, &g, n.id).into_iter().map(|m| m.0).collect(),
                lacp: g.mode == BondMode::Lacp,
                name,
            },
            _ => Port {
                devs: vec![name.clone()],
                lacp: false,
                name,
            },
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Portarna (gränssnittsnamnen) med 802.1X på switchen `n`.
pub fn ports(t: &Topology, n: &Node) -> Vec<String> {
    port_devices(t, n).into_iter().map(|p| p.name).collect()
}

/// En inloggning på en dator: gränssnittet i nodens namnrymd och uppgifterna.
pub fn logins<'a>(t: &'a Topology, n: &Node) -> Vec<(String, &'a EapLogin)> {
    if !n.creates_netns() {
        return Vec::new();
    }
    let mut out: Vec<(String, &EapLogin)> = ends(t, n)
        .into_iter()
        .filter_map(|(name, iface, _, _)| {
            let login = iface.eap.as_ref()?;
            crate::mail::account_ok(login.identity.trim()).then_some((name, login))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Ett gränssnittsnamn som får stå i en filsökväg och ett regelverk.
pub fn iface_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

/// Har noden något att bygga för 802.1X?
pub fn involved(t: &Topology, n: &Node) -> bool {
    !ports(t, n).is_empty() || !logins(t, n).is_empty()
}

/// Allt i ritningen som påverkar 802.1X. Ändras det byggs hela 802.1X-delen
/// om, så att alla loggar in på nytt.
pub fn signature(t: &Topology) -> String {
    let mut out = String::new();
    for n in &t.nodes {
        let p = ports(t, n);
        if !p.is_empty() {
            out.push_str(&format!("{} {} {:?} {:?};", n.id, n.name, p, n.switch.dot1x));
        }
        if crate::nac::applies(t, n) {
            out.push_str(&format!("{:?};", crate::nac::Args::of(t, n).args()));
        }
        for (i, l) in logins(t, n) {
            out.push_str(&format!("{} {i} {l:?};", n.id));
        }
        for (index, s) in n.ns.services.iter().enumerate() {
            if crate::radius::is_radius(s) {
                out.push_str(&format!("{} {:?};", n.id, crate::radius::files(t, n, index)));
            }
        }
    }
    out
}

/// Managementnamnrymden för switchen.
pub fn ns_name(id: u32) -> String {
    format!("{NS_PREFIX}{id}")
}

/// nftables-tabellen för switchen.
pub fn table_name(id: u32) -> String {
    format!("{TABLE_PREFIX}{id}")
}

/// Tabellens familj: bryggans hakar, eller portarnas egna för Open vSwitch.
pub fn family(kind: NodeKind) -> &'static str {
    if kind == NodeKind::OvsSwitch {
        "netdev"
    } else {
        "bridge"
    }
}

/// Familj och tabell, som `nft` vill ha dem.
pub fn table_spec(n: &Node) -> String {
    format!("{} {}", family(n.kind), table_name(n.id))
}

/// Katalogen för switchen.
pub fn switch_dir(id: u32) -> String {
    format!("{RUN_DIR}/s{id}")
}

/// Katalogen för datorns inloggningar.
pub fn client_dir(id: u32) -> String {
    format!("{RUN_DIR}/c{id}")
}

/// Är `d` en katalog som [`switch_dir`] (`s`) eller [`client_dir`] (`c`) ger?
pub fn dir_ok(d: &str, kind: char) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_prefix(kind))
        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Veth-änden i datorns namnrymd för port `i`.
pub fn eap_link(id: u32, i: usize) -> String {
    format!("{LINK_PREFIX}{id}p{i}")
}

/// Managementbenets ände i datorns namnrymd.
pub fn mgmt_link(id: u32) -> String {
    format!("{LINK_PREFIX}{id}m")
}

/// nftables-regelverket som spärrar portarna. Tom utan portar. `kind` väljer
/// mellan Linuxbryggans hakar och portarnas egna (Open vSwitch).
pub fn script(kind: NodeKind, id: u32, ports: &[Port]) -> String {
    script_with(kind, id, ports, false)
}

/// Som [`script`]. Med `seen` minns tabellen dessutom vilka adresser som hörts
/// på portarna, för MAC-inloggning och gäst-VLAN (`crate::nac`).
pub fn script_with(kind: NodeKind, id: u32, ports: &[Port], seen: bool) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let family = family(kind);
    let table = table_name(id);
    let chains = if kind == NodeKind::OvsSwitch {
        netdev_chains(ports, seen)
    } else {
        bridge_chains(ports, seen)
    };
    let seen = if seen {
        "\x20 set seen {\n\
         \x20   type ifname . ether_addr\n\
         \x20   size 256\n\
         \x20   flags dynamic,timeout\n\
         \x20   timeout 60s\n\
         \x20 }\n"
    } else {
        ""
    };
    format!(
        "add table {family} {table}\n\
         delete table {family} {table}\n\
         table {family} {table} {{\n\
         \x20 set auth {{\n\
         \x20   type ifname . ether_addr\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         \x20 set open {{\n\
         \x20   type ifname\n\
         \x20   flags timeout\n\
         \x20 }}\n\
         {seen}\
         {chains}\
         }}\n"
    )
}

/// Regeln som noterar avsändaren i mängden `seen`.
const SEEN_RULE: &str = "update @seen { iifname . ether saddr }";

fn bridge_chains(ports: &[Port], seen: bool) -> String {
    let mut pre = String::new();
    let mut fwd = String::new();
    for p in ports.iter().map(|p| &p.name) {
        pre.push_str(&format!("    iifname \"{p}\" ether type 0x888e accept\n"));
        if seen {
            pre.push_str(&format!("    iifname \"{p}\" {SEEN_RULE}\n"));
        }
        pre.push_str(&format!(
            "    iifname \"{p}\" iifname . ether saddr != @auth counter drop\n"
        ));
        fwd.push_str(&format!("    oifname \"{p}\" oifname != @open counter drop\n"));
    }
    format!(
        "\x20 chain prerouting {{\n\
         \x20   type filter hook prerouting priority -350; policy accept;\n\
         {pre}\
         \x20 }}\n\
         \x20 chain forward {{\n\
         \x20   type filter hook forward priority -350; policy accept;\n\
         {fwd}\
         \x20 }}\n\
         \x20 chain output {{\n\
         \x20   type filter hook output priority -350; policy accept;\n\
         {fwd}\
         \x20 }}\n"
    )
}

/// LACP-ramarna, som måste fram för att ett bond ska komma upp.
const LACP_RULE: &str = "ether type 0x8809 ether daddr 01:80:c2:00:00:02 accept";

/// En kedja in och en ut per enhet. Utåt går bara `hostapd`s egna EAPOL-ramar
/// (till PAE-gruppadressen, som switchen aldrig vidarebefordrar) och LACP i ett
/// bond innan porten är öppen.
fn netdev_chains(ports: &[Port], seen: bool) -> String {
    ports
        .iter()
        .flat_map(|p| p.devs.iter().map(|d| (d, p.lacp)))
        .enumerate()
        .map(|(i, (p, lacp))| {
            let lacp = if lacp {
                format!("\x20   {LACP_RULE}\n")
            } else {
                String::new()
            };
            let seen = if seen {
                format!("\x20   {SEEN_RULE}\n")
            } else {
                String::new()
            };
            format!(
                "\x20 chain rx{i} {{\n\
                 \x20   type filter hook ingress device \"{p}\" priority -350; policy accept;\n\
                 \x20   ether type 0x888e accept\n\
                 {lacp}\
                 {seen}\
                 \x20   iifname . ether saddr != @auth counter drop\n\
                 \x20 }}\n\
                 \x20 chain tx{i} {{\n\
                 \x20   type filter hook egress device \"{p}\" priority -350; policy accept;\n\
                 \x20   ether type 0x888e ether daddr 01:80:c2:00:00:03 accept\n\
                 {lacp}\
                 \x20   oifname != @open counter drop\n\
                 \x20 }}\n"
            )
        })
        .collect()
}

/// Id:t och enheterna i ett regelverk från [`script`], om texten är exakt ett
/// sådant. `allow` tillåter bara dessa i datorns namnrymd.
pub fn parse_script(text: &str) -> Option<(u32, Vec<String>)> {
    let (family, name) = text.lines().next()?.strip_prefix("add table ")?.split_once(' ')?;
    let kind = match family {
        "bridge" => NodeKind::Switch,
        "netdev" => NodeKind::OvsSwitch,
        _ => return None,
    };
    let id: u32 = name.strip_prefix(TABLE_PREFIX)?.parse().ok()?;
    let mut ports: Vec<Port> = Vec::new();
    for l in text.lines().map(str::trim) {
        if l == LACP_RULE {
            ports.last_mut()?.lacp = true;
            continue;
        }
        let port = if kind == NodeKind::Switch {
            l.strip_prefix("iifname \"")
                .and_then(|l| l.strip_suffix("\" ether type 0x888e accept"))
        } else {
            l.strip_prefix("type filter hook ingress device \"")
                .and_then(|l| l.strip_suffix("\" priority -350; policy accept;"))
        };
        if let Some(port) = port {
            ports.push(Port {
                name: port.to_string(),
                devs: vec![port.to_string()],
                lacp: false,
            });
        }
    }
    (ports.iter().all(|p| iface_ok(&p.name))
        && [false, true]
            .iter()
            .any(|seen| script_with(kind, id, &ports, *seen) == text))
    .then(|| (id, ports.into_iter().map(|p| p.name).collect()))
}

// ------------------------------------------------------------ Open vSwitch

/// Flödet som kastar allt från en spärrad port (användarläge läser ramarna
/// före nftables). `hostapd`s ramar går förbi bryggan med `tc`.
pub fn drop_flow(port: &str) -> String {
    format!("cookie={COOKIE_DROP:#x},table=0,priority=300,in_port={port} actions=drop")
}

/// Vanlig switchning för portar utan spärr i en brygga med `fail_mode=secure`.
pub fn normal_flow() -> String {
    format!("cookie={COOKIE_NORMAL:#x},table=0,priority=0 actions=NORMAL")
}

/// Urvalet som tar bort portens spärrflöde och inget annat.
pub fn drop_flow_filter(port: &str) -> String {
    format!("cookie={COOKIE_DROP:#x}/-1,in_port={port}")
}

/// Är `flow` ett av de flöden planen lägger in?
pub fn flow_ok(flow: &str) -> bool {
    flow == normal_flow()
        || flow
            .split_once(",in_port=")
            .and_then(|(_, r)| r.strip_suffix(" actions=drop"))
            .is_some_and(|p| iface_ok(p) && flow == drop_flow(p))
}

/// Är `filter` ett urval från [`drop_flow_filter`]?
pub fn flow_filter_ok(filter: &str) -> bool {
    filter
        .split_once(",in_port=")
        .is_some_and(|(_, p)| iface_ok(p) && filter == drop_flow_filter(p))
}

/// Det vaktslingan behöver för en port i Open vSwitch: bryggan och vad som
/// händer med den godkända adressens ramar (samma som utan 802.1X, alltså
/// genom port security när porten har det).
fn ovs_port_field(t: &Topology, n: &Node, port: &str) -> String {
    if n.kind != NodeKind::OvsSwitch {
        return String::new();
    }
    let actions = if portsecurity::secured_ports(t, n).iter().any(|p| p.ifname == port) {
        format!(
            "resubmit(,{}),goto_table:{}",
            portsecurity::OVS_PORT_TABLE,
            portsecurity::OVS_VERDICT_TABLE
        )
    } else {
        "NORMAL".to_string()
    };
    format!("{} {actions}", n.name)
}

/// Är `s` fältet från [`ovs_port_field`]? Tomt för en Linuxbrygga.
pub fn ovs_port_field_ok(s: &str) -> bool {
    let secured = format!(
        "resubmit(,{}),goto_table:{}",
        portsecurity::OVS_PORT_TABLE,
        portsecurity::OVS_VERDICT_TABLE
    );
    s.is_empty()
        || s.split_once(' ')
            .is_some_and(|(br, a)| iface_ok(br) && (a == "NORMAL" || a == secured))
}

/// `hostapd`-konfigurationen för port `i`.
pub fn hostapd_conf(n: &Node, c: &Config<'_>, i: usize, nac: bool) -> String {
    let d = switch_dir(n.id);
    // Med nätåtkomst går frågorna genom `natlabb nac-vakt` i samma namnrymd,
    // som läser användarens VLAN ur serverns svar. Kommentaren säger vart.
    let (server, identifier, comment) = if nac {
        (
            Ipv4Addr::LOCALHOST,
            format!("sw{}-eap{i}", n.id),
            format!("{}{}\n", crate::nac::SERVER_COMMENT, c.server),
        )
    } else {
        (c.server, format!("sw{}", n.id), String::new())
    };
    format!(
        "# Nätlabb: 802.1X på en port.\n\
         interface=eap{i}\n\
         driver=wired\n\
         logger_stdout=-1\n\
         logger_stdout_level=2\n\
         ieee8021x=1\n\
         use_pae_group_addr=1\n\
         eap_reauth_period=0\n\
         ctrl_interface={d}/ctrl\n\
         own_ip_addr={}\n\
         nas_identifier={identifier}\n\
         auth_server_addr={server}\n\
         auth_server_port=1812\n\
         auth_server_shared_secret={}\n\
         {comment}",
        c.address.0, c.secret
    )
}

/// Skriptet som skriver switchens filer: familj och tabell, och för varje port
/// dess enheter (kommaseparerade för ett bond i Open vSwitch), Open vSwitch-fältet (tomt för en Linuxbrygga) och
/// `hostapd`-konfigurationen (base64).
pub fn switch_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver filerna för en switch med 802.1X.
set -e
d="$1"
table="$2"
shift 2
mkdir -p "$d/ctrl"
chmod 755 "$d"
i=0
while [ "$#" -ge 3 ]; do
    printf '%s %s %s\n' "$1" "$table" "$2" > "$d/eap$i.port"
    printf '%s' "$3" | base64 -d > "$d/p$i.conf"
    chmod 600 "$d/p$i.conf"
    printf 'spärrad\n' > "$d/eap$i.status"
    : > "$d/eap$i.macs"
    i=$((i + 1))
    shift 3
done
: > "$d/auth.log"
: > "$d/error.log"
: > "$d/hostapd.log"
"#
}

/// argv som skriver switchens filer.
pub fn switch_setup_argv(t: &Topology, n: &Node, c: &Config<'_>, ports: &[Port]) -> Vec<String> {
    let mut v = script_argv(
        switch_setup_script(),
        SWITCH_SETUP_NAME,
        &[&switch_dir(n.id), &table_spec(n)],
    );
    for (i, p) in ports.iter().enumerate() {
        v.push(p.devs.join(","));
        v.push(ovs_port_field(t, n, &p.name));
        v.push(crate::services::base64(&hostapd_conf(
            n,
            c,
            i,
            crate::nac::applies(t, n),
        )));
    }
    v
}

/// Startar `hostapd` för alla portar (körs i managementnamnrymden).
pub fn hostapd_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar hostapd för en switchs 802.1X-portar.
set -e
d="$1"
/usr/sbin/hostapd -B -P "$d/hostapd.pid" -f "$d/hostapd.log" "$d"/p*.conf >>"$d/error.log" 2>&1
"#
}

/// Startar vaktslingan (körs i datorns namnrymd, så att den når switchens
/// nftables-tabell och flöden). Slingan frågar `hostapd` vilka stationer som är
/// godkända och öppnar bara för dem. Svarar `hostapd` inte stängs porten. Den kopplas
/// loss med `setsid` och håller inte byggets utdata öppen. Livstiden `30s` i
/// skriptet är [`LEASE_SECS`].
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: bevakar inloggningarna på en switchs portar.
set -e
d="$1"
for f in "$d"/*.port; do
    i=$(basename "$f" .port)
    n=0
    while [ ! -S "$d/ctrl/$i" ]; do
        n=$((n + 1))
        if [ "$n" -ge 100 ]; then
            echo "Nätlabb: hostapd startade inte för $i" >>"$d/error.log"
            exit 1
        fi
        sleep 0.1
    done
done
: > "$d/watch.pid"
setsid sh -c '
d="$1"
echo $$ > "$d/watch.pid"
mac_ok() {
    case "$1" in
        [0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]) return 0 ;;
    esac
    return 1
}
cli() {
    timeout 3 /usr/sbin/hostapd_cli -p "$d/ctrl" -s "$d" -i "$i" "$@" 2>/dev/null || true
}
# Open vSwitch (br är tom för en Linuxbrygga): flöden för godkända adresser.
# En port är en enhet, eller ett bonds kablar skilda med komma.
devs() {
    echo "$port" | tr , " "
}
# Mängdelementen för portens enheter: `quoted` ger namnen, `quoted " . mac"` paren.
quoted() {
    q=""
    for dev in $(devs); do
        q="$q${q:+, }\"$dev\"$1"
    done
    echo "$q"
}
del_flows() {
    [ -n "$br" ] || return 0
    for dev in $(devs); do
        ovs-ofctl del-flows "$br" "cookie=0x4e41545800000002/-1,in_port=$dev$1" || true
    done
}
add_flow() {
    [ -n "$br" ] || return 0
    for dev in $(devs); do
        ovs-ofctl add-flow "$br" "cookie=0x4e41545800000002,table=0,priority=350,in_port=$dev,dl_src=$1,hard_timeout=30 actions=$actions" || return 1
    done
}
close_all() {
    for f in "$d"/*.port; do
        read -r port family name br actions < "$f" || continue
        table="$family $name"
        i=${f##*/}
        i=${i%.port}
        nft "flush set $table auth; flush set $table open" || true
        del_flows ""
        printf "spärrad\n" > "$d/$i.status"
        : > "$d/$i.macs"
    done
}
trap close_all EXIT
trap "exit 0" TERM INT HUP
seen=0
while :; do
    for f in "$d"/*.port; do
        read -r port family name br actions < "$f" || continue
        table="$family $name"
        i=${f##*/}
        i=${i%.port}
        # Godkända stationer, en rad "mac namn". Namnet kommer från datorn.
        new=""
        for mac in $(cli list_sta); do
            mac_ok "$mac" || continue
            reply=$(cli sta "$mac")
            case $(printf "%s\n" "$reply" | sed -n "s/^flags=//p" | head -n 1) in
                *"[AUTHORIZED]"*) ;;
                *) continue ;;
            esac
            user=$(printf "%s\n" "$reply" | sed -n "s/^dot1xAuthSessionUserName=//p" |
                head -n 1 | tr -cd "a-z0-9._-" | cut -c 1-64)
            new="$new$mac $user
"
        done
        old=$(cat "$d/$i.macs" 2>/dev/null || true)
        for mac in $old; do
            case "$new" in
                *"$mac "*) ;;
                *)
                    nft "delete element $table auth { $(quoted " . $mac") }" 2>/dev/null || true
                    del_flows ",dl_src=$mac"
                    echo "port $port: utloggad ($mac)" >> "$d/auth.log"
                    ;;
            esac
        done
        macs=""
        status=""
        while read -r mac user; do
            [ -n "$mac" ] || continue
            a="{ $(quoted " . $mac")"
            o="{ $(quoted "")"
            # Ta bort och lägg till i samma transaktion förnyar livstiden.
            if add_flow "$mac" && nft "add element $table auth $a }; delete element $table auth $a }; add element $table auth $a timeout 30s }; add element $table open $o }; delete element $table open $o }; add element $table open $o timeout 30s }"; then
                case " $old " in
                    *"$mac"*) ;;
                    *) echo "port $port: godkänd för $user ($mac)" >> "$d/auth.log" ;;
                esac
                macs="$macs$mac "
                status="${status}godkänd: $user ($mac)
"
            fi
        done <<EOF
$new
EOF
        if [ -z "$macs" ]; then
            nft "delete element $table open { $(quoted "") }" 2>/dev/null || true
            status="spärrad
"
        fi
        echo "$macs" > "$d/$i.macs"
        if [ "$(cat "$d/$i.status" 2>/dev/null)" != "${status%?}" ]; then
            printf "%s" "$status" > "$d/$i.status"
        fi
    done
    # Nekade inloggningar ur hostapd:s logg (bara till auth.log).
    total=$(wc -l < "$d/hostapd.log")
    if [ "$total" -gt "$seen" ]; then
        sed -n "$((seen + 1)),${total}p" "$d/hostapd.log" |
            sed -n "s/^\(eap[0-9][0-9]*\): CTRL-EVENT-EAP-FAILURE2* \([0-9a-f:]*\).*/\1 \2/p" |
            while read -r i mac; do
                mac_ok "$mac" || continue
                read -r port rest < "$d/$i.port" || continue
                echo "port $port: inloggningen nekades ($mac)" >> "$d/auth.log"
            done
        seen=$total
    fi
    sleep 0.5
done
' natlabb-1x-loop "$d" </dev/null >>"$d/error.log" 2>&1 &
i=0
while [ ! -s "$d/watch.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: vaktslingan startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Stoppar vaktslingan och `hostapd` och stänger portarna, även om slingan
/// redan var död.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar 802.1X på en switch.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
d="$1"
stop() {
    [ -s "$1" ] || return 0
    p=$(head -n 1 "$1" | tr -dc 0-9)
    b=$(born "$p")
    pkill -F "$1" || return 0
    n=0
    while [ -n "$b" ] && [ "$(born "$p")" = "$b" ] && [ "$n" -lt 200 ]; do
        n=$((n + 1))
        sleep 0.05
    done
}
stop "$d/watch.pid"
for f in "$d"/*.port; do
    [ -f "$f" ] || continue
    read -r port family name br actions < "$f" || continue
    table="$family $name"
    nft "flush set $table auth; flush set $table open" 2>/dev/null
    [ -n "$br" ] || continue
    for dev in $(echo "$port" | tr , " "); do
        ovs-ofctl del-flows "$br" "cookie=0x4e41545800000002/-1,in_port=$dev" 2>/dev/null
    done
done
stop "$d/hostapd.pid"
exit 0
"#
}

fn script_argv(script: &str, name: &str, args: &[&str]) -> Vec<String> {
    let mut v = vec![
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
        name.to_string(),
    ];
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn hostapd_argv(id: u32) -> Vec<String> {
    script_argv(hostapd_script(), HOSTAPD_NAME, &[&switch_dir(id)])
}

pub fn watch_argv(id: u32) -> Vec<String> {
    script_argv(watch_script(), WATCH_NAME, &[&switch_dir(id)])
}

pub fn stop_argv(id: u32) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, &[&switch_dir(id)])
}

/// `wpa_supplicant`-konfigurationen för en inloggning. Lösenordet skrivs som
/// NT-hash.
pub fn supplicant_conf(dir: &str, iface: &str, login: &EapLogin) -> String {
    let password = if crate::postgres::password_ok(&login.password) {
        login.password.as_str()
    } else {
        crate::mail::DEFAULT_PASSWORD
    };
    format!(
        "# Nätlabb: 802.1X-inloggning.\n\
         ctrl_interface={dir}/ctrl-{iface}\n\
         ap_scan=0\n\
         network={{\n\
         \x20 key_mgmt=IEEE8021X\n\
         \x20 eap=PEAP\n\
         \x20 identity=\"{}\"\n\
         \x20 password=hash:{}\n\
         \x20 phase2=\"auth=MSCHAPV2\"\n\
         \x20 eapol_flags=0\n\
         }}\n",
        login.identity.trim(),
        crate::fileserver::nt_hash(password)
    )
}

/// Skriver datorns inloggningsfil (gränssnittet och innehållet i base64).
pub fn client_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en datorns 802.1X-inloggning.
set -e
mkdir -p "$1"
printf '%s' "$3" | base64 -d > "$1/$2.conf"
chmod 600 "$1/$2.conf"
"#
}

/// Startar `wpa_supplicant` (körs i datorns namnrymd).
pub fn client_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: loggar in med 802.1X på ett gränssnitt.
set -e
: > "$1/$2.log"
/usr/sbin/wpa_supplicant -B -D wired -i "$2" -c "$1/$2.conf" -P "$1/$2.pid" -f "$1/$2.log"
"#
}

/// Loggar ut (så att porten spärras) och stoppar `wpa_supplicant`.
pub fn client_stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: loggar ut 802.1X och stoppar wpa_supplicant.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
[ -f "$1/$2.pid" ] || exit 0
p=$(head -n 1 "$1/$2.pid" | tr -dc 0-9)
b=$(born "$p")
/usr/sbin/wpa_cli -p "$1/ctrl-$2" -s "$1" -i "$2" logoff >/dev/null 2>&1 && sleep 1
pkill -F "$1/$2.pid" || exit 0
n=0
while [ -n "$b" ] && [ "$(born "$p")" = "$b" ] && [ "$n" -lt 100 ]; do
    n=$((n + 1))
    sleep 0.05
done
exit 0
"#
}

pub fn client_setup_argv(n: &Node, iface: &str, login: &EapLogin) -> Vec<String> {
    let dir = client_dir(n.id);
    let conf = crate::services::base64(&supplicant_conf(&dir, iface, login));
    script_argv(client_setup_script(), CLIENT_SETUP_NAME, &[&dir, iface, &conf])
}

pub fn client_start_argv(id: u32, iface: &str) -> Vec<String> {
    script_argv(
        client_start_script(),
        CLIENT_START_NAME,
        &[&client_dir(id), iface],
    )
}

pub fn client_stop_argv(id: u32, iface: &str) -> Vec<String> {
    script_argv(client_stop_script(), CLIENT_STOP_NAME, &[&client_dir(id), iface])
}

/// Portarnas lägesfiler för liveinfon: portnamn och sökväg.
pub fn status_paths(t: &Topology, n: &Node) -> Vec<(String, String)> {
    ports(t, n)
        .into_iter()
        .enumerate()
        .map(|(i, p)| (p, format!("{}/eap{i}.status", switch_dir(n.id))))
        .collect()
}

/// Problem med 802.1X, för `validate`: nodens id och meddelandet.
pub fn problems(t: &Topology) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            let Some(n) = t.node(ep.node) else { continue };
            if ep.iface.dot1x && !n.kind.is_switch() {
                out.push((
                    n.id,
                    format!(
                        "802.1X stöds bara på portar i en switch, inte på {} ({}).",
                        n.name,
                        n.kind.label()
                    ),
                ));
            }
            if let Some(login) = &ep.iface.eap {
                if !n.creates_netns() {
                    out.push((
                        n.id,
                        format!(
                            "802.1X-inloggning går bara på en dator eller router, inte {}.",
                            n.name
                        ),
                    ));
                } else if !crate::mail::account_ok(login.identity.trim()) {
                    out.push((
                        n.id,
                        format!(
                            "802.1X-inloggningen på {} har inget giltigt användarnamn (gemener, \
                             siffror och . _ -), så den görs inte.",
                            n.name
                        ),
                    ));
                }
            }
        }
    }
    for n in &t.nodes {
        if !involved(t, n) {
            continue;
        }
        if !installed() {
            out.push((
                n.id,
                "hostapd eller wpasupplicant är inte installerat, så 802.1X går inte att använda. \
                 Installera paketen hostapd och wpasupplicant."
                    .into(),
            ));
        }
        if ports(t, n).is_empty() {
            continue;
        }
        let Some(c) = config(n) else {
            out.push((
                n.id,
                format!(
                    "{} har 802.1X-portar men ingen giltig managementadress (t.ex. 10.0.0.250/24) \
                     och RADIUS-server, så portarna förblir spärrade.",
                    n.name
                ),
            ));
            continue;
        };
        let secret = n.switch.dot1x.as_ref().map(|d| d.secret.trim()).unwrap_or("");
        if !secret.is_empty() && !crate::radius::secret_ok(secret) {
            out.push((
                n.id,
                "Den delade hemligheten får bara ha bokstäver, siffror och . _ - (högst 64).".into(),
            ));
        }
        let server = t.nodes.iter().find_map(|m| {
            let s = m.ns.services.iter().find(|s| crate::radius::is_radius(s))?;
            crate::radius::addresses(t, m).contains(&c.server).then_some(s)
        });
        match server {
            None => out.push((
                n.id,
                format!(
                    "Ingen RADIUS-server har adressen {}, så ingen kan logga in.",
                    c.server
                ),
            )),
            Some(s) if crate::radius::secret_or_default(&s.radius_secret) != c.secret => out.push((
                n.id,
                format!(
                    "{}s delade hemlighet är inte densamma som RADIUS-serverns, så ingen kan logga in.",
                    n.name
                ),
            )),
            Some(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Dot1x;

    fn port(name: &str, devs: &[&str], lacp: bool) -> Port {
        Port {
            name: name.into(),
            devs: devs.iter().map(|d| d.to_string()).collect(),
            lacp,
        }
    }

    #[test]
    fn regelverket_tolkas_bara_nar_det_ar_exakt() {
        let ports = vec![port("v-pc1", &["v-pc1"], false), port("v-pc2", &["v-pc2"], false)];
        let devs = vec!["v-pc1".to_string(), "v-pc2".to_string()];
        for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
            let s = script(kind, 3, &ports);
            assert_eq!(parse_script(&s), Some((3, devs.clone())), "{s}");
            assert_eq!(parse_script(&format!("{s}flush ruleset\n")), None);
            assert_eq!(parse_script(&s.replace("drop", "accept")), None);
            assert_eq!(parse_script(&s.replace("natlabb_1x_3", "filter")), None);
            assert_eq!(parse_script(&s.replace("v-pc1", "a\"; flush")), None);
            assert!(script(kind, 3, &[]).is_empty());
        }
        let ovs = script(NodeKind::OvsSwitch, 3, &ports);
        assert!(ovs.starts_with("add table netdev natlabb_1x_3\n"));
        assert!(ovs.contains("hook egress device \"v-pc2\""));
    }

    #[test]
    fn ett_bond_sparras_pa_varje_kabel() {
        let ports = [
            port("nlbond0a", &["v-a", "v-b"], true),
            port("v-c", &["v-c"], false),
        ];
        let s = script(NodeKind::OvsSwitch, 3, &ports);
        for dev in ["v-a", "v-b", "v-c"] {
            assert!(s.contains(&format!("hook ingress device \"{dev}\"")), "{s}");
            assert!(s.contains(&format!("hook egress device \"{dev}\"")), "{s}");
        }
        // LACP in och ut på bondets två kablar, men inte på den vanliga porten.
        assert_eq!(s.matches(LACP_RULE).count(), 4, "{s}");
        assert_eq!(parse_script(&s).unwrap().1, ["v-a", "v-b", "v-c"]);
        assert_eq!(parse_script(&s.replace("0x8809", "0x0800")), None);
    }

    #[test]
    fn bondet_ar_en_port_med_tva_enheter() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        let first = t.add_link(sw, pc);
        t.add_link(sw, pc);
        t.links[0].a.iface.dot1x = true;
        t.links[0].b.iface.eap = Some(EapLogin {
            identity: "anna".into(),
            password: "x".into(),
        });
        bond::set(&mut t, sw, pc, Some(BondMode::Lacp)).unwrap();
        let n = t.node(sw).unwrap().clone();
        let p = port_devices(&t, &n);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name, bond::iface_name(&t, sw, first));
        assert_eq!(p[0].devs.len(), 2);
        assert!(p[0].lacp);
        // Namnen är desamma på den logiska ritningen, och datorn loggar in på bondet.
        assert_eq!(ports(&t, &n), ports(&bond::logical(&t), &n));
        let client = t.node(pc).unwrap().clone();
        assert_eq!(logins(&t, &client)[0].0, format!("bond{first}"));
        // En Linuxbrygga spärrar själva bondet.
        t.node_mut(sw).unwrap().kind = NodeKind::Switch;
        let n = t.node(sw).unwrap().clone();
        let p = port_devices(&t, &n);
        assert_eq!(p[0].devs, [p[0].name.clone()]);
        assert!(!p[0].lacp);
        assert!(!problems(&t).iter().any(|p| p.1.contains("länkaggregat")));
    }

    #[test]
    fn flodena_ar_exakta() {
        assert_eq!(
            drop_flow("v-pc1"),
            "cookie=0x4e41545800000001,table=0,priority=300,in_port=v-pc1 actions=drop"
        );
        assert!(flow_ok(&drop_flow("v-pc1")) && flow_ok(&normal_flow()));
        for bad in [
            drop_flow("v-pc1").replace("drop", "NORMAL"),
            drop_flow("v-pc1").replace("priority=300", "priority=65535"),
            drop_flow("v pc1"),
            normal_flow().replace("table=0", "table=1"),
        ] {
            assert!(!flow_ok(&bad), "{bad}");
        }
        assert!(flow_filter_ok(&drop_flow_filter("v-pc1")));
        assert!(!flow_filter_ok("cookie=0x4e41545800000001/-1"));
        assert!(!flow_filter_ok("cookie=0x0/-1,in_port=v-pc1"));
        assert!(ovs_port_field_ok("") && ovs_port_field_ok("sw0 NORMAL"));
        assert!(ovs_port_field_ok("sw0 resubmit(,200),goto_table:201"));
        assert!(!ovs_port_field_ok("sw0 drop") && !ovs_port_field_ok("s;w NORMAL"));
        // Skripten skriver samma kaka och livstid som konstanterna.
        for script in [watch_script(), stop_script()] {
            assert!(script.contains(&format!("cookie={COOKIE_AUTH:#x}/-1")));
        }
        assert!(watch_script().contains(&format!("cookie={COOKIE_AUTH:#x},table=0,priority=350")));
        assert!(watch_script().contains(&format!("hard_timeout={LEASE_SECS}")));
    }

    #[test]
    fn open_vswitch_port_och_portsakerhet() {
        use crate::bond::BondMode;
        use crate::model::PortSecurity;
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(sw, pc);
        t.links[0].a.iface.dot1x = true;
        let n = t.node(sw).unwrap().clone();
        let p = ports(&t, &n);
        assert_eq!(p.len(), 1);
        assert_eq!(ovs_port_field(&t, &n, &p[0]), format!("{} NORMAL", n.name));
        t.links[0].a.iface.port_security = Some(PortSecurity::default());
        assert_eq!(
            ovs_port_field(&t, &n, &p[0]),
            format!("{} resubmit(,200),goto_table:201", n.name)
        );
        assert!(!problems(&t).iter().any(|m| m.1.contains("bond")));
        t.add_link(sw, pc);
        t.links[1].a.iface.dot1x = true;
        crate::bond::set(&mut t, sw, pc, Some(BondMode::Lacp)).unwrap();
        assert!(!problems(&t).iter().any(|m| m.1.contains("bond")));
    }

    #[test]
    fn inloggningen_skriver_bara_hashen() {
        let c = supplicant_conf(
            "/run/natlabb/dot1x/c1",
            "eth0",
            &EapLogin {
                identity: "anna".into(),
                password: "Password".into(),
            },
        );
        assert!(c.contains("password=hash:A4F49C406510BDCAB6824EE7C30FD852\n"));
        assert!(!c.contains("Password\n"));
    }

    #[test]
    fn installningarna_kontrolleras() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        t.add_link(sw, pc);
        let l = &mut t.links[0];
        l.a.iface.dot1x = true;
        l.b.iface.eap = Some(EapLogin {
            identity: "anna".into(),
            password: "x".into(),
        });
        let n = t.node(sw).unwrap().clone();
        assert_eq!(ports(&t, &n).len(), 1);
        assert!(config(&n).is_none());
        assert!(problems(&t).iter().any(|p| p.1.contains("spärrade")));
        t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
            address: "10.0.0.250/24".into(),
            server: "10.0.0.1".into(),
            secret: String::new(),
            vlan: None,
        });
        let n = t.node(sw).unwrap();
        assert_eq!(config(n).unwrap().secret, "natlabb");
        assert!(problems(&t).iter().any(|p| p.1.contains("Ingen RADIUS-server")));
        assert!(dir_ok(&switch_dir(3), 's') && !dir_ok("/run/natlabb/dot1x/s3/x", 's'));
    }
}
