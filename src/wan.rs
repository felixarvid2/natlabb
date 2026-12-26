//! Policybaserad routing och två (eller flera) internetleverantörer.
//!
//! - **Regler** ([`PolicyRule`]) väljer nästa hopp efter källa, mål, protokoll,
//!   portar, DSCP och inkommande gränssnitt: `ip rule` pekar på en egen tabell
//!   (2000 och uppåt) med en standardrutt. En regel kan också säga "vanlig
//!   routing" eller "kasta". Räknare, DSCP-märkning och kastreglerna finns i
//!   [`policy`], som också följer en regels nästa hopp.
//! - **Internetlänkar** ([`Wan`]) har en tabell var (3000 och uppåt). Ett fast
//!   skript i routerns namnrymd pingar ett mål genom varje länk (IPv4 och IPv6
//!   var för sig) och väljer
//!   standardrutten: den första länken som svarar, eller alla som svarar när
//!   lasten delas. Förbindelser märks med `ct mark` så att de ligger kvar på
//!   sin länk, och NAT:en maskerar ut genom alla länkarna.
//!
//! Regeln `table main suppress_prefixlength 0` går före, så att vanliga
//! rutter (utom standardrutten) fortfarande gäller. Tabellnumren krockar inte
//! med VRF:ernas (1000-1999) eller WireGuards (51820).
//!
//! ```text
//! /run/natlabb/wan/<nod>/
//!     watch.pid   vaktens processgrupp
//!     state       "eth1 up down": IPv4 och IPv6 ("-" utan IPv6), en rad per länk
//!     log         bytena
//! ```

use std::borrow::Cow;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::frr::iface_name_ok;
use crate::model::{Node, NodeId, Topology};

pub mod policy;
pub mod routemap;

pub const RUN_DIR: &str = "/run/natlabb/wan";
pub const WATCH_NAME: &str = "natlabb-wan-watch";
pub const STOP_NAME: &str = "natlabb-wan-stop";
pub const SHOW_NAME: &str = "natlabb-wan-show";

/// Reglernas tabeller börjar här.
pub const POLICY_TABLE: u32 = 2000;
/// Internetlänkarnas tabeller (och märken) börjar här.
pub const UPLINK_TABLE: u32 = 3000;
/// Högsta antalet länkar respektive regler.
pub const MAX_UPLINKS: usize = 8;
pub const MAX_RULES: usize = 64;
/// Antalet regeltabeller: reglerna och det route-maps blir.
pub const MAX_TABLES: u32 = 256;

/// Prioriteterna i `ip rule`.
pub const PRIO_MAIN: u32 = 1900;
pub const PRIO_MARK: u32 = 1950;
pub const PRIO_POLICY: u32 = 2000;
pub const PRIO_SOURCE: u32 = 2900;

/// nft-tabellen för märkningen och NAT:en.
pub const NFT_TABLE: &str = "natlabb_wan";

const INTERVAL: u8 = 2;
const FAIL: u8 = 3;
const RECOVER: u8 = 3;

fn yes() -> bool {
    true
}

fn is_yes(v: &bool) -> bool {
    *v
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

fn is_zero16(v: &u16) -> bool {
    *v == 0
}

/// En internetlänk ut från routern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Uplink {
    /// Gränssnittet, t.ex. `eth1`.
    pub iface: String,
    /// Leverantörens IPv4-adress (nästa hopp).
    pub gateway: String,
    /// Leverantörens IPv6-adress, om länken har IPv6.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway6: String,
    /// Andel vid lastdelning (0 = 1).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub weight: u8,
    /// IPv4-adressen som pingas genom länken. Tom = gatewayen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub check: String,
    /// IPv6-adressen som pingas genom länken. Tom = IPv6-gatewayen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub check6: String,
}

/// Internetlänkarna i en router, den föredragna först.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Wan {
    #[serde(default)]
    pub uplinks: Vec<Uplink>,
    /// Dela lasten mellan länkarna som svarar, i stället för att använda en.
    #[serde(default)]
    pub balance: bool,
    /// Sekunder mellan hälsokontrollerna (0 = 2).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interval: u8,
    /// Missade svar i rad innan länken räknas som nere (0 = 3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub fail: u8,
    /// Svar i rad innan den räknas som uppe igen (0 = 3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub recover: u8,
    /// Maskera ut genom länkarna (NAT).
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub nat: bool,
}

impl Default for Wan {
    fn default() -> Self {
        Wan {
            uplinks: Vec::new(),
            balance: false,
            interval: 0,
            fail: 0,
            recover: 0,
            nat: true,
        }
    }
}

/// Vad en regel gör med trafiken den träffar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    /// Skicka till nästa hopp (länken eller adressen).
    #[default]
    Nexthop,
    /// Undantag: vanlig routing, inga senare regler.
    Ordinary,
    /// Kasta paketen.
    Drop,
}

impl RuleAction {
    pub const ALL: [RuleAction; 3] = [RuleAction::Nexthop, RuleAction::Ordinary, RuleAction::Drop];

    fn is_default(&self) -> bool {
        *self == RuleAction::Nexthop
    }

    pub fn label(self) -> &'static str {
        match self {
            RuleAction::Nexthop => "nästa hopp",
            RuleAction::Ordinary => "vanlig routing",
            RuleAction::Drop => "kasta",
        }
    }
}

/// En regel som väljer nästa hopp för viss trafik. Tomma fält matchar allt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PolicyRule {
    /// Eget namn på regeln.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Källnät, t.ex. `10.1.0.0/24` eller en adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dst: String,
    /// `tcp`, `udp`, `icmp` eller tomt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    /// Målporten för tcp och udp (0 = alla).
    #[serde(default, skip_serializing_if = "is_zero16")]
    pub port: u16,
    /// Sista målporten i ett intervall (0 = bara `port`).
    #[serde(default, skip_serializing_if = "is_zero16")]
    pub port_to: u16,
    /// Källporten för tcp och udp (0 = alla).
    #[serde(default, skip_serializing_if = "is_zero16")]
    pub sport: u16,
    #[serde(default, skip_serializing_if = "is_zero16")]
    pub sport_to: u16,
    /// DSCP-värdet (0-63) paketet ska ha.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    /// Gränssnittet paketet kom in på.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub iif: String,
    /// Gränssnittet för en internetlänk att skicka ut genom.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uplink: String,
    /// Eller en egen nästa hopp-adress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub via: String,
    #[serde(default, skip_serializing_if = "RuleAction::is_default")]
    pub action: RuleAction,
    /// Prova nästa hopp-adressen och låt regeln vila när den inte svarar.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub track: bool,
    /// Avstängda regler byggs inte.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub enabled: bool,
}

impl Default for PolicyRule {
    fn default() -> Self {
        PolicyRule {
            name: String::new(),
            src: String::new(),
            dst: String::new(),
            proto: String::new(),
            port: 0,
            port_to: 0,
            sport: 0,
            sport_to: 0,
            dscp: None,
            iif: String::new(),
            uplink: String::new(),
            via: String::new(),
            action: RuleAction::Nexthop,
            track: false,
            enabled: true,
        }
    }
}

/// Har noden internetlänkar eller regler?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns()
        && (n.ns.wan.as_ref().is_some_and(|w| !w.uplinks.is_empty())
            || !n.ns.policy.is_empty()
            || !n.ns.ip_policy.is_empty())
}

/// Internetlänkarna som går att bygga (namn och gateway giltiga).
pub fn uplinks(n: &Node) -> Vec<&Uplink> {
    n.ns.wan
        .iter()
        .flat_map(|w| &w.uplinks)
        .filter(|u| iface_name_ok(u.iface.trim()) && v4(&u.gateway).is_some())
        .take(MAX_UPLINKS)
        .collect()
}

/// Gränssnitten som NAT:en maskerar ut genom.
pub fn nat_ifaces(n: &Node) -> Vec<&str> {
    let mut out: Vec<&str> = crate::nat::wan_iface(n).into_iter().collect();
    if n.ns.wan.as_ref().is_some_and(|w| w.nat) {
        out.extend(uplinks(n).iter().map(|u| u.iface.trim()));
    }
    out
}

fn v4(s: &str) -> Option<std::net::Ipv4Addr> {
    s.trim().parse().ok()
}

fn v6(s: &str) -> Option<std::net::Ipv6Addr> {
    s.trim().parse().ok()
}

/// `adress` eller `adress/längd`, tomt = alla. Fel ger `None`.
fn prefix(s: &str) -> Option<Option<(IpAddr, u8)>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(None);
    }
    let (ip, len) = match s.split_once('/') {
        Some((ip, len)) => (ip, Some(len.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv6() { 128 } else { 32 };
    let len = len.unwrap_or(max);
    (len <= max).then_some(Some((ip, len)))
}

/// Ligger `ip` i nätet?
fn within(net: (IpAddr, u8), ip: IpAddr) -> bool {
    let (bits, a, b) = match (net.0, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (32, u128::from(u32::from(a)), u128::from(u32::from(b))),
        (IpAddr::V6(a), IpAddr::V6(b)) => (128, u128::from(a), u128::from(b)),
        _ => return false,
    };
    let shift = bits - u32::from(net.1);
    a.checked_shr(shift).unwrap_or(0) == b.checked_shr(shift).unwrap_or(0)
}

/// En regel för en adressfamilj, färdig att bygga.
pub struct Built<'a> {
    pub rule: Cow<'a, PolicyRule>,
    /// Regelns plats i listan, från 0 (`None` för en route-map).
    pub nr: Option<usize>,
    /// Route-mapens rad.
    pub map: Option<routemap::Entry>,
    /// Prioriteten i `ip rule`.
    pub prio: u32,
    /// Tabellen (2000 och uppåt).
    pub table: u32,
    pub v6: bool,
    /// Nästa hopp; tomt för "vanlig routing" och "kasta".
    pub via: String,
    /// Länken, när regeln pekar på en.
    pub uplink: Option<&'a Uplink>,
}

impl Built<'_> {
    /// Vad regeln heter i utskrifter: `3` eller `route-map NAMN 10`.
    pub fn label(&self) -> String {
        match &self.map {
            Some(e) => format!("route-map {} {}", e.map, e.seq),
            None => (self.nr.unwrap_or(0) + 1).to_string(),
        }
    }

    /// Går nästa hopp före en mer specifik rutt?
    pub fn overrides(&self) -> bool {
        matches!(&self.map, Some(e) if e.kind == routemap::Kind::NextHop)
    }

    /// Prioriteten raden hoppar till (en `deny` i en åtkomstlista).
    pub fn skip_to(&self) -> Option<u32> {
        match self.map.as_ref()?.kind {
            routemap::Kind::Skip(to) => Some(to),
            _ => None,
        }
    }
}

/// Route-mapens rader som byggda regler.
fn built_maps<'a>(n: &Node) -> Vec<Built<'a>> {
    routemap::expand(n)
        .into_iter()
        .enumerate()
        .map(|(i, e)| {
            let action = match e.kind {
                routemap::Kind::NextHop | routemap::Kind::DefaultHop => RuleAction::Nexthop,
                routemap::Kind::Drop => RuleAction::Drop,
                _ => RuleAction::Ordinary,
            };
            let rule = PolicyRule {
                src: e.cond.src.clone(),
                dst: e.cond.dst.clone(),
                proto: e.cond.proto.clone(),
                sport: e.cond.sport.0,
                sport_to: e.cond.sport.1,
                port: e.cond.dport.0,
                port_to: e.cond.dport.1,
                dscp: e.dscp,
                iif: e.iface.clone(),
                via: e.via.clone(),
                action,
                ..PolicyRule::default()
            };
            Built {
                rule: Cow::Owned(rule),
                nr: None,
                prio: e.prio,
                table: POLICY_TABLE + (MAX_RULES + i) as u32,
                v6: false,
                via: e.via.clone(),
                uplink: None,
                map: Some(e),
            }
        })
        .collect()
}

/// Reglerna som går att bygga. En regel utan adresser i källa och mål (och mot
/// en länk eller utan nästa hopp) gäller båda familjerna.
pub fn built_rules(n: &Node) -> Vec<Built<'_>> {
    let links = uplinks(n);
    let mut out = built_maps(n);
    for (i, r) in n.ns.policy.iter().take(MAX_RULES).enumerate() {
        if !r.enabled || rule_error(r).is_some() {
            continue;
        }
        let (Some(src), Some(dst)) = (prefix(&r.src), prefix(&r.dst)) else {
            continue;
        };
        let family = src.or(dst).map(|x| x.0.is_ipv6());
        let link = links.iter().find(|u| u.iface.trim() == r.uplink.trim()).copied();
        for six in [false, true] {
            if family.is_some_and(|f| f != six) {
                continue;
            }
            let via = match link {
                _ if r.action != RuleAction::Nexthop => Some(String::new()),
                Some(u) if six => v6(&u.gateway6).map(|a| a.to_string()),
                Some(u) => v4(&u.gateway).map(|a| a.to_string()),
                None if r.uplink.trim().is_empty() => r
                    .via
                    .trim()
                    .parse::<IpAddr>()
                    .ok()
                    .filter(|a| a.is_ipv6() == six)
                    .map(|a| a.to_string()),
                None => None,
            };
            if let Some(via) = via {
                out.push(Built {
                    rule: Cow::Borrowed(r),
                    nr: Some(i),
                    map: None,
                    prio: PRIO_POLICY + i as u32,
                    table: POLICY_TABLE + i as u32,
                    v6: six,
                    via,
                    uplink: link.filter(|_| r.action == RuleAction::Nexthop),
                });
            }
        }
    }
    out
}

/// Varför en regel inte går att bygga.
fn rule_error(r: &PolicyRule) -> Option<String> {
    let (src, dst) = (prefix(&r.src), prefix(&r.dst));
    if src.is_none() || dst.is_none() {
        return Some("källan och målet ska vara adresser eller nät".into());
    }
    if let (Some(Some(a)), Some(Some(b))) = (src, dst)
        && a.0.is_ipv6() != b.0.is_ipv6()
    {
        return Some("källan och målet har olika adressfamilj".into());
    }
    if !matches!(r.proto.as_str(), "" | "tcp" | "udp" | "icmp") {
        return Some("protokollet ska vara tcp, udp, icmp eller tomt".into());
    }
    if (r.port != 0 || r.sport != 0) && !matches!(r.proto.as_str(), "tcp" | "udp") {
        return Some("en port kräver protokollet tcp eller udp".into());
    }
    for (first, last) in [(r.port, r.port_to), (r.sport, r.sport_to)] {
        if last != 0 && (first == 0 || last < first) {
            return Some("ett portintervall går från en lägre port till en högre".into());
        }
    }
    if r.dscp.is_some_and(|d| d > 63) {
        return Some("DSCP är ett tal från 0 till 63".into());
    }
    if !r.iif.trim().is_empty() && !iface_name_ok(r.iif.trim()) {
        return Some("det inkommande gränssnittet har ett ogiltigt namn".into());
    }
    if r.action != RuleAction::Nexthop {
        return None;
    }
    if r.track && !r.uplink.trim().is_empty() {
        return Some("länkarna provas redan, spårning gäller en egen nästa hopp-adress".into());
    }
    match (r.uplink.trim().is_empty(), r.via.trim().is_empty()) {
        (true, true) => Some("välj en internetlänk eller en nästa hopp-adress".into()),
        (false, false) => Some("välj antingen en internetlänk eller en adress, inte båda".into()),
        (true, false) if r.via.trim().parse::<IpAddr>().is_err() => {
            Some("nästa hopp är ingen IP-adress".into())
        }
        _ => None,
    }
}

// ------------------------------------------------------------------ kärnan

fn words(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// `ip` eller `ip -6`, följt av `rest`.
fn ip(six: bool, rest: &[&str]) -> Vec<String> {
    let mut a = words(if six { &["ip", "-6"] } else { &["ip"] });
    a.extend(rest.iter().map(|s| s.to_string()));
    a
}

/// Argumenten för standardrutten i huvudtabellen när alla länkar är uppe.
fn default_route(n: &Node, six: bool) -> Option<Vec<String>> {
    let w = n.ns.wan.as_ref()?;
    let hops: Vec<(String, &Uplink)> = uplinks(n)
        .into_iter()
        .filter_map(|u| {
            let gw = if six {
                v6(&u.gateway6).map(|a| a.to_string())
            } else {
                v4(&u.gateway).map(|a| a.to_string())
            };
            gw.map(|g| (g, u))
        })
        .collect();
    let mut a = ip(six, &["route", "add", "default", "proto", "static"]);
    if w.balance && hops.len() > 1 {
        for (gw, u) in &hops {
            let weight = u.weight.max(1).to_string();
            a.extend(words(&[
                "nexthop",
                "via",
                gw,
                "dev",
                u.iface.trim(),
                "weight",
                &weight,
            ]));
        }
    } else {
        let (gw, u) = hops.first()?;
        a.extend(words(&["via", gw, "dev", u.iface.trim()]));
    }
    Some(a)
}

/// nft-skriptet som märker förbindelserna och maskerar. Tomt utan länkar.
pub fn nft_script(n: &Node) -> String {
    let links = uplinks(n);
    if links.is_empty() {
        return String::new();
    }
    let set = links
        .iter()
        .map(|u| format!("\"{}\"", u.iface.trim()))
        .collect::<Vec<_>>()
        .join(", ");
    let marks = |key: &str| {
        links
            .iter()
            .enumerate()
            .map(|(i, u)| {
                format!(
                    "    {key} \"{}\" ct state new ct mark set {}\n",
                    u.iface.trim(),
                    UPLINK_TABLE + i as u32
                )
            })
            .collect::<String>()
    };
    let all = (0..links.len())
        .map(|i| (UPLINK_TABLE + i as u32).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut s =
        format!("add table inet {NFT_TABLE}\nflush table inet {NFT_TABLE}\ntable inet {NFT_TABLE} {{\n");
    // Länkarna som svarar, per familj. Vakten tar bort en död länks märke, så
    // att även pågående förbindelser följer den nya standardrutten.
    for set4or6 in ["live4", "live6"] {
        s.push_str(&format!(
            "  set {set4or6} {{\n    type mark;\n    elements = {{ {all} }}\n  }}\n"
        ));
    }
    s.push_str("  chain prerouting {\n    type filter hook prerouting priority -150; policy accept;\n");
    s.push_str(&marks("iifname"));
    for (family, live) in [("ipv4", "live4"), ("ipv6", "live6")] {
        s.push_str(&format!(
            "    iifname != {{ {set} }} meta nfproto {family} ct mark @{live} meta mark set ct mark\n"
        ));
    }
    s.push_str("  }\n");
    s.push_str("  chain postrouting {\n    type filter hook postrouting priority -150; policy accept;\n");
    s.push_str(&marks("oifname"));
    s.push_str("  }\n");
    if n.ns.wan.as_ref().is_some_and(|w| w.nat) {
        s.push_str(&format!(
            "  chain nat {{\n    type nat hook postrouting priority srcnat; policy accept;\n    \
             oifname {{ {set} }} masquerade\n  }}\n"
        ));
    }
    s.push_str("}\n");
    s
}

/// Kommandona (utan `ip netns exec`) som lägger tabeller, regler, rutter och
/// nft-regler. `addrs` är adresserna (med prefix) på ett gränssnitt.
pub fn plan_argv(n: &Node, addrs: &dyn Fn(&str) -> Vec<String>) -> Vec<Vec<String>> {
    if !enabled(n) {
        return Vec::new();
    }
    let six_on = !n.ns.disable_ipv6;
    let links = uplinks(n);
    let rules: Vec<Built<'_>> = built_rules(n)
        .into_iter()
        .filter(|b| (six_on || !b.v6) && (b.rule.action != RuleAction::Drop || b.map.is_some()))
        .collect();
    let families: Vec<bool> = [false, true]
        .into_iter()
        .filter(|&six| {
            (!six || six_on)
                && (rules.iter().any(|b| b.v6 == six)
                    || links.iter().any(|u| !six || v6(&u.gateway6).is_some()))
        })
        .collect();
    let mut out = vec![words(&[
        "sysctl",
        "-w",
        "net.ipv4.conf.all.rp_filter=2",
        "net.ipv4.conf.default.rp_filter=2",
    ])];
    // Vid lastdelning väljs länk efter portarna också, annars hamnar alla
    // förbindelser mellan två adresser på samma länk.
    if n.ns.wan.as_ref().is_some_and(|w| w.balance) {
        let mut a = words(&["sysctl", "-w", "net.ipv4.fib_multipath_hash_policy=1"]);
        if six_on {
            a.push("net.ipv6.fib_multipath_hash_policy=1".into());
        }
        out.push(a);
    }
    let script = nft_script(n);
    if !script.is_empty() {
        out.push(words(&["nft", &script]));
    }
    let prio = PRIO_MAIN.to_string();
    for &six in &families {
        out.push(ip(
            six,
            &[
                "rule",
                "add",
                "priority",
                &prio,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ],
        ));
    }
    for (i, u) in links.iter().enumerate() {
        let table = (UPLINK_TABLE + i as u32).to_string();
        let mark_prio = (PRIO_MARK + i as u32).to_string();
        let source_prio = (PRIO_SOURCE + i as u32).to_string();
        for &six in &families {
            let gw = if six {
                v6(&u.gateway6).map(|a| a.to_string())
            } else {
                v4(&u.gateway).map(|a| a.to_string())
            };
            let Some(gw) = gw else { continue };
            out.push(ip(
                six,
                &[
                    "route",
                    "add",
                    "default",
                    "via",
                    &gw,
                    "dev",
                    u.iface.trim(),
                    "table",
                    &table,
                ],
            ));
            out.push(ip(
                six,
                &[
                    "rule", "add", "priority", &mark_prio, "fwmark", &table, "table", &table,
                ],
            ));
            for a in addrs(u.iface.trim()) {
                let Some(Some((a, _))) = prefix(&a) else { continue };
                if a.is_ipv6() == six {
                    let a = a.to_string();
                    out.push(ip(
                        six,
                        &[
                            "rule",
                            "add",
                            "priority",
                            &source_prio,
                            "from",
                            &a,
                            "table",
                            &table,
                        ],
                    ));
                }
            }
        }
    }
    for b in &rules {
        let table = match b.rule.action {
            RuleAction::Nexthop => b.table.to_string(),
            _ => "main".into(),
        };
        let prio = b.prio.to_string();
        if b.rule.action == RuleAction::Nexthop {
            let mut route = ip(b.v6, &["route", "add", "default", "via", &b.via]);
            if let Some(u) = b.uplink {
                route.extend(words(&["dev", u.iface.trim()]));
            }
            route.extend(words(&["table", &table]));
            out.push(route);
        }
        let mut rule = ip(b.v6, &["rule", "add", "priority", &prio]);
        rule.extend(policy::selector(&b.rule, b.v6));
        // `set ip default next-hop`: rutterna i huvudtabellen går före.
        if b.map
            .as_ref()
            .is_some_and(|e| e.kind == routemap::Kind::DefaultHop)
        {
            let mut main = rule.clone();
            main.extend(words(&["table", "main", "suppress_prefixlength", "0"]));
            out.push(main);
        }
        match b.skip_to() {
            Some(to) => rule.extend(words(&["goto", &to.to_string()])),
            None => rule.extend(words(&["table", &table])),
        }
        out.push(rule);
    }
    // Hoppen behöver något att landa på efter den sista klausulen.
    if let Some(end) = rules.iter().filter_map(Built::skip_to).max()
        && !rules.iter().any(|b| b.prio >= end && b.map.is_some())
    {
        out.push(ip(false, &["rule", "add", "priority", &end.to_string(), "nop"]));
    }
    for &six in &families {
        out.extend(default_route(n, six));
    }
    out
}

// ------------------------------------------------------------------ vakten

/// Katalogen för noden.
pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` katalogen för en nod? Används av `allow`.
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Vakten: `$1` katalogen, `$2` sekunder mellan proven, `$3` missar innan
/// nere, `$4` svar innan uppe, `$5` `failover` eller `balance`, sedan en länk
/// per argument:
/// `gränssnitt,gateway,gateway6,märke,mål,mål6,vikt,tabeller,tabeller6`, och
/// reglernas spårade nästa hopp som `hop,adress,tabeller`.
pub fn watch_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: provar internetlänkarna och väljer standardrutten.
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
if [ -f "$d/watch.pid" ]; then
    old=$(cat "$d/watch.pid" 2>/dev/null)
    case "$old" in
        ""|*[!0-9]*) ;;
        *) kill -TERM -"$old" 2>/dev/null; sleep 0.2 ;;
    esac
    rm -f "$d/watch.pid"
fi
setsid sh -c '
d="$1"
every="$2"
need_down="$3"
need_up="$4"
mode="$5"
shift 5
echo $$ > "$d/watch.pid"
# Reglernas spårade nästa hopp (hop,adress,tabeller) skiljs från länkarna.
hops=""
total=$#
for a in "$@"; do
    case "$a" in
        hop,*) hops="$hops ${a#hop,}" ;;
        *) set -- "$@" "$a" ;;
    esac
done
shift "$total"
# Delar upp en länk i variabler.
parse() {
    r="$1"
    ifc=${r%%,*}; r=${r#*,}
    gw=${r%%,*}; r=${r#*,}
    gw6=${r%%,*}; r=${r#*,}
    mark=${r%%,*}; r=${r#*,}
    target=${r%%,*}; r=${r#*,}
    target6=${r%%,*}; r=${r#*,}
    weight=${r%%,*}; r=${r#*,}
    tables=${r%%,*}
    tables6=${r#*,}
}
# Standardrutten för en familj: $1 är 4 eller 6.
route() {
    v=$1
    shift
    any=0
    i=0
    for u in "$@"; do
        i=$((i + 1))
        eval "s=\$s${v}_$i"
        [ "$s" = up ] && any=1
    done
    paths=""
    count=0
    i=0
    for u in "$@"; do
        i=$((i + 1))
        eval "s=\$s${v}_$i"
        parse "$u"
        via=$gw
        [ "$v" = 6 ] && via=$gw6
        [ -n "$via" ] || continue
        # Svarar ingen länk används de som om alla vore uppe.
        [ "$any" = 1 ] && [ "$s" != up ] && continue
        count=$((count + 1))
        if [ "$count" = 1 ]; then
            first="via $via dev $ifc"
        fi
        paths="$paths nexthop via $via dev $ifc weight $weight"
        [ "$mode" = failover ] && break
    done
    [ "$count" -gt 0 ] || return 0
    if [ "$count" -gt 1 ]; then
        ip -$v route replace default proto static $paths
    else
        ip -$v route replace default $first proto static
    fi
}
# Reglernas tabeller följer länken: tomma när den är nere, så att
# huvudtabellen gäller. $1 är familjen, $2 up eller down.
policies() {
    via=$gw
    list=$tables
    if [ "$1" = 6 ]; then
        via=$gw6
        list=$tables6
    fi
    for t in $(echo "$list" | tr ":" " "); do
        if [ "$2" = up ]; then
            ip -$1 route replace default via "$via" dev "$ifc" table "$t"
        else
            ip -$1 route del default table "$t" 2>/dev/null
        fi
    done
}
# Ett prov av den uppdelade länken nummer $i: $1 familjen, $2 målet.
probe() {
    v=$1
    note=""
    [ "$v" = 6 ] && note=" (IPv6)"
    eval "s=\$s${v}_$i; bad=\$bad${v}_$i; good=\$good${v}_$i"
    if ping -$v -n -q -c 1 -W 1 -m "$mark" "$2" >/dev/null 2>&1; then
        good=$((good + 1))
        bad=0
        if [ "$s" = down ] && [ "$good" -ge "$need_up" ]; then
            s=up
            eval "changed$v=1"
            nft add element inet natlabb_wan live$v "{ $mark }"
            echo "$(date +%T) $ifc svarar igen$note" >> "$d/log"
            policies $v up
        fi
    else
        bad=$((bad + 1))
        good=0
        if [ "$s" = up ] && [ "$bad" -ge "$need_down" ]; then
            s=down
            eval "changed$v=1"
            nft delete element inet natlabb_wan live$v "{ $mark }"
            echo "$(date +%T) $ifc svarar inte$note" >> "$d/log"
            policies $v down
        fi
    fi
    eval "s${v}_$i=$s; bad${v}_$i=$bad; good${v}_$i=$good"
}
# Ett prov av nästa hopp nummer $j: $1 adressen, $2 tabellerna.
hop() {
    f=4
    case "$1" in *:*) f=6 ;; esac
    eval "s=\$hs_$j; bad=\$hbad_$j; good=\$hgood_$j"
    if ping -$f -n -q -c 1 -W 1 "$1" >/dev/null 2>&1; then
        good=$((good + 1))
        bad=0
        if [ "$s" = down ] && [ "$good" -ge "$need_up" ]; then
            s=up
            changedh=1
            echo "$(date +%T) nästa hopp $1 svarar igen" >> "$d/log"
            for t in $(echo "$2" | tr ":" " "); do
                ip -$f route replace default via "$1" table "$t"
            done
        fi
    else
        bad=$((bad + 1))
        good=0
        if [ "$s" = up ] && [ "$bad" -ge "$need_down" ]; then
            s=down
            changedh=1
            echo "$(date +%T) nästa hopp $1 svarar inte" >> "$d/log"
            for t in $(echo "$2" | tr ":" " "); do
                ip -$f route del default table "$t" 2>/dev/null
            done
        fi
    fi
    eval "hs_$j=$s; hbad_$j=$bad; hgood_$j=$good"
}
publish() {
    : > "$d/state.new"
    i=0
    for u in "$@"; do
        i=$((i + 1))
        parse "$u"
        eval "a=\$s4_$i; b=\$s6_$i"
        [ -n "$target6" ] || b=-
        echo "$ifc $a $b" >> "$d/state.new"
    done
    j=0
    for h in $hops; do
        j=$((j + 1))
        eval "s=\$hs_$j"
        echo "regel ${h#*,} $s" >> "$d/state.new"
    done
    mv "$d/state.new" "$d/state"
}
i=0
for u in "$@"; do
    i=$((i + 1))
    eval "s4_$i=up; bad4_$i=0; good4_$i=0; s6_$i=up; bad6_$i=0; good6_$i=0"
done
j=0
for h in $hops; do
    j=$((j + 1))
    eval "hs_$j=up; hbad_$j=0; hgood_$j=0"
done
publish "$@"
while :; do
    changed4=0
    changed6=0
    i=0
    for u in "$@"; do
        i=$((i + 1))
        parse "$u"
        probe 4 "$target"
        [ -n "$target6" ] && probe 6 "$target6"
    done
    [ "$changed4" = 1 ] && route 4 "$@"
    [ "$changed6" = 1 ] && route 6 "$@"
    changedh=0
    j=0
    for h in $hops; do
        j=$((j + 1))
        hop "${h%%,*}" "${h#*,}"
    done
    if [ "$changed4$changed6$changedh" != 000 ]; then
        publish "$@"
    fi
    sleep "$every"
done
' natlabb-wan-loop "$@" </dev/null >>"$d/log" 2>&1 &
i=0
while [ ! -s "$d/watch.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: vakten för internetlänkarna startade inte" >&2
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Stoppar vakten.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar vakten för internetlänkarna.
d="$1"
pid=$(cat "$d/watch.pid" 2>/dev/null)
case "$pid" in
    ""|*[!0-9]*) ;;
    *) kill -TERM -"$pid" 2>/dev/null ;;
esac
rm -f "$d/watch.pid"
exit 0
"#
}

/// Läser vaktens tillstånd.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser internetlänkarnas tillstånd.
d="$1"
cat "$d/state" 2>/dev/null
echo "--- logg ---"
tail -n 20 "$d/log" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, node: &str) -> Vec<String> {
    words(&["sh", "-c", script, name, &node_dir(node)])
}

/// argv (körs i nodens namnrymd) som startar vakten. Tom utan länkar.
pub fn watch_argv(n: &Node) -> Vec<String> {
    let none = Wan::default();
    let w = n.ns.wan.as_ref().unwrap_or(&none);
    let links = uplinks(n);
    let hops = policy::tracked(n);
    if (links.is_empty() && hops.is_empty()) || !n.creates_netns() {
        return Vec::new();
    }
    let or = |v: u8, default: u8, max: u8| if v == 0 { default } else { v.min(max) }.to_string();
    let mut a = script_argv(watch_script(), WATCH_NAME, &n.name);
    a.push(or(w.interval, INTERVAL, 60));
    a.push(or(w.fail, FAIL, 20));
    a.push(or(w.recover, RECOVER, 20));
    a.push(if w.balance { "balance" } else { "failover" }.into());
    let six_on = !n.ns.disable_ipv6;
    let rules = built_rules(n);
    for (i, u) in links.iter().enumerate() {
        let gateway = v4(&u.gateway).map(|a| a.to_string()).unwrap_or_default();
        let gateway6 = v6(&u.gateway6)
            .filter(|_| six_on)
            .map(|a| a.to_string())
            .unwrap_or_default();
        let target = v4(&u.check).map_or_else(|| gateway.clone(), |a| a.to_string());
        // Utan IPv6-gateway provas inte IPv6.
        let target6 = if gateway6.is_empty() {
            String::new()
        } else {
            v6(&u.check6).map_or_else(|| gateway6.clone(), |a| a.to_string())
        };
        let tables = |six: bool| {
            rules
                .iter()
                .filter(|b| b.v6 == six && (six_on || !six))
                .filter(|b| b.uplink.is_some_and(|x| x.iface == u.iface))
                .map(|b| b.table.to_string())
                .collect::<Vec<_>>()
                .join(":")
        };
        a.push(format!(
            "{},{gateway},{gateway6},{},{target},{target6},{},{},{}",
            u.iface.trim(),
            UPLINK_TABLE + i as u32,
            u.weight.clamp(1, 100),
            tables(false),
            tables(true),
        ));
    }
    for (via, tables) in hops {
        let tables: Vec<String> = tables.iter().map(u32::to_string).collect();
        a.push(format!("hop,{via},{}", tables.join(":")));
    }
    a
}

/// Regeltabeller med kolon mellan, eller inget.
fn tables_ok(t: &str) -> bool {
    t.is_empty()
        || t.split(':').all(|x| {
            x.parse::<u32>()
                .is_ok_and(|n| (POLICY_TABLE..POLICY_TABLE + MAX_TABLES).contains(&n))
        })
}

/// Stämmer ett länkargument eller ett spårat nästa hopp till vakten? Används av
/// `allow`.
pub fn link_arg_ok(s: &str) -> bool {
    if let Some(hop) = s.strip_prefix("hop,") {
        return hop
            .split_once(',')
            .is_some_and(|(via, t)| via.parse::<IpAddr>().is_ok() && !t.is_empty() && tables_ok(t));
    }
    let parts: Vec<&str> = s.split(',').collect();
    let [ifc, gw, gw6, mark, target, target6, weight, tables, tables6] = parts.as_slice() else {
        return false;
    };
    iface_name_ok(ifc)
        && gw.parse::<std::net::Ipv4Addr>().is_ok()
        && (gw6.is_empty() || gw6.parse::<std::net::Ipv6Addr>().is_ok())
        && mark
            .parse::<u32>()
            .is_ok_and(|n| (UPLINK_TABLE..UPLINK_TABLE + MAX_UPLINKS as u32).contains(&n))
        && target.parse::<std::net::Ipv4Addr>().is_ok()
        && (target6.is_empty() || target6.parse::<std::net::Ipv6Addr>().is_ok())
        && weight.parse::<u32>().is_ok_and(|w| (1..=100).contains(&w))
        && tables_ok(tables)
        && tables_ok(tables6)
}

pub fn stop_argv(node: &str) -> Vec<String> {
    script_argv(stop_script(), STOP_NAME, node)
}

/// argv som läser tillståndet (körs i nodens namnrymd).
pub fn show_argv(node: &str) -> Vec<String> {
    let mut a = words(&["ip", "netns", "exec", node]);
    a.extend(script_argv(show_script(), SHOW_NAME, node));
    a
}

/// En länks tillstånd enligt vakten.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct UplinkState {
    pub iface: String,
    /// IPv4.
    pub up: bool,
    /// IPv6, när länken har det.
    pub up6: Option<bool>,
}

/// Vaktens tillstånd och de sista loggraderna.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Status {
    pub uplinks: Vec<UplinkState>,
    pub log: Vec<String>,
    /// Spårade nästa hopp: regelns tabell och om adressen svarar.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<(u32, bool)>,
}

pub fn parse_status(out: &str) -> Status {
    let (state, log) = out.split_once("--- logg ---").unwrap_or((out, ""));
    Status {
        uplinks: state
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                let (iface, four) = (w.next()?, w.next()?);
                matches!(four, "up" | "down").then(|| UplinkState {
                    iface: iface.to_string(),
                    up: four == "up",
                    up6: match w.next() {
                        Some("up") => Some(true),
                        Some("down") => Some(false),
                        _ => None,
                    },
                })
            })
            .collect(),
        log: log
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect(),
        rules: state
            .lines()
            .filter_map(|l| l.strip_prefix("regel "))
            .filter_map(|l| l.split_once(' '))
            .flat_map(|(tables, s)| {
                tables
                    .split(':')
                    .filter_map(|t| Some((t.parse().ok()?, s == "up")))
                    .collect::<Vec<_>>()
            })
            .collect(),
    }
}

// ------------------------------------------------------------------ kontroll

/// Fel (`true`) och varningar om länkarna och reglerna.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let has = n.ns.wan.is_some()
            || !n.ns.policy.is_empty()
            || !n.ns.route_maps.is_empty()
            || !n.ns.ip_policy.is_empty();
        if !has {
            continue;
        }
        let name = &n.name;
        let mut push = |error: bool, m: String| out.push((error, n.id, m));
        if !n.creates_netns() {
            push(
                true,
                format!(
                    "Internetlänkar och regler går bara i en router eller dator med egen namnrymd, inte i `{name}`."
                ),
            );
            continue;
        }
        let ifaces = crate::vrf::ifaces(t, n);
        let find = |i: &str| ifaces.iter().find(|x| x.0 == i.trim());
        let in_vrf = |i: &str| find(i).is_some_and(|x| !crate::vrf::effective(n, &x.1).is_empty());
        if let Some(w) = &n.ns.wan {
            if w.uplinks.len() > MAX_UPLINKS {
                push(
                    true,
                    format!("`{name}` har fler än {MAX_UPLINKS} internetlänkar."),
                );
            }
            if w.uplinks.len() == 1 {
                push(
                    false,
                    format!("`{name}` har bara en internetlänk, så det finns inget att byta till."),
                );
            }
            if !n.ns.gateway.trim().is_empty() || !n.ns.gateway6.trim().is_empty() {
                push(
                    true,
                    format!(
                        "`{name}` har både en standardgateway och internetlänkar. Ta bort gatewayen: länkarna väljer standardrutten."
                    ),
                );
            }
            if w.nat && !n.ns.nat_iface.trim().is_empty() {
                push(
                    true,
                    format!(
                        "`{name}` har NAT både på ett WAN-gränssnitt och på internetlänkarna. Töm WAN-gränssnittet eller stäng av länkarnas NAT."
                    ),
                );
            }
            let mut seen = Vec::new();
            for u in &w.uplinks {
                let i = u.iface.trim();
                if seen.contains(&i) {
                    push(true, format!("`{name}` har två internetlänkar på {i}."));
                }
                seen.push(i);
                let Some((_, _, addrs)) = find(i) else {
                    push(
                        true,
                        format!("Internetlänken på {i} i `{name}`: det finns inget sådant gränssnitt."),
                    );
                    continue;
                };
                if in_vrf(i) {
                    push(
                        true,
                        format!("Internetlänken på {i} i `{name}` ligger i en VRF, vilket inte stöds."),
                    );
                }
                match v4(&u.gateway) {
                    None => push(
                        true,
                        format!("Internetlänken på {i} i `{name}` behöver leverantörens IPv4-adress."),
                    ),
                    Some(gw) => {
                        let on_net = addrs
                            .iter()
                            .any(|a| matches!(prefix(a), Some(Some(net)) if within(net, gw.into())));
                        if !on_net {
                            push(
                                false,
                                format!(
                                    "Gatewayen {gw} för {i} i `{name}` ligger inte på gränssnittets nät."
                                ),
                            );
                        }
                    }
                }
                if !u.gateway6.trim().is_empty() && v6(&u.gateway6).is_none() {
                    push(
                        true,
                        format!("IPv6-gatewayen för {i} i `{name}` går inte att tolka."),
                    );
                }
                if !u.check6.trim().is_empty() && v6(&u.check6).is_none() {
                    push(
                        true,
                        format!("IPv6-målet för hälsokontrollen på {i} i `{name}` ska vara en IPv6-adress."),
                    );
                }
                if !u.check6.trim().is_empty() && u.gateway6.trim().is_empty() {
                    push(
                        true,
                        format!("Länken på {i} i `{name}` har ett IPv6-mål men ingen IPv6-gateway."),
                    );
                }
                if !u.gateway6.trim().is_empty() && n.ns.disable_ipv6 {
                    push(
                        false,
                        format!(
                            "Länken på {i} i `{name}` har en IPv6-gateway men IPv6 är avstängt i enheten."
                        ),
                    );
                }
                if v6(&u.gateway6).is_some_and(|a| a.segments()[0] & 0xffc0 == 0xfe80)
                    && u.check6.trim().is_empty()
                {
                    push(
                        true,
                        format!(
                            "Länken på {i} i `{name}` har en länklokal IPv6-gateway, som inte går att prova. Ange en global gateway eller ett IPv6-mål."
                        ),
                    );
                }
                if !u.check.trim().is_empty() && v4(&u.check).is_none() {
                    push(
                        true,
                        format!("Målet för hälsokontrollen på {i} i `{name}` ska vara en IPv4-adress."),
                    );
                }
                if u.check.trim().is_empty() {
                    push(
                        false,
                        format!(
                            "Länken på {i} i `{name}` provar bara gatewayen. Ange ett mål bortom den för att märka fel hos leverantören."
                        ),
                    );
                }
            }
        }
        if n.ns.policy.len() > MAX_RULES {
            push(true, format!("`{name}` har fler än {MAX_RULES} regler."));
        }
        for (i, r) in n.ns.policy.iter().enumerate() {
            let nr = i + 1;
            if let Some(e) = rule_error(r) {
                push(true, format!("Regel {nr} i `{name}`: {e}."));
                continue;
            }
            let link = r.uplink.trim();
            if !link.is_empty() && !uplinks(n).iter().any(|u| u.iface.trim() == link) {
                push(
                    true,
                    format!("Regel {nr} i `{name}`: {link} är ingen internetlänk."),
                );
            }
            let iif = r.iif.trim();
            if !iif.is_empty() && find(iif).is_none() {
                push(
                    true,
                    format!("Regel {nr} i `{name}`: det finns inget gränssnitt {iif}."),
                );
            }
            if in_vrf(iif) {
                push(
                    false,
                    format!("Regel {nr} i `{name}`: {iif} ligger i en VRF, där regler inte gäller."),
                );
            }
        }
        policy::problems(n, &ifaces, &mut push);
        routemap::problems(n, &ifaces, &mut push);
    }
    out
}

#[cfg(test)]
mod tests;
