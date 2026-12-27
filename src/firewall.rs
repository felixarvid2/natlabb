//! Virtuell brandvägg med zoner och regler i nftables.
//!
//! En brandvägg är en vanlig `Router` (med vidarebefordran) vars `NsConfig` har
//! `firewall_zones` och `firewall_rules` i stället för den fria `nft`-texten.
//! Modulen skriver tabellen `natlabb_fw`, som `plan` läser in med `nft` i
//! routerns namnrymd:
//!
//! - `forward` släpper igenom etablerade och relaterade förbindelser, så att
//!   svaren på trafik som börjat inifrån går fram (tillståndsbaserad).
//! - Reglerna gäller i den ordning de står. En regel matchar trafiken inifrån
//!   en zon (eller ett gränssnitt), ut genom en zon (eller ett gränssnitt),
//!   käll- och måladress, protokoll och port. Varje regel har en räknare, och
//!   loggar när `log` är på.
//! - Zonens standardpolicy är sista regeln för trafiken inifrån zonen. Trafik
//!   från ett gränssnitt som inte hör till någon zon nekas av tabellens policy.
//!
//! Zoner, gränssnitt, adresser och portar kontrolleras innan de skrivs. Det som
//! inte är välformat lämnas bort, så en labbfil kan inte smyga in egna rader i
//! skriptet. Tabellen töms före den skrivs, så att en omstart eller ett ombygge
//! inte dubblerar reglerna.
//!
//! Liveinfon läser räknarna per regel med `nft list table ip natlabb_fw` och de
//! senaste loggade paketen ur kärnloggen med `dmesg`. Kärnan skriver bara
//! nft-loggar från en namnrymd när `net.netfilter.nf_log_all_netns` är 1.

use std::net::IpAddr;

use crate::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone, Node};
use crate::nat::iface_ok;

/// Tabellen som Nätlabb äger i brandväggens namnrymd.
pub const TABLE: &str = "natlabb_fw";

/// Räknaren för en regel i brandväggstabellen.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RuleCounter {
    /// Regelns nummer (1 = första regeln i `ns.firewall_rules`).
    pub nr: usize,
    /// Antalet paket regeln har matchat.
    pub packets: u64,
    /// Antalet byte regeln har matchat.
    pub bytes: u64,
}

/// En rad ur kärnloggen som en regel har loggat.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct LogEntry {
    /// Tiden från kärnloggen, t.ex. `1102.051833`.
    pub time: String,
    /// Paketraden, t.ex. `natlabb regel 1 IN= ...`.
    pub text: String,
}

/// argv för brandväggstabellen i `ns`: `nft list table ip natlabb_fw`.
pub fn counters_argv(ns: &str) -> Vec<String> {
    inside(ns, &["nft", "list", "table", "ip", TABLE])
}

/// argv för kärnloggen i `ns`: `dmesg`. Regeln skriver dit med `log prefix`.
pub fn log_argv(ns: &str) -> Vec<String> {
    inside(ns, &["dmesg"])
}

/// `ip netns exec NS KOMMANDO...`.
fn inside(ns: &str, cmd: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(cmd.iter().map(|s| s.to_string()));
    v
}

/// En kort beskrivning av regeln för liveinfon, t.ex.
/// `Regel 1: inside -> outside TCP 443: tillåt, loggar`.
pub fn describe(r: &FirewallRule, nr: usize) -> String {
    let target = |s: &str| {
        let t = s.trim();
        if t.is_empty() {
            "alla".to_string()
        } else {
            t.to_string()
        }
    };
    let mut s = format!("Regel {nr}: {} -> {}", target(&r.in_zone), target(&r.out_zone));
    if r.proto != FirewallProto::Any {
        s.push(' ');
        s.push_str(r.proto.label());
        if r.port != 0 {
            s.push_str(&format!(" {}", r.port));
        }
    }
    s.push_str(": ");
    s.push_str(r.action.label());
    if r.log {
        s.push_str(", loggar");
    }
    s
}

/// Tolkar `nft list table ip natlabb_fw`. Bara rader med Nätlabbs egen
/// kommentar (`comment "regel N"`) räknas, så användarens egna regler i
/// tabellen lämnas bort.
pub fn parse_counters(text: &str) -> Vec<RuleCounter> {
    let mut out: Vec<RuleCounter> = Vec::new();
    for line in text.lines() {
        let Some(nr) = rule_nr(line) else { continue };
        let (packets, bytes) = counter_values(line).unwrap_or((0, 0));
        if let Some(c) = out.iter_mut().find(|c| c.nr == nr) {
            // Samma nummer en gång till (borde inte hända): summera i stället
            // för att visa två rader med samma regel.
            c.packets += packets;
            c.bytes += bytes;
        } else {
            out.push(RuleCounter { nr, packets, bytes });
        }
    }
    out.sort_by_key(|c| c.nr);
    out
}

/// Regelns nummer från `comment "regel N"`.
fn rule_nr(line: &str) -> Option<usize> {
    const MARK: &str = "comment \"regel ";
    let i = line.find(MARK)?;
    let rest = &line[i + MARK.len()..];
    let n = rest.split('"').next()?.trim();
    n.parse().ok().filter(|n| *n > 0)
}

/// `packets` och `bytes` från `counter packets P bytes B`.
fn counter_values(line: &str) -> Option<(u64, u64)> {
    const MARK: &str = "counter packets ";
    let i = line.find(MARK)?;
    let mut it = line[i + MARK.len()..].split_whitespace();
    let packets = it.next()?.parse().ok()?;
    if it.next()? != "bytes" {
        return None;
    }
    let bytes = it.next()?.parse().ok()?;
    Some((packets, bytes))
}

/// Tolkar `dmesg`. Bara rader som börjar med Nätlabbs loggprefix
/// (`natlabb regel N`) tas med, så datorns egen kärnlogg lämnas bort.
pub fn parse_log(text: &str) -> Vec<LogEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix('[') else {
            continue;
        };
        let Some((time, msg)) = rest.split_once(']') else {
            continue;
        };
        let msg = msg.trim();
        if !msg.starts_with("natlabb regel ") {
            continue;
        }
        out.push(LogEntry {
            time: time.trim().to_string(),
            text: msg.to_string(),
        });
    }
    out
}

/// Skriptet som `plan` kör med `nft` i nodens namnrymd. Tomt = inget att göra.
pub fn script(n: &Node) -> String {
    script_with(n, false)
}

pub fn script_with(n: &Node, siem: bool) -> String {
    let t = table_of(n, false, siem);
    if t.is_empty() {
        return String::new();
    }
    // `add` skapar tabellen om den saknas och `flush` tömmer den, så att
    // skriptet kan köras igen utan att reglerna dubbleras.
    format!("add table ip {TABLE}\nflush table ip {TABLE}\n{t}")
}

/// Samma brandvägg för IPv6, i en egen tabell (`table ip6 natlabb_fw`). Utan
/// den skulle IPv6 gå förbi reglerna. Grannupptäckten (ND) går inte genom
/// `forward` och påverkas därför inte.
pub fn script6(n: &Node) -> String {
    script6_with(n, false)
}

pub fn script6_with(n: &Node, siem: bool) -> String {
    let t = table_of(n, true, siem);
    if t.is_empty() {
        return String::new();
    }
    format!("add table ip6 {TABLE}\nflush table ip6 {TABLE}\n{t}")
}

/// Tabellen med brandväggens regler. Tom = noden har varken zoner eller regler.
pub fn table(n: &Node) -> String {
    table_of(n, false, false)
}

/// `siem`: nekade och loggade paket går också till nflog (se `crate::siem`).
fn table_of(n: &Node, v6: bool, siem: bool) -> String {
    let family = if v6 { "ip6" } else { "ip" };
    if n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty() {
        return String::new();
    }
    let mut s = String::new();
    s.push_str(&format!("table {family} {TABLE} {{\n"));
    s.push_str("  chain forward {\n");
    s.push_str("    type filter hook forward priority 0; policy drop;\n");
    // Svaren på trafik som har börjat inifrån (eller på en tillåten regel).
    s.push_str("    ct state established,related accept\n");
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        if let Some(line) = rule_line(r, i + 1, &n.ns.firewall_zones, v6, siem) {
            s.push_str("    ");
            s.push_str(&line);
            s.push('\n');
        }
    }
    // Zonens standardpolicy gäller trafik inifrån zonen som ingen regel matchar.
    for z in &n.ns.firewall_zones {
        if z.name.trim().is_empty() {
            continue;
        }
        if let Some(set) = iface_set(&z.ifaces) {
            let log = if siem && z.policy != FirewallAction::Allow {
                format!("{} ", nflog_statement("neka", "fw"))
            } else {
                String::new()
            };
            s.push_str(&format!("    iifname {set} {log}{}\n", z.policy.program()));
        }
    }
    // Det som når slutet nekas av tabellens policy.
    if siem {
        s.push_str(&format!("    {}\n", nflog_statement("neka", "fw")));
    }
    s.push_str("  }\n");
    s.push_str("}\n");
    s
}

/// Loggningen till SIEM:et. Prefixet tolkas av `crate::siem::source`.
pub(crate) fn nflog_statement(verdict: &str, rule: &str) -> String {
    format!(
        "log group {} snaplen 128 prefix \"siem {verdict} {rule} \"",
        crate::siem::NFLOG_GROUP
    )
}

/// Zonen eller gränssnittet en regel anger.
enum Target<'a> {
    /// Tomt: matchar alla zoner och gränssnitt.
    Any,
    /// Ett gränssnitt, t.ex. `eth2`.
    Iface(&'a str),
    /// En zon med sina gränssnitt.
    Zone(&'a FirewallZone),
    /// Varken en zon eller ett välformat gränssnitt.
    Invalid,
}

/// Tolkar `s` som en zon (först) eller ett gränssnitt.
fn target<'a>(zones: &'a [FirewallZone], s: &'a str) -> Target<'a> {
    let t = s.trim();
    if t.is_empty() {
        return Target::Any;
    }
    if let Some(z) = zones.iter().find(|z| {
        let name = z.name.trim();
        !name.is_empty() && name == t
    }) {
        return Target::Zone(z);
    }
    if iface_ok(t) {
        Target::Iface(t)
    } else {
        Target::Invalid
    }
}

/// En rad för en regel, eller `None` när regeln inte kan matcha (okänd zon
/// eller ett gränssnitt utan giltiga gränssnitt).
fn rule_line(r: &FirewallRule, nr: usize, zones: &[FirewallZone], v6: bool, siem: bool) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if let Some(m) = target_match("iifname", &target(zones, &r.in_zone))? {
        parts.push(m);
    }
    if let Some(m) = target_match("oifname", &target(zones, &r.out_zone))? {
        parts.push(m);
    }
    let (saddr, daddr) = if v6 {
        ("ip6 saddr", "ip6 daddr")
    } else {
        ("ip saddr", "ip daddr")
    };
    if let Some(m) = addr_match(saddr, &r.source, v6)? {
        parts.push(m);
    }
    if let Some(m) = addr_match(daddr, &r.destination, v6)? {
        parts.push(m);
    }
    match r.proto {
        FirewallProto::Any => {}
        FirewallProto::Tcp | FirewallProto::Udp => {
            if r.port != 0 {
                parts.push(format!("{} dport {}", r.proto.program(), r.port));
            }
        }
        FirewallProto::Icmp if v6 => parts.push("meta l4proto ipv6-icmp".into()),
        FirewallProto::Icmp => parts.push("ip protocol icmp".into()),
    }
    if r.log {
        parts.push(format!("log prefix \"natlabb regel {nr} \""));
    }
    // Till SIEM:et: allt som nekas, och det tillåtna som loggas.
    if siem && (r.log || r.action != FirewallAction::Allow) {
        let verdict = if r.action == FirewallAction::Allow {
            "tillat"
        } else {
            "neka"
        };
        parts.push(nflog_statement(verdict, "fw"));
    }
    // Räknaren låter liveinfon visa hur många paket regeln har matchat.
    parts.push("counter".into());
    parts.push(r.action.program().into());
    parts.push(format!("comment \"regel {nr}\""));
    Some(parts.join(" "))
}

/// Matchningen för `keyword` (`iifname` eller `oifname`). `None` = regeln kan
/// inte matcha och lämnas bort.
fn target_match(keyword: &str, t: &Target) -> Option<Option<String>> {
    match t {
        Target::Any => Some(None),
        Target::Iface(i) => Some(Some(format!("{keyword} \"{i}\""))),
        Target::Zone(z) => {
            let set = iface_set(&z.ifaces)?;
            Some(Some(format!("{keyword} {set}")))
        }
        Target::Invalid => None,
    }
}

/// Gränssnitten i zonen som en mängd för nftables, t.ex. `{ "eth0", "eth1" }`.
/// `None` = inget giltigt gränssnitt.
fn iface_set(ifaces: &[String]) -> Option<String> {
    let names: Vec<&str> = ifaces.iter().map(|s| s.trim()).filter(|s| iface_ok(s)).collect();
    if names.is_empty() {
        return None;
    }
    let list: Vec<String> = names.iter().map(|n| format!("\"{n}\"")).collect();
    Some(format!("{{ {} }}", list.join(", ")))
}

/// Adressmatchningen, eller `None` när adressen inte är välformad eller hör
/// till den andra adressfamiljen.
fn addr_match(keyword: &str, s: &str, v6: bool) -> Option<Option<String>> {
    if s.trim().is_empty() {
        return Some(None);
    }
    Some(Some(format!("{keyword} {}", normalize_addr(s, v6)?)))
}

/// En adress eller ett nät som nftables kan skriva, annars `None`. Den skrivs
/// om från det tolkade värdet, så att inget annat hamnar i skriptet.
fn normalize_addr(s: &str, v6: bool) -> Option<String> {
    let (ip, len) = addr_spec(s)?;
    if ip.is_ipv6() != v6 {
        return None;
    }
    Some(if s.contains('/') {
        format!("{ip}/{len}")
    } else {
        ip.to_string()
    })
}

/// Vad brandväggen gör med ett paket, och vilken regel eller zon som avgjorde.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// Regelns nummer (1 = den första regeln). `None` när en zon eller
    /// tabellens policy avgjorde.
    pub rule: Option<usize>,
    /// Zonen vars standardpolicy avgjorde, när `rule` är `None`. `None` när
    /// trafiken inte hörde till någon zon och tabellens policy avgjorde.
    pub zone: Option<String>,
    /// Åtgärden för paketet.
    pub action: FirewallAction,
}

impl Verdict {
    /// Verbformen för åtgärden: `tillåter`, `nekar` eller `avvisar`.
    pub fn verb(&self) -> &'static str {
        match self.action {
            FirewallAction::Allow => "tillåter",
            FirewallAction::Deny => "nekar",
            FirewallAction::Reject => "avvisar",
        }
    }

    /// Kort beskrivning för vägen och paketflödet, t.ex.
    /// `brandväggsregel 2 nekar` eller `zonen outside nekar`.
    pub fn label(&self) -> String {
        let verb = self.verb();
        match (self.rule, &self.zone) {
            (Some(nr), _) => format!("brandväggsregel {nr} {verb}"),
            (None, Some(z)) => format!("zonen {z} {verb}"),
            (None, None) => format!("tabellens policy {verb}"),
        }
    }
}

/// Avgör vad brandväggen i `n` gör med ett paket som kommer in på `in_iface`
/// och går ut på `out_iface`. Reglerna gäller i ordning och den första som
/// matchar avgör. Matchar ingen regel gäller zonens standardpolicy, och trafik
/// som inte hör till någon zon nekas av tabellens policy.
///
/// `None` = noden har ingen brandvägg (varken zoner eller regler), så paketet
/// går igenom. Regler som skriptet lämnar bort (okänd zon, ogiltigt
/// gränssnitt eller felformad adress) kan inte matcha här heller.
pub fn decide(
    n: &Node,
    in_iface: &str,
    out_iface: &str,
    src: IpAddr,
    dst: IpAddr,
    proto: FirewallProto,
    port: u16,
) -> Option<Verdict> {
    let zones = &n.ns.firewall_zones;
    if zones.is_empty() && n.ns.firewall_rules.is_empty() {
        return None;
    }
    let packet = Packet {
        in_iface,
        out_iface,
        src,
        dst,
        proto,
        port,
    };
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        if rule_matches(r, zones, &packet) {
            return Some(Verdict {
                rule: Some(i + 1),
                zone: None,
                action: r.action,
            });
        }
    }
    for z in zones {
        let name = z.name.trim();
        if !name.is_empty() && zone_has_iface(z, packet.in_iface) {
            return Some(Verdict {
                rule: None,
                zone: Some(name.to_string()),
                action: z.policy,
            });
        }
    }
    Some(Verdict {
        rule: None,
        zone: None,
        action: FirewallAction::Deny,
    })
}

/// Ett paket som brandväggen prövar i `forward`-kedjan.
struct Packet<'a> {
    in_iface: &'a str,
    out_iface: &'a str,
    src: IpAddr,
    dst: IpAddr,
    proto: FirewallProto,
    port: u16,
}

/// Matchar regeln paketet? `rule_line` lämnar bort regler med en okänd zon,
/// ett gränssnitt utan giltigt namn eller en felformad adress; de matchar inte.
fn rule_matches(r: &FirewallRule, zones: &[FirewallZone], p: &Packet) -> bool {
    target_matches(&target(zones, &r.in_zone), p.in_iface)
        && target_matches(&target(zones, &r.out_zone), p.out_iface)
        && addr_matches(&r.source, p.src)
        && addr_matches(&r.destination, p.dst)
        && proto_matches(r, p.proto, p.port)
}

/// Matchar gränssnittet mot regelns zon eller gränssnitt?
fn target_matches(t: &Target, iface: &str) -> bool {
    match t {
        Target::Any => true,
        Target::Iface(i) => *i == iface,
        Target::Zone(z) => zone_has_iface(z, iface),
        Target::Invalid => false,
    }
}

/// Hör gränssnittet till zonen? Bara giltiga gränssnittsnamn räknas, som i
/// skriptet.
fn zone_has_iface(z: &FirewallZone, iface: &str) -> bool {
    z.ifaces.iter().any(|i| i.trim() == iface && iface_ok(i.trim()))
}

/// Matchar adressen eller nätet? Tomt = alla, felformat = ingen.
fn addr_matches(spec: &str, ip: IpAddr) -> bool {
    if spec.trim().is_empty() {
        return true;
    }
    match (addr_spec(spec), ip) {
        (Some((IpAddr::V4(net), len)), IpAddr::V4(ip)) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(net) & m == u32::from(ip) & m
        }
        (Some((IpAddr::V6(net), len)), IpAddr::V6(ip)) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(net) & m == u128::from(ip) & m
        }
        _ => false,
    }
}

/// En adress eller ett nät som `(adress, prefixlängd)`, annars `None`.
fn addr_spec(s: &str) -> Option<(IpAddr, u8)> {
    let t = s.trim();
    let (a, len) = match t.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim().parse::<u8>().ok()?)),
        None => (t, None),
    };
    let ip: IpAddr = a.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then_some((ip, len))
}

/// Matchar protokollet och porten? En port utan portprotokoll skrivs inte i
/// skriptet och gäller därför alla portar.
fn proto_matches(r: &FirewallRule, proto: FirewallProto, port: u16) -> bool {
    match r.proto {
        FirewallProto::Any => true,
        FirewallProto::Icmp => proto == FirewallProto::Icmp,
        FirewallProto::Tcp | FirewallProto::Udp => r.proto == proto && (r.port == 0 || r.port == port),
    }
}

/// Tolkar en zon som `"namn:gränssnitt:policy"`, t.ex. `"inside:eth0:neka"`.
/// Flera gränssnitt skiljs med kommatecken. `None` = fel form.
pub fn parse_zone(s: &str) -> Option<FirewallZone> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let name = parts[0].trim();
    if !zone_name_ok(name) {
        return None;
    }
    let mut ifaces = Vec::new();
    for i in parts[1].split(',').map(str::trim) {
        if i.is_empty() {
            continue;
        }
        if !iface_ok(i) {
            return None;
        }
        ifaces.push(i.to_string());
    }
    Some(FirewallZone {
        name: name.into(),
        ifaces,
        policy: parse_action(parts[2])?,
    })
}

/// Tolkar en regel som `"zon:zon:protokoll:port:åtgärd[:logga]"`, t.ex.
/// `"inside:outside:tcp:443:tillåt:logga"`. Porten 0 gäller alla portar.
/// `None` = fel form.
pub fn parse_rule(s: &str) -> Option<FirewallRule> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if !(5..=6).contains(&parts.len()) {
        return None;
    }
    let target = |x: &str| -> Option<String> {
        let t = x.trim();
        if t.is_empty() {
            return Some(String::new());
        }
        (zone_name_ok(t) || iface_ok(t)).then(|| t.to_string())
    };
    let in_zone = target(parts[0])?;
    let out_zone = target(parts[1])?;
    let proto = parse_proto(parts[2])?;
    let port = match parts[3].trim() {
        "" => 0,
        p => p.parse().ok()?,
    };
    let action = parse_action(parts[4])?;
    let log = match parts.get(5) {
        None => false,
        Some(x) => match x.trim().to_lowercase().as_str() {
            "" | "inte" | "nej" => false,
            "logga" => true,
            _ => return None,
        },
    };
    Some(FirewallRule {
        in_zone,
        out_zone,
        proto,
        port,
        action,
        log,
        ..FirewallRule::default()
    })
}

/// Ett zonnamn: bokstäver, siffror, `_` och `-` (högst 32 tecken).
fn zone_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Åtgärden som `tillåt`, `neka` eller `avvisa`, eller nftables namnen.
fn parse_action(s: &str) -> Option<FirewallAction> {
    let t = s.trim().to_lowercase();
    FirewallAction::ALL
        .into_iter()
        .find(|a| a.label() == t || a.program() == t)
}

/// Protokollet som `alla`, `tcp`, `udp` eller `icmp`.
fn parse_proto(s: &str) -> Option<FirewallProto> {
    match s.trim().to_ascii_lowercase().as_str() {
        "" | "alla" | "all" | "any" => Some(FirewallProto::Any),
        "tcp" => Some(FirewallProto::Tcp),
        "udp" => Some(FirewallProto::Udp),
        "icmp" => Some(FirewallProto::Icmp),
        _ => None,
    }
}

/// Problem som `validate` varnar för. Tomt = inget att anmärka.
pub fn problems(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let zones = &n.ns.firewall_zones;
    for (i, z) in zones.iter().enumerate() {
        let name = z.name.trim();
        if name.is_empty() {
            out.push("En zon saknar namn, så den lämnas bort.".into());
            continue;
        }
        if zones[..i].iter().any(|o| o.name.trim() == name) {
            out.push(format!(
                "Zonen \"{name}\" finns mer än en gång; bara den första används."
            ));
        }
        let mut valid = false;
        for iface in &z.ifaces {
            let i = iface.trim();
            if i.is_empty() {
                continue;
            }
            if iface_ok(i) {
                valid = true;
            } else {
                out.push(format!(
                    "\"{i}\" i zonen \"{name}\" är inte ett giltigt gränssnittsnamn, så det lämnas bort."
                ));
            }
        }
        if !valid {
            out.push(format!(
                "Zonen \"{name}\" har inga giltiga gränssnitt, så ingen trafik kan komma inifrån den."
            ));
        }
    }
    // Samma gränssnitt i två zoner: den första zonen gäller för trafiken inifrån det.
    let mut seen: Vec<&str> = Vec::new();
    for z in zones {
        for iface in z.ifaces.iter().map(|s| s.trim()).filter(|s| iface_ok(s)) {
            if seen.contains(&iface) {
                out.push(format!(
                    "\"{iface}\" finns i mer än en zon; bara den första zonen gäller för trafiken inifrån det."
                ));
            } else {
                seen.push(iface);
            }
        }
    }
    for (i, r) in n.ns.firewall_rules.iter().enumerate() {
        let nr = i + 1;
        for s in [&r.in_zone, &r.out_zone] {
            if matches!(target(zones, s), Target::Invalid) {
                out.push(format!(
                    "\"{}\" i regel {nr} är varken en zon eller ett giltigt gränssnitt, så regeln lämnas bort.",
                    s.trim()
                ));
            }
        }
        for (what, s) in [("källa", &r.source), ("mål", &r.destination)] {
            if !s.trim().is_empty() && addr_spec(s).is_none() {
                out.push(format!(
                    "\"{}\" som {what} i regel {nr} är inte en giltig IPv4-adress, IPv6-adress eller ett nät, så regeln lämnas bort.",
                    s.trim()
                ));
            }
        }
        if r.port != 0 && !r.proto.has_ports() {
            out.push(format!(
                "Regel {nr} har en port men protokollet {} använder inga portar, så porten lämnas bort.",
                r.proto.label()
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FirewallAction, NodeKind, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node(id).unwrap().clone()
    }

    fn zone(name: &str, ifaces: &[&str], policy: FirewallAction) -> FirewallZone {
        FirewallZone {
            name: name.into(),
            ifaces: ifaces.iter().map(|s| s.to_string()).collect(),
            policy,
        }
    }

    #[test]
    fn utan_zoner_och_regler_ar_skriptet_tomt() {
        let n = node();
        assert_eq!(script(&n), "");
        assert_eq!(table(&n), "");
        assert!(problems(&n).is_empty());
    }

    #[test]
    fn zoner_och_regler_skrivs_i_ordning() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Allow),
            zone("outside", &["eth1"], FirewallAction::Deny),
        ];
        n.ns.firewall_rules = vec![
            FirewallRule {
                in_zone: "inside".into(),
                out_zone: "outside".into(),
                proto: FirewallProto::Tcp,
                port: 443,
                action: FirewallAction::Allow,
                log: true,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "outside".into(),
                source: "203.0.113.5".into(),
                proto: FirewallProto::Udp,
                port: 53,
                action: FirewallAction::Reject,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "outside".into(),
                proto: FirewallProto::Icmp,
                action: FirewallAction::Deny,
                ..FirewallRule::default()
            },
        ];
        let t = table(&n);
        assert!(t.starts_with("table ip natlabb_fw {\n"));
        assert!(t.contains("type filter hook forward priority 0; policy drop;"));
        assert!(t.contains("ct state established,related accept"));
        assert!(t.contains(
            "iifname { \"eth0\" } oifname { \"eth1\" } tcp dport 443 \
             log prefix \"natlabb regel 1 \" counter accept comment \"regel 1\""
        ));
        assert!(t.contains(
            "iifname { \"eth1\" } ip saddr 203.0.113.5 udp dport 53 \
             counter reject comment \"regel 2\""
        ));
        assert!(t.contains("iifname { \"eth1\" } ip protocol icmp counter drop comment \"regel 3\""));
        // Zonernas standardpolicy står efter reglerna.
        assert!(t.contains("iifname { \"eth0\" } accept"));
        assert!(t.contains("iifname { \"eth1\" } drop"));
        let r1 = t.find("comment \"regel 1\"").unwrap();
        let z1 = t.find("iifname { \"eth0\" } accept").unwrap();
        assert!(r1 < z1);
        // Skriptet tömmer tabellen före den skrivs, så ombygget inte dubblerar.
        assert_eq!(
            script(&n),
            format!("add table ip natlabb_fw\nflush table ip natlabb_fw\n{t}")
        );
        assert!(problems(&n).is_empty());
    }

    #[test]
    fn granssnitt_adresser_och_felformade_falt() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Deny),
            zone("tom", &["eth 9"], FirewallAction::Allow),
        ];
        n.ns.firewall_rules = vec![
            // Ett gränssnitt i stället för en zon.
            FirewallRule {
                in_zone: "eth2".into(),
                destination: "10.0.0.0/24".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Zonen "tom" har inget giltigt gränssnitt: regeln kan inte matcha.
            FirewallRule {
                in_zone: "tom".into(),
                action: FirewallAction::Reject,
                ..FirewallRule::default()
            },
            // Varken zon eller gränssnitt.
            FirewallRule {
                in_zone: "dmark 1".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Felformad adress.
            FirewallRule {
                source: "10.0.0.300".into(),
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            // Port utan protokoll som har portar: porten lämnas bort.
            FirewallRule {
                out_zone: "eth1".into(),
                proto: FirewallProto::Any,
                port: 80,
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
        ];
        let t = table(&n);
        assert!(t.contains("iifname \"eth2\" ip daddr 10.0.0.0/24 counter accept comment \"regel 1\""));
        assert!(!t.contains("comment \"regel 2\""));
        assert!(!t.contains("comment \"regel 3\""));
        assert!(!t.contains("comment \"regel 4\""));
        // En port utan portprotokoll skrivs inte, men regeln gäller alla portar.
        assert!(t.contains("oifname \"eth1\" counter accept comment \"regel 5\""));
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("varken en zon")));
        assert!(p.iter().any(|s| s.contains("inte en giltig IPv4-adress")));
        assert!(p.iter().any(|s| s.contains("använder inga portar")));
        assert!(p.iter().any(|s| s.contains("giltigt gränssnittsnamn")));
        assert!(p.iter().any(|s| s.contains("inga giltiga gränssnitt")));
    }

    #[test]
    fn raknarna_lases_per_regel() {
        // Verklig utdata från `nft list table ip natlabb_fw`.
        let out = r#"table ip natlabb_fw {
	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established,related accept
		iifname "eth0" oifname "eth1" tcp dport 443 log prefix "natlabb regel 1 " counter packets 3 bytes 180 accept comment "regel 1"
		iifname "eth1" ip saddr 203.0.113.5 counter packets 7 bytes 588 drop comment "regel 2"
		iifname "eth0" counter packets 0 bytes 0 accept
	}
}"#;
        assert_eq!(
            parse_counters(out),
            vec![
                RuleCounter {
                    nr: 1,
                    packets: 3,
                    bytes: 180
                },
                RuleCounter {
                    nr: 2,
                    packets: 7,
                    bytes: 588
                },
            ]
        );
        // Zonens standardpolicy har ingen kommentar och räknas inte.
        assert_eq!(parse_counters(out).len(), 2);
        assert!(parse_counters("").is_empty());
        // En tabell utan Nätlabbs kommentar ger inga räknare.
        assert!(parse_counters("iifname \"eth0\" counter packets 1 bytes 1 accept").is_empty());
        // En rad med kommentar men utan räknare visar noll.
        assert_eq!(
            parse_counters("iifname \"eth0\" accept comment \"regel 4\""),
            vec![RuleCounter {
                nr: 4,
                packets: 0,
                bytes: 0
            }]
        );
        // Kommentaren måste vara Nätlabbs egen form.
        assert!(parse_counters("counter accept comment \"min regel\"").is_empty());
    }

    #[test]
    fn loggen_lases_ur_karnloggen() {
        // Verklig utdata från `dmesg` i en router med loggande regel.
        let out = "[    0.000000] Linux version 6.8.0\n\
                   [ 1102.051833] natlabb regel 1 IN= OUT=eth0 \
                   SRC=10.199.0.1 DST=10.199.0.2 LEN=84 PROTO=ICMP TYPE=8 CODE=0 ID=7533 SEQ=1\n\
                   [ 1102.052000] systemd-fstab-generator[5761]: Checking was requested for \"x\"\n\
                   \x20 [ 1103.000000] natlabb regel 2 IN=eth1 OUT= SRC=203.0.113.5 DST=10.199.0.1\n";
        let logs = parse_log(out);
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].time, "1102.051833");
        assert!(logs[0].text.starts_with("natlabb regel 1 IN="));
        assert_eq!(logs[1].time, "1103.000000");
        assert!(logs[1].text.starts_with("natlabb regel 2 "));
        // Andra rader i kärnloggen lämnas bort.
        assert!(parse_log("Linux version 6.8.0\n").is_empty());
        assert!(parse_log("natlabb regel 1 utan tid\n").is_empty());
        assert!(parse_log("").is_empty());
    }

    #[test]
    fn regeln_beskrivs_i_liveinfon() {
        let r = FirewallRule {
            in_zone: "inside".into(),
            out_zone: "outside".into(),
            proto: FirewallProto::Tcp,
            port: 443,
            action: FirewallAction::Allow,
            log: true,
            ..FirewallRule::default()
        };
        assert_eq!(
            describe(&r, 1),
            "Regel 1: inside -> outside TCP 443: tillåt, loggar"
        );
        let r = FirewallRule {
            in_zone: "eth2".into(),
            action: FirewallAction::Reject,
            ..FirewallRule::default()
        };
        assert_eq!(describe(&r, 2), "Regel 2: eth2 -> alla: avvisa");
        assert_eq!(
            describe(&FirewallRule::default(), 3),
            "Regel 3: alla -> alla: neka"
        );
    }

    #[test]
    fn argv_laser_tabellen_och_loggen_i_namnrymden() {
        assert_eq!(
            counters_argv("fw0r"),
            [
                "ip",
                "netns",
                "exec",
                "fw0r",
                "nft",
                "list",
                "table",
                "ip",
                "natlabb_fw"
            ]
        );
        assert_eq!(log_argv("fw0r"), ["ip", "netns", "exec", "fw0r", "dmesg"]);
    }

    #[test]
    fn regeln_i_ordning_avgor_paketet() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Allow),
            zone("outside", &["eth1"], FirewallAction::Deny),
        ];
        n.ns.firewall_rules = vec![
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
        let (src, dst) = (
            "10.0.0.10".parse::<std::net::IpAddr>().unwrap(),
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
        );
        let v = decide(&n, "eth0", "eth1", src, dst, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(
            v,
            Verdict {
                rule: Some(1),
                zone: None,
                action: FirewallAction::Allow
            }
        );
        assert_eq!(v.label(), "brandväggsregel 1 tillåter");
        let v = decide(&n, "eth1", "eth0", dst, src, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(v.rule, Some(2));
        assert_eq!(v.action, FirewallAction::Deny);
        assert_eq!(v.label(), "brandväggsregel 2 nekar");
        // En nod utan zoner och regler har ingen brandvägg att fråga.
        assert_eq!(
            decide(&node(), "eth0", "eth1", src, dst, FirewallProto::Icmp, 0),
            None
        );
    }

    #[test]
    fn zonens_standardpolicy_galler_utan_regel() {
        let mut n = node();
        n.ns.firewall_zones = vec![zone("inside", &["eth0"], FirewallAction::Deny)];
        let (src, dst) = (
            "10.0.0.10".parse::<std::net::IpAddr>().unwrap(),
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
        );
        let v = decide(&n, "eth0", "eth1", src, dst, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(v.rule, None);
        assert_eq!(v.zone.as_deref(), Some("inside"));
        assert_eq!(v.action, FirewallAction::Deny);
        assert_eq!(v.label(), "zonen inside nekar");
        // Trafik in på ett gränssnitt som inte hör till någon zon nekas av
        // tabellens policy.
        let v = decide(&n, "eth2", "eth1", src, dst, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(v.rule, None);
        assert_eq!(v.zone, None);
        assert_eq!(v.action, FirewallAction::Deny);
        assert_eq!(v.label(), "tabellens policy nekar");
        // Zonen "inside" tillåter när dess policy är tillåt.
        n.ns.firewall_zones[0].policy = FirewallAction::Allow;
        let v = decide(&n, "eth0", "eth1", src, dst, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(v.action, FirewallAction::Allow);
    }

    #[test]
    fn adress_port_och_protokoll_styr_matchningen() {
        let mut n = node();
        n.ns.firewall_zones = vec![zone("inside", &["eth0"], FirewallAction::Deny)];
        n.ns.firewall_rules = vec![
            FirewallRule {
                in_zone: "inside".into(),
                source: "10.0.0.0/24".into(),
                destination: "203.0.113.5".into(),
                proto: FirewallProto::Tcp,
                port: 443,
                action: FirewallAction::Allow,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "inside".into(),
                source: "10.0.1.0/24".into(),
                action: FirewallAction::Reject,
                ..FirewallRule::default()
            },
        ];
        let dst: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let ok = |src: &str, proto: FirewallProto, port: u16| {
            decide(&n, "eth0", "eth1", src.parse().unwrap(), dst, proto, port).unwrap()
        };
        assert_eq!(ok("10.0.0.10", FirewallProto::Tcp, 443).rule, Some(1));
        // Fel port, fel protokoll och fel nät matchar inte regel 1.
        assert_eq!(
            ok("10.0.0.10", FirewallProto::Tcp, 80).action,
            FirewallAction::Deny
        );
        assert_eq!(
            ok("10.0.0.10", FirewallProto::Udp, 443).action,
            FirewallAction::Deny
        );
        assert_eq!(ok("10.0.2.10", FirewallProto::Tcp, 443).rule, None);
        // Regel 2 gäller alla protokoll och portar i sitt nät.
        let v = ok("10.0.1.10", FirewallProto::Udp, 53);
        assert_eq!(v.rule, Some(2));
        assert_eq!(v.action, FirewallAction::Reject);
    }

    #[test]
    fn adress_utan_nat_galler_bara_adressen() {
        let mut n = node();
        n.ns.firewall_zones = vec![zone("inside", &["eth0"], FirewallAction::Deny)];
        n.ns.firewall_rules = vec![FirewallRule {
            in_zone: "inside".into(),
            source: "10.0.0.10".into(),
            action: FirewallAction::Allow,
            ..FirewallRule::default()
        }];
        let dst: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let ok = |src: &str| {
            decide(
                &n,
                "eth0",
                "eth1",
                src.parse().unwrap(),
                dst,
                FirewallProto::Icmp,
                0,
            )
            .unwrap()
        };
        assert_eq!(ok("10.0.0.10").rule, Some(1));
        // En annan adress i samma nät matchar inte en ensam adress.
        assert_eq!(ok("10.0.0.11").rule, None);
    }

    #[test]
    fn felformade_regler_kan_inte_matcha() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("inside", &["eth0"], FirewallAction::Allow),
            zone("tom", &["eth 9"], FirewallAction::Deny),
        ];
        n.ns.firewall_rules = vec![
            FirewallRule {
                in_zone: "dmark 1".into(),
                action: FirewallAction::Deny,
                ..FirewallRule::default()
            },
            FirewallRule {
                source: "10.0.0.300".into(),
                action: FirewallAction::Deny,
                ..FirewallRule::default()
            },
            FirewallRule {
                in_zone: "tom".into(),
                out_zone: "eth 9".into(),
                action: FirewallAction::Deny,
                ..FirewallRule::default()
            },
        ];
        let (src, dst) = (
            "10.0.0.10".parse::<std::net::IpAddr>().unwrap(),
            "203.0.113.10".parse::<std::net::IpAddr>().unwrap(),
        );
        // Ingen av de felformade reglerna matchar, så zonen "inside" avgör.
        let v = decide(&n, "eth0", "eth1", src, dst, FirewallProto::Icmp, 0).unwrap();
        assert_eq!(v.rule, None);
        assert_eq!(v.zone.as_deref(), Some("inside"));
        assert_eq!(v.action, FirewallAction::Allow);
    }

    #[test]
    fn zoner_och_upprepade_granssnitt_varnas() {
        let mut n = node();
        n.ns.firewall_zones = vec![
            zone("", &["eth0"], FirewallAction::Deny),
            zone("inside", &["eth0"], FirewallAction::Deny),
            zone("inside", &["eth0"], FirewallAction::Allow),
        ];
        let p = problems(&n);
        assert!(p.iter().any(|s| s.contains("saknar namn")));
        assert!(p.iter().any(|s| s.contains("finns mer än en gång")));
        assert!(p.iter().any(|s| s.contains("finns i mer än en zon")));
    }

    #[test]
    fn tolkar_zoner() {
        let z = parse_zone(" inside:eth0:neka ").unwrap();
        assert_eq!(z, zone("inside", &["eth0"], FirewallAction::Deny));
        // Flera gränssnitt skiljs med kommatecken och policyerna kan skrivas
        // som i gränssnittet eller som nftables.
        let z = parse_zone("dmz:eth1, eth2:tillåt").unwrap();
        assert_eq!(z, zone("dmz", &["eth1", "eth2"], FirewallAction::Allow));
        assert_eq!(
            parse_zone("tom::avvisa").unwrap(),
            zone("tom", &[], FirewallAction::Reject)
        );
        assert_eq!(
            parse_zone("ut:eth1:accept").unwrap().policy,
            FirewallAction::Allow
        );
        assert_eq!(parse_zone("ut:eth1:drop").unwrap().policy, FirewallAction::Deny);
        // Fel form: för få eller för många delar, tomt namn, felformade
        // gränssnitt och okänd policy.
        for bad in [
            "",
            "inside",
            "inside:eth0",
            "inside:eth0:neka:extra",
            ":eth0:neka",
            "in side:eth0:neka",
            "inside:eth 0:neka",
            "inside:eth0:släpp",
        ] {
            assert!(parse_zone(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn tolkar_regler() {
        let r = parse_rule("inside:outside:tcp:443:tillåt:logga").unwrap();
        assert_eq!(r.in_zone, "inside");
        assert_eq!(r.out_zone, "outside");
        assert_eq!(
            (r.proto, r.port, r.action, r.log),
            (FirewallProto::Tcp, 443, FirewallAction::Allow, true)
        );
        // Utan loggning, med porten 0 (alla portar) och med tomma zoner.
        let r = parse_rule("dmz::udp:53:neka").unwrap();
        assert_eq!((r.in_zone.as_str(), r.out_zone.as_str()), ("dmz", ""));
        assert_eq!(
            (r.proto, r.port, r.action, r.log),
            (FirewallProto::Udp, 53, FirewallAction::Deny, false)
        );
        let r = parse_rule("::alla:0:avvisa:inte").unwrap();
        assert_eq!(
            (r.proto, r.port, r.action, r.log),
            (FirewallProto::Any, 0, FirewallAction::Reject, false)
        );
        assert_eq!(
            parse_rule("inside:outside:icmp:0:accept").unwrap().action,
            FirewallAction::Allow
        );
        assert!(!parse_rule("inside:outside:tcp:80:drop:").unwrap().log);
        // Fel form: för få delar, okänt protokoll, port utanför 1-65535 (0 är
        // alla portar), okänd åtgärd, okänt loggord och felformade zoner.
        for bad in [
            "",
            "inside:outside",
            "inside:outside:tcp:443:tillåt:logga:extra",
            "inside:outside:sctp:443:tillåt",
            "inside:outside:tcp:70000:tillåt",
            "inside:outside:tcp:-1:tillåt",
            "inside:outside:tcp:443:släpp",
            "inside:outside:tcp:443:tillåt:loggar",
            "in side:outside:tcp:443:tillåt",
            "inside:out side:tcp:443:tillåt",
        ] {
            assert!(parse_rule(bad).is_none(), "{bad}");
        }
    }
}
