//! Loggrader från noderna tolkade till händelser.
//!
//! Allt som står i en rad kommer från en annan enhet och är opålitligt: det
//! rensas från styrtecken, kortas och används aldrig annat än som text.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Längsta rad som tolkas.
pub const LINE_MAX: usize = 2048;
/// Längsta text som sparas i en händelse.
pub const TEXT_MAX: usize = 300;
const NAME_MAX: usize = 64;

/// Var händelsen kommer från.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Firewall,
    Ids,
    Acl,
    Login,
    Dhcp,
    Web,
    #[default]
    System,
}

impl Source {
    pub const ALL: [Source; 7] = [
        Source::Firewall,
        Source::Ids,
        Source::Acl,
        Source::Login,
        Source::Dhcp,
        Source::Web,
        Source::System,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Source::Firewall => "brandvägg",
            Source::Ids => "IDS",
            Source::Acl => "access-lista",
            Source::Login => "inloggning",
            Source::Dhcp => "DHCP",
            Source::Web => "webb",
            Source::System => "system",
        }
    }
}

/// Vad som hände.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Denied,
    Allowed,
    LoginFailed,
    LoginOk,
    Alert,
    PortViolation,
    Lease,
    #[default]
    Other,
}

impl Kind {
    pub const ALL: [Kind; 8] = [
        Kind::Denied,
        Kind::Allowed,
        Kind::LoginFailed,
        Kind::LoginOk,
        Kind::Alert,
        Kind::PortViolation,
        Kind::Lease,
        Kind::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Denied => "nekad trafik",
            Kind::Allowed => "tillåten anslutning",
            Kind::LoginFailed => "misslyckad inloggning",
            Kind::LoginOk => "lyckad inloggning",
            Kind::Alert => "IDS-larm",
            Kind::PortViolation => "säkerhetsbrott på port",
            Kind::Lease => "adress utdelad",
            Kind::Other => "övrigt",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub const ALL: [Severity; 4] = [Severity::Info, Severity::Low, Severity::Medium, Severity::High];

    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "låg",
            Severity::Medium => "medel",
            Severity::High => "hög",
        }
    }
}

/// En händelse.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Event {
    /// Löpnummer i insamlaren.
    pub id: u64,
    /// Tiden då insamlaren fick raden (ms sedan 1970). Avsändarens klocka
    /// används inte.
    pub ms: u64,
    /// Namnet som avsändaren angav i raden.
    pub device: String,
    pub source: Source,
    pub kind: Kind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sport: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dst: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub dport: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
    pub text: String,
}

fn is_zero(n: &u16) -> bool {
    *n == 0
}

impl Event {
    /// Det händelsen räknas ihop på: källadressen, annars användaren, annars
    /// MAC-adressen och sist enheten.
    pub fn who(&self) -> &str {
        [&self.src, &self.user, &self.mac, &self.device]
            .into_iter()
            .find(|s| !s.is_empty())
            .map_or("", String::as_str)
    }

    /// Bytena i texterna, för lagrets gräns.
    pub fn size(&self) -> usize {
        [
            &self.device,
            &self.src,
            &self.dst,
            &self.user,
            &self.mac,
            &self.text,
        ]
        .iter()
        .map(|s| s.len())
        .sum::<usize>()
            + 64
    }
}

/// Tecken som inte får visas: styrtecken och sådana som vänder textriktningen
/// eller är osynliga.
fn bad_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Rensar och kortar text från en annan enhet.
pub fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|&c| !bad_char(c)).take(max).collect()
}

fn name(s: &str) -> String {
    clean(s.trim(), NAME_MAX)
}

fn address(s: &str) -> String {
    s.trim()
        .parse::<IpAddr>()
        .map(|a| a.to_canonical().to_string())
        .unwrap_or_default()
}

/// En syslograd delad i värdnamn, etikett och meddelande.
#[derive(Debug, PartialEq)]
struct Syslog<'a> {
    host: &'a str,
    tag: &'a str,
    msg: &'a str,
}

fn word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.split_once(' ') {
        Some((a, b)) => (a, b),
        None => (s, ""),
    }
}

/// RFC 5424 (`1 TID VÄRD APP PID ID [data] text`) eller RFC 3164
/// (`Mmm dd hh:mm:ss VÄRD etikett: text`), med eller utan `<PRI>`.
fn syslog(line: &str) -> Syslog<'_> {
    let mut s = line;
    if let Some(rest) = s.strip_prefix('<')
        && let Some((pri, rest)) = rest.split_once('>')
        && pri.len() <= 3
        && pri.bytes().all(|b| b.is_ascii_digit())
    {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("1 ") {
        let (_time, rest) = word(rest);
        let (host, rest) = word(rest);
        let (app, rest) = word(rest);
        let (_pid, rest) = word(rest);
        let (_id, mut rest) = word(rest);
        // Strukturerade data: `-` eller `[...]`, flera i följd.
        rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix('-') {
            rest = r;
        } else {
            while rest.starts_with('[') {
                let mut escaped = false;
                let end = rest.char_indices().find(|&(_, c)| {
                    let done = c == ']' && !escaped;
                    escaped = c == '\\' && !escaped;
                    done
                });
                match end {
                    Some((i, _)) => rest = &rest[i + 1..],
                    None => break,
                }
            }
        }
        return Syslog {
            host: if host == "-" { "" } else { host },
            tag: if app == "-" { "" } else { app },
            msg: rest.trim_start().trim_start_matches('\u{feff}'),
        };
    }
    // RFC 3164: tiden är tre ord när den börjar med en månad.
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (first, mut rest) = word(s);
    if MONTHS.contains(&first) {
        let (_day, r) = word(rest);
        let (_time, r) = word(r);
        rest = r;
    } else if first.len() > 10 && first.contains('T') {
        // rsyslogs tidsstämpel med datum.
    } else {
        return Syslog {
            host: "",
            tag: "",
            msg: s,
        };
    }
    let (host, rest) = word(rest);
    let (tag, msg) = word(rest);
    match tag.split_once(':') {
        Some((t, glued)) => Syslog {
            host,
            tag: t.split('[').next().unwrap_or(t),
            msg: if glued.is_empty() {
                msg
            } else {
                &rest[t.len() + 1..]
            },
        },
        None => Syslog {
            host,
            tag: "",
            msg: rest,
        },
    }
}

/// `NYCKEL=värde` i en rad.
fn field<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    msg.split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
}

fn port(s: Option<&str>) -> u16 {
    s.and_then(|p| p.parse().ok()).unwrap_or(0)
}

/// Raderna som `natlabb siem-kalla` skriver för paket från brandväggen och
/// access-listorna: `verdict=neka rule=fw SRC=... DST=... PROTO=TCP ...`.
fn packet(msg: &str, e: &mut Event) -> bool {
    let Some(verdict) = field(msg, "verdict") else {
        return false;
    };
    e.kind = if verdict == "tillat" {
        Kind::Allowed
    } else {
        Kind::Denied
    };
    e.source = if field(msg, "rule").is_some_and(|r| r.starts_with("acl")) {
        Source::Acl
    } else {
        Source::Firewall
    };
    e.severity = if e.kind == Kind::Denied {
        Severity::Low
    } else {
        Severity::Info
    };
    e.src = address(field(msg, "SRC").unwrap_or_default());
    e.dst = address(field(msg, "DST").unwrap_or_default());
    e.sport = port(field(msg, "SPT"));
    e.dport = port(field(msg, "DPT"));
    true
}

/// En rad i Suricatas `eve.json`.
fn eve(msg: &str, e: &mut Event) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(msg.trim()) else {
        return false;
    };
    if v["event_type"].as_str() != Some("alert") {
        return false;
    }
    let text = |x: &serde_json::Value| x.as_str().unwrap_or_default().to_string();
    let number = |x: &serde_json::Value| x.as_u64().and_then(|n| u16::try_from(n).ok()).unwrap_or(0);
    e.source = Source::Ids;
    e.kind = Kind::Alert;
    e.severity = match v["alert"]["severity"].as_u64() {
        Some(1) => Severity::High,
        _ => Severity::Medium,
    };
    e.src = address(&text(&v["src_ip"]));
    e.dst = address(&text(&v["dest_ip"]));
    e.sport = number(&v["src_port"]);
    e.dport = number(&v["dest_port"]);
    let action = text(&v["alert"]["action"]);
    e.text = format!(
        "{}{}",
        text(&v["alert"]["signature"]),
        if action == "blocked" { " (stoppad)" } else { "" }
    );
    true
}

/// `adress:port` (IPv4) eller en ensam adress.
fn endpoint(s: &str) -> (String, u16) {
    match s.rsplit_once(':') {
        Some((a, p)) if a.parse::<IpAddr>().is_ok() && p.parse::<u16>().is_ok() => {
            (address(a), port(Some(p)))
        }
        _ => (address(s), 0),
    }
}

/// En rad i Snorts snabba larmformat.
fn snort(msg: &str, e: &mut Event) -> bool {
    let mut parts = msg.split("[**]");
    let (Some(_), Some(head), Some(tail)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let Some((_, flow)) = tail.split_once('}') else {
        return false;
    };
    let Some((a, b)) = flow.split_once("->") else {
        return false;
    };
    e.source = Source::Ids;
    e.kind = Kind::Alert;
    e.severity = Severity::Medium;
    (e.src, e.sport) = endpoint(a.trim());
    (e.dst, e.dport) = endpoint(b.trim());
    let head = head.trim();
    e.text = head.split_once(']').map_or(head, |x| x.1).trim().to_string();
    true
}

/// FreeRADIUS: `... Auth: (3) Login OK: [namn] (from client sw1 port 0 cli 02-..)`.
fn radius(msg: &str, e: &mut Event) -> bool {
    if !msg.contains("Auth:") {
        return false;
    }
    let (ok, rest) = if let Some((_, r)) = msg.split_once("Login OK") {
        (true, r)
    } else if let Some((_, r)) = msg.split_once("Login incorrect") {
        (false, r)
    } else {
        return false;
    };
    // PEAP loggar även den inre tunneln: samma försök räknas en gång.
    if rest.contains("via TLS tunnel") {
        e.text = String::new();
        return false;
    }
    // Skälet inom parentes står före `: [namn]`.
    let Some((_, after)) = rest.split_once(": [") else {
        return false;
    };
    let user = after.split([']', '/']).next().unwrap_or_default();
    e.source = Source::Login;
    e.kind = if ok { Kind::LoginOk } else { Kind::LoginFailed };
    e.severity = if ok { Severity::Info } else { Severity::Low };
    e.user = name(user);
    if let Some((_, c)) = after.split_once(" cli ") {
        e.mac = name(c.split([')', ' ']).next().unwrap_or_default())
            .replace('-', ":")
            .to_lowercase();
    }
    true
}

/// Webbserverns åtkomstlogg: `adress - namn [tid] "GET / HTTP/1.1" 200 ...`.
fn access(msg: &str, e: &mut Event) -> bool {
    let (src, rest) = word(msg);
    let src = address(src);
    let Some((head, request)) = rest.split_once('"') else {
        return false;
    };
    let Some((request, after)) = request.split_once('"') else {
        return false;
    };
    let status: u16 = word(after).0.parse().unwrap_or(0);
    if src.is_empty() || status == 0 {
        return false;
    }
    e.source = Source::Web;
    e.src = src;
    let user = head.split_whitespace().nth(1).unwrap_or("-");
    if user != "-" {
        e.user = name(user);
    }
    e.dport = 80;
    (e.kind, e.severity) = match status {
        401 => (Kind::LoginFailed, Severity::Low),
        200..=399 if user != "-" => (Kind::LoginOk, Severity::Info),
        _ => (Kind::Allowed, Severity::Info),
    };
    e.text = format!("{request} svarade {status}");
    true
}

/// Webbrandväggens händelser (`waf.log`, en JSON-rad var).
fn webbrandvagg(msg: &str, e: &mut Event) -> bool {
    let Some(w) = crate::waf::parse_events(msg).pop() else {
        return false;
    };
    e.source = Source::Web;
    e.src = address(&w.klient);
    e.dport = 80;
    (e.kind, e.severity) = if w.blockerad {
        (Kind::Denied, Severity::Medium)
    } else {
        (Kind::Alert, Severity::Low)
    };
    e.text = format!("{} {} regel {}: {}", w.metod, w.sokvag, w.regel, w.vad);
    true
}

/// dnsmasqs `DHCPACK(eth0) adress mac namn`.
fn dhcp(msg: &str, e: &mut Event) -> bool {
    let Some((_, rest)) = msg.split_once("DHCPACK(") else {
        return false;
    };
    let mut w = rest.split_whitespace().skip(1);
    let (ip, mac) = (w.next().unwrap_or_default(), w.next().unwrap_or_default());
    e.source = Source::Dhcp;
    e.kind = Kind::Lease;
    e.severity = Severity::Info;
    e.src = address(ip);
    e.mac = name(mac).to_lowercase();
    e.text = format!(
        "adressen {} gick till {} {}",
        e.src,
        e.mac,
        w.next().unwrap_or_default()
    );
    true
}

/// Säkerhetsbrott från `natlabb siem-switch`: `switch=sw1 port=v-pc1 mac=...`.
fn violation(msg: &str, e: &mut Event) -> bool {
    let (Some(switch), Some(p)) = (field(msg, "switch"), field(msg, "port")) else {
        return false;
    };
    e.device = name(switch);
    e.source = Source::System;
    e.kind = Kind::PortViolation;
    e.severity = Severity::Medium;
    e.user = name(p);
    e.mac = name(field(msg, "mac").unwrap_or_default());
    e.text = format!("främmande MAC-adress {} på porten {}", e.mac, e.user);
    true
}

/// `Failed password for NAMN from ADRESS` (och `Accepted password`), så som
/// `sshd` skriver det och så som det går att skriva med `logger`.
fn password(msg: &str, e: &mut Event) -> bool {
    let (ok, rest) = if let Some((_, r)) = msg.split_once("Failed password for ") {
        (false, r)
    } else if let Some((_, r)) = msg.split_once("Accepted password for ") {
        (true, r)
    } else {
        return false;
    };
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    e.source = Source::Login;
    e.kind = if ok { Kind::LoginOk } else { Kind::LoginFailed };
    e.severity = if ok { Severity::Info } else { Severity::Low };
    e.user = name(word(rest).0);
    if let Some((_, a)) = rest.split_once(" from ") {
        e.src = address(word(a).0);
    }
    true
}

/// Tolkar en mottagen rad. `from` är avsändarens adress och används som namn
/// när raden inte har något. `None` = inget att spara.
pub fn parse(line: &str, from: IpAddr, ms: u64) -> Option<Event> {
    let line = clean(line, LINE_MAX);
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let s = syslog(line);
    let msg = s.msg.trim();
    let mut e = Event {
        ms,
        device: name(s.host),
        ..Event::default()
    };
    if e.device.is_empty() {
        e.device = from.to_canonical().to_string();
    }
    let tag = s.tag;
    let parsed = match tag {
        "natlabb-nf" => packet(msg, &mut e),
        "natlabb-ps" => violation(msg, &mut e),
        "natlabb-dhcp" => {
            // Bara utdelade adresser sparas; resten av dnsmasqs rader utelämnas.
            if !dhcp(msg, &mut e) {
                return None;
            }
            true
        }
        t if t.starts_with("suricata-eve") => {
            if !eve(msg, &mut e) {
                return None;
            }
            true
        }
        t if t.starts_with("snort-alert") => snort(msg, &mut e),
        t if t.starts_with("freeradius-radius") => {
            if !radius(msg, &mut e) && msg.contains("via TLS tunnel") {
                return None;
            }
            e.source == Source::Login
        }
        t if t.ends_with("-waf") => webbrandvagg(msg, &mut e),
        t if t.ends_with("-access") => access(msg, &mut e),
        _ => password(msg, &mut e),
    };
    if !parsed {
        e.source = Source::System;
        e.kind = Kind::Other;
    }
    if e.text.is_empty() {
        e.text = if tag.is_empty() {
            msg.to_string()
        } else {
            format!("{tag}: {msg}")
        };
    }
    e.text = clean(&e.text, TEXT_MAX);
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Event {
        parse(line, "10.0.0.9".parse().unwrap(), 5).unwrap()
    }

    #[test]
    fn bada_syslogformaten_och_vardnamnet() {
        let e = p("<134>Dec 27 10:00:00 pc1 link: 3: eth0: state UP");
        assert_eq!((e.device.as_str(), e.kind, e.ms), ("pc1", Kind::Other, 5));
        assert_eq!(e.text, "link: 3: eth0: state UP");
        let e =
            p("<13>1 2026-12-27T10:00:00+01:00 pc2 root - - [timeQuality tzKnown=\"1\" x=\"a\\]b\"] hej du");
        assert_eq!((e.device.as_str(), e.text.as_str()), ("pc2", "root: hej du"));
        let e = p("skräp utan huvud");
        assert_eq!((e.device.as_str(), e.kind), ("10.0.0.9", Kind::Other));
    }

    #[test]
    fn brandvagg_och_acl() {
        let e = p(
            "<134>1 - r1 natlabb-nf - - - verdict=neka rule=fw SRC=10.1.0.2 DST=10.2.0.2 PROTO=TCP SPT=4000 DPT=23 IN=eth0 OUT=eth1",
        );
        assert_eq!((e.source, e.kind, e.dport), (Source::Firewall, Kind::Denied, 23));
        assert_eq!((e.src.as_str(), e.dst.as_str()), ("10.1.0.2", "10.2.0.2"));
        assert_eq!(e.who(), "10.1.0.2");
        let e = p("<134>1 - r1 natlabb-nf - - - verdict=tillat rule=acl SRC=10.1.0.2 DST=x");
        assert_eq!((e.source, e.kind), (Source::Acl, Kind::Allowed));
        assert_eq!(e.dst, "");
    }

    #[test]
    fn ids_fran_suricata_och_snort() {
        let e = p(
            "<134>Dec 27 10:00:00 ids suricata-eve: {\"event_type\":\"alert\",\"src_ip\":\"10.1.0.2\",\"src_port\":5,\"dest_ip\":\"10.2.0.2\",\"dest_port\":80,\"alert\":{\"action\":\"blocked\",\"signature\":\"HTTP \\u001b[31m\",\"severity\":1}}",
        );
        assert_eq!(
            (e.source, e.kind, e.severity),
            (Source::Ids, Kind::Alert, Severity::High)
        );
        assert!(!e.text.contains('\u{1b}'));
        assert!(e.text.ends_with("(stoppad)"));
        assert!(
            parse(
                "<134>Dec 27 10:00:00 ids suricata-eve: {\"event_type\":\"flow\"}",
                "10.0.0.1".parse().unwrap(),
                0
            )
            .is_none()
        );
        let e = p(
            "<134>Dec 27 10:00:00 ids snort-alert: 12/27-10:00:00.0  [**] [1:100:1] ICMP-ping [**] [Priority: 0] {ICMP} 10.1.0.2 -> 10.2.0.2",
        );
        assert_eq!((e.kind, e.text.as_str()), (Kind::Alert, "ICMP-ping"));
        assert_eq!((e.src.as_str(), e.dst.as_str()), ("10.1.0.2", "10.2.0.2"));
    }

    #[test]
    fn inloggningar() {
        let e = p(
            "<134>Dec 27 10:00:00 srv freeradius-radius: Sun Dec 27 10:00:00 2026 : Auth: (5) Login incorrect (eap_peap: The users session was previously rejected): [anna] (from client sw1 port 0 cli 02-00-00-00-00-0A)",
        );
        assert_eq!(
            (e.source, e.kind, e.user.as_str()),
            (Source::Login, Kind::LoginFailed, "anna")
        );
        assert_eq!(e.mac, "02:00:00:00:00:0a");
        let e = p(
            "<134>Dec 27 10:00:00 srv freeradius-radius: x : Auth: (6) Login OK: [anna/<via Auth-Type = eap>] (from client sw1 port 0)",
        );
        assert_eq!((e.kind, e.user.as_str()), (Kind::LoginOk, "anna"));
        assert!(
            parse(
                "<134>Dec 27 10:00:00 srv freeradius-radius: x : Auth: (6) Login OK: [anna] (from client sw1 port 0 via TLS tunnel)",
                "10.0.0.1".parse().unwrap(),
                0
            )
            .is_none()
        );
        let e = p("<13>Dec 27 10:00:00 pc sshd: Failed password for invalid user bo from 10.1.0.5 port 1");
        assert_eq!(
            (e.kind, e.user.as_str(), e.src.as_str()),
            (Kind::LoginFailed, "bo", "10.1.0.5")
        );
        let e = p(
            "<134>Dec 27 10:00:00 web nginx-access: 10.1.0.2 - - [27/Dec/2026:10:00:00 +0100] \"GET /admin HTTP/1.1\" 401 1 \"-\" \"curl\"",
        );
        assert_eq!((e.source, e.kind), (Source::Web, Kind::LoginFailed));
    }

    #[test]
    fn dhcp_och_portsakerhet() {
        let e = p(
            "<134>1 - r1 natlabb-dhcp - - - Dec 27 10:00:00 dnsmasq-dhcp[9]: 12 DHCPACK(eth1) 10.1.0.20 02:00:00:00:00:01 pc1",
        );
        assert_eq!((e.kind, e.mac.as_str()), (Kind::Lease, "02:00:00:00:00:01"));
        assert!(
            parse(
                "<134>1 - r1 natlabb-dhcp - - - DHCPDISCOVER(eth1)",
                "10.0.0.1".parse().unwrap(),
                0
            )
            .is_none()
        );
        let e = p("<134>1 - sw1 natlabb-ps - - - switch=sw1 port=v-pc1 mac=02:00:00:00:00:99");
        assert_eq!((e.device.as_str(), e.kind), ("sw1", Kind::PortViolation));
        assert_eq!(e.user, "v-pc1");
    }

    #[test]
    fn opalitlig_text_rensas() {
        let e = p(&format!(
            "<134>Dec 27 10:00:00 pc x: a\u{202e}b\x07{}",
            "z".repeat(5000)
        ));
        assert!(e.text.len() <= TEXT_MAX);
        assert!(!e.text.contains('\u{202e}') && !e.text.contains('\x07'));
        assert!(parse("\x00\x01", "10.0.0.1".parse().unwrap(), 0).is_none());
        assert!(
            p(&format!("<134>Dec 27 10:00:00 {} x: y", "h".repeat(500)))
                .device
                .len()
                <= NAME_MAX
        );
    }
}
