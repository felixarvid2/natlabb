//! IPv6-access-listor, som på IOS: bara namngivna (`ipv6 access-list NAMN`),
//! med prefix i stället för wildcard-mask. Efter raderna kommer de dolda
//! reglerna `permit icmp any any nd-na`, `permit icmp any any nd-ns` och sist
//! `deny ipv6 any any`.
//!
//! Listorna ligger i `NsConfig::acls6` och bindningarna i `NsConfig::acl6_bind`
//! (en IPv4- och en IPv6-lista per gränssnitt och riktning). De skrivs i tabellen
//! `ip6 natlabb_acl` med samma uppbyggnad som IPv4-listornas. Protokollet
//! jämförs med `meta l4proto`, så att utökningshuvuden hoppas över.

use std::fmt::Write as _;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

use super::{
    AclBind, Action, Counter, DSCP, Hit, Icmp, MAX_ENTRIES, MAX_SEQ, Ports, TABLE, applies, counter_name,
    dscp_name, name_ok, port_match, ports,
};
use crate::model::{Node, Topology};

/// Biten i paketets märke som säger att paketet vidarebefordras.
const FORWARDED: u32 = super::FORWARDED;
const REJECT: &str = "reject with icmpv6 type admin-prohibited";
const NA: u8 = 136;
const NS: u8 = 135;

/// En IPv6-access-lista.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Acl6 {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<Entry6>,
}

/// Ett prefix. `::/0` är `any`, `/128` är `host`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix6 {
    pub ip: Ipv6Addr,
    pub len: u8,
}

impl Default for Prefix6 {
    fn default() -> Prefix6 {
        Prefix6::ANY
    }
}

fn mask(len: u8) -> u128 {
    u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0)
}

impl Prefix6 {
    pub const ANY: Prefix6 = Prefix6 {
        ip: Ipv6Addr::UNSPECIFIED,
        len: 0,
    };

    pub fn host(ip: Ipv6Addr) -> Prefix6 {
        Prefix6 { ip, len: 128 }
    }

    pub fn is_any(&self) -> bool {
        self.len == 0
    }

    pub fn matches(&self, a: Ipv6Addr) -> bool {
        (u128::from(a) ^ u128::from(self.ip)) & mask(self.len) == 0
    }

    fn covers(&self, other: &Prefix6) -> bool {
        self.len <= other.len && self.matches(other.ip)
    }

    /// `any`, `host A` eller `A/N`.
    pub fn text(&self) -> String {
        match self.len {
            0 => "any".into(),
            128 => format!("host {}", self.ip),
            n => format!("{}/{n}", self.ip),
        }
    }
}

/// En rad i en IPv6-lista.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Entry6 {
    pub seq: u32,
    #[serde(default)]
    pub action: Action,
    /// Protokollnumret, 0 = `ipv6` (alla).
    #[serde(default, skip_serializing_if = "super::is_zero")]
    pub proto: u8,
    #[serde(default, skip_serializing_if = "Prefix6::is_any")]
    pub src: Prefix6,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<Ports>,
    #[serde(default, skip_serializing_if = "Prefix6::is_any")]
    pub dst: Prefix6,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<Ports>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub established: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp: Option<Icmp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
}

/// Det en lista jämför ett paket med.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet6 {
    pub proto: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// ICMPv6 (typ, kod).
    pub icmp: Option<(u8, u8)>,
    pub dscp: u8,
    pub ack_or_rst: bool,
}

impl Packet6 {
    /// Ett ICMPv6-paket (128 = eko, 129 = ekosvar).
    pub fn icmp(src: Ipv6Addr, dst: Ipv6Addr, kind: u8) -> Packet6 {
        Packet6 {
            proto: 58,
            icmp: Some((kind, 0)),
            ..Packet6::proto(58, src, dst)
        }
    }

    pub fn ports(proto: u8, src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16) -> Packet6 {
        Packet6 {
            sport: Some(sport),
            dport: Some(dport),
            ..Packet6::proto(proto, src, dst)
        }
    }

    pub fn proto(proto: u8, src: Ipv6Addr, dst: Ipv6Addr) -> Packet6 {
        Packet6 {
            proto,
            src,
            dst,
            sport: None,
            dport: None,
            icmp: None,
            dscp: 0,
            ack_or_rst: false,
        }
    }
}

const PROTOS: &[(&str, u8)] = &[
    ("ipv6", 0),
    ("tcp", 6),
    ("udp", 17),
    ("esp", 50),
    ("ahp", 51),
    ("icmp", 58),
    ("ospf", 89),
    ("pim", 103),
    ("vrrp", 112),
];

fn proto_name(n: u8) -> String {
    PROTOS
        .iter()
        .find(|p| p.1 == n)
        .map_or_else(|| n.to_string(), |p| p.0.to_string())
}

const ICMP6: &[(&str, u8, Option<u8>)] = &[
    ("unreachable", 1, None),
    ("no-route", 1, Some(0)),
    ("administratively-prohibited", 1, Some(1)),
    ("port-unreachable", 1, Some(4)),
    ("packet-too-big", 2, None),
    ("time-exceeded", 3, None),
    ("hop-limit", 3, Some(0)),
    ("parameter-problem", 4, None),
    ("echo-request", 128, None),
    ("echo-reply", 129, None),
    ("mld-query", 130, None),
    ("mld-report", 131, None),
    ("router-solicitation", 133, None),
    ("router-advertisement", 134, None),
    ("nd-ns", NS, None),
    ("nd-na", NA, None),
    ("redirect", 137, None),
];

fn icmp_name(i: Icmp) -> String {
    ICMP6
        .iter()
        .find(|x| x.1 == i.kind && x.2 == i.code)
        .map(|x| x.0.to_string())
        .unwrap_or_else(|| match i.code {
            Some(c) => format!("{} {c}", i.kind),
            None => i.kind.to_string(),
        })
}

fn prefix(words: &[&str], at: &mut usize) -> Result<Prefix6, String> {
    let next = |at: &mut usize| {
        let w = words.get(*at).copied();
        *at += 1;
        w.ok_or_else(|| "Raden slutar för tidigt: en adress saknas.".to_string())
    };
    let ip = |s: &str| {
        s.parse::<Ipv6Addr>()
            .map_err(|_| format!("\"{s}\" är ingen IPv6-adress."))
    };
    let first = next(at)?;
    match first {
        "any" => Ok(Prefix6::ANY),
        "host" => Ok(Prefix6::host(ip(next(at)?)?)),
        _ => {
            let (a, len) = first
                .split_once('/')
                .ok_or_else(|| format!("\"{first}\" ska vara any, host ADRESS eller PREFIX/LÄNGD."))?;
            let len: u8 = len
                .parse()
                .ok()
                .filter(|n| *n <= 128)
                .ok_or_else(|| format!("\"{first}\" har ingen giltig prefixlängd (0-128)."))?;
            Ok(Prefix6 {
                ip: Ipv6Addr::from(u128::from(ip(a)?) & mask(len)),
                len,
            })
        }
    }
}

/// Tolkar en rad: `[sequence N] permit|deny ... [sequence N]` eller `remark`.
/// Ett radnummer får också stå först, som i IPv4-listorna. Utan nummer blir `seq` 0.
pub fn parse_entry(line: &str) -> Result<Entry6, String> {
    let mut words: Vec<&str> = line.split_whitespace().collect();
    let number = |s: &str| {
        s.parse()
            .ok()
            .filter(|n| (1..=MAX_SEQ).contains(n))
            .ok_or_else(|| format!("Radnumret måste vara 1-{MAX_SEQ}."))
    };
    let mut e = Entry6::default();
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    if words.first().is_some_and(|w| digits(w)) {
        e.seq = number(words.remove(0))?;
    } else if words.first() == Some(&"sequence") && words.get(1).is_some_and(|w| digits(w)) {
        e.seq = number(words[1])?;
        words.drain(..2);
    }
    let word = words.first().copied().unwrap_or_default().to_ascii_lowercase();
    e.action = match word.as_str() {
        "permit" => Action::Permit,
        "deny" => Action::Deny,
        "remark" => {
            e.action = Action::Remark;
            e.remark = words[1..]
                .join(" ")
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            if e.remark.is_empty() {
                return Err("Anmärkningen är tom.".into());
            }
            return Ok(e);
        }
        _ => return Err("En rad börjar med permit, deny eller remark.".into()),
    };
    let lower: Vec<String> = words[1..].iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut words: Vec<&str> = lower.iter().map(String::as_str).collect();
    let n = words.len();
    if n >= 2 && words[n - 2] == "sequence" && digits(words[n - 1]) {
        e.seq = number(words[n - 1])?;
        words.truncate(n - 2);
    }
    let p = words
        .first()
        .ok_or("Protokollet saknas (ipv6, tcp, udp, icmp ...).")?;
    e.proto = PROTOS
        .iter()
        .find(|x| x.0 == *p)
        .map(|x| x.1)
        .or_else(|| p.parse().ok())
        .ok_or_else(|| format!("\"{p}\" är inget protokoll (ipv6, tcp, udp, icmp ...)."))?;
    let mut at = 1;
    e.src = prefix(&words, &mut at)?;
    e.src_port = ports(&words, &mut at, e.proto)?;
    e.dst = prefix(&words, &mut at)?;
    e.dst_port = ports(&words, &mut at, e.proto)?;
    while let Some(w) = words.get(at).copied() {
        at += 1;
        match w {
            "log" | "log-input" => e.log = true,
            "established" if e.proto == 6 => e.established = true,
            "established" => return Err("established går bara med tcp.".into()),
            "dscp" => {
                let v = words.get(at).ok_or("dscp saknar värde.")?;
                at += 1;
                e.dscp = Some(
                    DSCP.iter()
                        .find(|d| d.0 == *v)
                        .map(|d| d.1)
                        .or_else(|| v.parse().ok().filter(|n| *n < 64))
                        .ok_or_else(|| format!("\"{v}\" är inget DSCP-värde (0-63, ef, af11 ...)."))?,
                );
            }
            _ if e.proto == 58 && e.icmp.is_none() => {
                e.icmp = Some(match ICMP6.iter().find(|x| x.0 == w) {
                    Some(x) => Icmp { kind: x.1, code: x.2 },
                    None if w == "echo" => Icmp {
                        kind: 128,
                        code: None,
                    },
                    None => {
                        let kind = w.parse().map_err(|_| format!("\"{w}\" är ingen ICMPv6-typ."))?;
                        let code = words.get(at).and_then(|c| c.parse().ok());
                        at += usize::from(code.is_some());
                        Icmp { kind, code }
                    }
                });
            }
            _ => return Err(format!("\"{w}\" förstås inte här.")),
        }
    }
    Ok(e)
}

impl Entry6 {
    /// Raden som den skrivs, utan radnummer.
    pub fn body(&self) -> String {
        let word = match self.action {
            Action::Permit => "permit",
            Action::Deny => "deny",
            Action::Remark => return format!("remark {}", self.remark),
        };
        let mut s = format!("{word} {} {}", proto_name(self.proto), self.src.text());
        if let Some(p) = &self.src_port {
            let _ = write!(s, " {}", p.text());
        }
        let _ = write!(s, " {}", self.dst.text());
        if let Some(p) = &self.dst_port {
            let _ = write!(s, " {}", p.text());
        }
        if let Some(i) = self.icmp {
            let _ = write!(s, " {}", icmp_name(i));
        }
        if self.established {
            s.push_str(" established");
        }
        if let Some(d) = self.dscp {
            let _ = write!(s, " dscp {}", dscp_name(d));
        }
        if self.log {
            s.push_str(" log");
        }
        s
    }

    /// Radnummer och rad (det ordet tas också emot av [`parse_entry`]).
    pub fn line(&self) -> String {
        format!("{} {}", self.seq, self.body())
    }

    pub fn matches(&self, p: &Packet6) -> bool {
        let port = |want: &Option<Ports>, got: Option<u16>| {
            want.as_ref().is_none_or(|w| got.is_some_and(|g| w.matches(g)))
        };
        self.action != Action::Remark
            && (self.proto == 0 || self.proto == p.proto)
            && self.src.matches(p.src)
            && self.dst.matches(p.dst)
            && port(&self.src_port, p.sport)
            && port(&self.dst_port, p.dport)
            && (!self.established || p.ack_or_rst)
            && self.icmp.is_none_or(|i| {
                p.icmp
                    .is_some_and(|(k, c)| k == i.kind && i.code.is_none_or(|x| x == c))
            })
            && self.dscp.is_none_or(|d| d == p.dscp)
    }

    fn covers(&self, other: &Entry6) -> bool {
        let ports = |a: &Option<Ports>, b: &Option<Ports>| match (a, b) {
            (None, _) => true,
            (Some(a), Some(b)) => a.covers(b),
            (Some(_), None) => false,
        };
        (self.proto == 0 || self.proto == other.proto)
            && self.src.covers(&other.src)
            && self.dst.covers(&other.dst)
            && ports(&self.src_port, &other.src_port)
            && ports(&self.dst_port, &other.dst_port)
            && (!self.established || other.established)
            && self.icmp.is_none_or(|a| {
                other
                    .icmp
                    .is_some_and(|b| a.kind == b.kind && a.code.is_none_or(|c| b.code == Some(c)))
            })
            && self.dscp.is_none_or(|d| other.dscp == Some(d))
    }
}

impl Acl6 {
    pub fn has_rules(&self) -> bool {
        self.entries.iter().any(|e| e.action != Action::Remark)
    }

    /// Vad listan säger om paketet. En lista utan regler släpper igenom allt.
    pub fn check(&self, p: &Packet6) -> Hit {
        let hit = |permit, seq| Hit { permit, seq };
        if !self.has_rules() {
            return hit(true, None);
        }
        match self.entries.iter().find(|e| e.matches(p)) {
            Some(e) => hit(e.action == Action::Permit, Some(e.seq)),
            None => hit(p.icmp.is_some_and(|i| i.0 == NS || i.0 == NA), None),
        }
    }

    /// Lägger in en rad på sin plats. Utan nummer (0) hamnar den sist med tio steg.
    pub fn insert(&mut self, mut e: Entry6) -> Result<u32, String> {
        if e.seq == 0 {
            if let Some(old) = self
                .entries
                .iter()
                .find(|o| o.body() == e.body() && o.action != Action::Remark)
            {
                return Ok(old.seq);
            }
            e.seq = self.entries.iter().map(|x| x.seq).max().unwrap_or(0) + 10;
        } else if self.entries.iter().any(|x| x.seq == e.seq) {
            return Err(format!("Radnumret {} finns redan i listan.", e.seq));
        }
        if e.seq > MAX_SEQ {
            return Err(format!("Radnumret får vara högst {MAX_SEQ}."));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(format!("En lista får ha högst {MAX_ENTRIES} rader."));
        }
        let seq = e.seq;
        let at = self
            .entries
            .iter()
            .position(|x| x.seq > seq)
            .unwrap_or(self.entries.len());
        self.entries.insert(at, e);
        Ok(seq)
    }
}

// ---------------------------------------------------------------- noden

pub fn find<'a>(n: &'a Node, name: &str) -> Option<&'a Acl6> {
    n.ns.acls6.iter().find(|a| a.name == name)
}

/// Bindningarna som filtrerar: listan finns och har regler.
fn active(n: &Node) -> impl Iterator<Item = (&AclBind, &Acl6)> {
    n.ns.acl6_bind.iter().filter_map(|b| {
        let a = find(n, &b.acl)?;
        (crate::nat::iface_ok(&b.iface) && name_ok(&a.name) && a.has_rules()).then_some((b, a))
    })
}

/// Listan på gränssnittet i riktningen, när den filtrerar något.
pub fn bound<'a>(n: &'a Node, iface: &str, out: bool) -> Option<&'a Acl6> {
    active(n)
        .find(|(b, _)| b.iface == iface && b.out == out)
        .map(|(_, a)| a)
}

// ---------------------------------------------------------------- nft

fn matches_nft(e: &Entry6) -> Vec<String> {
    let mut m = Vec::new();
    for (key, p) in [("ip6 saddr", e.src), ("ip6 daddr", e.dst)] {
        match p.len {
            0 => {}
            128 => m.push(format!("{key} {}", p.ip)),
            n => m.push(format!(
                "{key} {}/{n}",
                Ipv6Addr::from(u128::from(p.ip) & mask(n))
            )),
        }
    }
    let l4 = if e.proto == 6 { "tcp" } else { "udp" };
    let has_ports = e.src_port.is_some() || e.dst_port.is_some();
    if e.proto != 0 && !has_ports && !e.established {
        m.push(format!("meta l4proto {}", e.proto));
    }
    if let Some(p) = &e.src_port {
        m.push(port_match(&format!("{l4} sport"), p));
    }
    if let Some(p) = &e.dst_port {
        m.push(port_match(&format!("{l4} dport"), p));
    }
    if e.established {
        m.push("tcp flags & (ack | rst) != 0x0".into());
    }
    if let Some(i) = e.icmp {
        m.push(format!("icmpv6 type {}", i.kind));
        if let Some(c) = i.code {
            m.push(format!("icmpv6 code {c}"));
        }
    }
    if let Some(d) = e.dscp {
        m.push(format!("ip6 dscp {d}"));
    }
    m
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Reject,
    Predict,
    Drop,
}

fn chain(name: &str, a: &Acl6, kind: Kind, siem: bool) -> String {
    let mut s = format!("  chain {name} {{\n");
    let deny = if kind == Kind::Drop { "drop" } else { REJECT };
    for e in a.entries.iter().filter(|e| e.action != Action::Remark) {
        let mut parts = matches_nft(e);
        if kind != Kind::Predict || e.action == Action::Deny {
            if e.log {
                parts.push(format!("log prefix \"natlabb acl {} {} \"", a.name, e.seq));
            }
            // Till SIEM:et: allt som nekas, och det tillåtna som loggas.
            if siem && (e.log || e.action == Action::Deny) {
                let verdict = if e.action == Action::Deny {
                    "neka"
                } else {
                    "tillat"
                };
                parts.push(crate::firewall::nflog_statement(verdict, "acl"));
            }
            parts.push(format!("counter name \"{}\"", counter_name(&a.name, Some(e.seq))));
        }
        parts.push(
            if e.action == Action::Permit {
                "return"
            } else {
                deny
            }
            .into(),
        );
        let _ = writeln!(s, "    {}", parts.join(" "));
    }
    let _ = writeln!(s, "    icmpv6 type {{ {NS}, {NA} }} return");
    let log = if siem && kind != Kind::Predict {
        format!("{} ", crate::firewall::nflog_statement("neka", "acl"))
    } else {
        String::new()
    };
    let _ = writeln!(
        s,
        "    {log}counter name \"{}\" {deny}",
        counter_name(&a.name, None)
    );
    s.push_str("  }\n");
    s
}

/// NAT66 maskerar bakom en adress som kärnan väljer: då avgör bara
/// `postrouting`, tyst.
fn source_unknown(n: &Node, iface: &str) -> bool {
    let own = n.ns.nft.to_ascii_lowercase();
    own.contains("snat")
        || own.contains("masquerade")
        || iface.starts_with("ppp")
        || (n.ns.nat66 && n.ns.nat_iface.trim() == iface)
}

/// Skriptet för `ip6 natlabb_acl`. Tomt = ingen IPv6-lista filtrerar.
pub fn script(t: &Topology, n: &Node) -> String {
    if !applies(n) || active(n).next().is_none() {
        return String::new();
    }
    let siem = crate::siem::logs_packets(t, n);
    let mut counters: Vec<String> = Vec::new();
    let mut chains = String::new();
    let (mut pre, mut fwd, mut post) = (String::new(), String::new(), String::new());
    let mut seen: Vec<(&str, bool)> = Vec::new();
    for (i, (b, a)) in active(n).enumerate() {
        if seen.contains(&(b.iface.as_str(), b.out)) {
            continue;
        }
        seen.push((b.iface.as_str(), b.out));
        let rows = a.entries.iter().filter(|e| e.action != Action::Remark);
        for seq in rows.map(|e| Some(e.seq)).chain([None]) {
            let c = counter_name(&a.name, seq);
            if !counters.contains(&c) {
                counters.push(c);
            }
        }
        let ifname = &b.iface;
        if !b.out {
            chains.push_str(&chain(&format!("in{i}"), a, Kind::Reject, siem));
            let _ = writeln!(pre, "    iifname \"{ifname}\" jump in{i}");
            continue;
        }
        chains.push_str(&chain(&format!("out{i}"), a, Kind::Drop, siem));
        let _ = writeln!(
            fwd,
            "    oifname \"{ifname}\" meta mark set meta mark | {FORWARDED:#x}"
        );
        let _ = writeln!(
            post,
            "    oifname \"{ifname}\" meta mark & {FORWARDED:#x} != 0x0 jump out{i}"
        );
        let _ = writeln!(
            post,
            "    oifname \"{ifname}\" meta mark set meta mark & {:#x}",
            !FORWARDED
        );
        if !source_unknown(n, ifname) {
            chains.push_str(&chain(&format!("pre{i}"), a, Kind::Predict, siem));
            let _ = writeln!(fwd, "    oifname \"{ifname}\" jump pre{i}");
        }
    }
    let mut s = format!("add table ip6 {TABLE}\ndelete table ip6 {TABLE}\ntable ip6 {TABLE} {{\n");
    for c in &counters {
        let _ = writeln!(s, "  counter {c} {{\n  }}");
    }
    s.push_str(&chains);
    if !pre.is_empty() {
        let _ = write!(
            s,
            "  chain prerouting {{\n    type filter hook prerouting priority -350; policy accept;\n{pre}  }}\n"
        );
    }
    if !fwd.is_empty() {
        let _ = write!(
            s,
            "  chain forward {{\n    type filter hook forward priority 10; policy accept;\n{fwd}  }}\n"
        );
        s.push_str("  chain postrouting {\n    type filter hook postrouting priority 300; policy accept;\n");
        s.push_str(&post);
        s.push_str("  }\n");
    }
    s.push_str("}\n");
    s
}

// ---------------------------------------------------------------- avläsning

/// argv för räknarna: `nft list table ip6 natlabb_acl`.
pub fn counters_argv(ns: &str) -> Vec<String> {
    super::inside(ns, &["nft", "list", "table", "ip6", TABLE])
}

pub fn reset_argv(ns: &str) -> Vec<String> {
    super::inside(ns, &["nft", &format!("reset counters table ip6 {TABLE}")])
}

/// `show ipv6 access-list`, med radnumret sist som på IOS.
pub fn show_text(acls: &[Acl6], counters: &[Counter]) -> Vec<String> {
    let matches = |acl: &str, seq: Option<u32>| {
        counters
            .iter()
            .find(|c| c.acl == acl && c.seq == seq)
            .map(|c| c.packets)
            .filter(|p| *p > 0)
    };
    let mut out = Vec::new();
    for a in acls {
        out.push(format!("IPv6 access list {}", a.name));
        for e in &a.entries {
            let mut line = format!("    {}", e.body());
            if let Some(n) = matches(&a.name, Some(e.seq)) {
                let _ = write!(line, " ({n} matches)");
            }
            let _ = write!(line, " sequence {}", e.seq);
            out.push(line);
        }
        if let Some(n) = matches(&a.name, None) {
            out.push(format!("    (deny ipv6 any any: {n} matches)"));
        }
    }
    out
}

/// Vad som stoppade paketet, för vägen och paketflödet.
pub fn blocked(a: &Acl6, iface: &str, out: bool, hit: Hit) -> String {
    let dir = if out { "out" } else { "in" };
    let row = match hit.seq.and_then(|s| a.entries.iter().find(|e| e.seq == s)) {
        Some(e) => format!("rad {} ({})", e.seq, e.body()),
        None => "det dolda deny ipv6 any any sist".to_string(),
    };
    format!("IPv6-access-listan {} {dir} på {iface}, {row}", a.name)
}

// ---------------------------------------------------------------- varningar

/// Varningarna för IPv6-listorna (som [`super::problems`] för IPv4).
pub(super) fn problems(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    let ns = &n.ns;
    if ns.acls6.is_empty() && ns.acl6_bind.is_empty() {
        return out;
    }
    let name = &n.name;
    if !applies(n) {
        out.push(format!(
            "IPv6-access-listorna i `{name}` används inte: de byggs bara på routrar."
        ));
        return out;
    }
    let ifaces = crate::frr::interfaces(t, n);
    for (i, a) in ns.acls6.iter().enumerate() {
        let id = &a.name;
        if !name_ok(id) || super::number_kind(id).is_some() {
            out.push(format!(
                "IPv6-access-listan \"{id}\" i `{name}` ska ha ett namn (bokstäver, siffror, _ - ., inte bara siffror)."
            ));
            continue;
        }
        if ns.acls6[..i].iter().any(|b| b.name == a.name) {
            out.push(format!(
                "`{name}` har två IPv6-access-listor som heter {id}; bara den första används."
            ));
        }
        if !ns.acl6_bind.iter().any(|b| b.acl == a.name) {
            out.push(format!(
                "IPv6-access-listan {id} i `{name}` används inte: lägg den på ett gränssnitt (ipv6 traffic-filter)."
            ));
        }
        if !a.has_rules() {
            out.push(format!(
                "IPv6-access-listan {id} i `{name}` har inga regler och släpper därför igenom allt."
            ));
        }
        let rules: Vec<_> = a.entries.iter().filter(|e| e.action != Action::Remark).collect();
        for (j, e) in rules.iter().enumerate() {
            if let Some(by) = rules[..j].iter().find(|b| b.covers(e)) {
                out.push(format!(
                    "IPv6-access-listan {id} i `{name}`: rad {} träffar aldrig, eftersom rad {} redan matchar samma paket.",
                    e.seq, by.seq
                ));
            }
        }
    }
    for (i, b) in ns.acl6_bind.iter().enumerate() {
        let dir = b.direction();
        if find(n, &b.acl).is_none() {
            out.push(format!(
                "`{name}` {} {dir}: det finns ingen IPv6-access-lista som heter {}, så allt släpps igenom.",
                b.iface, b.acl
            ));
        }
        let tunnel = ["wg", "tun", "ppp", "gre", "lo"]
            .iter()
            .any(|p| b.iface.starts_with(p));
        if !tunnel && !ifaces.iter().any(|x| x.0 == b.iface) {
            out.push(format!(
                "IPv6-access-listan {} ligger på `{}`, som inte finns på `{name}`.",
                b.acl, b.iface
            ));
        }
        if ns.acl6_bind[..i]
            .iter()
            .any(|x| x.iface == b.iface && x.out == b.out)
        {
            out.push(format!(
                "`{name}` har två IPv6-access-listor {dir} på {}; bara den första används.",
                b.iface
            ));
        }
        let Some(a) = find(n, &b.acl).filter(|_| !b.out) else {
            continue;
        };
        for what in blocked_protocols(n, a, &b.iface) {
            out.push(format!(
                "IPv6-access-listan {} in på {} i `{name}` stoppar {what}. Lägg till en permit-rad för det.",
                b.acl, b.iface
            ));
        }
    }
    out
}

/// Protokoll som routern lyssnar efter på `iface` men som listan nekar.
fn blocked_protocols(n: &Node, a: &Acl6, iface: &str) -> Vec<&'static str> {
    let peer = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
    let multi = |last: u16| Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, last);
    let denied = |p: Packet6| !a.check(&p).permit;
    let mut out = Vec::new();
    if n.ns
        .routing
        .ospf
        .as_ref()
        .is_some_and(|o| o.ifaces.iter().any(|i| i.iface == iface && !i.passive))
        && denied(Packet6::proto(89, peer, multi(5)))
    {
        out.push("OSPFv3");
    }
    if n.ns
        .vrrp
        .iter()
        .any(|v| v.iface == iface && v.address.contains(':'))
        && denied(Packet6::proto(112, peer, multi(0x12)))
    {
        out.push("VRRP");
    }
    out
}
