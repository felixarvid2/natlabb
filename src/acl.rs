//! Access-listor (ACL) som på riktig utrustning: numrerade och namngivna,
//! standard och extended, **tillståndslösa**, med wildcard-mask, portar,
//! `established`, ICMP-typ, DSCP, `log`, anmärkningar, räknare per rad och det
//! dolda `deny any` sist.
//!
//! IPv6-listorna finns i [`v6`].
//!
//! Listorna ligger i `NsConfig::acls` och bindningarna (en per gränssnitt och
//! riktning) i `NsConfig::acl_bind`. Modulen skriver tabellen `natlabb_acl`
//! (IPv4), som `plan` läser in med `nft` i routerns namnrymd:
//!
//! - `in` prövas i `prerouting` före conntrack och NAT, så den gäller också
//!   paket till routern själv och ser adresserna som de kom.
//! - `out` avgörs i `postrouting`, efter routing och käll-NAT, och bara för
//!   vidarebefordrade paket (de märks i `forward`), inte för routerns egna.
//!   Kärnan tillåter inte `reject` i `postrouting`, så `forward` förutsäger
//!   först vad raden blir (med den översatta källadressen när NAT gäller) och
//!   svarar "administratively prohibited" där. Går det inte att förutsäga
//!   (WAN-adressen kommer från DHCP eller PPPoE, eller nodens egen `nft`-text
//!   gör NAT) kastas paketet tyst i `postrouting`.
//!
//! Räknarna är namngivna objekt `c.LISTA.RADNR` (och `c.LISTA.deny` för det
//! dolda nekandet). Tabellen byggs om i ett svep när något ändras.
//!
//! En bindning till en lista som inte finns, eller en lista utan regler,
//! släpper igenom allt (som IOS).

pub mod v6;

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeKind, Topology};

/// Tabellen som Nätlabb äger för access-listorna.
pub const TABLE: &str = "natlabb_acl";
/// Biten i paketets märke som säger att paketet vidarebefordras.
const FORWARDED: u32 = 0x4000_0000;

/// En access-lista.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Acl {
    /// Nummer (`101`) eller namn (`WEBB`).
    pub name: String,
    /// Extended (källa, mål, protokoll, portar) eller standard (bara källa).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extended: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<AclEntry>,
}

/// En bindning: listan på ett gränssnitt i en riktning.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct AclBind {
    /// Gränssnittet, t.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// `true` = ut (`out`), annars in.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub out: bool,
    pub acl: String,
}

impl AclBind {
    pub fn direction(&self) -> &'static str {
        if self.out { "out" } else { "in" }
    }
}

/// Vad en rad gör.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Permit,
    Deny,
    /// Bara en anmärkning.
    Remark,
}

/// En adress med wildcard-mask: en etta i masken betyder "vilken bit som helst".
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    pub ip: Ipv4Addr,
    pub wild: Ipv4Addr,
}

impl Default for Addr {
    fn default() -> Addr {
        Addr::ANY
    }
}

impl Addr {
    pub const ANY: Addr = Addr {
        ip: Ipv4Addr::UNSPECIFIED,
        wild: Ipv4Addr::BROADCAST,
    };

    pub fn host(ip: Ipv4Addr) -> Addr {
        Addr {
            ip,
            wild: Ipv4Addr::UNSPECIFIED,
        }
    }

    pub fn is_any(&self) -> bool {
        self.wild == Ipv4Addr::BROADCAST
    }

    pub fn matches(&self, a: Ipv4Addr) -> bool {
        (u32::from(a) ^ u32::from(self.ip)) & !u32::from(self.wild) == 0
    }

    /// Täcker `self` allt som `other` matchar?
    fn covers(&self, other: &Addr) -> bool {
        u32::from(other.wild) & !u32::from(self.wild) == 0 && self.matches(other.ip)
    }

    /// `any`, `host A` eller `A W`.
    pub fn text(&self) -> String {
        if self.is_any() {
            "any".into()
        } else if self.wild.is_unspecified() {
            format!("host {}", self.ip)
        } else {
            format!("{} {}", self.ip, self.wild)
        }
    }
}

/// En portoperator för käll- eller målporten.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Ports {
    Eq(Vec<u16>),
    Neq(Vec<u16>),
    Gt(u16),
    Lt(u16),
    Range(u16, u16),
}

impl Ports {
    pub fn matches(&self, p: u16) -> bool {
        match self {
            Ports::Eq(v) => v.contains(&p),
            Ports::Neq(v) => !v.contains(&p),
            Ports::Gt(n) => p > *n,
            Ports::Lt(n) => p < *n,
            Ports::Range(a, b) => (*a..=*b).contains(&p),
        }
    }

    fn covers(&self, other: &Ports) -> bool {
        // Portrymden är liten nog att gå igenom.
        (0..=u16::MAX).all(|p| !other.matches(p) || self.matches(p))
    }

    pub fn text(&self) -> String {
        let list = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(" ");
        match self {
            Ports::Eq(v) => format!("eq {}", list(v)),
            Ports::Neq(v) => format!("neq {}", list(v)),
            Ports::Gt(n) => format!("gt {n}"),
            Ports::Lt(n) => format!("lt {n}"),
            Ports::Range(a, b) => format!("range {a} {b}"),
        }
    }
}

/// En ICMP-typ, med kod om den anges.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Icmp {
    pub kind: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u8>,
}

/// En rad i en lista.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct AclEntry {
    /// Radnumret, som bestämmer ordningen.
    pub seq: u32,
    #[serde(default)]
    pub action: Action,
    /// Protokollnumret, 0 = `ip` (alla).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub proto: u8,
    #[serde(default, skip_serializing_if = "Addr::is_any")]
    pub src: Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<Ports>,
    #[serde(default, skip_serializing_if = "Addr::is_any")]
    pub dst: Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<Ports>,
    /// TCP-svar: ACK eller RST satt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub established: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icmp: Option<Icmp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    /// Anmärkningens text (`action: remark`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
}

fn is_zero(n: &u8) -> bool {
    *n == 0
}

/// Det en lista jämför ett paket med.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Protokollnumret (1 ICMP, 6 TCP, 17 UDP ...).
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// (typ, kod).
    pub icmp: Option<(u8, u8)>,
    pub dscp: u8,
    /// TCP med ACK eller RST.
    pub ack_or_rst: bool,
}

impl Packet {
    /// Ett ICMP-paket (8 = eko, 0 = ekosvar).
    pub fn icmp(src: Ipv4Addr, dst: Ipv4Addr, kind: u8) -> Packet {
        Packet {
            proto: 1,
            src,
            dst,
            sport: None,
            dport: None,
            icmp: Some((kind, 0)),
            dscp: 0,
            ack_or_rst: false,
        }
    }

    /// Ett TCP- (6) eller UDP-paket (17).
    pub fn ports(proto: u8, src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Packet {
        Packet {
            proto,
            src,
            dst,
            sport: Some(sport),
            dport: Some(dport),
            icmp: None,
            dscp: 0,
            ack_or_rst: false,
        }
    }

    /// Ett paket med bara ett protokollnummer, t.ex. OSPF (89).
    pub fn proto(proto: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Packet {
        Packet {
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

/// Vad listan säger om ett paket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub permit: bool,
    /// Radnumret som avgjorde. `None` = det dolda `deny any` (eller en tom lista
    /// som släpper igenom allt).
    pub seq: Option<u32>,
}

impl AclEntry {
    /// Matchar raden paketet? En standardlista tittar bara på källan.
    pub fn matches(&self, extended: bool, p: &Packet) -> bool {
        if self.action == Action::Remark || !self.src.matches(p.src) {
            return false;
        }
        if !extended {
            return true;
        }
        let port = |want: &Option<Ports>, got: Option<u16>| {
            want.as_ref().is_none_or(|w| got.is_some_and(|g| w.matches(g)))
        };
        (self.proto == 0 || self.proto == p.proto)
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

    /// Täcker raden allt som `other` matchar? Då når `other` aldrig fram.
    fn covers(&self, extended: bool, other: &AclEntry) -> bool {
        if !self.src.covers(&other.src) {
            return false;
        }
        if !extended {
            return true;
        }
        let ports = |a: &Option<Ports>, b: &Option<Ports>| match (a, b) {
            (None, _) => true,
            (Some(a), Some(b)) => a.covers(b),
            (Some(_), None) => false,
        };
        (self.proto == 0 || self.proto == other.proto)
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

    /// Raden som den skrivs, utan radnumret, t.ex.
    /// `permit tcp any host 10.0.2.10 eq 80`.
    pub fn body(&self, extended: bool) -> String {
        let word = match self.action {
            Action::Permit => "permit",
            Action::Deny => "deny",
            Action::Remark => return format!("remark {}", self.remark),
        };
        let mut s = String::from(word);
        if extended {
            let _ = write!(s, " {}", proto_name(self.proto));
        }
        let _ = write!(s, " {}", self.src.text());
        if extended {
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
        }
        if self.log {
            s.push_str(" log");
        }
        s
    }

    /// Radnummer och rad, som i `show access-lists`.
    pub fn line(&self, extended: bool) -> String {
        format!("{} {}", self.seq, self.body(extended))
    }
}

impl Acl {
    /// Finns det någon regel (inte bara anmärkningar)?
    pub fn has_rules(&self) -> bool {
        self.entries.iter().any(|e| e.action != Action::Remark)
    }

    /// Vad listan säger om paketet. En lista utan regler släpper igenom allt.
    pub fn check(&self, p: &Packet) -> Hit {
        if !self.has_rules() {
            return Hit {
                permit: true,
                seq: None,
            };
        }
        match self.entries.iter().find(|e| e.matches(self.extended, p)) {
            Some(e) => Hit {
                permit: e.action == Action::Permit,
                seq: Some(e.seq),
            },
            None => Hit {
                permit: false,
                seq: None,
            },
        }
    }

    /// Matchar listan paketet (tillåter den det)? Det är frågan en route-map
    /// ställer med `match ip address`. Tom lista matchar allt.
    pub fn permits(&self, p: &Packet) -> bool {
        self.check(p).permit
    }

    /// Lägger in en rad på sin plats. Utan nummer (0) hamnar den sist med tio
    /// steg.
    pub fn insert(&mut self, mut e: AclEntry) -> Result<u32, String> {
        if e.seq == 0 {
            // Samma rad en gång till är redan där.
            if let Some(old) = self
                .entries
                .iter()
                .find(|o| o.body(self.extended) == e.body(self.extended) && o.action != Action::Remark)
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

    /// Numrerar om raderna: `start`, `start + step` ...
    pub fn resequence(&mut self, start: u32, step: u32) -> Result<(), String> {
        let last = u64::from(start) + u64::from(step) * self.entries.len().saturating_sub(1) as u64;
        if start == 0 || step == 0 || last > u64::from(MAX_SEQ) {
            return Err(format!("Radnumren måste bli 1-{MAX_SEQ}."));
        }
        for (i, e) in self.entries.iter_mut().enumerate() {
            e.seq = start + step * i as u32;
        }
        Ok(())
    }
}

/// Högsta radnumret.
pub const MAX_SEQ: u32 = 2_147_483_647;
/// Flest rader i en lista.
pub const MAX_ENTRIES: usize = 500;
/// Flest portar efter `eq` eller `neq`.
const MAX_PORTS: usize = 10;

// ---------------------------------------------------------------- namn

const PROTOS: &[(&str, u8)] = &[
    ("ip", 0),
    ("icmp", 1),
    ("igmp", 2),
    ("tcp", 6),
    ("udp", 17),
    ("gre", 47),
    ("esp", 50),
    ("ahp", 51),
    ("eigrp", 88),
    ("ospf", 89),
    ("pim", 103),
    ("vrrp", 112),
];

pub fn proto_name(n: u8) -> String {
    PROTOS
        .iter()
        .find(|p| p.1 == n)
        .map_or_else(|| n.to_string(), |p| p.0.to_string())
}

const PORTS: &[(&str, u16)] = &[
    ("ftp-data", 20),
    ("ftp", 21),
    ("ssh", 22),
    ("telnet", 23),
    ("smtp", 25),
    ("domain", 53),
    ("bootps", 67),
    ("bootpc", 68),
    ("tftp", 69),
    ("www", 80),
    ("pop3", 110),
    ("ntp", 123),
    ("snmp", 161),
    ("snmptrap", 162),
    ("bgp", 179),
    ("ldap", 389),
    ("https", 443),
    ("isakmp", 500),
    ("syslog", 514),
    ("rip", 520),
];

const ICMP: &[(&str, u8, Option<u8>)] = &[
    ("echo-reply", 0, None),
    ("unreachable", 3, None),
    ("net-unreachable", 3, Some(0)),
    ("host-unreachable", 3, Some(1)),
    ("protocol-unreachable", 3, Some(2)),
    ("port-unreachable", 3, Some(3)),
    ("packet-too-big", 3, Some(4)),
    ("administratively-prohibited", 3, Some(13)),
    ("redirect", 5, None),
    ("echo", 8, None),
    ("router-advertisement", 9, None),
    ("router-solicitation", 10, None),
    ("time-exceeded", 11, None),
    ("ttl-exceeded", 11, Some(0)),
    ("parameter-problem", 12, None),
    ("timestamp-request", 13, None),
    ("timestamp-reply", 14, None),
];

pub fn icmp_name(i: Icmp) -> String {
    ICMP.iter()
        .find(|x| x.1 == i.kind && x.2 == i.code)
        .map(|x| x.0.to_string())
        .unwrap_or_else(|| match i.code {
            Some(c) => format!("{} {c}", i.kind),
            None => i.kind.to_string(),
        })
}

const DSCP: &[(&str, u8)] = &[
    ("default", 0),
    ("cs1", 8),
    ("af11", 10),
    ("af12", 12),
    ("af13", 14),
    ("cs2", 16),
    ("af21", 18),
    ("af22", 20),
    ("af23", 22),
    ("cs3", 24),
    ("af31", 26),
    ("af32", 28),
    ("af33", 30),
    ("cs4", 32),
    ("af41", 34),
    ("af42", 36),
    ("af43", 38),
    ("cs5", 40),
    ("ef", 46),
    ("cs6", 48),
    ("cs7", 56),
];

pub fn dscp_name(d: u8) -> String {
    DSCP.iter()
        .find(|x| x.1 == d)
        .map_or_else(|| d.to_string(), |x| x.0.to_string())
}

// ---------------------------------------------------------------- tolkning

/// Vad ett listnamn kan vara: numret styr om listan är standard eller extended.
/// `None` = ett namn.
pub fn number_kind(name: &str) -> Option<Result<bool, String>> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(match name.parse::<u32>() {
        Ok(1..=99 | 1300..=1999) => Ok(false),
        Ok(100..=199 | 2000..=2699) => Ok(true),
        _ => Err(format!(
            "{name} är inget listnummer: 1-99 och 1300-1999 är standard, 100-199 och 2000-2699 extended."
        )),
    })
}

/// Går namnet att använda? Det hamnar i nft, så bara enkla tecken.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn take<'a>(w: &mut std::slice::Iter<'a, &'a str>, what: &str) -> Result<&'a str, String> {
    w.next()
        .copied()
        .ok_or_else(|| format!("Raden slutar för tidigt: {what} saknas."))
}

fn ip(s: &str) -> Result<Ipv4Addr, String> {
    s.parse().map_err(|_| format!("\"{s}\" är ingen IPv4-adress."))
}

fn port(s: &str) -> Result<u16, String> {
    PORTS
        .iter()
        .find(|p| p.0 == s)
        .map(|p| p.1)
        .or_else(|| s.parse().ok())
        .ok_or_else(|| format!("\"{s}\" är ingen port."))
}

fn is_port(s: &str) -> bool {
    port(s).is_ok()
}

/// `any`, `host A` eller `A W`. I en standardlista får `A` stå ensam.
fn address(words: &[&str], at: &mut usize, wildcard_optional: bool) -> Result<Addr, String> {
    let next = |at: &mut usize| {
        let w = words.get(*at).copied();
        *at += 1;
        w.ok_or_else(|| "Raden slutar för tidigt: en adress saknas.".to_string())
    };
    let first = next(at)?;
    match first {
        "any" => Ok(Addr::ANY),
        "host" => Ok(Addr::host(ip(next(at)?)?)),
        _ => {
            let a = ip(first)?;
            match words.get(*at).and_then(|w| w.parse::<Ipv4Addr>().ok()) {
                Some(wild) => {
                    *at += 1;
                    Ok(Addr { ip: a, wild })
                }
                None if wildcard_optional => Ok(Addr::host(a)),
                None => Err(format!("Wildcard-masken saknas efter {a}.")),
            }
        }
    }
}

fn ports(words: &[&str], at: &mut usize, proto: u8) -> Result<Option<Ports>, String> {
    let Some(op) = words.get(*at).copied() else {
        return Ok(None);
    };
    if !matches!(op, "eq" | "neq" | "gt" | "lt" | "range") {
        return Ok(None);
    }
    if proto != 6 && proto != 17 {
        return Err("Portar går bara att ange för tcp och udp.".into());
    }
    let rest = &words[*at + 1..];
    let mut it = rest.iter();
    let p = match op {
        "eq" | "neq" => {
            let n = rest.iter().take_while(|w| is_port(w)).count();
            if n == 0 {
                return Err(format!("{op} behöver minst en port."));
            }
            if n > MAX_PORTS {
                return Err(format!("{op} tar högst {MAX_PORTS} portar."));
            }
            let list = rest[..n].iter().map(|w| port(w)).collect::<Result<Vec<_>, _>>()?;
            *at += 1 + n;
            if op == "eq" {
                Ports::Eq(list)
            } else {
                Ports::Neq(list)
            }
        }
        "gt" | "lt" => {
            let n = port(take(&mut it, "porten")?)?;
            *at += 2;
            match op {
                "gt" if n < u16::MAX => Ports::Gt(n),
                "lt" if n > 0 => Ports::Lt(n),
                _ => return Err(format!("{op} {n} matchar ingen port.")),
            }
        }
        _ => {
            let a = port(take(&mut it, "första porten")?)?;
            let b = port(take(&mut it, "sista porten")?)?;
            if a > b {
                return Err(format!("range {a} {b}: den första porten är störst."));
            }
            *at += 3;
            Ports::Range(a, b)
        }
    };
    Ok(Some(p))
}

/// Tolkar en rad: `[RADNR] permit|deny ...` eller `[RADNR] remark TEXT`, samma
/// ord som i kommandoraden. Utan radnummer blir `seq` 0.
pub fn parse_entry(line: &str, extended: bool) -> Result<AclEntry, String> {
    let line = line.trim();
    let mut e = AclEntry::default();
    let mut rest = line;
    let (first, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    if !first.is_empty() && first.chars().all(|c| c.is_ascii_digit()) {
        e.seq = first
            .parse()
            .ok()
            .filter(|n| (1..=MAX_SEQ).contains(n))
            .ok_or_else(|| format!("Radnumret måste vara 1-{MAX_SEQ}."))?;
        rest = tail.trim_start();
    }
    let (word, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
    e.action = match word.to_ascii_lowercase().as_str() {
        "permit" => Action::Permit,
        "deny" => Action::Deny,
        "remark" => {
            let text: String = tail
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            if text.is_empty() {
                return Err("Anmärkningen är tom.".into());
            }
            e.action = Action::Remark;
            e.remark = text;
            return Ok(e);
        }
        _ => return Err("En rad börjar med permit, deny eller remark.".into()),
    };
    let lower = tail.to_ascii_lowercase();
    let words: Vec<&str> = lower.split_whitespace().collect();
    let mut at = 0;
    if extended {
        let p = words
            .first()
            .ok_or("Protokollet saknas (ip, tcp, udp, icmp ...).")?;
        e.proto = PROTOS
            .iter()
            .find(|x| x.0 == *p)
            .map(|x| x.1)
            .or_else(|| p.parse().ok())
            .ok_or_else(|| format!("\"{p}\" är inget protokoll (ip, tcp, udp, icmp ...)."))?;
        at = 1;
        e.src = address(&words, &mut at, false)?;
        e.src_port = ports(&words, &mut at, e.proto)?;
        e.dst = address(&words, &mut at, false)?;
        e.dst_port = ports(&words, &mut at, e.proto)?;
    } else {
        e.src = address(&words, &mut at, true)?;
    }
    while let Some(w) = words.get(at).copied() {
        at += 1;
        match w {
            "log" | "log-input" => e.log = true,
            "established" if extended && e.proto == 6 => e.established = true,
            "established" => return Err("established går bara med tcp.".into()),
            "dscp" if extended => {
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
            _ if extended && e.proto == 1 && e.icmp.is_none() => {
                e.icmp = Some(match ICMP.iter().find(|x| x.0 == w) {
                    Some(x) => Icmp { kind: x.1, code: x.2 },
                    None => {
                        let kind = w.parse().map_err(|_| format!("\"{w}\" är ingen ICMP-typ."))?;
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

// ---------------------------------------------------------------- noden

/// Listan med namnet `name`.
pub fn find<'a>(n: &'a Node, name: &str) -> Option<&'a Acl> {
    n.ns.acls.iter().find(|a| a.name == name)
}

/// Bindningarna som filtrerar: listan finns och har regler.
fn active(n: &Node) -> impl Iterator<Item = (&AclBind, &Acl)> {
    n.ns.acl_bind.iter().filter_map(|b| {
        let a = find(n, &b.acl)?;
        (crate::nat::iface_ok(&b.iface) && name_ok(&a.name) && a.has_rules()).then_some((b, a))
    })
}

/// Listan på gränssnittet i riktningen, när den filtrerar något.
pub fn bound<'a>(n: &'a Node, iface: &str, out: bool) -> Option<&'a Acl> {
    active(n)
        .find(|(b, _)| b.iface == iface && b.out == out)
        .map(|(_, a)| a)
}

/// Gör noden käll-NAT för paketet, enligt NAT-listan? Utan lista (eller med en
/// lista som inte finns) översätts allt.
pub fn nat_permits(n: &Node, p: &Packet) -> bool {
    nat_list(n).is_none_or(|a| a.permits(p))
}

/// NAT-listan, när den finns och har regler.
pub fn nat_list(n: &Node) -> Option<&Acl> {
    find(n, &n.ns.nat_list).filter(|a| name_ok(&a.name) && a.has_rules())
}

// ---------------------------------------------------------------- nft

fn addr_match(key: &str, a: Addr) -> Option<String> {
    if a.is_any() {
        return None;
    }
    let wild = u32::from(a.wild);
    let mask = !wild;
    let value = Ipv4Addr::from(u32::from(a.ip) & mask);
    Some(if wild == 0 {
        format!("{key} {value}")
    } else if wild.leading_zeros() + wild.trailing_ones() == 32 {
        format!("{key} {value}/{}", mask.leading_ones())
    } else {
        format!("{key} & {} == {value}", Ipv4Addr::from(mask))
    })
}

fn port_match(key: &str, p: &Ports) -> String {
    let set = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    match p {
        Ports::Eq(v) => format!("{key} {{ {} }}", set(v)),
        Ports::Neq(v) => format!("{key} != {{ {} }}", set(v)),
        Ports::Gt(n) => format!("{key} > {n}"),
        Ports::Lt(n) => format!("{key} < {n}"),
        Ports::Range(a, b) => format!("{key} {a}-{b}"),
    }
}

/// Radens villkor för nft. `source` = `false` utelämnar källadressen (den är
/// redan prövad mot den översatta adressen).
pub(crate) fn matches_nft(e: &AclEntry, extended: bool, source: bool) -> Vec<String> {
    let mut m = Vec::new();
    if source && let Some(x) = addr_match("ip saddr", e.src) {
        m.push(x);
    }
    if !extended {
        return m;
    }
    if let Some(x) = addr_match("ip daddr", e.dst) {
        m.push(x);
    }
    let l4 = match e.proto {
        6 => "tcp",
        _ => "udp",
    };
    let has_ports = e.src_port.is_some() || e.dst_port.is_some();
    if e.proto != 0 && !has_ports && !e.established && e.icmp.is_none() {
        m.push(format!("ip protocol {}", e.proto));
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
        m.push(format!("icmp type {}", i.kind));
        if let Some(c) = i.code {
            m.push(format!("icmp code {c}"));
        }
    }
    if let Some(d) = e.dscp {
        m.push(format!("ip dscp {d}"));
    }
    m
}

/// Räknarens namn för en rad (`None` = det dolda nekandet).
pub fn counter_name(acl: &str, seq: Option<u32>) -> String {
    match seq {
        Some(s) => format!("c.{acl}.{s}"),
        None => format!("c.{acl}.deny"),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// Avgör och svarar med ICMP (`prerouting`).
    Reject,
    /// Förutsäger `out` i `forward`: nekas här, tillåts räknas senare.
    Predict,
    /// Avgör `out` i `postrouting`, tyst.
    Drop,
}

const REJECT: &str = "reject with icmp type admin-prohibited";

/// Kedjan för en lista. `translated` = källadressen paketet får av NAT.
fn chain(name: &str, a: &Acl, kind: Kind, translated: Option<Ipv4Addr>, siem: bool) -> String {
    let mut s = format!("  chain {name} {{\n");
    let deny = if kind == Kind::Drop { "drop" } else { REJECT };
    for e in a.entries.iter().filter(|e| e.action != Action::Remark) {
        if translated.is_some_and(|t| !e.src.matches(t)) {
            continue;
        }
        let mut parts = matches_nft(e, a.extended, translated.is_none());
        let counts = kind != Kind::Predict || e.action == Action::Deny;
        if counts {
            if e.log {
                parts.push(format!("log prefix \"natlabb acl {} {} \"", a.name, e.seq));
            }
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
    // Raden sist, som nekar resten.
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

/// Källadressen NAT ger paket ut genom `iface`: `None` = ingen NAT,
/// `Some(None)` = NAT till en adress som inte går att veta i förväg.
fn source_nat(t: &Topology, n: &Node, iface: &str) -> Option<Option<Ipv4Addr>> {
    let own = n.ns.nft.to_ascii_lowercase();
    if own.contains("snat") || own.contains("masquerade") || iface.starts_with("ppp") {
        return Some(None);
    }
    if !crate::wan::nat_ifaces(n).contains(&iface) {
        return None;
    }
    Some(
        crate::frr::interfaces(t, n)
            .into_iter()
            .find(|(name, _)| name == iface)
            .and_then(|(_, addrs)| {
                addrs
                    .iter()
                    .find_map(|a| a.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
            }),
    )
}

/// Skriptet som `plan` läser in med `nft` i nodens namnrymd. Tomt = noden har
/// ingen lista som filtrerar.
pub fn script(t: &Topology, n: &Node) -> String {
    script4(t, n) + &v6::script(t, n)
}

/// Skriptet för `ip natlabb_acl`.
fn script4(t: &Topology, n: &Node) -> String {
    if !applies(n) || active(n).next().is_none() {
        return String::new();
    }
    let siem = crate::siem::logs_packets(t, n);
    let mut counters: Vec<String> = Vec::new();
    let mut chains = String::new();
    let (mut pre, mut fwd, mut post) = (String::new(), String::new(), String::new());
    let mut seen: Vec<(&str, bool)> = Vec::new();
    for (i, (b, a)) in active(n).enumerate() {
        // En bindning per gränssnitt och riktning: den första gäller.
        if seen.contains(&(b.iface.as_str(), b.out)) {
            continue;
        }
        seen.push((b.iface.as_str(), b.out));
        for e in a.entries.iter().filter(|e| e.action != Action::Remark) {
            let c = counter_name(&a.name, Some(e.seq));
            if !counters.contains(&c) {
                counters.push(c);
            }
        }
        let c = counter_name(&a.name, None);
        if !counters.contains(&c) {
            counters.push(c);
        }
        let ifname = &b.iface;
        if !b.out {
            chains.push_str(&chain(&format!("in{i}"), a, Kind::Reject, None, siem));
            let _ = writeln!(pre, "    iifname \"{ifname}\" jump in{i}");
            continue;
        }
        chains.push_str(&chain(&format!("out{i}"), a, Kind::Drop, None, siem));
        let _ = writeln!(
            fwd,
            "    oifname \"{ifname}\" meta mark set meta mark | {FORWARDED:#x}"
        );
        let _ = writeln!(
            post,
            "    oifname \"{ifname}\" meta mark & {FORWARDED:#x} != 0x0 jump out{i}"
        );
        // Biten får inte följa med in i en tunnel: det yttre paketet är routerns eget.
        let _ = writeln!(
            post,
            "    oifname \"{ifname}\" meta mark set meta mark & {:#x}",
            !FORWARDED
        );
        match source_nat(t, n, ifname) {
            None => {
                chains.push_str(&chain(&format!("pre{i}"), a, Kind::Predict, None, siem));
                let _ = writeln!(fwd, "    oifname \"{ifname}\" jump pre{i}");
            }
            Some(Some(wan)) => {
                chains.push_str(&chain(&format!("pre{i}"), a, Kind::Predict, None, siem));
                chains.push_str(&chain(&format!("nat{i}"), a, Kind::Predict, Some(wan), siem));
                // Vilka källor NAT:en översätter.
                let _ = writeln!(chains, "  chain sel{i} {{");
                match nat_list(n) {
                    Some(list) => {
                        for e in list.entries.iter().filter(|e| e.action != Action::Remark) {
                            let mut parts = matches_nft(e, list.extended, true);
                            let to = if e.action == Action::Permit { "nat" } else { "pre" };
                            parts.push(format!("goto {to}{i}"));
                            let _ = writeln!(chains, "    {}", parts.join(" "));
                        }
                        let _ = writeln!(chains, "    goto pre{i}");
                    }
                    None => {
                        let _ = writeln!(chains, "    goto nat{i}");
                    }
                }
                chains.push_str("  }\n");
                // Svar på vidarebefordrade portar får en annan källa: dem
                // avgör `postrouting` ensam.
                let _ = writeln!(
                    fwd,
                    "    oifname \"{ifname}\" ct status dnat ct direction reply return"
                );
                let _ = writeln!(fwd, "    oifname \"{ifname}\" ct direction reply jump pre{i}");
                let _ = writeln!(fwd, "    oifname \"{ifname}\" ct direction original jump sel{i}");
            }
            // Adressen efter NAT är okänd: bara `postrouting`.
            Some(None) => {}
        }
    }
    let mut s = format!("add table ip {TABLE}\ndelete table ip {TABLE}\ntable ip {TABLE} {{\n");
    for c in &counters {
        let _ = writeln!(s, "  counter {c} {{\n  }}");
    }
    // Kedjor som andra hoppar till först.
    s.push_str(&chains);
    if !pre.is_empty() {
        let _ = write!(
            s,
            "  chain prerouting {{\n    type filter hook prerouting priority -350; policy accept;\n{pre}  }}\n"
        );
    }
    if !fwd.is_empty() {
        // Efter brandväggens `forward` (prioritet 0).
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

/// Skriptet som tar bort tabellerna (går även när de inte finns). `v6`: även
/// IPv6-tabellen, som en kärna utan IPv6 inte känner till.
pub fn delete_script(v6: bool) -> String {
    let one = |family: &str| format!("add table {family} {TABLE}\ndelete table {family} {TABLE}\n");
    if v6 { one("ip") + &one("ip6") } else { one("ip") }
}

/// Kan noden ha access-listor?
pub fn applies(n: &Node) -> bool {
    n.creates_netns() && !n.kind.is_switch() && n.kind != NodeKind::Vm
}

// ---------------------------------------------------------------- avläsning

fn inside(ns: &str, cmd: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(cmd.iter().map(|s| s.to_string()));
    v
}

/// argv för räknarna: `nft list table ip natlabb_acl`.
pub fn counters_argv(ns: &str) -> Vec<String> {
    inside(ns, &["nft", "list", "table", "ip", TABLE])
}

/// Kommandot som nollställer räknarna.
pub fn reset_argv(ns: &str) -> Vec<String> {
    inside(ns, &["nft", &format!("reset counters table ip {TABLE}")])
}

/// En räknare ur kärnan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counter {
    pub acl: String,
    /// `None` = det dolda nekandet.
    pub seq: Option<u32>,
    pub packets: u64,
}

/// Tolkar de namngivna räknarna i `nft list table`.
pub fn parse_counters(text: &str) -> Vec<Counter> {
    let mut out = Vec::new();
    let mut current: Option<(String, Option<u32>)> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("counter ")
            && let Some(name) = rest.strip_suffix('{')
        {
            current = name
                .trim()
                .trim_matches('"')
                .strip_prefix("c.")
                .and_then(|n| n.rsplit_once('.'))
                .and_then(|(acl, seq)| match seq {
                    "deny" => Some((acl.to_string(), None)),
                    n => Some((acl.to_string(), Some(n.parse().ok()?))),
                });
        } else if let Some(rest) = line.strip_prefix("packets ")
            && let Some((acl, seq)) = current.take()
            && let Some(packets) = rest.split_whitespace().next().and_then(|n| n.parse().ok())
        {
            out.push(Counter { acl, seq, packets });
        }
    }
    out
}

/// Listorna som `show access-lists` skriver dem. `counters` är tom när nätet
/// inte är byggt.
pub fn show_text(acls: &[Acl], counters: &[Counter]) -> Vec<String> {
    let matches = |acl: &str, seq: Option<u32>| {
        counters
            .iter()
            .find(|c| c.acl == acl && c.seq == seq)
            .map(|c| c.packets)
            .filter(|p| *p > 0)
    };
    let mut out = Vec::new();
    for a in acls {
        let kind = if a.extended { "Extended" } else { "Standard" };
        out.push(format!("{kind} IP access list {}", a.name));
        for e in &a.entries {
            let mut line = format!("    {}", e.line(a.extended));
            if let Some(n) = matches(&a.name, Some(e.seq)) {
                let _ = write!(line, " ({n} matches)");
            }
            out.push(line);
        }
        if let Some(n) = matches(&a.name, None) {
            out.push(format!("    (deny any: {n} matches)"));
        }
    }
    out
}

/// Vad som stoppade paketet, för vägen och paketflödet, t.ex.
/// `access-listan 101 in på eth0, rad 20 (deny ip any any)`.
pub fn blocked(a: &Acl, iface: &str, out: bool, hit: Hit) -> String {
    let dir = if out { "out" } else { "in" };
    let row = match hit.seq.and_then(|s| a.entries.iter().find(|e| e.seq == s)) {
        Some(e) => format!("rad {} ({})", e.seq, e.body(a.extended)),
        None => "det dolda deny any sist".to_string(),
    };
    format!("access-listan {} {dir} på {iface}, {row}", a.name)
}

mod checks;
pub use checks::problems;

#[cfg(test)]
mod tests;
