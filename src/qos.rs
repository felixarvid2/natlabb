//! QoS: klasser för det som skickas ut genom ett gränssnitt.
//!
//! Klasserna sitter på gränssnittet (`Iface::qos`) på en router, dator, värd
//! eller tjänst och byggs med HTB (garanterad och högsta bandbredd,
//! prioritet), en `fq_codel`-kö per klass och `flower`-filter som väljer klass
//! efter DSCP, protokoll, port eller adress. Matchande trafik kan också märkas
//! med ett DSCP-värde.
//!
//! HTB och kabelns netem-kö (se `crate::netem`) vill båda vara gränssnittets
//! rot. Har gränssnittet QoS byggs därför hela trädet här: kabelns bandbredd
//! blir HTB:s tak, och fördröjning, jitter och förlust läggs som `netem` i
//! stället för `fq_codel` under varje klass. 802.1X och port security använder
//! `clsact`, som inte är i vägen.
//!
//! ```text
//! 1:        htb (rot)
//! └ 1:1     taket: QoS-gränssnittets hastighet eller kabelns
//!    ├ 1:10   första klassen      (fq_codel eller netem)
//!    ├ 1:11   andra klassen
//!    └ 1:999  övrigt, om ingen klass saknar villkor
//! ```

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::netem::{self, Netem};

/// Högsta antal klasser och villkor per klass.
pub const CLASSES_MAX: usize = 16;
pub const MATCHES_MAX: usize = 8;
/// Lägsta prioritet (0 är högst).
pub const PRIO_MAX: u8 = 7;
/// Taket när varken QoS eller kabeln har en gräns (kbit/s).
const UNLIMITED: u32 = netem::RATE_MAX;
/// Klass-id för trafik som inget villkor matchar, om ingen klass är standard.
const REST: u32 = 999;
/// Id för den första klassen.
const FIRST: u32 = 10;

fn zero(v: &u32) -> bool {
    *v == 0
}
fn zero16(v: &u16) -> bool {
    *v == 0
}
fn default_priority() -> u8 {
    4
}
fn is_default_priority(v: &u8) -> bool {
    *v == default_priority()
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QosProto {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl QosProto {
    pub fn is_any(&self) -> bool {
        *self == QosProto::Any
    }

    pub fn label(self) -> &'static str {
        match self {
            QosProto::Any => "alla",
            QosProto::Tcp => "TCP",
            QosProto::Udp => "UDP",
            QosProto::Icmp => "ICMP",
        }
    }
}

/// Ett villkor. Alla ifyllda fält ska stämma.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct QosMatch {
    /// DSCP-värdet (0-63), t.ex. 46 (EF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    #[serde(default, skip_serializing_if = "QosProto::is_any")]
    pub proto: QosProto,
    /// Käll- eller målport (TCP och UDP). 0 = alla.
    #[serde(default, skip_serializing_if = "zero16")]
    pub port: u16,
    /// Källadress eller nät. Tomt = alla.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Måladress eller nät. Tomt = alla.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub destination: String,
}

/// En adress med eller utan prefix: `10.0.0.1` eller `10.0.0.0/24`.
fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = match s.trim().split_once('/') {
        Some((ip, len)) => (ip, Some(len)),
        None => (s.trim(), None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = match len {
        Some(l) => l.parse().ok().filter(|l| *l <= max)?,
        None => max,
    };
    Some((ip, len))
}

impl QosMatch {
    /// Varför villkoret inte går att bygga.
    pub fn problem(&self) -> Option<String> {
        if *self == QosMatch::default() {
            return Some("ett villkor är tomt".into());
        }
        if self.dscp.is_some_and(|d| d > 63) {
            return Some("DSCP ska vara 0 till 63".into());
        }
        if self.port > 0 && self.proto == QosProto::Icmp {
            return Some("ICMP har inga portar".into());
        }
        let mut family = None;
        for a in [&self.source, &self.destination] {
            if a.trim().is_empty() {
                continue;
            }
            let Some((ip, _)) = parse_net(a) else {
                return Some(format!("\"{a}\" är ingen adress eller ett nät"));
            };
            if family.replace(ip.is_ipv4()).is_some_and(|f| f != ip.is_ipv4()) {
                return Some("källa och mål har olika IP-version".into());
            }
        }
        None
    }

    pub fn label(&self) -> String {
        let mut v = Vec::new();
        if let Some(d) = self.dscp {
            v.push(format!("DSCP {d}"));
        }
        if !self.proto.is_any() {
            v.push(self.proto.label().to_string());
        }
        if self.port > 0 {
            v.push(format!("port {}", self.port));
        }
        if !self.source.is_empty() {
            v.push(format!("från {}", self.source));
        }
        if !self.destination.is_empty() {
            v.push(format!("till {}", self.destination));
        }
        v.join(" ")
    }

    /// `flower`-villkoren, en lista per filter: `(protokoll, nycklar)`.
    fn keys(&self) -> Vec<(&'static str, Vec<String>)> {
        if self.problem().is_some() {
            return Vec::new();
        }
        let addr = |s: &str| parse_net(s).map(|(ip, len)| (ip, format!("{ip}/{len}")));
        let (src, dst) = (addr(&self.source), addr(&self.destination));
        let families: &[bool] = match src.as_ref().or(dst.as_ref()) {
            Some((ip, _)) if ip.is_ipv4() => &[true],
            Some(_) => &[false],
            None => &[true, false],
        };
        let protos: &[Option<&str>] = match (self.proto, self.port) {
            (QosProto::Any, 0) => &[None],
            (QosProto::Any, _) => &[Some("tcp"), Some("udp")],
            (QosProto::Tcp, _) => &[Some("tcp")],
            (QosProto::Udp, _) => &[Some("udp")],
            (QosProto::Icmp, _) => &[Some("icmp")],
        };
        let ports: &[Option<&str>] = if self.port > 0 {
            &[Some("dst_port"), Some("src_port")]
        } else {
            &[None]
        };
        let mut out = Vec::new();
        for &v4 in families {
            for proto in protos {
                for port in ports {
                    let mut k: Vec<String> = Vec::new();
                    if let Some(d) = self.dscp {
                        k.extend(["ip_tos".into(), format!("0x{:02x}/0xfc", d << 2)]);
                    }
                    if let Some(p) = proto {
                        let p = if *p == "icmp" && !v4 { "icmpv6" } else { p };
                        k.extend(["ip_proto".into(), p.into()]);
                    }
                    if let Some(side) = port {
                        k.extend([side.to_string(), self.port.to_string()]);
                    }
                    if let Some((_, a)) = &src {
                        k.extend(["src_ip".into(), a.clone()]);
                    }
                    if let Some((_, a)) = &dst {
                        k.extend(["dst_ip".into(), a.clone()]);
                    }
                    out.push((if v4 { "ip" } else { "ipv6" }, k));
                }
            }
        }
        out
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct QosClass {
    pub name: String,
    /// Garanterad bandbredd (kbit/s). 0 = ingen garanti.
    #[serde(default, skip_serializing_if = "zero")]
    pub min_kbit: u32,
    /// Högsta bandbredd (kbit/s). 0 = hela länken.
    #[serde(default, skip_serializing_if = "zero")]
    pub max_kbit: u32,
    /// 0 (högst) till 7.
    #[serde(default = "default_priority", skip_serializing_if = "is_default_priority")]
    pub priority: u8,
    /// Något av villkoren ska stämma. Inga villkor: standardklassen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<QosMatch>,
    /// Märk matchande IPv4-trafik med det här DSCP-värdet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_dscp: Option<u8>,
}

impl Default for QosClass {
    fn default() -> Self {
        QosClass {
            name: String::new(),
            min_kbit: 0,
            max_kbit: 0,
            priority: default_priority(),
            matches: Vec::new(),
            set_dscp: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Qos {
    /// Gränssnittets hastighet ut (kbit/s). 0 = kabelns, om den har en.
    #[serde(default, skip_serializing_if = "zero")]
    pub rate_kbit: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<QosClass>,
}

impl Qos {
    pub fn is_empty(&self) -> bool {
        self.classes.is_empty() && self.rate_kbit == 0
    }

    /// Fel som gör att inställningen inte kan byggas.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.rate_kbit > netem::RATE_MAX {
            out.push("hastigheten får vara högst 10 Gbit/s".into());
        }
        if self.classes.len() > CLASSES_MAX {
            out.push(format!("högst {CLASSES_MAX} klasser"));
        }
        for (i, c) in self.classes.iter().enumerate() {
            let name = c.name.trim();
            if name.is_empty() {
                out.push("en klass saknar namn".into());
            }
            if self.classes[..i].iter().any(|o| o.name.trim() == name) {
                out.push(format!("två klasser heter {name}"));
            }
            if c.priority > PRIO_MAX {
                out.push(format!("{name}: prioriteten ska vara 0 till {PRIO_MAX}"));
            }
            if c.min_kbit > netem::RATE_MAX || c.max_kbit > netem::RATE_MAX {
                out.push(format!("{name}: bandbredden får vara högst 10 Gbit/s"));
            }
            if c.max_kbit > 0 && c.min_kbit > c.max_kbit {
                out.push(format!(
                    "{name}: den garanterade bandbredden är större än den högsta"
                ));
            }
            if c.set_dscp.is_some_and(|d| d > 63) {
                out.push(format!("{name}: DSCP ska vara 0 till 63"));
            }
            if c.matches.len() > MATCHES_MAX {
                out.push(format!("{name}: högst {MATCHES_MAX} villkor"));
            }
            if let Some(p) = c.matches.iter().find_map(QosMatch::problem) {
                out.push(format!("{name}: {p}"));
            }
        }
        out
    }

    /// Flaskhalsen: den lägsta av gränssnittets och kabelns hastighet.
    pub fn link_kbit(&self, cable: Option<Netem>) -> Option<u32> {
        [self.rate_kbit, cable.map_or(0, |n| n.rate_kbit)]
            .into_iter()
            .filter(|r| *r > 0)
            .min()
    }

    /// Klass-id (som det skrivs i `1:N`) för klass nummer `index`.
    pub fn class_id(index: usize) -> u32 {
        FIRST + index as u32
    }

    /// Namnet på klassen med id `id` (för liveinfon och `natlabb qos`).
    pub fn class_name(&self, id: u32) -> Option<&str> {
        match id {
            1 => Some("totalt"),
            REST => Some("övrigt"),
            _ => self
                .classes
                .get(id.checked_sub(FIRST)? as usize)
                .map(|c| c.name.as_str()),
        }
    }

    fn default_id(&self) -> u32 {
        self.classes
            .iter()
            .take(CLASSES_MAX)
            .position(|c| c.matches.is_empty())
            .map_or(REST, Self::class_id)
    }

    /// `tc`-kommandona (utan `ip netns exec`) som bygger trädet på `dev`,
    /// förutsatt att gränssnittet saknar rotkö. `cable` är kabelns netem.
    pub fn argv(&self, dev: &str, cable: Option<Netem>) -> Vec<Vec<String>> {
        let total = self.link_kbit(cable).unwrap_or(UNLIMITED).max(8);
        // Utan garanti: en hundradel, så att ingen klass svälts helt.
        let floor = (total / 100).max(8);
        let kbit = |r: u32| format!("{r}kbit");
        let cmd = |words: &[&str]| -> Vec<String> { words.iter().map(|s| s.to_string()).collect() };
        let default = self.default_id();
        let mut out = vec![
            cmd(&[
                "tc",
                "qdisc",
                "add",
                "dev",
                dev,
                "root",
                "handle",
                "1:",
                "htb",
                "default",
                &default.to_string(),
            ]),
            cmd(&[
                "tc",
                "class",
                "add",
                "dev",
                dev,
                "parent",
                "1:",
                "classid",
                "1:1",
                "htb",
                "rate",
                &kbit(total),
                "ceil",
                &kbit(total),
                "quantum",
                "1514",
            ]),
        ];
        let mut classes: Vec<(u32, u32, u32, u8)> = self
            .classes
            .iter()
            .take(CLASSES_MAX)
            .enumerate()
            .map(|(i, c)| {
                let ceil = if c.max_kbit > 0 {
                    c.max_kbit.clamp(8, total)
                } else {
                    total
                };
                let rate = if c.min_kbit > 0 { c.min_kbit } else { floor };
                (
                    Self::class_id(i),
                    rate.clamp(8, ceil),
                    ceil,
                    c.priority.min(PRIO_MAX),
                )
            })
            .collect();
        if default == REST {
            classes.push((REST, floor.min(total), total, PRIO_MAX));
        }
        // netem i löven bär kabelns fördröjning och förlust; takten sköter HTB.
        let delay = cable
            .map(|n| Netem { rate_kbit: 0, ..n })
            .filter(|n| !n.is_empty());
        for &(id, rate, ceil, prio) in &classes {
            let classid = format!("1:{id}");
            out.push(cmd(&[
                "tc",
                "class",
                "add",
                "dev",
                dev,
                "parent",
                "1:1",
                "classid",
                &classid,
                "htb",
                "rate",
                &kbit(rate),
                "ceil",
                &kbit(ceil),
                "prio",
                &prio.to_string(),
                "quantum",
                "1514",
            ]));
            let handle = format!("{id}:");
            let mut leaf = cmd(&[
                "tc", "qdisc", "add", "dev", dev, "parent", &classid, "handle", &handle,
            ]);
            match &delay {
                Some(n) => {
                    leaf.push("netem".into());
                    leaf.extend(n.args());
                }
                None => leaf.push("fq_codel".into()),
            }
            out.push(leaf);
        }
        // Filtren i klassernas ordning: första träffen avgör.
        let mut prio = 0;
        for (i, c) in self.classes.iter().take(CLASSES_MAX).enumerate() {
            let classid = format!("1:{}", Self::class_id(i));
            for m in c.matches.iter().take(MATCHES_MAX) {
                for (proto, keys) in m.keys() {
                    prio += 1;
                    let mut f = cmd(&[
                        "tc",
                        "filter",
                        "add",
                        "dev",
                        dev,
                        "parent",
                        "1:",
                        "protocol",
                        proto,
                        "prio",
                        &prio.to_string(),
                        "flower",
                    ]);
                    f.extend(keys);
                    if let Some(d) = c.set_dscp.filter(|d| *d <= 63 && proto == "ip") {
                        f.extend(cmd(&["action", "pedit", "ex", "munge", "ip", "dsfield", "set"]));
                        f.push(format!("0x{:02x}", d << 2));
                        f.extend(cmd(&["retain", "0xfc", "pipe", "action", "csum", "ip4h"]));
                    }
                    f.extend(["classid".into(), classid.clone()]);
                    out.push(f);
                }
            }
        }
        out
    }
}

/// Går QoS att bygga på gränssnitt i `n`? Det krävs en egen namnrymd.
pub fn applies(n: &crate::model::Node) -> bool {
    n.netns().is_some()
}

/// Läser räknarna per klass (i namnrymden `ns`).
pub fn show_argv(ns: &str, dev: &str) -> Vec<String> {
    ["ip", "netns", "exec", ns, "tc", "-s", "class", "show", "dev", dev]
        .map(String::from)
        .to_vec()
}

/// En klass räknare ur `tc -s class show`.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassStats {
    pub id: u32,
    pub bytes: u64,
    pub packets: u64,
    pub dropped: u64,
}

pub fn parse_stats(out: &str) -> Vec<ClassStats> {
    let mut v: Vec<ClassStats> = Vec::new();
    let mut current = None;
    for line in out.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["class", "htb", id, ..] => {
                current = id.strip_prefix("1:").and_then(|n| n.parse().ok());
            }
            ["class", ..] => current = None,
            ["Sent", bytes, "bytes", packets, "pkt", "(dropped", dropped, ..] => {
                if let Some(id) = current.take() {
                    v.push(ClassStats {
                        id,
                        bytes: bytes.parse().unwrap_or(0),
                        packets: packets.parse().unwrap_or(0),
                        dropped: dropped.trim_end_matches(',').parse().unwrap_or(0),
                    });
                }
            }
            _ => {}
        }
    }
    v.sort_by_key(|c| c.id);
    v
}

/// `tc`-argumenten (efter `tc`) måste vara precis en av de former som
/// [`Qos::argv`] skriver. Anropas från `crate::allow`, i en namnrymd.
pub fn allowed(args: &[&str]) -> bool {
    let num = |s: &str, max: u64| s.parse::<u64>().is_ok_and(|n| n <= max && n.to_string() == s);
    let rate = |s: &str| s.strip_suffix("kbit").is_some_and(|n| num(n, UNLIMITED.into()));
    // `1:N` med en klass id.
    let class = |s: &str| {
        s.strip_prefix("1:")
            .is_some_and(|n| n != "1" && num(n, REST.into()))
    };
    match args {
        [
            "qdisc",
            "add",
            "dev",
            _,
            "root",
            "handle",
            "1:",
            "htb",
            "default",
            d,
        ] => num(d, REST.into()),
        [
            "class",
            "add",
            "dev",
            _,
            "parent",
            "1:",
            "classid",
            "1:1",
            "htb",
            "rate",
            r,
            "ceil",
            c,
            "quantum",
            "1514",
        ] => rate(r) && rate(c),
        [
            "class",
            "add",
            "dev",
            _,
            "parent",
            "1:1",
            "classid",
            id,
            "htb",
            "rate",
            r,
            "ceil",
            c,
            "prio",
            p,
            "quantum",
            "1514",
        ] => class(id) && rate(r) && rate(c) && num(p, PRIO_MAX.into()),
        ["qdisc", "add", "dev", _, "parent", id, "handle", h, "fq_codel"] => leaf_ok(id, h),
        [
            "filter",
            "add",
            "dev",
            _,
            "parent",
            "1:",
            "protocol",
            proto,
            "prio",
            p,
            "flower",
            rest @ ..,
        ] => matches!(*proto, "ip" | "ipv6") && num(p, 65535) && flower(rest),
        _ => false,
    }
}

/// En kö under en klass: handtaget ska vara klassens nummer.
pub fn leaf_ok(classid: &str, handle: &str) -> bool {
    classid
        .strip_prefix("1:")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| {
            (FIRST..=REST).contains(&n) && classid == format!("1:{n}") && handle == format!("{n}:")
        })
}

/// Nycklar, eventuell DSCP-märkning och sist `classid 1:N`.
fn flower(mut a: &[&str]) -> bool {
    let tos = |s: &str| {
        s.strip_prefix("0x")
            .and_then(|h| u8::from_str_radix(h, 16).ok())
            .is_some_and(|v| v & 3 == 0 && s.len() == 4)
    };
    while let [key, value, rest @ ..] = a {
        let ok = match *key {
            "ip_tos" => value.strip_suffix("/0xfc").is_some_and(tos),
            "ip_proto" => matches!(*value, "tcp" | "udp" | "icmp" | "icmpv6"),
            "dst_port" | "src_port" => value.parse::<u16>().is_ok_and(|p| p > 0),
            "src_ip" | "dst_ip" => value.contains('/') && parse_net(value).is_some(),
            _ => break,
        };
        if !ok {
            return false;
        }
        a = rest;
    }
    if let [
        "action",
        "pedit",
        "ex",
        "munge",
        "ip",
        "dsfield",
        "set",
        v,
        "retain",
        "0xfc",
        "pipe",
        "action",
        "csum",
        "ip4h",
        rest @ ..,
    ] = a
    {
        if !tos(v) {
            return false;
        }
        a = rest;
    }
    matches!(a, ["classid", id] if id.strip_prefix("1:").is_some_and(|n| n.parse::<u32>().is_ok_and(|n| (FIRST..=REST).contains(&n))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn voip() -> Qos {
        Qos {
            rate_kbit: 0,
            classes: vec![
                QosClass {
                    name: "telefoni".into(),
                    min_kbit: 1000,
                    priority: 0,
                    set_dscp: Some(46),
                    matches: vec![
                        QosMatch {
                            proto: QosProto::Udp,
                            port: 5004,
                            ..QosMatch::default()
                        },
                        QosMatch {
                            dscp: Some(46),
                            ..QosMatch::default()
                        },
                    ],
                    ..QosClass::default()
                },
                QosClass {
                    name: "nedladdning".into(),
                    max_kbit: 5000,
                    matches: vec![QosMatch {
                        source: "10.0.0.0/24".into(),
                        ..QosMatch::default()
                    }],
                    ..QosClass::default()
                },
            ],
        }
    }

    fn text(v: &[Vec<String>]) -> String {
        v.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn tree_uses_cable_rate_and_delay() {
        let cable = Netem {
            rate_kbit: 10_000,
            delay_ms: 20,
            ..Netem::default()
        };
        let t = text(&voip().argv("eth0", Some(cable)));
        assert!(t.contains("htb default 999"), "{t}");
        assert!(t.contains("classid 1:1 htb rate 10000kbit ceil 10000kbit"), "{t}");
        assert!(
            t.contains("classid 1:10 htb rate 1000kbit ceil 10000kbit prio 0"),
            "{t}"
        );
        assert!(
            t.contains("classid 1:11 htb rate 100kbit ceil 5000kbit prio 4"),
            "{t}"
        );
        assert!(t.contains("parent 1:999 handle 999: netem delay 20ms"), "{t}");
        assert!(!t.contains("netem delay 20ms rate"), "{t}");
        assert!(t.contains("protocol ip prio 1 flower ip_proto udp dst_port 5004 action pedit ex munge ip dsfield set 0xb8"), "{t}");
        assert!(t.contains("flower ip_tos 0xb8/0xfc"), "{t}");
        assert!(t.contains("flower src_ip 10.0.0.0/24 classid 1:11"), "{t}");
        let plain = text(&voip().argv("eth0", None));
        assert!(plain.contains("fq_codel") && !plain.contains("netem"), "{plain}");
    }

    #[test]
    fn default_class_and_names() {
        let mut q = voip();
        q.classes[1].matches.clear();
        let t = text(&q.argv("eth0", None));
        assert!(t.contains("htb default 11"), "{t}");
        assert!(!t.contains("1:999"), "{t}");
        assert_eq!(q.class_name(10), Some("telefoni"));
        assert_eq!(q.class_name(999), Some("övrigt"));
        assert_eq!(q.class_name(12), None);
        assert_eq!(q.link_kbit(None), None);
    }

    #[test]
    fn bad_matches() {
        let m = |f: fn(&mut QosMatch)| {
            let mut m = QosMatch::default();
            f(&mut m);
            m.problem()
        };
        assert!(QosMatch::default().problem().is_some());
        assert!(m(|m| m.dscp = Some(64)).is_some());
        assert!(m(|m| m.source = "server".into()).is_some());
        assert!(m(|m| m.source = "10.0.0.1/33".into()).is_some());
        assert!(
            m(|m| {
                m.source = "10.0.0.1".into();
                m.destination = "fd00::1".into();
            })
            .is_some()
        );
        assert!(
            m(|m| {
                m.proto = QosProto::Icmp;
                m.port = 1;
            })
            .is_some()
        );
        assert!(m(|m| m.port = 80).is_none());
        assert!(serde_json::from_str::<QosMatch>(r#"{"dport":80}"#).is_err());
    }

    #[test]
    fn serde_defaults() {
        let c: QosClass = serde_json::from_str(r#"{"name":"x"}"#).unwrap();
        assert_eq!(c.priority, 4);
        assert_eq!(serde_json::to_string(&c).unwrap(), r#"{"name":"x"}"#);
        assert_eq!(serde_json::to_string(&Qos::default()).unwrap(), "{}");
    }

    #[test]
    fn plan_forms_are_allowed() {
        let mut q = voip();
        q.classes[0].matches.push(QosMatch {
            proto: QosProto::Icmp,
            destination: "fd00::/64".into(),
            ..QosMatch::default()
        });
        let cable = Netem {
            delay_ms: 5,
            loss_hundredths: 150,
            rate_kbit: 2000,
            ..Netem::default()
        };
        for cable in [None, Some(cable)] {
            for argv in q.argv("eth0", cable) {
                let mut full: Vec<String> = ["ip", "netns", "exec", "r"].map(String::from).to_vec();
                full.extend(argv.clone());
                crate::allow::check(&full).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                assert!(crate::allow::check(&argv).is_err(), "utanför namnrymd: {argv:?}");
            }
        }
        for bad in [
            "tc qdisc add dev eth0 root handle 1: htb default x",
            "tc qdisc add dev eth0 parent 1:10 handle 11: fq_codel",
            "tc qdisc add dev eth0 parent 1:10 handle 10: tbf rate 1mbit burst 1k latency 1ms",
            "tc qdisc add dev eth0 parent 1:10 handle 10: netem slot distribution /etc/passwd",
            "tc class add dev eth0 parent 1:1 classid 1:10 htb rate 1mbit ceil 1mbit prio 0 quantum 1514",
            "tc filter add dev eth0 parent 1: protocol ip prio 1 flower ip_proto udp action mirred egress redirect dev eth1 classid 1:10",
            "tc filter add dev eth0 parent 1: protocol ip prio 1 bpf obj /tmp/x.o",
            "tc filter add dev eth0 parent 1: protocol ip prio 1 flower classid 2:1",
        ] {
            let mut full: Vec<String> = ["ip", "netns", "exec", "r"].map(String::from).to_vec();
            full.extend(bad.split(' ').map(String::from));
            assert!(crate::allow::check(&full).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_counters() {
        let out = "class htb 1:10 parent 1:1 leaf 10: prio 0 rate 1Mbit ceil 10Mbit burst 1600b cburst 1600b \n Sent 1234 bytes 5 pkt (dropped 2, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\nclass htb 1:1 root rate 10Mbit ceil 10Mbit \n Sent 9 bytes 1 pkt (dropped 0, overlimits 0 requeues 0) \nclass netem 999:1 parent 999:\n Sent 7 bytes 1 pkt (dropped 0, overlimits 0 requeues 0)\n";
        let v = parse_stats(out);
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[1],
            ClassStats {
                id: 10,
                bytes: 1234,
                packets: 5,
                dropped: 2
            }
        );
    }
}
