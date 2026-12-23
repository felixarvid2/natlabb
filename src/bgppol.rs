//! BGP-policy: lösenord per granne (TCP MD5) och regler per granne för det som
//! tas emot (in) och skickas (ut).
//!
//! Reglerna blir en route-map med prefixlistor och community-listor i FRR.
//! Namnen skapar Nätlabb (`NL-<granne>-IN`, `NL-<granne>-OUT`), användaren
//! skriver aldrig några. Samma tolkning (`compile`) används för konfigurationen
//! och för ritningens modell i `crate::routing`, så att de är överens.
//!
//! - Första regeln som matchar avgör. Matchar ingen nekas nätet, som i FRR.
//!   En tom lista ger ingen route-map alls.
//! - En granne bär bara sin egen adressfamilj. En regel med prefix gäller bara
//!   grannar i prefixens familj, en regel utan prefix gäller båda.
//! - En regel vars villkor inte går att tolka utelämnas, så att den aldrig
//!   matchar mer än avsett.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::frr::{self, BgpNeighbor};

/// Längsta lösenordet (kärnans och FRR:s gräns för TCP MD5).
pub const MAX_PASSWORD: usize = 80;
/// Flest gånger som det egna AS-numret kan läggas till i AS-vägen.
pub const MAX_PREPEND: u8 = 10;

const NO_EXPORT: u32 = 0xFFFF_FF01;
const NO_ADVERTISE: u32 = 0xFFFF_FF02;

/// Vad en regel gör med nät som matchar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Permit,
    Deny,
}

/// En regel i en grannes lista.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Rule {
    #[serde(default)]
    pub action: Action,
    /// Matcha något av prefixen. Tom = alla nät.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<PrefixMatch>,
    /// Matcha bara nät med denna community (`AA:NN`, `no-export` eller
    /// `no-advertise`). Tom = alla.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub community: String,
    /// Sätt local preference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pref: Option<u32>,
    /// Sätt MED (metrik).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med: Option<u32>,
    /// Lägg till det egna AS-numret så här många gånger i AS-vägen (1-10).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prepend: u8,
    /// Sätt dessa communities.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set_communities: Vec<String>,
    /// Lägg till dem i stället för att ersätta de som finns.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub additive: bool,
}

/// Ett prefix att matcha. Utan `ge` och `le` måste längden vara exakt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PrefixMatch {
    pub prefix: String,
    /// Minsta längden. 0 = ingen gräns.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ge: u8,
    /// Största längden. 0 = ingen gräns.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub le: u8,
}

fn is_zero(v: &u8) -> bool {
    *v == 0
}

/// Får lösenordet stå i konfigurationen? Synliga ASCII-tecken utan
/// citattecken, så att det aldrig blir mer än ett ord på raden.
pub fn password_ok(s: &str) -> bool {
    (1..=MAX_PASSWORD).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '`'))
}

/// Lösenordet som faktiskt används mot grannen (tomt = inget).
pub fn password(x: &BgpNeighbor) -> &str {
    if password_ok(&x.password) { &x.password } else { "" }
}

/// `AA:NN`, `no-export` eller `no-advertise` som tal.
pub fn community_of(s: &str) -> Option<u32> {
    let number = |x: &str| {
        x.chars()
            .all(|c| c.is_ascii_digit())
            .then(|| x.parse::<u16>().ok())
            .flatten()
    };
    match s.trim() {
        "no-export" => Some(NO_EXPORT),
        "no-advertise" => Some(NO_ADVERTISE),
        s => {
            let (a, n) = s.split_once(':')?;
            Some(u32::from(number(a)?) << 16 | u32::from(number(n)?))
        }
    }
}

fn community_text(c: u32) -> String {
    match c {
        NO_EXPORT => "no-export".into(),
        NO_ADVERTISE => "no-advertise".into(),
        c => format!("{}:{}", c >> 16, c & 0xffff),
    }
}

/// Ett prefix som gick att tolka.
struct Prefix {
    net: IpAddr,
    len: u8,
    ge: u8,
    le: u8,
}

fn prefix(p: &PrefixMatch) -> Option<Prefix> {
    let (net, len): (IpAddr, u8) = frr::prefix_of(&p.prefix)
        .map(|(a, l)| (a.into(), l))
        .or_else(|| frr::prefix6_of(&p.prefix).map(|(a, l)| (a.into(), l)))?;
    let max = if net.is_ipv6() { 128 } else { 32 };
    // FRR kräver len < ge <= le <= max.
    let inside = |v: u8| v == 0 || (v > len && v <= max);
    (inside(p.ge) && inside(p.le) && (p.ge == 0 || p.le == 0 || p.ge <= p.le)).then_some(Prefix {
        net,
        len,
        ge: p.ge,
        le: p.le,
    })
}

fn masked(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            Ipv4Addr::from(u32::from(a) & m).into()
        }
        IpAddr::V6(a) => {
            let m = u128::MAX.checked_shl(128 - u32::from(len.min(128))).unwrap_or(0);
            Ipv6Addr::from(u128::from(a) & m).into()
        }
    }
}

impl Prefix {
    fn matches(&self, net: IpAddr, len: u8) -> bool {
        let max = if self.net.is_ipv6() { 128 } else { 32 };
        let low = if self.ge > 0 { self.ge } else { self.len };
        let high = match (self.ge, self.le) {
            (_, le) if le > 0 => le,
            (0, _) => self.len,
            _ => max,
        };
        net.is_ipv6() == self.net.is_ipv6()
            && masked(net, self.len) == self.net
            && (low..=high).contains(&len)
    }
}

/// En regel som gäller i adressfamiljen.
struct Compiled<'a> {
    /// Ordningsnumret i route-mapen, efter regelns plats i listan.
    seq: usize,
    prefixes: Vec<Prefix>,
    community: Option<u32>,
    rule: &'a Rule,
}

fn compile(rules: &[Rule], v6: bool) -> Vec<Compiled<'_>> {
    rules
        .iter()
        .enumerate()
        .filter_map(|(i, rule)| {
            let prefixes: Vec<Prefix> = rule
                .prefixes
                .iter()
                .filter_map(prefix)
                .filter(|p| p.net.is_ipv6() == v6)
                .collect();
            if !rule.prefixes.is_empty() && prefixes.is_empty() {
                return None;
            }
            let community = match rule.community.trim() {
                "" => None,
                c => Some(community_of(c)?),
            };
            Some(Compiled {
                seq: (i + 1) * 10,
                prefixes,
                community,
                rule,
            })
        })
        .collect()
}

/// Namnet på route-mapen för granne nummer `index` (från 0).
pub fn map_name(index: usize, out: bool) -> String {
    format!("NL-{}-{}", index + 1, if out { "OUT" } else { "IN" })
}

/// Listorna och route-mapen för en riktning. Tom lista ger tom text.
/// `asn` är det egna AS-numret, som `prepend` lägger till.
pub fn config(name: &str, rules: &[Rule], v6: bool, asn: u32) -> String {
    if rules.is_empty() {
        return String::new();
    }
    let ip = if v6 { "ipv6" } else { "ip" };
    let compiled = compile(rules, v6);
    let mut out = String::new();
    for c in &compiled {
        let list = format!("{name}-{}", c.seq);
        for (i, p) in c.prefixes.iter().enumerate() {
            out.push_str(&format!(
                "{ip} prefix-list {list} seq {} permit {}/{}",
                (i + 1) * 5,
                p.net,
                p.len
            ));
            if p.ge > 0 {
                out.push_str(&format!(" ge {}", p.ge));
            }
            if p.le > 0 {
                out.push_str(&format!(" le {}", p.le));
            }
            out.push('\n');
        }
        if let Some(community) = c.community {
            out.push_str(&format!(
                "bgp community-list standard {list}-C seq 5 permit {}\n",
                community_text(community)
            ));
        }
        let r = c.rule;
        let action = match r.action {
            Action::Permit => "permit",
            Action::Deny => "deny",
        };
        out.push_str(&format!("route-map {name} {action} {}\n", c.seq));
        if !c.prefixes.is_empty() {
            out.push_str(&format!(" match {ip} address prefix-list {list}\n"));
        }
        if c.community.is_some() {
            out.push_str(&format!(" match community {list}-C\n"));
        }
        if r.action == Action::Permit {
            if let Some(v) = r.local_pref {
                out.push_str(&format!(" set local-preference {v}\n"));
            }
            if let Some(v) = r.med {
                out.push_str(&format!(" set metric {v}\n"));
            }
            if r.prepend > 0 {
                let path = vec![asn.to_string(); usize::from(r.prepend.min(MAX_PREPEND))];
                out.push_str(&format!(" set as-path prepend {}\n", path.join(" ")));
            }
            let set: Vec<String> = r
                .set_communities
                .iter()
                .filter_map(|x| community_of(x))
                .map(community_text)
                .collect();
            if !set.is_empty() {
                let additive = if r.additive { " additive" } else { "" };
                out.push_str(&format!(" set community {}{additive}\n", set.join(" ")));
            }
        }
        out.push_str("exit\n");
    }
    // Ingen regel gäller i familjen: allt nekas, som resten av listan hade gjort.
    if compiled.is_empty() {
        out.push_str(&format!("route-map {name} deny 65535\nexit\n"));
    }
    out
}

/// Det som reglerna kan läsa och ändra på en väg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attrs {
    pub local_pref: u32,
    pub med: Option<u32>,
    pub as_path: Vec<u32>,
    pub communities: BTreeSet<u32>,
}

impl Attrs {
    /// Får vägen skickas till en granne (`ebgp` = i ett annat AS)?
    pub fn may_send(&self, ebgp: bool) -> bool {
        !self.communities.contains(&NO_ADVERTISE) && !(ebgp && self.communities.contains(&NO_EXPORT))
    }
}

/// Kör reglerna på nätet `net/len`. `false` = nätet stoppas.
pub fn apply(rules: &[Rule], asn: u32, net: IpAddr, len: u8, a: &mut Attrs) -> bool {
    if rules.is_empty() {
        return true;
    }
    let hit = compile(rules, net.is_ipv6()).into_iter().find(|c| {
        (c.prefixes.is_empty() || c.prefixes.iter().any(|p| p.matches(net, len)))
            && c.community.is_none_or(|x| a.communities.contains(&x))
    });
    let Some(r) = hit.map(|c| c.rule).filter(|r| r.action == Action::Permit) else {
        return false;
    };
    a.local_pref = r.local_pref.unwrap_or(a.local_pref);
    a.med = r.med.or(a.med);
    for _ in 0..r.prepend.min(MAX_PREPEND) {
        a.as_path.insert(0, asn);
    }
    let set: Vec<u32> = r.set_communities.iter().filter_map(|x| community_of(x)).collect();
    if !set.is_empty() {
        if !r.additive {
            a.communities.clear();
        }
        a.communities.extend(set);
    }
    true
}

/// Felen i en grannes lösenord och regler, utan att lösenordet nämns. Det som
/// är fel utelämnas ur konfigurationen.
pub fn problems(x: &BgpNeighbor) -> Vec<String> {
    let mut out = Vec::new();
    if !x.password.is_empty() && !password_ok(&x.password) {
        out.push(format!(
            "lösenordet får ha högst {MAX_PASSWORD} synliga tecken (a-z, siffror och skiljetecken), utan mellanslag och citattecken"
        ));
    }
    let v6 = frr::bgp_address(&x.address).map(|a| a.is_ipv6());
    for (rules, way) in [(&x.rules_in, "in"), (&x.rules_out, "ut")] {
        for (i, r) in rules.iter().enumerate() {
            let at = format!("regel {} {way}", i + 1);
            for p in &r.prefixes {
                if prefix(p).is_none() {
                    out.push(format!(
                        "{at}: prefixet \"{}\" går inte att tolka, eller så stämmer inte ge och le (längre än prefixet, ge högst le)",
                        p.prefix.trim()
                    ));
                }
            }
            for c in std::iter::once(&r.community)
                .filter(|c| !c.trim().is_empty())
                .chain(&r.set_communities)
            {
                if community_of(c).is_none() {
                    out.push(format!(
                        "{at}: \"{}\" är ingen community (t.ex. 65001:100, no-export eller no-advertise)",
                        c.trim()
                    ));
                }
            }
            if r.prepend > MAX_PREPEND {
                out.push(format!(
                    "{at}: AS-numret kan läggas till högst {MAX_PREPEND} gånger"
                ));
            }
            let parsed: Vec<Prefix> = r.prefixes.iter().filter_map(prefix).collect();
            if let Some(v6) = v6
                && !parsed.is_empty()
                && parsed.iter().all(|p| p.net.is_ipv6() != v6)
            {
                out.push(format!(
                    "{at}: prefixen är av en annan adressfamilj än grannen, så regeln gäller aldrig"
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(prefix: &str, ge: u8, le: u8) -> PrefixMatch {
        PrefixMatch {
            prefix: prefix.into(),
            ge,
            le,
        }
    }

    fn attrs() -> Attrs {
        Attrs {
            local_pref: 100,
            med: None,
            as_path: vec![65002],
            communities: BTreeSet::new(),
        }
    }

    #[test]
    fn losenordet_ar_ett_ord() {
        for good in ["a", "hemligt-1!#?|\\", &"x".repeat(80)] {
            assert!(password_ok(good), "{good}");
        }
        for bad in [
            "",
            "med mellanslag",
            "rad\nbgp",
            "c\"itat",
            "c'itat",
            "å",
            "tab\t",
            &"x".repeat(81),
        ] {
            assert!(!password_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn communities_tolkas() {
        assert_eq!(community_of("65001:100"), Some(65001 << 16 | 100));
        assert_eq!(community_of("65535:65281"), community_of("no-export"));
        for bad in ["", "1", "1:2:3", "70000:1", "a:1", "+1:2", "no-export x"] {
            assert_eq!(community_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn konfigurationen_och_modellen_tolkar_lika() {
        let rules = [
            Rule {
                action: Action::Deny,
                prefixes: vec![p("10.1.0.7/16", 24, 0), p("fd00:1::/64", 0, 0)],
                ..Rule::default()
            },
            Rule {
                community: "65002:1".into(),
                local_pref: Some(200),
                med: Some(5),
                prepend: 2,
                set_communities: vec!["65001:7".into(), "no-export".into(), "x".into()],
                additive: true,
                ..Rule::default()
            },
        ];
        assert_eq!(
            config("NL-1-IN", &rules, false, 65001),
            "ip prefix-list NL-1-IN-10 seq 5 permit 10.1.0.0/16 ge 24\nroute-map NL-1-IN deny 10\n \
             match ip address prefix-list NL-1-IN-10\nexit\n\
             bgp community-list standard NL-1-IN-20-C seq 5 permit 65002:1\nroute-map NL-1-IN permit 20\n \
             match community NL-1-IN-20-C\n set local-preference 200\n set metric 5\n \
             set as-path prepend 65001 65001\n set community 65001:7 no-export additive\nexit\n"
        );
        assert!(
            config("N", &rules, true, 1)
                .starts_with("ipv6 prefix-list N-10 seq 5 permit fd00:1::/64\nroute-map N deny 10\n")
        );
        let net = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut a = attrs();
        // /24 och längre nekas, /16 går vidare och matchar ingen regel.
        assert!(!apply(&rules, 65001, net("10.1.2.0"), 24, &mut a));
        assert!(!apply(&rules, 65001, net("10.1.0.0"), 16, &mut a));
        assert_eq!(a, attrs());
        a.communities.insert(community_of("65002:1").unwrap());
        assert!(apply(&rules, 65001, net("10.9.0.0"), 24, &mut a));
        assert_eq!(
            (a.local_pref, a.med, a.as_path.clone()),
            (200, Some(5), vec![65001, 65001, 65002])
        );
        assert_eq!(a.communities.len(), 3);
        assert!(a.may_send(false) && !a.may_send(true));
        assert!(apply(&[], 1, net("10.0.0.0"), 8, &mut a));
    }

    #[test]
    fn regler_i_fel_familj_nekar_allt_och_le_begransar() {
        let only6 = [Rule {
            prefixes: vec![p("fd00::/16", 0, 64)],
            ..Rule::default()
        }];
        assert_eq!(config("N", &only6, false, 1), "route-map N deny 65535\nexit\n");
        let mut a = attrs();
        assert!(!apply(&only6, 1, "10.0.0.0".parse().unwrap(), 8, &mut a));
        assert!(apply(&only6, 1, "fd00:1::".parse().unwrap(), 64, &mut a));
        assert!(!apply(&only6, 1, "fd00:1::1".parse().unwrap(), 128, &mut a));
        for bad in [p("10.0.0.0/24", 24, 0), p("10.0.0.0/8", 24, 16), p("x", 0, 0)] {
            assert!(prefix(&bad).is_none(), "{bad:?}");
        }
    }
}
