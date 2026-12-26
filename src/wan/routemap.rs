//! `route-map` för policybaserad routing: `match` och `set` som i IOS, på
//! gränssnitt med `ip policy route-map`. Kommandona finns i
//! `crate::ios::routemap`; BGP:s route-maps (per granne) är något annat och
//! finns i [`crate::bgppol`].
//!
//! Klausulerna blir regler i samma kedja som [`super::PolicyRule`]:
//! `ip rule` från prioritet [`PRIO_ROUTEMAP`], i gränssnittets ordning och
//! sedan klausulernas. `set ip next-hop` går före routingtabellen,
//! `set ip default next-hop` bara när tabellen saknar en mer specifik rutt,
//! `set interface Null0` kastar, och `deny` (eller inget `set`) ger vanlig
//! routing.
//!
//! # Access-listor
//!
//! `match ip address NAMN` sparas med namnet. [`from_acl`] gör raderna i listan
//! (`crate::acl`) till en [`Condition`] var, i listans ordning. En `deny`-rad
//! betyder att paketet går vidare till nästa lista eller klausul, och det som
//! inget `permit` träffar gör detsamma (det underförstådda `deny any` behövs
//! inte). `ip rule` kan inte uttrycka allt en lista kan ([`unusable`]): en
//! sådan klausul används inte alls, och valideringen säger varför.

use serde::{Deserialize, Serialize};

use crate::acl;
use crate::model::Node;

/// Route-mapens första prioritet i `ip rule`, före länkarnas märken och
/// reglerna.
pub const PRIO_ROUTEMAP: u32 = 1000;
/// Högsta antalet rader route-mapsen får bli tillsammans.
pub const MAX_ENTRIES: usize = super::MAX_TABLES as usize - super::MAX_RULES;
/// Högsta längden på ett namn.
pub const MAX_NAME: usize = 32;

/// En route-map med sina klausuler.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct RouteMap {
    pub name: String,
    #[serde(default)]
    pub clauses: Vec<Clause>,
}

/// `route-map NAMN permit|deny SEQ`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Clause {
    pub seq: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deny: bool,
    /// `match ip address`: någon av listorna.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_address: Vec<String>,
    /// `match dscp`: något av värdena.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_dscp: Vec<u8>,
    /// `set ip next-hop`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_hop: String,
    /// `set ip default next-hop`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_next_hop: String,
    /// `set interface Null0`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub null0: bool,
}

/// `ip policy route-map NAMN` på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct IfPolicy {
    pub iface: String,
    pub map: String,
}

/// En rad i en access-lista som villkor. Tomma fält och 0 träffar allt;
/// adresser är `adress` eller `adress/längd` (IPv4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub permit: bool,
    pub src: String,
    pub dst: String,
    /// `tcp`, `udp`, `icmp` eller tomt.
    pub proto: String,
    /// (första, sista) port; (0, 0) är alla.
    pub sport: (u16, u16),
    pub dport: (u16, u16),
}

impl Default for Condition {
    fn default() -> Self {
        Condition {
            permit: true,
            src: String::new(),
            dst: String::new(),
            proto: String::new(),
            sport: (0, 0),
            dport: (0, 0),
        }
    }
}

/// Raderna i nodens access-lista som villkor. `None` = listan saknas eller går
/// inte att uttrycka (se [`unusable`]).
pub fn access_list(n: &Node, name: &str) -> Option<Vec<Condition>> {
    from_acl(acl::find(n, name)?).ok()
}

/// Varför listan finns men inte går att använda i en route-map.
fn unusable(n: &Node, name: &str) -> Option<String> {
    from_acl(acl::find(n, name)?).err()
}

/// Nätet för en adress med wildcard-mask, om masken är ett vanligt prefix.
fn network(a: &acl::Addr) -> Option<String> {
    if a.is_any() {
        return Some(String::new());
    }
    let mask = !u32::from(a.wild);
    (mask.leading_ones() + mask.trailing_zeros() == 32).then(|| {
        let ip = std::net::Ipv4Addr::from(u32::from(a.ip) & mask);
        format!("{ip}/{}", mask.leading_ones())
    })
}

/// Portintervallen (första, sista) som operatorn släpper fram.
fn port_ranges(p: Option<&acl::Ports>) -> Vec<(u16, u16)> {
    use acl::Ports::{Eq, Gt, Lt, Neq, Range};
    match p {
        None => vec![(0, 0)],
        Some(Eq(v)) => v.iter().map(|p| (*p, *p)).collect(),
        Some(Gt(n)) => n.checked_add(1).map(|a| (a, u16::MAX)).into_iter().collect(),
        Some(Lt(n)) => (*n > 1).then(|| (1, n - 1)).into_iter().collect(),
        Some(Range(a, b)) => vec![((*a).max(1), *b)],
        Some(Neq(v)) => {
            let mut v = v.clone();
            v.sort_unstable();
            let mut out = Vec::new();
            let mut from = 1u32;
            for p in v {
                if u32::from(p) > from {
                    out.push((from as u16, p - 1));
                }
                from = from.max(u32::from(p) + 1);
            }
            if from <= u32::from(u16::MAX) {
                out.push((from as u16, u16::MAX));
            }
            out
        }
    }
}

/// Access-listan som villkor för `ip rule`, eller vad som inte går.
pub fn from_acl(a: &acl::Acl) -> Result<Vec<Condition>, String> {
    let mut out = Vec::new();
    for e in a.entries.iter().filter(|e| e.action != acl::Action::Remark) {
        let cannot = |what: &str| Err(format!("rad {} använder {what}", e.seq));
        let (Some(src), Some(dst)) = (network(&e.src), network(&e.dst)) else {
            return cannot("en wildcard-mask som inte är ett nät");
        };
        if e.established {
            return cannot("established");
        }
        if e.icmp.is_some() {
            return cannot("en ICMP-typ");
        }
        if e.dscp.is_some() {
            return cannot("DSCP (skriv match ip dscp i klausulen)");
        }
        let proto = match e.proto {
            0 => "",
            1 => "icmp",
            6 => "tcp",
            17 => "udp",
            _ => return cannot("ett annat protokoll än tcp, udp och icmp"),
        };
        for sport in port_ranges(e.src_port.as_ref()) {
            for dport in port_ranges(e.dst_port.as_ref()) {
                out.push(Condition {
                    permit: e.action == acl::Action::Permit,
                    src: src.clone(),
                    dst: dst.clone(),
                    proto: proto.into(),
                    sport,
                    dport,
                });
            }
        }
    }
    Ok(out)
}

/// Får namnet stå för en route-map eller en access-lista?
pub fn name_ok(s: &str) -> bool {
    (1..=MAX_NAME).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// Vad en rad gör med paketet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Nästa hopp före routingtabellen.
    NextHop,
    /// Nästa hopp när tabellen bara har standardrutten.
    DefaultHop,
    /// Vanlig routing.
    Ordinary,
    Drop,
    /// `deny` i listan: hoppa till nästa klausul (prioriteten).
    Skip(u32),
}

/// En rad ur en klausul, för ett gränssnitt och ett villkor.
#[derive(Clone, Debug)]
pub struct Entry {
    pub prio: u32,
    /// Klausulens nummer i noden, för nft-kedjan.
    pub chain: usize,
    pub map: String,
    pub seq: u16,
    pub iface: String,
    pub cond: Condition,
    pub dscp: Option<u8>,
    pub kind: Kind,
    /// Nästa hopp (IPv4), eller tomt.
    pub via: String,
}

/// Klausulens villkor, en grupp per lista, eller `None` när en lista saknas.
fn conditions(n: &Node, c: &Clause) -> Option<Vec<Vec<Condition>>> {
    if c.match_address.is_empty() {
        return Some(vec![vec![Condition::default()]]);
    }
    c.match_address.iter().map(|list| access_list(n, list)).collect()
}

/// Raderna för nodens `ip policy`, i den ordning de provas. Klausuler med en
/// lista som saknas, och det som inte ryms, utelämnas.
pub fn expand(n: &Node) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let mut chain = 0;
    for p in &n.ns.ip_policy {
        let Some(map) = n.ns.route_maps.iter().find(|m| m.name == p.map) else {
            continue;
        };
        let mut clauses: Vec<&Clause> = map.clauses.iter().collect();
        clauses.sort_by_key(|c| c.seq);
        for c in clauses {
            let Some(lists) = conditions(n, c) else { continue };
            let dscps: Vec<Option<u8>> = if c.match_dscp.is_empty() {
                vec![None]
            } else {
                c.match_dscp
                    .iter()
                    .copied()
                    .filter(|d| *d <= 63)
                    .map(Some)
                    .collect()
            };
            let via = |s: &str| {
                s.parse::<std::net::Ipv4Addr>()
                    .map_or_else(|_| String::new(), |a| a.to_string())
            };
            let (kind, hop) = if c.deny {
                (Kind::Ordinary, String::new())
            } else if c.null0 {
                (Kind::Drop, String::new())
            } else if !via(&c.next_hop).is_empty() {
                (Kind::NextHop, via(&c.next_hop))
            } else if !via(&c.default_next_hop).is_empty() {
                (Kind::DefaultHop, via(&c.default_next_hop))
            } else {
                (Kind::Ordinary, String::new())
            };
            // Klausulen byggs hel eller inte alls.
            if out.len() + lists.iter().map(Vec::len).sum::<usize>() * dscps.len() > MAX_ENTRIES {
                return out;
            }
            // En `deny` i en lista går vidare till nästa lista, så varje lista
            // är sin egen kedja.
            for conds in &lists {
                let start = out.len();
                for cond in conds {
                    for &dscp in &dscps {
                        out.push(Entry {
                            prio: PRIO_ROUTEMAP + out.len() as u32,
                            chain,
                            map: map.name.clone(),
                            seq: c.seq,
                            iface: p.iface.clone(),
                            cond: cond.clone(),
                            dscp,
                            kind: if cond.permit { kind } else { Kind::Skip(0) },
                            via: if cond.permit { hop.clone() } else { String::new() },
                        });
                    }
                }
                let next = PRIO_ROUTEMAP + out.len() as u32;
                for e in &mut out[start..] {
                    if let Kind::Skip(to) = &mut e.kind {
                        *to = next;
                    }
                }
                chain += 1;
            }
        }
    }
    out
}

/// Fel (`true`) och varningar om route-mapsen.
pub(super) fn problems(
    n: &Node,
    ifaces: &[(String, String, Vec<String>)],
    push: &mut dyn FnMut(bool, String),
) {
    let name = &n.name;
    for p in &n.ns.ip_policy {
        if !ifaces.iter().any(|i| i.0 == p.iface) {
            push(
                true,
                format!("`{name}` har ip policy på {}, som inte finns.", p.iface),
            );
        }
        if !n.ns.route_maps.iter().any(|m| m.name == p.map) {
            push(
                false,
                format!("`{name}` använder route-map {}, som inte finns.", p.map),
            );
        }
    }
    let nets: Vec<(std::net::IpAddr, u8)> = ifaces
        .iter()
        .flat_map(|i| &i.2)
        .filter_map(|a| super::prefix(a).flatten())
        .collect();
    for m in &n.ns.route_maps {
        if !name_ok(&m.name) {
            push(true, format!("`{name}` har en route-map med ett ogiltigt namn."));
            continue;
        }
        for c in &m.clauses {
            let at = format!("route-map {} {} i `{name}`", m.name, c.seq);
            for list in &c.match_address {
                if let Some(why) = unusable(n, list) {
                    push(
                        false,
                        format!(
                            "{at}: access-listan {list} går inte att använda här ({why}), så klausulen används inte."
                        ),
                    );
                } else if access_list(n, list).is_none() {
                    push(
                        false,
                        format!("{at}: access-listan {list} finns inte, så klausulen används inte."),
                    );
                }
            }
            for hop in [&c.next_hop, &c.default_next_hop] {
                if hop.is_empty() {
                    continue;
                }
                let Ok(ip) = hop.parse::<std::net::Ipv4Addr>() else {
                    push(true, format!("{at}: nästa hopp ska vara en IPv4-adress."));
                    continue;
                };
                if nets.iter().any(|net| net.0 == ip) {
                    push(true, format!("{at}: nästa hopp {ip} är routerns egen adress."));
                } else if !nets.is_empty() && !nets.iter().any(|net| super::within(*net, ip.into())) {
                    push(
                        false,
                        format!("{at}: nästa hopp {ip} ligger inte på något anslutet nät."),
                    );
                }
            }
        }
    }
    if expand(n).len() >= MAX_ENTRIES {
        push(
            false,
            format!("Route-mapsen i `{name}` blir för många rader; de sista används inte."),
        );
    }
}
