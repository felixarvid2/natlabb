//! BFD (Bidirectional Forwarding Detection) med FRR:s `bfdd`: upptäcker på
//! under en sekund att vägen till en OSPF-, IS-IS- eller BGP-granne är bruten,
//! även när gränssnittet är kvar uppe (till exempel genom en switch).
//!
//! BFD slås på per OSPF-gränssnitt (`OspfIface::bfd`), per BGP-granne
//! (`BgpNeighbor::bfd`) och per IS-IS-gränssnitt (`IsisIface::bfd`). Tiderna
//! ligger i en profil per router ([`Bfd`]): hur ofta paketen skickas och hur
//! många som får utebli. Båda ändar måste ha BFD på, annars blir det ingen
//! session.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::frr;
use crate::model::{Node, NodeId, Topology};

/// Profilens namn i FRR.
pub const PROFILE: &str = "natlabb";
pub const DEFAULT_INTERVAL: u16 = 300;
pub const DEFAULT_MULTIPLIER: u8 = 3;
pub const MIN_INTERVAL: u16 = 50;
pub const MAX_INTERVAL: u16 = 60_000;
pub const MIN_MULTIPLIER: u8 = 2;

/// BFD-tiderna i en router. Utelämnad profil = standardtiderna.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Default)]
pub struct Bfd {
    /// Millisekunder mellan paketen. 0 = 300.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub interval: u16,
    /// Antal uteblivna paket innan grannen räknas borta. 0 = 3.
    #[serde(default, skip_serializing_if = "is_zero8")]
    pub multiplier: u8,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

fn is_zero8(v: &u8) -> bool {
    *v == 0
}

impl Bfd {
    /// (millisekunder, antal), inom de gränser FRR tar.
    pub fn timers(self) -> (u16, u8) {
        let i = match self.interval {
            0 => DEFAULT_INTERVAL,
            i => i.clamp(MIN_INTERVAL, MAX_INTERVAL),
        };
        let m = match self.multiplier {
            0 => DEFAULT_MULTIPLIER,
            m => m.max(MIN_MULTIPLIER),
        };
        (i, m)
    }

    /// Hur länge det tar att märka ett avbrott, i sekunder.
    pub fn detect_secs(self) -> f64 {
        let (i, m) = self.timers();
        f64::from(i) * f64::from(m) / 1000.0
    }
}

/// Nodens profil, standardtiderna om ingen är angiven.
pub fn profile(n: &Node) -> Bfd {
    n.ns.routing.bfd.unwrap_or_default()
}

/// Har någon granne eller något gränssnitt BFD?
pub fn used(n: &Node) -> bool {
    let ospf = crate::vrf::instances(n).into_iter().any(|(_, o, b)| {
        o.is_some_and(|o| o.ifaces.iter().any(|i| i.bfd && !i.passive))
            || b.is_some_and(|b| b.neighbors.iter().any(|x| x.bfd))
    });
    ospf || crate::isis::of(n).is_some_and(|i| i.ifaces.iter().any(|x| x.bfd && !x.passive))
}

/// `bfdd.conf`. `None` utan BFD. `debug bfd peer` gör att loggen får orsaken
/// när en session går ner, även sedan sessionen tagits bort.
pub fn conf(n: &Node) -> Option<String> {
    if !used(n) {
        return None;
    }
    let name: String = n
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let (interval, multiplier) = profile(n).timers();
    Some(format!(
        "! Nätlabb: BFD på {name}.\nhostname {name}\ndebug bfd peer\nbfd\n profile {PROFILE}\n  \
         detect-multiplier {multiplier}\n  receive-interval {interval}\n  transmit-interval {interval}\n \
         exit\nexit\n"
    ))
}

// ------------------------------------------------------------------ live

/// Skriptet som frågar nodens `bfdd` om sessionerna och tar de senaste
/// tillståndsbytena ur loggen. `$1` är katalogen.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser BFD-sessionerna från nodens bfdd.
VTYSH_PAGER=cat vtysh --vty_socket "$1" -c "show bfd peers json"
echo "--- logg ---"
grep -F "state-change:" "$1/bfdd.log" 2>/dev/null | tail -n 50
true
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    ["sh", "-c", show_script(), frr::SHOW_NAME, &frr::node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// En BFD-session.
#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Session {
    /// Grannens adress.
    pub peer: String,
    pub iface: String,
    /// VRF:en, tom för den vanliga.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vrf: String,
    pub up: bool,
    /// Sekunder sedan sessionen gick upp. 0 när den är nere.
    pub uptime: u64,
    /// Varför sessionen senast gick ner, tom om den aldrig gjort det.
    pub reason: String,
}

/// FRR:s orsak på svenska.
fn reason_text(s: &str) -> String {
    match s {
        "control-expired" | "control detection time expired" => "inga paket kom från grannen i tid",
        "neighbor-down" | "neighbor signaled session down" => "grannen meddelade att sessionen gick ner",
        "admin-down" | "administratively down" => "stängd med flit",
        "echo-failed" | "echo function failed" => "ekofunktionen misslyckades",
        "forwarding-reset" | "forwarding plane reset" => "vidarebefordringen startades om",
        "path-down" | "path down" => "vägen är nere",
        other => other,
    }
    .to_string()
}

/// Ett `nyckel:värde` i loggens klammer.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    // Klammern efter `state-change:`, inte loggradens meddelandekod före.
    let inside = line.split_once("state-change:")?.1.split_once('[')?.1;
    inside
        .split(']')
        .next()?
        .split_whitespace()
        .find_map(|w| w.strip_prefix(key)?.strip_prefix(':'))
}

/// Tolkar utskriften av [`show_script`]. En session som OSPF har tagit bort
/// finns bara i loggen och visas som nere.
pub fn parse_show(out: &str) -> Vec<Session> {
    let (json, log) = out.split_once("--- logg ---").unwrap_or((out, ""));
    // Senaste orsaken till att gå ner, per (granne, VRF).
    let mut lost: BTreeMap<(String, String), (String, String)> = BTreeMap::new();
    for line in log.lines().filter(|l| l.contains("-> down")) {
        let Some(peer) = field(line, "peer") else {
            continue;
        };
        let vrf = match field(line, "vrf") {
            Some("default") | None => "",
            Some(v) => v,
        };
        let reason = line.split_once("reason:").map_or("", |x| x.1.trim());
        lost.insert(
            (peer.to_string(), vrf.to_string()),
            (
                field(line, "ifname").unwrap_or_default().to_string(),
                reason_text(reason),
            ),
        );
    }
    let mut list: Vec<Session> = json
        .find('[')
        .and_then(|at| {
            serde_json::Deserializer::from_str(&json[at..])
                .into_iter::<Vec<serde_json::Value>>()
                .next()?
                .ok()
        })
        .unwrap_or_default()
        .iter()
        .filter_map(|p| {
            let text = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            let peer = p["peer"].as_str()?.to_string();
            let vrf = match p["vrf"].as_str() {
                Some("default") | None => String::new(),
                Some(v) => v.to_string(),
            };
            let up = p["status"] == "up";
            let reason = lost
                .remove(&(peer.clone(), vrf.clone()))
                .map(|x| x.1)
                .unwrap_or_else(|| match text("diagnostic").as_str() {
                    "ok" | "" => String::new(),
                    d => reason_text(d),
                });
            Some(Session {
                iface: text("interface"),
                uptime: if up { p["uptime"].as_u64().unwrap_or(0) } else { 0 },
                peer,
                vrf,
                up,
                reason,
            })
        })
        .collect();
    list.extend(lost.into_iter().map(|((peer, vrf), (iface, reason))| Session {
        peer,
        vrf,
        iface,
        reason,
        ..Session::default()
    }));
    list.sort_by(|a, b| (&a.vrf, &a.peer).cmp(&(&b.vrf, &b.peer)));
    list
}

// ------------------------------------------------------------------ kontroll

/// Varningar om BFD: tider utanför gränserna och BFD bara i ena änden.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        if let Some(b) = n.ns.routing.bfd {
            let name = &n.name;
            if b.interval != 0 && !(MIN_INTERVAL..=MAX_INTERVAL).contains(&b.interval) {
                out.push((
                    n.id,
                    format!("BFD-tiden i {name} ska vara {MIN_INTERVAL}-{MAX_INTERVAL} ms."),
                ));
            }
            if b.multiplier == 1 {
                out.push((
                    n.id,
                    format!("BFD i {name} behöver minst {MIN_MULTIPLIER} uteblivna paket."),
                ));
            }
        }
        for (_, o, b) in crate::vrf::instances(n) {
            // BGP: grannen måste också ha BFD mot oss.
            for x in b.iter().flat_map(|b| &b.neighbors) {
                let Some((other, _)) = frr::bgp_address(&x.address).and_then(|ip| frr::owner_of(t, ip))
                else {
                    continue;
                };
                let back = crate::vrf::bgp_instances(other)
                    .flat_map(|b| &b.neighbors)
                    .filter(|y| {
                        frr::bgp_address(&y.address)
                            .and_then(|ip| frr::owner_of(t, ip))
                            .is_some_and(|(m, _)| m.id == n.id)
                    })
                    .collect::<Vec<_>>();
                if x.bfd && !back.is_empty() && !back.iter().any(|y| y.bfd) {
                    out.push((
                        n.id,
                        format!(
                            "{} har BFD mot BGP-grannen {} men {} har det inte tillbaka, så det blir ingen session.",
                            n.name, x.address, other.name
                        ),
                    ));
                }
            }
            for i in o.iter().flat_map(|o| &o.ifaces).filter(|i| i.bfd) {
                if i.passive {
                    out.push((
                        n.id,
                        format!(
                            "BFD på {} i {} gör inget: gränssnittet är passivt.",
                            i.iface, n.name
                        ),
                    ));
                }
            }
        }
    }
    out.extend(one_sided(t));
    out
}

/// OSPF- och IS-IS-grannar på samma nät där bara ena har BFD.
fn one_sided(t: &Topology) -> Vec<(NodeId, String)> {
    // (nät, protokoll) -> (nod, har BFD)
    let mut nets: BTreeMap<(usize, &str), Vec<(NodeId, bool)>> = BTreeMap::new();
    for (i, seg) in crate::addressing::l2_segments(t).iter().enumerate() {
        for &(link, node, vid) in &seg.ends {
            let Some(n) = t.node(node) else { continue };
            let Some((me, peer)) = t.link(link).and_then(|l| l.ends_for(node)) else {
                continue;
            };
            let Some(p) = t.placement(me, peer) else { continue };
            let name = vid.map_or_else(|| p.ifname.clone(), |v| format!("{}.{v}", p.ifname));
            let ospf = crate::vrf::instances(n)
                .into_iter()
                .filter_map(|x| x.1)
                .flat_map(|o| &o.ifaces)
                .find(|x| x.iface.trim() == name && !x.passive);
            if let Some(x) = ospf {
                nets.entry((i, "OSPF")).or_default().push((node, x.bfd));
            }
            let isis = crate::isis::of(n)
                .into_iter()
                .flat_map(|x| &x.ifaces)
                .find(|x| x.iface.trim() == name && !x.passive);
            if let Some(x) = isis {
                nets.entry((i, "IS-IS")).or_default().push((node, x.bfd));
            }
        }
    }
    let name = |id: NodeId| t.node(id).map_or("?", |n| n.name.as_str()).to_string();
    nets.into_iter()
        .filter_map(|((_, protocol), ends)| {
            let with = ends.iter().find(|e| e.1)?.0;
            let without = ends.iter().find(|e| !e.1)?.0;
            Some((
                with,
                format!(
                    "{} har BFD i {protocol} men {} på samma nät har det inte, så det blir ingen session.",
                    name(with),
                    name(without)
                ),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests;
