//! PIM-SM (bara IPv4) med FRR:s `pimd`: multicast mellan routrar, med en fast
//! RP (rendezvous point) och IGMP mot datorerna. Utan `pimd` startar resten
//! av routingen ändå.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::frr::{self, iface_name_ok};
use crate::model::{Node, NodeId, Topology};
use crate::validate::Severity;

pub const DEFAULT_RANGE: &str = "224.0.0.0/4";

fn yes() -> bool {
    true
}

/// PIM-inställningarna för en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Pim {
    /// RP-adressen: en adress på någon av routrarna.
    #[serde(default)]
    pub rp: String,
    /// Grupperna RP:n har (tom = alla).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub range: String,
    /// Gränssnitten med PIM. Tom = alla med en IPv4-adress.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<PimIface>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PimIface {
    pub iface: String,
    /// IGMP: gränssnittet kan ha mottagare.
    #[serde(default = "yes")]
    pub igmp: bool,
}

pub fn of(n: &Node) -> Option<&Pim> {
    n.ns.routing.pim.as_ref().filter(|_| n.creates_netns())
}

pub fn rp(p: &Pim) -> Option<Ipv4Addr> {
    p.rp.trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|a| !a.is_unspecified() && !a.is_multicast() && !a.is_loopback() && !a.is_broadcast())
}

/// Gruppområdet som `adress/längd` inom 224.0.0.0/4.
pub fn range(p: &Pim) -> Option<String> {
    let s = p.range.trim();
    if s.is_empty() {
        return Some(DEFAULT_RANGE.into());
    }
    let (a, len) = s.split_once('/')?;
    let a: Ipv4Addr = a.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    if !a.is_multicast() || !(4..=32).contains(&len) {
        return None;
    }
    let net = u32::from(a) & (u32::MAX << (32 - len));
    Some(format!("{}/{len}", Ipv4Addr::from(net)))
}

fn v4(addrs: &[String]) -> impl Iterator<Item = Ipv4Addr> {
    addrs
        .iter()
        .filter_map(|a| a.split('/').next().and_then(|a| a.trim().parse().ok()))
}

/// Gränssnitten som får PIM: (namn, IGMP).
pub fn ifaces(t: &Topology, n: &Node) -> Vec<(String, bool)> {
    let Some(p) = of(n) else { return Vec::new() };
    let have = frr::interfaces(t, n);
    if p.ifaces.is_empty() {
        return have
            .into_iter()
            .filter(|(_, a)| v4(a).next().is_some())
            .map(|(name, _)| (name, true))
            .collect();
    }
    let mut seen = BTreeSet::new();
    p.ifaces
        .iter()
        .map(|i| (i.iface.trim().to_string(), i.igmp))
        .filter(|(name, _)| {
            iface_name_ok(name) && have.iter().any(|h| &h.0 == name) && seen.insert(name.clone())
        })
        .collect()
}

/// `pimd.conf`, eller `None` utan PIM.
pub fn conf(t: &Topology, n: &Node) -> Option<String> {
    let p = of(n)?;
    let name: String = n
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let mut out = format!("! Nätlabb: PIM på {name}.\nhostname {name}\n");
    if let (Some(rp), Some(range)) = (rp(p), range(p)) {
        out.push_str(&format!("ip pim rp {rp} {range}\n"));
    }
    for (i, igmp) in ifaces(t, n) {
        // Korta tider, så att labbet reagerar fort.
        out.push_str(&format!("interface {i}\n ip pim\n ip pim hello 5\n"));
        if igmp {
            out.push_str(" ip igmp\n ip igmp query-interval 15\n ip igmp query-max-response-time 50\n");
        }
        out.push_str("exit\n");
    }
    Some(out)
}

// ------------------------------------------------------------------ live

pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser PIM-läget från nodens pimd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show ip pim neighbor json" -c "show ip pim rp-info json" -c "show ip igmp groups json" -c "show ip mroute json"
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    ["sh", "-c", show_script(), frr::SHOW_NAME, &frr::node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// PIM-läget i en router, som rader i klartext.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PimLive {
    /// `"eth0 10.0.0.2"`
    pub neighbors: Vec<String>,
    /// `"10.0.0.1 för 224.0.0.0/4"`, med `(den här routern)` om det är den.
    pub rp: Vec<String>,
    /// `"239.1.1.1 på eth1"`
    pub groups: Vec<String>,
    /// `"(10.0.0.5, 239.1.1.1) in eth0 ut eth1, eth2"`
    pub mroutes: Vec<String>,
}

fn entries(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}

/// Tolkar utskriften av [`show_script`]: fyra JSON-dokument i ordning.
pub fn parse_show(out: &str) -> PimLive {
    let mut live = PimLive::default();
    let Some(start) = out.find('{') else {
        return live;
    };
    let docs: Vec<Value> = serde_json::Deserializer::from_str(&out[start..])
        .into_iter::<Value>()
        .map_while(Result::ok)
        .collect();
    // Grannar: {"eth0": {"10.0.0.2": {..}}}
    for (iface, peers) in docs.first().into_iter().flat_map(entries) {
        for (addr, p) in entries(peers) {
            if p.is_object() {
                live.neighbors.push(format!("{iface} {addr}"));
            }
        }
    }
    // RP: {"10.0.0.1": [{"rpAddress":..,"group":..,"iAmRP":true}]}
    for (addr, list) in docs.get(1).into_iter().flat_map(entries) {
        for e in list.as_array().into_iter().flatten() {
            let group = e["group"].as_str().unwrap_or("?");
            let me = if e["iAmRP"].as_bool() == Some(true) {
                " (den här routern)"
            } else {
                ""
            };
            live.rp.push(format!("{addr} för {group}{me}"));
        }
    }
    // IGMP: {"totalGroups":1, "eth1": {.., "groups": [{"group":..}]}}
    for (iface, v) in docs.get(2).into_iter().flat_map(entries) {
        for g in v["groups"].as_array().into_iter().flatten() {
            if let Some(g) = g["group"].as_str() {
                live.groups.push(format!("{g} på {iface}"));
            }
        }
    }
    // mroute: {"239.1.1.1": {"10.0.0.5": {"iif":"eth0","oil":{"eth1":{..}}}}}
    for (group, sources) in docs.get(3).into_iter().flat_map(entries) {
        for (source, r) in entries(sources) {
            if !r.is_object() {
                continue;
            }
            let oil: Vec<&str> = entries(&r["oil"]).map(|(k, _)| k.as_str()).collect();
            let oil = if oil.is_empty() {
                "ingenstans".to_string()
            } else {
                oil.join(", ")
            };
            live.mroutes.push(format!(
                "({source}, {group}) in {} ut {oil}",
                r["iif"].as_str().unwrap_or("?")
            ));
        }
    }
    for v in [
        &mut live.neighbors,
        &mut live.rp,
        &mut live.groups,
        &mut live.mroutes,
    ] {
        v.sort();
    }
    live
}

// ------------------------------------------------------------------ kontroll

/// Fel och varningar om PIM. `t` är ritningen med alla kablar.
pub fn problems(t: &Topology) -> Vec<(Severity, NodeId, String)> {
    let mut out = Vec::new();
    let owned: BTreeSet<Ipv4Addr> = t
        .nodes
        .iter()
        .filter(|n| of(n).is_some())
        .flat_map(|n| frr::interfaces(t, n))
        .flat_map(|(_, a)| v4(&a).collect::<Vec<_>>())
        .collect();
    let mut rps: BTreeSet<(Ipv4Addr, String)> = BTreeSet::new();
    let routers = t.nodes.iter().filter(|n| of(n).is_some()).count();
    for n in &t.nodes {
        let Some(p) = &n.ns.routing.pim else { continue };
        let name = &n.name;
        let mut push = |s: Severity, m: String| out.push((s, n.id, m));
        if !n.creates_netns() {
            push(
                Severity::Error,
                format!("PIM kräver en router med egen namnrymd, inte `{name}`."),
            );
            continue;
        }
        match rp(p) {
            None => push(
                Severity::Error,
                format!("PIM i `{name}` saknar en RP-adress (en adress på någon av routrarna)."),
            ),
            Some(a) if !owned.contains(&a) => push(
                Severity::Warning,
                format!("RP {a} i `{name}` är ingen adress på en router med PIM i ritningen."),
            ),
            Some(a) => {
                rps.insert((a, range(p).unwrap_or_default()));
            }
        }
        if range(p).is_none() {
            push(
                Severity::Error,
                format!(
                    "Gruppområdet \"{}\" i `{name}` ska vara t.ex. 239.0.0.0/8.",
                    p.range
                ),
            );
        }
        for i in &p.ifaces {
            if !frr::interfaces(t, n).iter().any(|h| h.0 == i.iface.trim()) {
                push(
                    Severity::Error,
                    format!("PIM i `{name}`: det finns inget gränssnitt {}.", i.iface),
                );
            }
        }
        if !n.ns.forwarding {
            push(
                Severity::Warning,
                format!("`{name}` kör PIM men vidarebefordrar inte trafik."),
            );
        }
        // Utan unicastrutter hittar PIM varken RP:n eller sändaren.
        let r = &n.ns.routing;
        let dynamic = r.ospf.is_some() || r.rip.is_some() || r.bgp.is_some() || r.isis.is_some();
        if routers > 1 && !dynamic && n.ns.routes.is_empty() {
            push(
                Severity::Warning,
                format!("`{name}` kör PIM utan unicastrutter: slå på OSPF eller lägg in statiska rutter."),
            );
        }
    }
    if rps.len() > 1
        && let Some(n) = t.nodes.iter().find(|n| of(n).is_some())
    {
        let ranges: BTreeSet<&String> = rps.iter().map(|r| &r.1).collect();
        if ranges.len() < rps.len() {
            out.push((
                Severity::Warning,
                n.id,
                "Routrarna pekar ut olika RP för samma grupper.".into(),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests;
