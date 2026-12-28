//! IS-IS med FRR:s `isisd`, i samma ramverk som OSPF (se [`crate::frr`]).
//!
//! En router har en NET-adress (area och system-id), en nivå (1, 2 eller båda)
//! och gränssnitt med egen nivå, metrik och passivt läge. Samma instans bär
//! IPv4 och IPv6 (IPv6 som egen topologi). Lösenordet skyddar både hello och
//! LSP:erna med MD5.
//!
//! Grannar på nivå 1 kräver samma area. En router på bara nivå 1 når andra
//! areor med en standardrutt mot närmaste router på båda nivåerna. FRR 8 för
//! **inte** över nivå 1-näten till nivå 2: andra areor lär sig bara de nät som
//! nivå 1-2-routrarna själva sitter i, och [`problems`] varnar för det.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::frr::{self, iface_name_ok};
use crate::model::{Node, NodeId, Topology};

/// Instansens namn i FRR.
pub const TAG: &str = "natlabb";
pub const DEFAULT_AREA: &str = "49.0001";
pub const DEFAULT_METRIC: u32 = 10;
pub const MAX_METRIC: u32 = 16_777_214;
const MAX_PASSWORD: usize = 64;

fn no(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

fn is_zero32(v: &u32) -> bool {
    *v == 0
}

/// IS-IS-inställningarna för en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Isis {
    /// Arean, t.ex. `49.0001`. Tom = `49.0001`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub area: String,
    /// System-id, t.ex. `0000.0000.0001`. Tomt = ur enhetens nummer.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub system_id: String,
    /// `1`, `2` eller tomt för båda.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<IsisIface>,
    /// Sekunder mellan hello (0 = FRR:s standard, 3). Grannen räknas borta
    /// efter fyra uteblivna.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub hello: u16,
    /// MD5-lösenord för hello och LSP:er. Tomt = inget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "no")]
    pub redistribute_connected: bool,
    #[serde(default, skip_serializing_if = "no")]
    pub redistribute_static: bool,
    /// Annonsera routerns standardrutt.
    #[serde(default, skip_serializing_if = "no")]
    pub default_originate: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct IsisIface {
    pub iface: String,
    /// `1`, `2` eller tomt för routerns nivå.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub level: String,
    /// 0 = 10.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub metric: u32,
    /// Näten annonseras men inga grannar söks.
    #[serde(default, skip_serializing_if = "no")]
    pub passive: bool,
    /// BFD mot grannarna på gränssnittet.
    #[serde(default, skip_serializing_if = "no")]
    pub bfd: bool,
}

/// Nivåerna (1, 2) som texten anger. Tomt = båda, fel = `None`.
pub fn levels(s: &str) -> Option<(bool, bool)> {
    match s.trim() {
        "" | "1-2" | "12" => Some((true, true)),
        "1" => Some((true, false)),
        "2" => Some((false, true)),
        _ => None,
    }
}

/// Routerns nivåer.
fn router_levels(i: &Isis) -> (bool, bool) {
    levels(&i.level).unwrap_or((true, true))
}

/// Gränssnittets nivåer: det egna valet inom routerns.
fn iface_levels(i: &Isis, x: &IsisIface) -> (bool, bool) {
    let r = router_levels(i);
    let c = levels(&x.level).unwrap_or((true, true));
    (r.0 && c.0, r.1 && c.1)
}

/// Arean i NET-form, `None` om den inte går att tolka.
pub fn area_of(s: &str) -> Option<String> {
    let s = if s.trim().is_empty() {
        DEFAULT_AREA
    } else {
        s.trim()
    };
    let parts: Vec<&str> = s.split('.').collect();
    let hex = |p: &&str| p.chars().all(|c| c.is_ascii_hexdigit());
    let first_ok = parts[0].len() == 2;
    let rest_ok = parts[1..].iter().all(|p| matches!(p.len(), 2 | 4));
    let bytes: usize = parts.iter().map(|p| p.len() / 2).sum();
    (first_ok && rest_ok && parts.iter().all(hex) && bytes <= 13).then(|| s.to_ascii_lowercase())
}

/// Det angivna system-id:t, annars ur enhetens nummer. `None` = ogiltigt.
pub fn system_id(n: &Node, i: &Isis) -> Option<String> {
    let s = i.system_id.trim();
    if s.is_empty() {
        let id = u64::from(n.id) + 1;
        return Some(format!("0000.{:04x}.{:04x}", (id >> 16) & 0xffff, id & 0xffff));
    }
    let parts: Vec<&str> = s.split('.').collect();
    (parts.len() == 3
        && parts
            .iter()
            .all(|p| p.len() == 4 && p.chars().all(|c| c.is_ascii_hexdigit())))
    .then(|| s.to_ascii_lowercase())
}

/// Får lösenordet stå i konfigurationen? Synliga ASCII-tecken utan blanksteg.
pub fn password_ok(s: &str) -> bool {
    s.len() <= MAX_PASSWORD && s.chars().all(|c| c.is_ascii_graphic())
}

/// IS-IS i en nod, om den kan köra det.
pub fn of(n: &Node) -> Option<&Isis> {
    n.ns.routing.isis.as_ref().filter(|_| n.creates_netns())
}

/// Gränssnitten som går att skriva: (val, har IPv4, har IPv6). Gränssnitt i en
/// VRF tas inte med.
fn used<'a>(t: &Topology, n: &Node, i: &'a Isis) -> Vec<(&'a IsisIface, bool, bool)> {
    let have = frr::interfaces_in(t, n, "");
    i.ifaces
        .iter()
        .filter(|x| iface_name_ok(x.iface.trim()))
        .filter_map(|x| {
            let (_, addrs) = have.iter().find(|h| h.0 == x.iface.trim())?;
            let v4 = addrs.iter().any(|a| frr::prefix_of(a).is_some());
            let v6 = !n.ns.disable_ipv6
                && (addrs
                    .iter()
                    .any(|a| frr::prefix6_of(a).is_some_and(|(ip, len)| !frr::is_link_local(ip) && len > 0))
                    // Kärnnätet för IPv6 med etiketter klarar sig med länklokala adresser.
                    || crate::mpls::loopback6(n).is_some()
                        && crate::mpls::core_ifaces(t, n).iter().any(|c| c == x.iface.trim()));
            (v4 || v6).then_some((x, v4, v6))
        })
        .collect()
}

/// Har noden en standardrutt att annonsera, för familjen?
fn has_default(n: &Node, v6: bool) -> bool {
    let gw = if v6 { &n.ns.gateway6 } else { &n.ns.gateway };
    let fits = |s: &str| s.trim().parse::<IpAddr>().is_ok_and(|a| a.is_ipv6() == v6);
    fits(gw)
        || n.ns.routes.iter().any(|r| {
            r.vrf.is_empty() && fits(&r.via) && matches!(r.dest.trim(), "default" | "0.0.0.0/0" | "::/0")
        })
}

/// `isisd.conf`. Bara värden som går att tolka skrivs. Tom om arean eller
/// system-id:t inte går att tolka, eller inga gränssnitt går att använda.
pub fn conf(t: &Topology, n: &Node) -> Option<String> {
    let i = of(n)?;
    let (area, id) = (area_of(&i.area)?, system_id(n, i)?);
    let ifaces = used(t, n, i);
    if ifaces.is_empty() {
        return None;
    }
    let name: String = n
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let password = (!i.password.is_empty() && password_ok(&i.password)).then_some(&i.password);
    let level_name = |l: (bool, bool)| match l {
        (true, false) => "level-1",
        (false, true) => "level-2-only",
        _ => "level-1-2",
    };
    let mut out = format!("! Nätlabb: IS-IS på {name}.\nhostname {name}\n");
    for (x, v4, v6) in &ifaces {
        out.push_str(&format!("interface {}\n", x.iface.trim()));
        if *v4 {
            out.push_str(&format!(" ip router isis {TAG}\n"));
        }
        if *v6 {
            out.push_str(&format!(" ipv6 router isis {TAG}\n"));
        }
        let l = iface_levels(i, x);
        if l != router_levels(i) && (l.0 || l.1) {
            out.push_str(&format!(" isis circuit-type {}\n", level_name(l)));
        }
        if x.metric > 0 {
            out.push_str(&format!(" isis metric {}\n", x.metric.min(MAX_METRIC)));
        }
        if x.passive {
            out.push_str(" isis passive\n");
        } else if x.bfd {
            out.push_str(&format!(" isis bfd\n isis bfd profile {}\n", crate::bfd::PROFILE));
        }
        if i.hello > 0 {
            out.push_str(&format!(
                " isis hello-interval {}\n isis hello-multiplier 4\n",
                i.hello.min(600)
            ));
        }
        if let Some(p) = password {
            out.push_str(&format!(" isis password md5 {p}\n"));
        }
        out.push_str("exit\n");
    }
    // EVPN:s och MPLS loopback annonseras i underlaget av sig själv.
    if crate::evpn::of(n).and_then(crate::evpn::loopback).is_some()
        || crate::mpls::underlay_loopback(n).is_some()
    {
        let six = match crate::mpls::loopback6(n) {
            Some(_) => format!(" ipv6 router isis {TAG}\n"),
            None => String::new(),
        };
        out.push_str(&format!(
            "interface lo\n ip router isis {TAG}\n{six} isis passive\nexit\n"
        ));
    }
    let (l1, l2) = router_levels(i);
    let (v4, v6) = (ifaces.iter().any(|x| x.1), ifaces.iter().any(|x| x.2));
    out.push_str(&format!("router isis {TAG}\n net {area}.{id}.00\n"));
    if !(l1 && l2) {
        out.push_str(&format!(" is-type {}\n", level_name((l1, l2))));
    }
    out.push_str(" metric-style wide\n");
    if v6 {
        out.push_str(" topology ipv6-unicast\n");
    }
    if let Some(p) = password {
        if l1 {
            out.push_str(&format!(" area-password md5 {p}\n"));
        }
        if l2 {
            out.push_str(&format!(" domain-password md5 {p}\n"));
        }
    }
    let each_level: Vec<&str> = [(l1, "level-1"), (l2, "level-2")]
        .iter()
        .filter(|x| x.0)
        .map(|x| x.1)
        .collect();
    for (on, family, six) in [(v4, "ipv4", false), (v6, "ipv6", true)] {
        if !on {
            continue;
        }
        for level in &each_level {
            if i.redistribute_connected {
                out.push_str(&format!(" redistribute {family} connected {level}\n"));
            }
            if i.redistribute_static {
                out.push_str(&format!(" redistribute {family} static {level}\n"));
            }
            if i.default_originate && has_default(n, six) {
                out.push_str(&format!(
                    " default-information originate {family} {level} always\n"
                ));
            }
        }
    }
    out.push_str(&crate::sr::isis_lines(t, n));
    out.push_str("exit\n");
    Some(out)
}

/// IS-IS med alla nodens gränssnitt som har en adress.
pub fn defaults(t: &Topology, n: &Node) -> Isis {
    Isis {
        ifaces: frr::interfaces_in(t, n, "")
            .into_iter()
            .filter(|(name, addrs)| iface_name_ok(name) && addrs.iter().any(|a| !a.trim().is_empty()))
            .map(|(iface, _)| IsisIface {
                iface,
                ..IsisIface::default()
            })
            .collect(),
        ..Isis::default()
    }
}

// ------------------------------------------------------------------ grannar

/// Skriptet som frågar nodens `isisd` om grannarna: `$1` är katalogen.
pub fn neighbors_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser IS-IS-grannarna från nodens isisd.
VTYSH_PAGER=cat exec vtysh --vty_socket "$1" -c "show isis neighbor json"
"#
}

pub fn neighbors_argv(node: &str) -> Vec<String> {
    [
        "sh",
        "-c",
        neighbors_script(),
        frr::SHOW_NAME,
        &frr::node_dir(node),
    ]
    .map(String::from)
    .to_vec()
}

/// En IS-IS-granne enligt `show isis neighbor json`.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    /// Grannens namn (dynamiskt värdnamn) eller system-id.
    pub system: String,
    /// Det egna gränssnittet.
    pub iface: String,
    pub level: u8,
    pub state: String,
}

/// Tolkar `show isis neighbor json`. Text före JSON hoppas över.
pub fn parse_neighbors(out: &str) -> Vec<Neighbor> {
    let Some(start) = out.find('{') else {
        return Vec::new();
    };
    let mut docs = serde_json::Deserializer::from_str(&out[start..]).into_iter::<serde_json::Value>();
    let Some(Ok(doc)) = docs.next() else {
        return Vec::new();
    };
    let mut list: Vec<Neighbor> = doc["areas"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|a| a["circuits"].as_array().into_iter().flatten())
        .filter_map(|c| {
            let text = |k: &str| c[k].as_str().unwrap_or_default().to_string();
            Some(Neighbor {
                system: c["adj"].as_str()?.to_string(),
                iface: text("interface"),
                level: c["level"].as_u64().unwrap_or(0) as u8,
                state: text("state"),
            })
        })
        .collect();
    list.sort_by(|a, b| (&a.iface, &a.system, a.level).cmp(&(&b.iface, &b.system, b.level)));
    list
}

// ------------------------------------------------------------------ kontroll

/// Varningar om IS-IS.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let mut ids: BTreeMap<String, &str> = BTreeMap::new();
    for n in &t.nodes {
        let Some(i) = &n.ns.routing.isis else { continue };
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "IS-IS kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        if area_of(&i.area).is_none() {
            warn(format!(
                "IS-IS-arean \"{}\" i {name} går inte att tolka (skriv t.ex. 49.0001), så IS-IS startas inte.",
                i.area.trim()
            ));
        }
        match system_id(n, i) {
            None => warn(format!(
                "System-id \"{}\" i {name} går inte att tolka (skriv t.ex. 0000.0000.0001), så IS-IS startas inte.",
                i.system_id.trim()
            )),
            Some(id) => {
                if let Some(other) = ids.insert(id.clone(), name) {
                    warn(format!(
                        "{name} och {other} har samma system-id ({id}). Ge dem olika."
                    ));
                }
            }
        }
        if levels(&i.level).is_none() {
            warn(format!("IS-IS-nivån i {name} ska vara 1, 2 eller tom för båda."));
        }
        if !password_ok(&i.password) {
            warn(format!(
                "IS-IS-lösenordet i {name} får bara ha synliga ASCII-tecken utan blanksteg (högst {MAX_PASSWORD}), så det utelämnas."
            ));
        }
        if i.ifaces.is_empty() {
            warn(format!(
                "IS-IS i {name} har inga gränssnitt. Välj vilka som ska delta."
            ));
        }
        let have = frr::interfaces(t, n);
        for x in &i.ifaces {
            let ifname = x.iface.trim();
            if !have.iter().any(|h| h.0 == ifname) {
                warn(format!(
                    "IS-IS i {name} pekar på gränssnittet \"{ifname}\", som inte finns."
                ));
            } else if !crate::vrf::of_iface(t, n, ifname).is_empty() {
                warn(format!(
                    "IS-IS stöds inte i VRF:er: {ifname} i {name} ligger i en, så det utelämnas."
                ));
            }
            if levels(&x.level).is_none() {
                warn(format!("Nivån på {ifname} i {name} ska vara 1, 2 eller tom."));
            } else if iface_levels(i, x) == (false, false) {
                warn(format!(
                    "Nivån på {ifname} i {name} finns inte i routern, så inga grannar söks där."
                ));
            }
        }
    }
    out.extend(level_problems(t));
    out
}

/// Nivå 1-nät som andra areor inte kan nå: nät hos en router på bara nivå 1
/// som ingen router på båda nivåerna i samma area själv sitter i, när nätet
/// har router på nivå 2 i en annan area.
fn level_problems(t: &Topology) -> Vec<(NodeId, String)> {
    let routers: Vec<(&Node, &Isis, String)> = t
        .nodes
        .iter()
        .filter_map(|n| of(n).and_then(|i| Some((n, i, area_of(&i.area)?))))
        .collect();
    let nets = |n: &Node, i: &Isis| -> BTreeSet<(IpAddr, u8)> {
        let have = frr::interfaces_in(t, n, "");
        i.ifaces
            .iter()
            .filter_map(|x| have.iter().find(|h| h.0 == x.iface.trim()))
            .flat_map(|h| &h.1)
            .filter_map(|a| {
                let v4 = frr::prefix_of(a).map(|(ip, len)| (IpAddr::V4(ip), len));
                let v6 = || {
                    frr::prefix6_of(a)
                        .filter(|(ip, len)| !frr::is_link_local(*ip) && *len > 0 && !n.ns.disable_ipv6)
                        .map(|(ip, len)| (IpAddr::V6(ip), len))
                };
                v4.or_else(v6)
                    .map(|(ip, len)| (crate::routing::masked(ip, len), len))
            })
            .collect()
    };
    let mut out = Vec::new();
    for (n, i, area) in &routers {
        if router_levels(i) != (true, false) {
            continue;
        }
        let elsewhere = routers.iter().any(|(_, o, a)| a != area && router_levels(o).1);
        if !elsewhere {
            continue;
        }
        let carried: BTreeSet<(IpAddr, u8)> = routers
            .iter()
            .filter(|(_, o, a)| a == area && router_levels(o).1)
            .flat_map(|(m, o, _)| nets(m, o))
            .collect();
        if let Some((ip, len)) = nets(n, i).difference(&carried).next() {
            out.push((
                n.id,
                format!(
                    "{} kör bara nivå 1, och FRR för inte nivå 1-nät till nivå 2: andra areor når inte {ip}/{len}. Sätt routern på båda nivåerna om de ska göra det.",
                    n.name
                ),
            ));
        }
    }
    out
}

// ------------------------------------------------------------------ modellen

/// Ett aktivt gränssnitt i vägberäkningen.
pub(crate) struct Active {
    pub node: NodeId,
    pub port: usize,
    pub area: String,
    pub l1: bool,
    pub l2: bool,
    pub metric: u32,
    pub passive: bool,
}

/// Gränssnitten som deltar, för `crate::routing`. `port_of` ger index för ett
/// påslaget gränssnitt.
pub(crate) fn active(t: &Topology, port_of: &dyn Fn(NodeId, &str) -> Option<usize>) -> Vec<Active> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let Some(i) = of(n) else { continue };
        let Some(area) = area_of(&i.area) else { continue };
        if system_id(n, i).is_none() {
            continue;
        }
        for x in &i.ifaces {
            let name = x.iface.trim();
            if !crate::vrf::of_iface(t, n, name).is_empty() {
                continue;
            }
            let Some(port) = port_of(n.id, name) else { continue };
            let (l1, l2) = iface_levels(i, x);
            out.push(Active {
                node: n.id,
                port,
                area: area.clone(),
                l1,
                l2,
                metric: if x.metric == 0 { DEFAULT_METRIC } else { x.metric },
                passive: x.passive,
            });
        }
    }
    out
}

/// Kan två gränssnitt bli grannar på nivå 1 respektive 2? (Samma nät och
/// lösenord prövas av anroparen och här.)
pub(crate) fn adjacent(t: &Topology, a: &Active, b: &Active) -> (bool, bool) {
    let password = |id: NodeId| t.node(id).and_then(of).map(|i| i.password.clone());
    if a.passive || b.passive || password(a.node) != password(b.node) {
        return (false, false);
    }
    (a.l1 && b.l1 && a.area == b.area, a.l2 && b.l2)
}

#[cfg(test)]
mod tests;
