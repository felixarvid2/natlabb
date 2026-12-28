//! Vad en gäst får göra, och hemligheterna. Gästen ser bara värdens *vy* (utan hemligheter); en
//! ändring prövas mot vyn och får sedan `[dold]` utbytt mot det riktiga värdet.
//!
//! Regeln är en tillåtslista: ett fält som inte står här (även ett nytt i modellen) får en gäst
//! inte ändra. Allt som kan bli ett kommando, en fil på värddatorn eller en väg ut ur labbet nekas.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::ops::{self, Coll};
use crate::assistant::mask::{self, HIDDEN};
use crate::model::{Appliance, NodeKind, Service, Topology};

pub const MAX_NODES: usize = 500;
pub const MAX_LINKS: usize = 1000;
/// Största ritning (som JSON) som en ändring får leda till.
pub const MAX_DOC: usize = 2 * 1024 * 1024;
/// Kortare hemligheter stryks inte ur fri text: då skulle en gäst kunna gissa fram dem genom att
/// skriva ord och se vilka som blir dolda. Deras egna fält döljs alltid.
const MIN_TEXT_SECRET: usize = 8;

const LAB: [&str; 3] = ["sdwan", "traffic", "siem_cases"];
const NODE: [&str; 5] = ["name", "pos", "lldp", "flow_export", "metrics"];
const NS: [&str; 36] = [
    "iot",
    "phone",
    "forwarding",
    "disable_ipv6",
    "gateway",
    "gateway6",
    "routes",
    "vrfs",
    "wan",
    "policy",
    "route_maps",
    "ip_policy",
    "domain_name",
    "bridge",
    "vxlans",
    "firewall_zones",
    "firewall_rules",
    "acls",
    "acl_bind",
    "acls6",
    "acl6_bind",
    "nat_list",
    "nat_iface",
    "forwards",
    "firewall",
    "nat66",
    "nat64",
    "dhcp_servers",
    "dhcp_relay",
    "ra",
    "nameservers",
    "ntp_servers",
    "syslog_server",
    "syslog_tcp",
    "services",
    "routing",
];
const NS_MORE: [&str; 6] = ["vrrp", "pppoe", "pppoe_server", "gre", "dmvpn", "ap"];
const SWITCH: [&str; 10] = [
    "vlan_names",
    "stp",
    "rstp",
    "mstp",
    "qinq",
    "priority",
    "forward_delay",
    "dot1x",
    "mirrors",
    "snooping",
];
const SWITCH_MORE: [&str; 1] = ["multicast"];
/// Fält i en tjänst som en gäst inte får ändra: SQL som körs, mappar på datorn och IDS-regler.
const SERVICE_DENIED: [&str; 3] = ["sql", "data_id", "ids_rules"];
/// Fri text som får innehålla radbrytningar och snedstreck (den blir aldrig kommando eller sökväg).
const FREE_TEXT: [&str; 3] = ["page", "description", "siem_cases"];

/// Ritningen utan hemligheter, så som gästerna ser den.
pub fn view(t: &Topology) -> Value {
    let secrets: Vec<String> = {
        let mut s: Vec<String> = mask::secrets(t)
            .into_iter()
            .filter(|s| s.chars().count() >= MIN_TEXT_SECRET)
            .collect();
        s.sort_by_key(|s| std::cmp::Reverse(s.len()));
        s
    };
    let mut t = t.clone();
    mask::topology(&mut t);
    let mut v = ops::doc(&t);
    if !secrets.is_empty() {
        strike(&mut v, &secrets);
    }
    v
}

fn strike(v: &mut Value, secrets: &[String]) {
    match v {
        Value::String(s) => {
            for k in secrets {
                if s.contains(k.as_str()) {
                    *s = s.replace(k.as_str(), HIDDEN);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| strike(x, secrets)),
        Value::Object(o) => o.values_mut().for_each(|x| strike(x, secrets)),
        _ => {}
    }
}

/// Sätter tillbaka de riktiga värdena i en ändrad vy: det gästen inte rört behåller värdens värde.
/// `old_view` och `truth` har samma form. `[dold]` utan motsvarande värde är ett fel.
pub fn restore(new: &Value, old_view: Option<&Value>, truth: Option<&Value>) -> Result<Value, String> {
    if let (Some(v), Some(t)) = (old_view, truth)
        && new == v
    {
        return Ok(t.clone());
    }
    match new {
        Value::Object(o) => {
            let mut out = serde_json::Map::new();
            for (k, x) in o {
                out.insert(
                    k.clone(),
                    restore(x, old_view.and_then(|v| v.get(k)), truth.and_then(|v| v.get(k)))?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(a) => {
            let old = old_view.and_then(Value::as_array);
            let real = truth.and_then(Value::as_array);
            let at = |i: usize, x: &Value| -> Option<usize> {
                let old = old?;
                match identity(x) {
                    // Samma plats först: två tjänster av samma slag byter inte lösenord.
                    Some(id) if old.get(i).and_then(identity).as_ref() == Some(&id) => Some(i),
                    Some(id) => old
                        .iter()
                        .position(|o| identity(o).as_ref() == Some(&id))
                        .or_else(|| (old.len() == a.len()).then_some(i)),
                    None => (old.len() == a.len()).then_some(i),
                }
            };
            let out: Result<Vec<Value>, String> = a
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    let j = at(i, x);
                    restore(
                        x,
                        j.and_then(|j| old.and_then(|o| o.get(j))),
                        j.and_then(|j| real.and_then(|o| o.get(j))),
                    )
                })
                .collect();
            Ok(Value::Array(out?))
        }
        Value::String(s) if s.contains(HIDDEN) => Err(format!(
            "{HIDDEN} är en dold hemlighet, inte ett värde. Skriv det nya värdet."
        )),
        other => Ok(other.clone()),
    }
}

/// Vad som känner igen ett element i en lista.
fn identity(v: &Value) -> Option<String> {
    let o = v.as_object()?;
    ["id", "name", "address", "ssid", "username", "vrf", "kind"]
        .iter()
        .find_map(|k| o.get(*k).map(|x| format!("{k}={x}")))
}

fn denied(what: impl std::fmt::Display) -> String {
    format!("Gäster får inte ändra {what}. Be värden göra det.")
}

/// Får gästen gå från vyn `old` till vyn `new`? `exempt` är objekt som gästen själv tog bort och
/// nu lägger tillbaka oförändrade. `host_ifaces` är värddatorns egna gränssnitt.
pub fn check(
    old: &Value,
    new: &Value,
    exempt: &HashSet<(Coll, u32)>,
    host_ifaces: &HashSet<String>,
) -> Result<(), String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return Err("Ritningen går inte att läsa.".into());
    };
    for k in o.keys().chain(n.keys()) {
        if o.get(k) != n.get(k) && k != "nodes" && k != "links" && k != "next_id" {
            if !LAB.contains(&k.as_str()) {
                return Err(denied(format_args!("\"{k}\"")));
            }
            strings(o.get(k), n.get(k), k)?;
        }
    }
    let nodes = ops::items(new, Coll::Nodes);
    let links = ops::items(new, Coll::Links);
    if nodes.len() > MAX_NODES || links.len() > MAX_LINKS {
        return Err(format!(
            "Ritningen får ha högst {MAX_NODES} enheter och {MAX_LINKS} kablar."
        ));
    }
    let before: HashMap<u32, &Value> = ops::items(old, Coll::Nodes)
        .iter()
        .map(|v| (ops::id_of(v), v))
        .collect();
    check_removed(&before, old, new)?;
    let mut names: HashMap<&str, usize> = HashMap::new();
    for v in nodes {
        *names.entry(text(v, "/name")).or_default() += 1;
    }
    for v in nodes {
        let id = ops::id_of(v);
        let was = before.get(&id).copied();
        if exempt.contains(&(Coll::Nodes, id)) || was == Some(v) {
            continue;
        }
        check_node(was, v, host_ifaces)?;
        let name = text(v, "/name");
        if was.map(|w| text(w, "/name")) != Some(name) && names[name] > 1 {
            return Err(format!("Det finns redan en enhet som heter {name}."));
        }
    }
    let by_id: HashMap<u32, &Value> = nodes.iter().map(|v| (ops::id_of(v), v)).collect();
    let old_links: HashMap<u32, &Value> = ops::items(old, Coll::Links)
        .iter()
        .map(|v| (ops::id_of(v), v))
        .collect();
    for l in links {
        let id = ops::id_of(l);
        let was = old_links.get(&id).copied();
        if exempt.contains(&(Coll::Links, id)) || was == Some(l) {
            continue;
        }
        for end in ["/a", "/b"] {
            let node = l.pointer(&format!("{end}/node")).and_then(Value::as_u64);
            let Some(node) = node.and_then(|i| by_id.get(&(i as u32))) else {
                return Err("En kabel går till en enhet som inte finns.".into());
            };
            if locked(node) {
                return Err(denied(CABLES));
            }
            let ifname = text(l, &format!("{end}/iface/name"));
            let changed = was.map(|w| text(w, &format!("{end}/iface/name"))) != Some(ifname);
            if changed {
                if !name_ok(ifname, 15) {
                    return Err(format!("Ogiltigt gränssnittsnamn: {ifname}"));
                }
                // Switchens och VM:ens ändar ligger bland datorns egna gränssnitt.
                if matches!(kind(node), "Switch" | "OvsSwitch" | "Vm") && host_ifaces.contains(ifname) {
                    return Err(format!("{ifname} är ett av värddatorns egna gränssnitt."));
                }
            }
        }
        strings(was, Some(l), "links")?;
    }
    if serde_json::to_string(new).map_or(true, |s| s.len() > MAX_DOC) {
        return Err("Ritningen blir för stor.".into());
    }
    Ok(())
}

const CABLES: &str = "kablar till befintliga kort, Azure-maskiner, containrar eller datorn själv";

/// Enheter som når värddatorn: en gäst får bara flytta dem, inte koppla i dem eller ta bort dem.
fn locked(v: &Value) -> bool {
    matches!(kind(v), "External" | "Azure" | "Container") || in_root(v)
}

/// Det som försvinner: varken en enhet som når värddatorn eller en kabel till en sådan.
fn check_removed(before: &HashMap<u32, &Value>, old: &Value, new: &Value) -> Result<(), String> {
    let ids = |coll| -> HashSet<u32> { ops::items(new, coll).iter().map(ops::id_of).collect() };
    let (nodes, links) = (ids(Coll::Nodes), ids(Coll::Links));
    for (id, v) in before {
        if !nodes.contains(id) && locked(v) {
            let name = text(v, "/name");
            return Err(denied(format_args!("enheten {name}, som når värddatorn")));
        }
    }
    for l in ops::items(old, Coll::Links) {
        let reaches = ["/a/node", "/b/node"].iter().any(|p| {
            let node = l.pointer(p).and_then(Value::as_u64);
            node.and_then(|i| before.get(&(i as u32)))
                .is_some_and(|v| locked(v))
        });
        if reaches && !links.contains(&ops::id_of(l)) {
            return Err(denied(CABLES));
        }
    }
    Ok(())
}

fn text<'a>(v: &'a Value, pointer: &str) -> &'a str {
    v.pointer(pointer).and_then(Value::as_str).unwrap_or_default()
}

fn kind(v: &Value) -> &str {
    text(v, "/kind")
}

fn in_root(v: &Value) -> bool {
    v.pointer("/ns/in_root").and_then(Value::as_bool).unwrap_or(false)
}

/// Namn som blir namnrymd, brygga eller gränssnitt: inga mellanslag, snedstreck eller inledande
/// bindestreck eller punkt.
pub fn name_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// En ny enhet av samma slag, att jämföra en gästs nya enhet med.
fn fresh(v: &Value) -> Option<Value> {
    let kind: NodeKind = serde_json::from_value(v.get("kind")?.clone()).ok()?;
    let appliance: Appliance = match v.get("appliance") {
        Some(a) => serde_json::from_value(a.clone()).ok()?,
        None => Appliance::None,
    };
    let mut t = Topology::default();
    let id = if appliance == Appliance::None {
        t.add_node(kind, [0.0, 0.0])
    } else {
        t.add_appliance(appliance, [0.0, 0.0])
    };
    let n = t.node(id)?;
    (n.kind == kind).then(|| serde_json::to_value(n).unwrap_or(Value::Null))
}

fn check_node(old: Option<&Value>, new: &Value, host_ifaces: &HashSet<String>) -> Result<(), String> {
    let kind = kind(new);
    let name = text(new, "/name");
    let base;
    let was = match old {
        Some(o) => o,
        None => {
            if matches!(kind, "External" | "Azure" | "Container") {
                return Err(denied("befintliga kort, Azure-maskiner eller containrar"));
            }
            base = fresh(new).ok_or_else(|| "Den sortens enhet får en gäst inte lägga till.".to_string())?;
            &base
        }
    };
    let locked = locked(was);
    let new_name = old.is_none() || text(was, "/name") != name;
    if new_name {
        let switch = matches!(kind, "Switch" | "OvsSwitch");
        if !name_ok(name, if switch { 15 } else { 32 }) {
            return Err(format!("Ogiltigt namn: {name}"));
        }
        if (switch || kind == "Vm") && host_ifaces.contains(name) {
            return Err(format!("{name} är ett av värddatorns egna gränssnitt."));
        }
    }
    let pos = new.get("pos").and_then(Value::as_array);
    if !pos.is_some_and(|p| p.iter().all(|x| x.as_f64().is_some_and(|x| x.abs() <= 1e5))) {
        return Err("Enheten ligger för långt bort.".into());
    }
    let keys: HashSet<&String> = [was, new]
        .iter()
        .filter_map(|v| v.as_object())
        .flat_map(|o| o.keys())
        .collect();
    for k in keys {
        let (a, b) = (was.get(k), new.get(k));
        // Ett nytt namn och läge får alltid skilja sig från mallen.
        if a == b || (old.is_none() && matches!(k.as_str(), "id" | "name" | "pos")) {
            continue;
        }
        if locked && k != "pos" {
            return Err(denied(format_args!("enheten {name}, som når värddatorn")));
        }
        match k.as_str() {
            "ns" => check_ns(a, b)?,
            "switch" => {
                for f in changed_keys(a, b) {
                    if !SWITCH.contains(&f.as_str()) && !SWITCH_MORE.contains(&f.as_str()) {
                        return Err(denied(format_args!("\"switch.{f}\"")));
                    }
                }
                strings(a, b, k)?;
            }
            k if NODE.contains(&k) => strings(a, b, k)?,
            _ => return Err(denied(format_args!("\"{k}\""))),
        }
    }
    Ok(())
}

fn changed_keys(a: Option<&Value>, b: Option<&Value>) -> Vec<String> {
    let keys: std::collections::BTreeSet<&String> = [a, b]
        .iter()
        .filter_map(|v| v.and_then(Value::as_object))
        .flat_map(|o| o.keys())
        .collect();
    keys.into_iter()
        .filter(|k| a.and_then(|v| v.get(*k)) != b.and_then(|v| v.get(*k)))
        .cloned()
        .collect()
}

fn check_ns(a: Option<&Value>, b: Option<&Value>) -> Result<(), String> {
    for f in changed_keys(a, b) {
        if !NS.contains(&f.as_str()) && !NS_MORE.contains(&f.as_str()) {
            return Err(denied(format_args!("\"ns.{f}\"")));
        }
        let (x, y) = (a.and_then(|v| v.get(&f)), b.and_then(|v| v.get(&f)));
        match f.as_str() {
            "services" => check_services(x, y)?,
            "dhcp_servers" => {
                // PXE-filerna är filer på värddatorn.
                let pxe = |v: Option<&Value>| -> Vec<Value> {
                    v.and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.get("pxe").cloned())
                        .collect()
                };
                if pxe(x) != pxe(y) {
                    return Err(denied("nätverksstarten (PXE)"));
                }
            }
            _ => {}
        }
        strings(x, y, &f)?;
    }
    Ok(())
}

fn check_services(a: Option<&Value>, b: Option<&Value>) -> Result<(), String> {
    let old: Vec<&Value> = a.and_then(Value::as_array).into_iter().flatten().collect();
    let default = serde_json::to_value(Service::default()).unwrap_or(Value::Null);
    let same = |x: &Value, y: &Value| x.get("kind") == y.get("kind") && x.get("engine") == y.get("engine");
    let mut used = vec![false; old.len()];
    for s in b.and_then(Value::as_array).into_iter().flatten() {
        let found = (0..old.len()).find(|&i| !used[i] && same(old[i], s));
        let was = match found {
            Some(i) => {
                used[i] = true;
                old[i]
            }
            None => &default,
        };
        for k in SERVICE_DENIED {
            if was.get(k) != s.get(k) {
                return Err(denied(format_args!("tjänstens \"{k}\"")));
            }
        }
    }
    Ok(())
}

/// Nya och ändrade texter får inte se ut som sökvägar eller innehålla styrtecken.
fn strings(old: Option<&Value>, new: Option<&Value>, key: &str) -> Result<(), String> {
    if old == new || FREE_TEXT.contains(&key) {
        return Ok(());
    }
    match new {
        Some(Value::String(s)) => {
            if s.len() > 4096
                || s.chars().any(char::is_control)
                || s.starts_with(['/', '~'])
                || s.contains("..")
            {
                return Err(format!(
                    "Gäster får inte skriva sökvägar, radbrytningar eller mycket lång text i \"{key}\"."
                ));
            }
        }
        Some(Value::Object(o)) => {
            for (k, v) in o {
                if k.len() > 256 || k.chars().any(char::is_control) {
                    return Err("Ogiltigt fältnamn.".into());
                }
                strings(old.and_then(|x| x.get(k)), Some(v), k)?;
            }
        }
        Some(Value::Array(a)) => {
            let old = old.and_then(Value::as_array);
            for v in a {
                let same = old.and_then(|o| o.iter().find(|x| *x == v));
                strings(same, Some(v), key)?;
            }
        }
        _ => {}
    }
    Ok(())
}
