//! Vad en gäst får göra, och hemligheterna. Gästen ser bara värdens *vy* (utan hemligheter); en
//! ändring prövas mot vyn och får sedan `[dold]` utbytt mot det riktiga värdet.
//!
//! Regeln är en tillåtslista: ett fält som inte står här (även ett nytt i modellen) får en gäst
//! inte ändra. Allt som kan bli ett kommando, en fil på värddatorn eller en väg ut ur labbet nekas.

use std::collections::{BTreeSet, HashMap, HashSet};

use regex::Regex;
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
const FREE_TEXT: [&str; 2] = ["page", "siem_cases"];

/// Flest hemligheter, och flest byte av dem, som minns under en delning.
pub const MAX_SECRETS: usize = 2000;
pub const MAX_SECRET_BYTES: usize = 256 * 1024;

/// Värdens hemligheter som ska strykas ur fri text (bara de tillräckligt långa).
pub fn text_secrets(t: &Topology) -> BTreeSet<String> {
    mask::secrets(t)
        .into_iter()
        .filter(|s| s.chars().count() >= MIN_TEXT_SECRET)
        .collect()
}

/// Fler hemligheter än vad som går att minnas.
#[derive(Debug)]
pub struct TooMany;

/// Allt som har varit hemligt under delningen: en borttagen eller utbytt hemlighet får inte bli
/// synlig i fri text. Sökningen är sammansatt, så att varje text gås igenom en gång.
#[derive(Default)]
pub struct Secrets {
    seen: BTreeSet<String>,
    bytes: usize,
    search: Option<Regex>,
    /// Texter som gäster skrivit. De stryks aldrig: annars visar strykningen att gissningen var rätt.
    own: HashSet<String>,
}

impl Secrets {
    /// Lägger till. Ger de nya, eller fel när det blivit för många att minnas.
    pub fn learn(&mut self, found: impl IntoIterator<Item = String>) -> Result<Secrets, TooMany> {
        let new: Vec<String> = found.into_iter().filter(|s| !self.seen.contains(s)).collect();
        if new.is_empty() {
            return Ok(Secrets::default());
        }
        for k in &new {
            self.bytes += k.len();
            self.seen.insert(k.clone());
        }
        if self.seen.len() > MAX_SECRETS || self.bytes > MAX_SECRET_BYTES {
            return Err(TooMany);
        }
        self.search = search(&self.seen)?;
        let seen: BTreeSet<String> = new.into_iter().collect();
        Ok(Secrets {
            search: search(&seen)?,
            seen,
            bytes: 0,
            own: self.own.clone(),
        })
    }

    /// Minns det en gäst skrivit. `view` är gästernas bild: blir det för mycket glöms det som
    /// inte längre står där.
    pub fn wrote(&mut self, v: &Value, view: &Value) {
        strings_in(v, &mut |s| {
            if s.len() >= MIN_TEXT_SECRET {
                self.own.insert(s.to_string());
            }
        });
        if self.own.len() > MAX_SECRETS * 4 {
            let mut here = HashSet::new();
            strings_in(view, &mut |s| {
                if self.own.contains(s) {
                    here.insert(s.to_string());
                }
            });
            self.own = here;
        }
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Byter varje hemlighet mot `[dold]`, även där två går in i varandra.
    pub fn strike_text(&self, s: &str) -> Option<String> {
        let re = self.search.as_ref()?;
        let mut found: Vec<(usize, usize)> = Vec::new();
        let mut at = 0;
        while at <= s.len()
            && let Some(m) = re.find_at(s, at)
        {
            match found.last_mut() {
                Some(last) if m.start() <= last.1 => last.1 = last.1.max(m.end()),
                _ => found.push((m.start(), m.end())),
            }
            at = m.start() + s[m.start()..].chars().next().map_or(1, char::len_utf8);
        }
        if found.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(s.len());
        let mut done = 0;
        for (a, b) in found {
            out.push_str(&s[done..a]);
            out.push_str(HIDDEN);
            done = b;
        }
        out.push_str(&s[done..]);
        Some(out)
    }

    pub fn strike(&self, v: &mut Value) {
        match v {
            Value::String(s) if !self.own.contains(s.as_str()) => {
                if let Some(x) = self.strike_text(s) {
                    *s = x;
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| self.strike(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.strike(x)),
            _ => {}
        }
    }
}

fn strings_in(v: &Value, f: &mut impl FnMut(&str)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(a) => a.iter().for_each(|x| strings_in(x, f)),
        Value::Object(o) => o.values().for_each(|x| strings_in(x, f)),
        _ => {}
    }
}

fn search(secrets: &BTreeSet<String>) -> Result<Option<Regex>, TooMany> {
    if secrets.is_empty() {
        return Ok(None);
    }
    let mut all: Vec<&String> = secrets.iter().collect();
    // Längst först: den längsta vinner där flera börjar på samma ställe.
    all.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let pattern: Vec<String> = all.iter().map(|s| regex::escape(s)).collect();
    regex::RegexBuilder::new(&pattern.join("|"))
        .size_limit(64 * 1024 * 1024)
        .build()
        .map(Some)
        .map_err(|_| TooMany)
}

/// Ritningen med de hemliga fälten dolda, men fri text orörd.
pub fn fields(t: &Topology) -> Value {
    let mut t = t.clone();
    mask::topology(&mut t);
    private(&mut t);
    ops::doc(&t)
}

/// Det som pekar ut värdens riktiga datorer och molnkonton döljs också för gäster.
fn private(t: &mut Topology) {
    let hide = |v: &mut String| {
        if !v.is_empty() {
            *v = HIDDEN.into();
        }
    };
    hide(&mut t.local_address);
    for m in &mut t.machines {
        hide(&mut m.ssh);
        hide(&mut m.address);
    }
    for n in &mut t.nodes {
        let a = &mut n.azure;
        for v in [
            &mut a.subscription,
            &mut a.resource_group,
            &mut a.vm_name,
            &mut a.public_ip,
            &mut a.remote_pubkey,
        ] {
            hide(v);
        }
        a.addrs.iter_mut().chain(&mut a.routes).for_each(&hide);
        let a = &mut n.aws;
        for v in [
            &mut a.profile,
            &mut a.region,
            &mut a.instance_id,
            &mut a.name,
            &mut a.public_ip,
            &mut a.remote_pubkey,
        ] {
            hide(v);
        }
        a.addrs.iter_mut().chain(&mut a.routes).for_each(&hide);
    }
}

/// Gästernas vy efter en ändring av värden: det värden inte rört ser ut som förut (även det en
/// gäst själv skrivit), och allt som värden skrivit stryks mot alla kända hemligheter.
pub fn host_view(t: &Topology, truth: &Value, old_view: &Value, seen: &Secrets) -> Value {
    let mut new = fields(t);
    let now = ops::doc(t);
    follow(&mut new, Some(&now), Some(truth), Some(old_view), seen);
    new
}

fn follow(v: &mut Value, now: Option<&Value>, was: Option<&Value>, shown: Option<&Value>, seen: &Secrets) {
    if now.is_some()
        && now == was
        && let Some(shown) = shown
    {
        v.clone_from(shown);
        return;
    }
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let get = |d: Option<&'_ Value>| d.and_then(|d| d.get(k)).cloned();
                if k == "nodes" || k == "links" {
                    follow_items(x, now.and_then(|d| d.get(k)), was, shown, k, seen);
                } else {
                    let (n, w, s) = (get(now), get(was), get(shown));
                    follow(x, n.as_ref(), w.as_ref(), s.as_ref(), seen);
                }
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter_mut().enumerate() {
                follow(
                    x,
                    now.and_then(|d| d.get(i)),
                    was.and_then(|d| d.get(i)),
                    shown.and_then(|d| d.get(i)),
                    seen,
                );
            }
        }
        Value::String(_) => seen.strike(v),
        _ => {}
    }
}

/// Enheter och kablar paras på id.
fn follow_items(
    v: &mut Value,
    now: Option<&Value>,
    was: Option<&Value>,
    shown: Option<&Value>,
    key: &str,
    seen: &Secrets,
) {
    fn by_id(d: Option<&Value>) -> HashMap<u32, &Value> {
        d.and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|x| (ops::id_of(x), x))
            .collect()
    }
    let (now, was, shown) = (
        by_id(now),
        by_id(was.and_then(|d| d.get(key))),
        by_id(shown.and_then(|d| d.get(key))),
    );
    for x in v.as_array_mut().into_iter().flatten() {
        let id = ops::id_of(x);
        follow(
            x,
            now.get(&id).copied(),
            was.get(&id).copied(),
            shown.get(&id).copied(),
            seen,
        );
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
            let ids: Vec<Option<String>> = old.into_iter().flatten().map(identity).collect();
            let mut first: HashMap<&str, usize> = HashMap::new();
            for (i, id) in ids.iter().enumerate() {
                if let Some(id) = id {
                    first.entry(id).or_insert(i);
                }
            }
            let at = |i: usize, x: &Value| -> Option<usize> {
                let old = old?;
                match identity(x) {
                    // Samma plats först: två tjänster av samma slag byter inte lösenord.
                    Some(id) if ids.get(i).and_then(Option::as_ref) == Some(&id) => Some(i),
                    Some(id) => first
                        .get(id.as_str())
                        .copied()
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
    // En tjänst känns igen på slag och motor.
    if let (Some(k), Some(e)) = (o.get("kind"), o.get("engine")) {
        return Some(format!("kind={k} engine={e}"));
    }
    ["id", "name", "address", "ssid", "username", "vrf", "kind"]
        .iter()
        .find_map(|k| o.get(*k).map(|x| format!("{k}={x}")))
}

fn denied(what: impl std::fmt::Display) -> String {
    format!("Gäster får inte ändra {what}. Be värden göra det.")
}

/// Får gästen gå från vyn `old` till vyn `new`? Båda har ritningens kanoniska form. `back` är
/// objekt som gästen själv tog bort och nu lägger tillbaka; de jämförs med hur de såg ut då.
/// `host_ifaces` är värddatorns egna gränssnitt.
pub fn check(
    old: &Value,
    new: &Value,
    back: &HashMap<(Coll, u32), Value>,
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
            lists(o.get(k), n.get(k))?;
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
        let real = before.get(&id).copied();
        let was = real.or_else(|| back.get(&(Coll::Nodes, id)));
        if real == Some(v) {
            continue;
        }
        if was != Some(v) {
            check_node(was, v, host_ifaces)?;
        }
        let name = text(v, "/name");
        if real.map(|w| text(w, "/name")) != Some(name) && names[name] > 1 {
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
        let real = old_links.get(&id).copied();
        if real == Some(l) {
            continue;
        }
        // En kabel som redan går till en låst enhet får inte ändras alls.
        if real.is_some_and(|w| reaches_locked(w, &before)) {
            return Err(denied(CABLES));
        }
        let was = real.or_else(|| back.get(&(Coll::Links, id)));
        check_fields(was, l)?;
        for end in ["/a", "/b"] {
            let node = l.pointer(&format!("{end}/node")).and_then(Value::as_u64);
            let Some((node, v)) = node.and_then(|i| Some((i as u32, by_id.get(&(i as u32))?))) else {
                return Err("En kabel går till en enhet som inte finns.".into());
            };
            if locked(v) {
                return Err(denied(CABLES));
            }
            let ifname = text(l, &format!("{end}/iface/name"));
            // Samma enhet hade redan det här gränssnittet på kabeln.
            let had = was.is_some_and(|w| {
                ["/a", "/b"].iter().any(|e| {
                    w.pointer(&format!("{e}/node")).and_then(Value::as_u64) == Some(u64::from(node))
                        && text(w, &format!("{e}/iface/name")) == ifname
                })
            });
            if had {
                continue;
            }
            if !name_ok(ifname, 15) {
                return Err(format!("Ogiltigt gränssnittsnamn: {ifname}"));
            }
            // Switchens och VM:ens ändar ligger bland datorns egna gränssnitt.
            if matches!(kind(v), "Switch" | "OvsSwitch" | "Vm") && host_ifaces.contains(ifname) {
                return Err(format!("{ifname} är ett av värddatorns egna gränssnitt."));
            }
        }
        lists(was, Some(l))?;
        strings(was, Some(l), "links")?;
    }
    if serde_json::to_string(new).map_or(true, |s| s.len() > MAX_DOC) {
        return Err("Ritningen blir för stor.".into());
    }
    Ok(())
}

const LINK: [&str; 6] = ["id", "a", "b", "netem", "bond", "mlag"];
const END: [&str; 2] = ["node", "iface"];
const IFACE: [&str; 20] = [
    "name",
    "addrs",
    "mtu",
    "bridged",
    "vlan",
    "native_vlan",
    "up",
    "vlans",
    "dhcp",
    "auto6",
    "port_security",
    "dot1x",
    "eap",
    "stp_cost",
    "stp_priority",
    "qos",
    "vrf",
    "wifi",
    "voice_vlan",
    "description",
];

/// Tillåtslistan för kablar, deras ändar och gränssnitten.
fn check_fields(old: Option<&Value>, new: &Value) -> Result<(), String> {
    let known =
        |old: Option<&Value>, new: Option<&Value>, list: &[&str], what: &str| match changed_keys(old, new)
            .iter()
            .find(|k| !list.contains(&k.as_str()))
        {
            Some(k) => Err(denied(format_args!("\"{what}{k}\""))),
            None => Ok(()),
        };
    known(old, Some(new), &LINK, "")?;
    for end in ["a", "b"] {
        let (a, b) = (old.and_then(|v| v.get(end)), new.get(end));
        known(a, b, &END, "a.")?;
        let (a, b) = (a.and_then(|v| v.get("iface")), b.and_then(|v| v.get("iface")));
        known(a, b, &IFACE, "a.iface.")?;
    }
    Ok(())
}

fn reaches_locked(link: &Value, nodes: &HashMap<u32, &Value>) -> bool {
    ["/a/node", "/b/node"].iter().any(|p| {
        let node = link.pointer(p).and_then(Value::as_u64);
        node.and_then(|i| nodes.get(&(i as u32)))
            .is_some_and(|v| locked(v))
    })
}

/// Längsta listan en gäst får göra längre, och flest tjänster och konton.
pub const MAX_LIST: usize = 1000;
pub const MAX_SERVICES: usize = 16;
pub const MAX_ACCOUNTS: usize = 64;

/// Listor får inte växa förbi gränserna: jämförelserna växer med kvadraten.
fn lists(old: Option<&Value>, new: Option<&Value>) -> Result<(), String> {
    if old == new {
        return Ok(());
    }
    match new {
        Some(Value::Array(a)) => {
            let before = old.and_then(Value::as_array).map_or(0, Vec::len);
            if a.len() > MAX_LIST && a.len() > before {
                return Err("Listan blir för lång.".into());
            }
            for (i, v) in a.iter().enumerate() {
                lists(old.and_then(|o| o.get(i)), Some(v))?;
            }
        }
        Some(Value::Object(o)) => {
            for (k, v) in o {
                lists(old.and_then(|x| x.get(k)), Some(v))?;
            }
        }
        _ => {}
    }
    Ok(())
}

const CABLES: &str = "kablar till befintliga kort, Azure-maskiner, containrar eller datorn själv";

/// Enheter som når värddatorn: en gäst får bara flytta dem, inte koppla i dem eller ta bort dem.
fn locked(v: &Value) -> bool {
    matches!(kind(v), "External" | "Azure" | "Aws" | "Container") || in_root(v)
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
        if reaches_locked(l, before) && !links.contains(&ops::id_of(l)) {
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
            if matches!(kind, "External" | "Azure" | "Aws" | "Container") {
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
        lists(a, b)?;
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
                // PXE-filerna är filer på värddatorn: en server med nätverksstart får varken
                // tillkomma, försvinna eller ändras.
                let pxe = |v: Option<&Value>| -> Vec<Value> {
                    v.and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter(|s| s.get("pxe").is_some_and(|p| !p.is_null()))
                        .cloned()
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
    let new: Vec<&Value> = b.and_then(Value::as_array).into_iter().flatten().collect();
    if new.len() > MAX_SERVICES && new.len() > old.len() {
        return Err("För många tjänster på en enhet.".into());
    }
    let accounts = |s: &Value| s.get("accounts").and_then(Value::as_array).map_or(0, Vec::len);
    let most = old
        .iter()
        .map(|s| accounts(s))
        .max()
        .unwrap_or(0)
        .max(MAX_ACCOUNTS);
    if new.iter().any(|s| accounts(s) > most) {
        return Err("För många konton i en tjänst.".into());
    }
    for s in new {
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

/// Tecken som kan avsluta ett värde eller öppna ett block i en konfigurationsfil eller en
/// nftables-regel.
const BREAKS: [char; 7] = ['"', '\'', '`', '\\', ';', '{', '}'];

/// Nya och ändrade texter får inte se ut som sökvägar eller innehålla styrtecken eller [`BREAKS`].
fn strings(old: Option<&Value>, new: Option<&Value>, key: &str) -> Result<(), String> {
    if old == new || FREE_TEXT.contains(&key) {
        return Ok(());
    }
    match new {
        Some(Value::String(s)) => {
            if s.len() > 4096
                || s.chars().any(|c| c.is_control() || BREAKS.contains(&c))
                || s.starts_with(['/', '~'])
                || s.contains("..")
            {
                return Err(format!(
                    "Gäster får inte skriva sökvägar, radbrytningar, citattecken, semikolon, klammerparenteser \
                     eller mycket lång text i \"{key}\"."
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
            for (i, v) in a.iter().enumerate() {
                // Samma element, annars det på samma plats: det värden skrivit prövas inte om.
                let same = old.and_then(|o| o.iter().find(|x| *x == v).or_else(|| o.get(i)));
                strings(same, Some(v), key)?;
            }
        }
        _ => {}
    }
    Ok(())
}
