//! Ritningen som ett träd, och trädets ändringar tillbaka till samma
//! [`Edit`] som kommandoraden gör. Inga lösenord eller nycklar finns med.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde_json::{Map, Value, json};

use super::{Error, Tag};
use crate::control::Edit;
use crate::model::{Node, NodeId, Route, Topology, VlanMode};

/// Längsta beskrivning och VLAN-namn som går att skriva.
pub const DESCRIPTION_MAX: usize = 200;
const VLAN_NAME_MAX: usize = 32;

/// Gränssnitten: enhetens kabelportar (för en switch dess portar).
fn ifaces(t: &Topology, node: NodeId) -> Vec<&crate::model::Iface> {
    let mut out: Vec<&crate::model::Iface> = t
        .links_of(node)
        .filter_map(|l| l.ends_for(node).map(|(mine, _)| &mine.iface))
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

fn address_list(addrs: &[String], v6: bool) -> Vec<Value> {
    addrs
        .iter()
        .filter_map(|a| {
            let (ip, len) = a.split_once('/')?;
            let parsed: IpAddr = ip.parse().ok()?;
            (parsed.is_ipv6() == v6)
                .then(|| Some(json!({"ip": ip, "prefix-length": len.parse::<u8>().ok()?})))?
        })
        .collect()
}

fn interface(n: &Node, i: &crate::model::Iface) -> Value {
    let mut out = Map::new();
    out.insert("name".into(), json!(i.name));
    if !i.description.is_empty() {
        out.insert("description".into(), json!(i.description));
    }
    out.insert("type".into(), json!("iana-if-type:ethernetCsmacd"));
    out.insert("enabled".into(), json!(i.up));
    for (key, v6) in [("ietf-ip:ipv4", false), ("ietf-ip:ipv6", true)] {
        let list = address_list(&i.addrs, v6);
        if !list.is_empty() {
            out.insert(key.into(), json!({"address": list}));
        }
    }
    if n.kind.is_switch() {
        let port = match &i.vlan {
            VlanMode::None => None,
            VlanMode::Access(v) => Some(json!({"mode": "access", "access-vlan": v})),
            VlanMode::Trunk(v) => Some(json!({"mode": "trunk", "trunk-vlans": v})),
        };
        if let Some(port) = port {
            out.insert("natlabb-vlans:switchport".into(), port);
        }
    }
    Value::Object(out)
}

/// VLAN som har ett namn eller används av en port.
fn vlans(t: &Topology, n: &Node) -> Vec<Value> {
    let mut ids: BTreeSet<u16> = n.switch.vlan_names.keys().copied().collect();
    for i in ifaces(t, n.id) {
        match &i.vlan {
            VlanMode::Access(v) => {
                ids.insert(*v);
            }
            VlanMode::Trunk(v) => ids.extend(v),
            VlanMode::None => {}
        }
    }
    ids.into_iter()
        .map(|id| match n.switch.vlan_names.get(&id) {
            Some(name) => json!({"id": id, "name": name}),
            None => json!({"id": id}),
        })
        .collect()
}

fn routes(n: &Node) -> Vec<Value> {
    let mut out = Vec::new();
    for (prefix, via) in [("0.0.0.0/0", &n.ns.gateway), ("::/0", &n.ns.gateway6)] {
        if !via.is_empty() {
            out.push(json!({"prefix": prefix, "next-hop": via}));
        }
    }
    for r in n.ns.routes.iter().filter(|r| r.vrf.is_empty()) {
        let mut entry = json!({"prefix": r.dest, "next-hop": r.via});
        if !r.dev.is_empty() {
            entry["interface"] = json!(r.dev);
        }
        out.push(entry);
    }
    out
}

/// Har enheten en egen routingtabell?
fn has_routes(n: &Node) -> bool {
    !n.kind.is_switch() && n.creates_netns()
}

/// Inställningarna för `device` som de står i ritningen.
pub fn config(t: &Topology, device: NodeId) -> Option<Value> {
    let n = t.node(device)?;
    let mut out = Map::new();
    out.insert("ietf-system:system".into(), json!({"hostname": n.name}));
    let list: Vec<Value> = ifaces(t, device).into_iter().map(|i| interface(n, i)).collect();
    out.insert("ietf-interfaces:interfaces".into(), json!({"interface": list}));
    if n.kind.is_switch() {
        out.insert("natlabb-vlans:vlans".into(), json!({"vlan": vlans(t, n)}));
    }
    if has_routes(n) {
        out.insert(
            "natlabb-routing:static-routes".into(),
            json!({"route": routes(n)}),
        );
    }
    Some(Value::Object(out))
}

/// Lägger till tillståndsdata ur `ip -s -j addr show`. Saknas den (nätet är
/// inte byggt) är statusen `unknown`.
pub fn add_state(tree: &mut Value, links: Option<&str>) {
    let parsed: Vec<Value> = links
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let by_name: BTreeMap<&str, &Value> = parsed
        .iter()
        .filter_map(|l| Some((l.get("ifname")?.as_str()?, l)))
        .collect();
    let Some(list) = tree
        .get_mut("ietf-interfaces:interfaces")
        .and_then(|i| i.get_mut("interface"))
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for entry in list {
        let name = entry.get("name").and_then(Value::as_str).unwrap_or_default();
        let link = by_name.get(name);
        let up = link.map(|l| {
            l.get("operstate").and_then(Value::as_str) == Some("UP")
                || l.get("flags")
                    .and_then(Value::as_array)
                    .is_some_and(|f| f.iter().any(|f| f == "LOWER_UP"))
        });
        let mac = link.and_then(|l| l.get("address")).and_then(Value::as_str);
        let mut counters = Map::new();
        if let Some(stats) = link.and_then(|l| l.get("stats64")) {
            for (dir, prefix) in [("rx", "in"), ("tx", "out")] {
                for (from, to) in [
                    ("bytes", "octets"),
                    ("packets", "unicast-pkts"),
                    ("dropped", "discards"),
                    ("errors", "errors"),
                ] {
                    if let Some(v) = stats.get(dir).and_then(|d| d.get(from)).and_then(Value::as_u64) {
                        counters.insert(format!("{prefix}-{to}"), json!(v.to_string()));
                    }
                }
            }
        }
        let status = match up {
            Some(true) => "up",
            Some(false) => "down",
            None => "unknown",
        };
        entry["oper-status"] = json!(status);
        if let Some(mac) = mac {
            entry["phys-address"] = json!(mac);
        }
        if !counters.is_empty() {
            entry["statistics"] = Value::Object(counters);
        }
    }
}

/// En ändring och raden som kommandoraden skulle ha skrivit för den.
#[derive(Debug)]
pub struct Change {
    pub edit: Edit,
    pub commands: Vec<String>,
}

fn change(edit: Value, commands: Vec<String>) -> Result<Change, Error> {
    let edit = serde_json::from_value(edit)
        .map_err(|_| Error::new(Tag::OperationFailed, "Ändringen gick inte att tolka."))?;
    Ok(Change { edit, commands })
}

fn invalid(message: impl Into<String>) -> Error {
    Error::new(Tag::InvalidValue, message)
}

fn printable(s: &str, max: usize) -> bool {
    s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// Adresserna (`a/len`) ur ett gränssnitt i trädet.
fn addresses(entry: &Value) -> Result<Vec<String>, Error> {
    let mut out = Vec::new();
    for (key, v6) in [("ietf-ip:ipv4", false), ("ietf-ip:ipv6", true)] {
        let list = entry
            .get(key)
            .and_then(|c| c.get("address"))
            .and_then(Value::as_array);
        for a in list.into_iter().flatten() {
            let ip: IpAddr = a
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| invalid("Ogiltig adress."))?;
            let len = a
                .get("prefix-length")
                .and_then(Value::as_u64)
                .filter(|l| *l <= if v6 { 128 } else { 32 })
                .ok_or_else(|| invalid("Adressen saknar en giltig prefix-length."))?;
            if ip.is_ipv6() != v6 || ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
                return Err(invalid("Adressen går inte att använda på ett gränssnitt."));
            }
            out.push(format!("{ip}/{len}"));
        }
    }
    Ok(out)
}

fn vlan_id(v: Option<&Value>) -> Result<u16, Error> {
    v.and_then(Value::as_u64)
        .filter(|v| (1..=4094).contains(v))
        .map(|v| v as u16)
        .ok_or_else(|| invalid("VLAN är 1-4094."))
}

fn switchport(entry: &Value) -> Result<VlanMode, Error> {
    let Some(port) = entry.get("natlabb-vlans:switchport") else {
        return Ok(VlanMode::None);
    };
    Ok(match port.get("mode").and_then(Value::as_str).unwrap_or("none") {
        "none" => VlanMode::None,
        "access" => VlanMode::Access(vlan_id(port.get("access-vlan"))?),
        "trunk" => {
            let mut list = port
                .get("trunk-vlans")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|v| vlan_id(Some(v)))
                .collect::<Result<Vec<_>, _>>()?;
            // Ordningen behålls, så att det som skrivs är det som läses.
            let mut seen = BTreeSet::new();
            list.retain(|v| seen.insert(*v));
            VlanMode::Trunk(list)
        }
        _ => return Err(invalid("switchport mode är access, trunk eller none.")),
    })
}

fn mask(len: u8) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0))
}

fn address_command(a: &str) -> String {
    match a.split_once('/') {
        Some((ip, len)) if !ip.contains(':') => {
            format!("ip address {ip} {}", mask(len.parse().unwrap_or(32)))
        }
        _ => format!("ipv6 address {a}"),
    }
}

fn interface_changes(n: &Node, old: &crate::model::Iface, new: Option<&Value>) -> Result<Vec<Change>, Error> {
    // Ett borttaget gränssnitt (kabeln finns kvar) blir utan inställningar.
    let empty = json!({});
    let new = new.unwrap_or(&empty);
    let mut set = Map::new();
    let mut commands = vec![format!("interface {}", old.name)];
    let description = new.get("description").and_then(Value::as_str).unwrap_or_default();
    if description != old.description {
        if !printable(description, DESCRIPTION_MAX) || description.trim() != description {
            return Err(invalid("Beskrivningen är för lång eller har otillåtna tecken."));
        }
        set.insert("description".into(), json!(description));
        commands.push(if description.is_empty() {
            "no description".into()
        } else {
            format!("description {description}")
        });
    }
    let enabled = new.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    if enabled != old.up {
        set.insert("up".into(), json!(enabled));
        commands.push(if enabled { "no shutdown" } else { "shutdown" }.into());
    }
    if let Some(t) = new.get("type").and_then(Value::as_str)
        && t != "iana-if-type:ethernetCsmacd"
    {
        return Err(invalid("Gränssnittets typ går inte att ändra."));
    }
    let wanted = addresses(new)?;
    // Samma adresser i samma ordning per familj: ingen ändring.
    let family = |list: &[String], v6: bool| -> Vec<String> {
        list.iter()
            .filter(|a| a.contains(':') == v6)
            .map(|a| {
                a.split_once('/')
                    .and_then(|(ip, len)| Some(format!("{}/{len}", ip.parse::<IpAddr>().ok()?)))
                    .unwrap_or_else(|| a.clone())
            })
            .collect()
    };
    let before = [family(&old.addrs, false), family(&old.addrs, true)].concat();
    if before != wanted {
        if n.kind.is_switch() {
            return Err(invalid(
                "En switchport har ingen adress. Adresser sätts på switchens interface vlan.",
            ));
        }
        if old.dhcp {
            return Err(invalid("Gränssnittet hämtar sin adress med DHCP."));
        }
        for a in before.iter().filter(|a| !wanted.contains(a)) {
            commands.push(format!("no {}", address_command(a)));
        }
        commands.extend(
            wanted
                .iter()
                .filter(|a| !before.contains(a))
                .map(|a| address_command(a)),
        );
        // Bara ordningen ändrad: den första är den primära.
        if commands.len() == 1 {
            commands.extend(wanted.iter().map(|a| address_command(a)));
        }
        set.insert("addrs".into(), json!(wanted));
    }
    if n.kind.is_switch() {
        let mode = switchport(new)?;
        if old.vlan != mode {
            commands.push(match &mode {
                VlanMode::None => "no switchport mode".into(),
                VlanMode::Access(v) => format!("switchport access vlan {v}"),
                VlanMode::Trunk(v) => format!(
                    "switchport trunk allowed vlan {}",
                    v.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
                ),
            });
            set.insert("vlan".into(), serde_json::to_value(&mode).unwrap_or_default());
        }
    } else if new.get("natlabb-vlans:switchport").is_some() {
        return Err(invalid("switchport finns bara på en switch."));
    }
    if set.is_empty() {
        return Ok(Vec::new());
    }
    let has_v6 = wanted.iter().any(|a| a.contains(':'));
    let mut out = Vec::new();
    if has_v6 && set.contains_key("addrs") && n.ns.disable_ipv6 {
        out.push(change(
            json!({"op": "set_device", "name": n.name, "ipv6": true}),
            vec!["ipv6 unicast-routing".into()],
        )?);
    }
    set.insert("op".into(), json!("set_interface"));
    set.insert("device".into(), json!(n.name));
    set.insert("iface".into(), json!(old.name));
    out.push(change(Value::Object(set), commands)?);
    Ok(out)
}

fn entries<'a>(tree: &'a Value, container: &str, list: &str) -> &'a [Value] {
    tree.get(container)
        .and_then(|c| c.get(list))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn vlan_changes(t: &Topology, n: &Node, new: &Value) -> Result<Option<Change>, Error> {
    let old = vlans(t, n);
    let list = entries(new, "natlabb-vlans:vlans", "vlan");
    if list == old.as_slice() {
        return Ok(None);
    }
    if !n.kind.is_switch() {
        return Err(invalid("VLAN finns bara på en switch."));
    }
    let mut names: BTreeMap<u16, String> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for v in list {
        let id = vlan_id(v.get("id"))?;
        if !seen.insert(id) {
            return Err(invalid(format!("VLAN {id} finns två gånger.")));
        }
        match v.get("name").and_then(Value::as_str) {
            Some(name) if !name.is_empty() => {
                if !printable(name, VLAN_NAME_MAX) || name.contains(char::is_whitespace) {
                    return Err(invalid(
                        "VLAN-namnet är ogiltigt (högst 32 tecken utan mellanslag).",
                    ));
                }
                names.insert(id, name.to_string());
            }
            // Ett nytt VLAN utan namn får samma namn som hos Cisco.
            _ if !old.iter().any(|o| o["id"] == json!(id)) => {
                names.insert(id, format!("VLAN{id:04}"));
            }
            _ => {}
        }
    }
    if names == n.switch.vlan_names {
        return Ok(None);
    }
    let mut commands = Vec::new();
    for (id, name) in &names {
        if n.switch.vlan_names.get(id) != Some(name) {
            commands.push(format!("vlan {id}"));
            commands.push(format!("name {name}"));
        }
    }
    for id in n.switch.vlan_names.keys().filter(|id| !names.contains_key(id)) {
        commands.push(format!("no vlan {id}"));
    }
    let pairs: Vec<(u16, String)> = names.into_iter().collect();
    change(
        json!({"op": "set_switch", "name": n.name, "vlan_names": pairs}),
        commands,
    )
    .map(Some)
}

fn route_command(no: bool, r: &Route) -> String {
    let no = if no { "no " } else { "" };
    let hop = if r.via.is_empty() { &r.dev } else { &r.via };
    match r.dest.split_once('/') {
        Some((net, len)) if !net.contains(':') => {
            format!("{no}ip route {net} {} {hop}", mask(len.parse().unwrap_or(32)))
        }
        _ => format!("{no}ipv6 route {} {hop}", r.dest),
    }
}

fn route_changes(n: &Node, new: &Value) -> Result<Vec<Change>, Error> {
    let old = routes(n);
    let list = entries(new, "natlabb-routing:static-routes", "route");
    if list == old.as_slice() {
        return Ok(Vec::new());
    }
    if !has_routes(n) {
        return Err(invalid(
            "Enheten har inga statiska rutter (routa på dess router).",
        ));
    }
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let (mut gateway, mut gateway6) = (String::new(), String::new());
    let mut wanted: Vec<Route> = Vec::new();
    for r in list {
        let (prefix, via, dev) = (text(r, "prefix"), text(r, "next-hop"), text(r, "interface"));
        let (ip, len) = prefix
            .split_once('/')
            .and_then(|(a, l)| Some((a.parse::<IpAddr>().ok()?, l.parse::<u8>().ok()?)))
            .filter(|(a, l)| *l <= if a.is_ipv6() { 128 } else { 32 })
            .ok_or_else(|| invalid("Ogiltigt prefix."))?;
        let via = match via.as_str() {
            "" => String::new(),
            v => v
                .parse::<IpAddr>()
                .ok()
                .filter(|h| h.is_ipv6() == ip.is_ipv6())
                .ok_or_else(|| invalid("Ogiltigt next-hop."))?
                .to_string(),
        };
        if via.is_empty() && dev.is_empty() {
            return Err(invalid("En rutt behöver next-hop eller interface."));
        }
        if !dev.is_empty() && !crate::frr::iface_name_ok(&dev) {
            return Err(invalid("Ogiltigt gränssnittsnamn i rutten."));
        }
        if len == 0 {
            let slot = if ip.is_ipv6() { &mut gateway6 } else { &mut gateway };
            if !slot.is_empty() || via.is_empty() {
                return Err(invalid(
                    "Det går med en standardrutt per adressfamilj, med next-hop.",
                ));
            }
            *slot = via;
            continue;
        }
        wanted.push(Route {
            dest: format!("{ip}/{len}"),
            via,
            dev,
            vrf: String::new(),
        });
    }
    let mut out = Vec::new();
    for (field, six, old_gw, new_gw) in [
        ("gateway", false, &n.ns.gateway, &gateway),
        ("gateway6", true, &n.ns.gateway6, &gateway6),
    ] {
        if old_gw == new_gw {
            continue;
        }
        let dest = if six { "::/0" } else { "0.0.0.0/0" };
        let mut commands = Vec::new();
        for (no, via) in [(true, old_gw), (false, new_gw)] {
            if !via.is_empty() {
                commands.push(route_command(
                    no,
                    &Route {
                        dest: dest.into(),
                        via: via.clone(),
                        ..Route::default()
                    },
                ));
            }
        }
        let mut edit = json!({"op": "set_device", "name": n.name});
        edit[field] = json!(new_gw);
        out.push(change(edit, commands)?);
    }
    let before: Vec<Route> = n.ns.routes.iter().filter(|r| r.vrf.is_empty()).cloned().collect();
    if before != wanted {
        let mut commands: Vec<String> = before
            .iter()
            .filter(|r| !wanted.contains(r))
            .map(|r| route_command(true, r))
            .collect();
        commands.extend(
            wanted
                .iter()
                .filter(|r| !before.contains(r))
                .map(|r| route_command(false, r)),
        );
        if !commands.is_empty() {
            out.push(change(
                json!({"op": "set_static_routes", "device": n.name, "routes": wanted}),
                commands,
            )?);
        }
    }
    Ok(out)
}

/// Ändringarna som tar enheten från ritningen till `new`.
pub fn changes(t: &Topology, device: NodeId, new: &Value) -> Result<Vec<Change>, Error> {
    let n = t
        .node(device)
        .ok_or_else(|| Error::new(Tag::OperationFailed, "Enheten finns inte längre."))?;
    let old_ifaces = ifaces(t, device);
    let list = entries(new, "ietf-interfaces:interfaces", "interface");
    let name_of = |e: &Value| e.get("name").and_then(Value::as_str).map(str::to_string);
    let mut seen = BTreeSet::new();
    for e in list {
        let name = name_of(e).ok_or_else(|| invalid("Gränssnittet saknar namn."))?;
        if !old_ifaces.iter().any(|i| i.name == name) {
            return Err(Error::new(
                Tag::InvalidValue,
                format!(
                    "Gränssnittet {} finns inte. Gränssnitt skapas genom att dra en kabel.",
                    super::tree::short(&name)
                ),
            ));
        }
        if !seen.insert(name) {
            return Err(invalid("Samma gränssnitt står två gånger."));
        }
    }
    let mut out = Vec::new();
    for i in old_ifaces {
        let new = list.iter().find(|e| name_of(e).as_deref() == Some(&i.name));
        out.extend(interface_changes(n, i, new)?);
    }
    out.extend(vlan_changes(t, n, new)?);
    out.extend(route_changes(n, new)?);
    // Sist: de andra ändringarna går till det gamla namnet.
    let hostname = new
        .get("ietf-system:system")
        .and_then(|s| s.get("hostname"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("Värdnamnet går inte att ta bort."))?;
    if hostname != n.name {
        if hostname.is_empty() || hostname.len() > 64 {
            return Err(invalid("Ogiltigt värdnamn."));
        }
        out.push(change(
            json!({"op": "rename_device", "name": n.name, "new_name": hostname}),
            vec![format!("hostname {hostname}")],
        )?);
    }
    Ok(out)
}
