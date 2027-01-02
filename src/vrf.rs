//! VRF (Virtual Routing and Forwarding): flera skilda routingtabeller i en
//! router, dator eller värd med egen namnrymd.
//!
//! Varje VRF blir en enhet i kärnan (`ip link add röd type vrf table 1000`).
//! Gränssnitt (även VLAN-undergränssnitt) läggs under den med
//! `ip link set eth0 master röd`, och allt som kommer in på dem slås upp i
//! VRF:ens egen tabell. Samma adresser får därför finnas i två VRF:er.
//!
//! Varje VRF får en `unreachable`-standardrutt med sämsta tänkbara metrik, så
//! att ett paket som inte har någon rutt i VRF:en inte faller vidare till den
//! vanliga tabellen.
//!
//! Statiska rutter hör till en VRF genom `Route::vrf`, och OSPF och BGP per
//! VRF ligger i `Routing::vrfs` (se `crate::frr`). Tom sträng betyder överallt
//! den vanliga tabellen.
//!
//! Tabellnumren 1000-1999 är VRF:ernas. Numret sparas i modellen när VRF:en
//! skapas, så att det inte ändras när andra VRF:er läggs till eller tas bort.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::frr::{Bgp, Ospf};
use crate::inspect::RouteEntry;
use crate::model::{Node, NodeId, NodeKind, Topology};

/// Första och sista tabellnumret för VRF:er.
pub const FIRST_TABLE: u32 = 1000;
pub const LAST_TABLE: u32 = 1999;
/// Metriken för VRF:ens `unreachable default`. FRR läser den höga byten som
/// avstånd 255, så att en inlärd rutt alltid går före. FRR 10 väljer den ändå när
/// det inte finns någon annan, så `mpls` filtrerar bort den ur det som sprids.
pub const UNREACHABLE_METRIC: &str = "4278198272";

/// En VRF i en nod.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Vrf {
    /// Namnet, som också blir enhetens namn i kärnan.
    pub name: String,
    /// Routingtabellens nummer. 0 = väljs när nätet byggs.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub table: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// OSPF och BGP i en VRF (`router ospf vrf X` och `router bgp AS vrf X`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct VrfRouting {
    pub vrf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ospf: Option<Ospf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bgp: Option<Bgp>,
}

/// Duger namnet som VRF? Felet är en mening på svenska.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("En VRF saknar namn.".into());
    }
    let ok = name.len() <= crate::model::MAX_IFNAME
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if !ok {
        return Err(format!(
            "VRF-namnet `{name}` ska börja med en bokstav, ha högst 15 tecken och bara bokstäver (a-z), \
             siffror, `-` och `_`."
        ));
    }
    let reserved = ["lo", "default", "main", "local", "all", "vrf", "wg0", "tun0"];
    if reserved.contains(&name) {
        return Err(format!("VRF-namnet `{name}` är reserverat. Välj ett annat."));
    }
    Ok(())
}

/// Nodens VRF:er med sina tabellnummer: det sparade numret om det går att
/// använda, annars det lägsta lediga. Ogiltiga och dubbla namn hoppas över.
pub fn tables(n: &Node) -> Vec<(&str, u32)> {
    if !n.creates_netns() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let list: Vec<&Vrf> =
        n.ns.vrfs
            .iter()
            .filter(|v| check_name(&v.name).is_ok() && seen.insert(v.name.as_str()))
            .collect();
    let mut used = BTreeSet::new();
    let fixed: Vec<Option<u32>> = list
        .iter()
        .map(|v| ((FIRST_TABLE..=LAST_TABLE).contains(&v.table) && used.insert(v.table)).then_some(v.table))
        .collect();
    list.iter()
        .zip(fixed)
        .filter_map(|(v, t)| {
            let t = t.or_else(|| {
                let free = (FIRST_TABLE..=LAST_TABLE).find(|t| !used.contains(t))?;
                used.insert(free);
                Some(free)
            })?;
            Some((v.name.as_str(), t))
        })
        .collect()
}

/// Det lägsta lediga tabellnumret, för en ny VRF.
pub fn next_table(vrfs: &[Vrf]) -> u32 {
    (FIRST_TABLE..=LAST_TABLE)
        .find(|t| vrfs.iter().all(|v| v.table != *t))
        .unwrap_or(0)
}

/// Sätter nodens VRF:er till `names`. Kvarvarande behåller sina tabellnummer.
pub fn set_names(n: &mut Node, names: &[String]) {
    let old = std::mem::take(&mut n.ns.vrfs);
    for name in names {
        let table = old.iter().find(|v| v.name == *name).map_or(0, |v| v.table);
        n.ns.vrfs.push(Vrf {
            name: name.clone(),
            table,
        });
    }
    for i in 0..n.ns.vrfs.len() {
        if n.ns.vrfs[i].table == 0 {
            n.ns.vrfs[i].table = next_table(&n.ns.vrfs);
        }
    }
}

/// Har noden en VRF som heter `name`?
pub fn defined(n: &Node, name: &str) -> bool {
    !name.is_empty() && tables(n).iter().any(|v| v.0 == name)
}

/// VRF:en som `name` betyder i noden: tom (vanliga tabellen) när den inte finns.
pub fn effective<'a>(n: &Node, name: &'a str) -> &'a str {
    if defined(n, name) { name } else { "" }
}

/// Har någon nod i ritningen VRF:er?
pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(|n| !tables(n).is_empty())
}

/// Nodens gränssnitt (även VLAN-undergränssnitt): namn i kärnan, angiven VRF
/// och adresser.
pub fn ifaces(t: &Topology, n: &Node) -> Vec<(String, String, Vec<String>)> {
    let mut out = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, other)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, other) else { continue };
        out.push((p.ifname.clone(), me.iface.vrf.clone(), me.iface.addrs.clone()));
        for sub in &me.iface.vlans {
            out.push((sub.name(&p.ifname), sub.vrf.clone(), sub.addrs.clone()));
        }
    }
    out.extend(
        crate::gre::tunnel_ifaces(n)
            .into_iter()
            .map(|(name, addrs)| (name, String::new(), addrs)),
    );
    out
}

/// VRF:en för gränssnittet `ifname`, tom för den vanliga tabellen.
pub fn of_iface(t: &Topology, n: &Node, ifname: &str) -> String {
    ifaces(t, n)
        .into_iter()
        .find(|x| x.0 == ifname)
        .map(|x| effective(n, &x.1).to_string())
        .unwrap_or_default()
}

/// Byter tabellnumren i avlästa rutter mot VRF:ens namn. Rutter i andra
/// tabeller, och VRF:ens egen `unreachable`-rutt, tas bort.
pub fn label_routes(n: Option<&Node>, routes: &mut Vec<RouteEntry>) {
    let names: HashMap<String, &str> = n
        .map(|n| {
            tables(n)
                .into_iter()
                .map(|(name, t)| (t.to_string(), name))
                .collect()
        })
        .unwrap_or_default();
    routes.retain_mut(|r| {
        if r.table == "main" || r.table.is_empty() {
            return true;
        }
        if let Some(name) = names.get(&r.table) {
            r.table = name.to_string();
            return true;
        }
        names.values().any(|x| *x == r.table)
    });
}

/// Argumenten efter `ip` (eller `ip -6`) för VRF:ens sista utväg.
fn unreachable(vrf: &str) -> [&str; 8] {
    [
        "route",
        "add",
        "unreachable",
        "default",
        "metric",
        UNREACHABLE_METRIC,
        "vrf",
        vrf,
    ]
}

/// Kommandona (utan `ip netns exec`) som skapar nodens VRF:er.
pub fn create_argv(n: &Node, ipv6: bool) -> Vec<Vec<String>> {
    let v = |a: Vec<&str>| a.into_iter().map(String::from).collect::<Vec<_>>();
    let mut out = Vec::new();
    for (name, table) in tables(n) {
        let table = table.to_string();
        out.push(v(vec![
            "ip", "link", "add", "name", name, "type", "vrf", "table", &table,
        ]));
        out.push(v(vec!["ip", "link", "set", name, "up"]));
        out.push(v([&["ip"][..], &unreachable(name)].concat()));
        if ipv6 {
            out.push(v([&["ip", "-6"][..], &unreachable(name)].concat()));
        }
    }
    out
}

/// Varför en funktion på ett gränssnitt i en VRF inte fungerar.
fn unsupported(n: &Node, what: &str) -> String {
    format!(
        "{what} i `{}` stöder inte VRF: den arbetar bara i den vanliga routingtabellen.",
        n.name
    )
}

/// Ett problem med VRF:erna: fel (kan inte byggas som ritat) eller varning.
pub struct Issue {
    pub error: bool,
    pub node: NodeId,
    pub message: String,
}

/// Fel och varningar om VRF:erna.
pub fn problems(t: &Topology) -> Vec<Issue> {
    let mut out = Vec::new();
    for n in &t.nodes {
        node_problems(t, n, &mut out);
    }
    out
}

fn node_problems(t: &Topology, n: &Node, out: &mut Vec<Issue>) {
    let name = &n.name;
    let mut push = |error: bool, message: String| {
        out.push(Issue {
            error,
            node: n.id,
            message,
        });
    };
    let ifaces = ifaces(t, n);
    let refs: Vec<(&str, String)> = ifaces
        .iter()
        .filter(|x| !x.1.is_empty())
        .map(|x| (x.1.as_str(), format!("gränssnittet {}", x.0)))
        .chain(
            n.ns.routes
                .iter()
                .filter(|r| !r.vrf.is_empty())
                .map(|r| (r.vrf.as_str(), format!("rutten till {}", r.dest.trim()))),
        )
        .chain(
            n.ns.routing
                .vrfs
                .iter()
                .map(|r| (r.vrf.as_str(), "routingen".to_string())),
        )
        .collect();
    let routers = n.creates_netns();
    if !routers {
        if !n.ns.vrfs.is_empty() || (n.is_l3() && !refs.is_empty()) {
            push(
                true,
                format!("VRF går bara i en dator, router eller värd med egen namnrymd, inte i `{name}`."),
            );
        }
        return;
    }
    for (vrf, what) in &refs {
        if !n.ns.vrfs.iter().any(|v| v.name == *vrf) {
            push(
                true,
                format!("{what} i `{name}` hör till VRF:en `{vrf}`, som inte finns."),
            );
        }
    }
    if n.ns.vrfs.is_empty() {
        return;
    }
    let mut seen = Vec::new();
    let mut numbers = Vec::new();
    for v in &n.ns.vrfs {
        if let Err(e) = check_name(&v.name) {
            push(true, format!("{name}: {e}"));
        }
        if seen.contains(&v.name.as_str()) {
            push(true, format!("`{name}` har två VRF:er som heter `{}`.", v.name));
        }
        seen.push(v.name.as_str());
        if v.table != 0 {
            if !(FIRST_TABLE..=LAST_TABLE).contains(&v.table) {
                push(
                    true,
                    format!(
                        "Tabellnumret {} för VRF:en `{}` i `{name}` ska vara {FIRST_TABLE}-{LAST_TABLE}.",
                        v.table, v.name
                    ),
                );
            } else if numbers.contains(&v.table) {
                push(
                    true,
                    format!("Två VRF:er i `{name}` har tabellnummer {}.", v.table),
                );
            }
            numbers.push(v.table);
        }
        let collides = ifaces.iter().any(|x| x.0 == v.name)
            || (n.kind == NodeKind::Host && n.ns.bridge_name() == v.name)
            || n.ns.vxlans.iter().any(|x| x.name == v.name);
        if collides {
            push(
                true,
                format!(
                    "VRF:en `{}` i `{name}` har samma namn som ett gränssnitt. Byt namn.",
                    v.name
                ),
            );
        }
    }
    // Samma adress två gånger i samma VRF går inte; i olika går det.
    let mut addrs: BTreeMap<(String, IpAddr), String> = BTreeMap::new();
    for (ifname, vrf, list) in &ifaces {
        let vrf = effective(n, vrf);
        for a in list {
            let Some(ip) = a.trim().split('/').next().and_then(|x| x.parse::<IpAddr>().ok()) else {
                continue;
            };
            if let Some(other) = addrs.insert((vrf.to_string(), ip), ifname.clone()) {
                let table = if vrf.is_empty() {
                    "den vanliga tabellen".to_string()
                } else {
                    format!("VRF:en `{vrf}`")
                };
                push(
                    true,
                    format!("Adressen {ip} finns både på {other} och {ifname} i `{name}`, i {table}."),
                );
            }
        }
    }
    // Nästa hopp ska ligga på ett nät i ruttens VRF.
    for r in &n.ns.routes {
        let (dest, via, dev) = (r.dest.trim(), r.via.trim(), r.dev.trim());
        let vrf = effective(n, &r.vrf);
        if !dev.is_empty() && ifaces.iter().any(|x| x.0 == dev && effective(n, &x.1) != vrf) {
            push(
                true,
                format!("Rutten till `{dest}` i `{name}` går ut på {dev}, som ligger i en annan VRF."),
            );
            continue;
        }
        let Ok(via) = via.parse::<IpAddr>() else {
            continue;
        };
        let reachable = ifaces
            .iter()
            .filter(|x| effective(n, &x.1) == vrf)
            .flat_map(|x| &x.2)
            .any(|a| on_net(a, via));
        if !reachable {
            push(
                false,
                format!(
                    "Nästa hopp {via} i rutten till `{dest}` i `{name}` ligger inte på något nät i samma VRF."
                ),
            );
        }
    }
    // Det som inte fungerar i en VRF.
    let in_vrf = |ifname: &str| {
        ifaces
            .iter()
            .any(|x| x.0 == ifname.trim() && !effective(n, &x.1).is_empty())
    };
    let wan = n.ns.nat_iface.trim();
    if in_vrf(wan) || (!wan.is_empty() && ifaces.iter().any(|x| !effective(n, &x.1).is_empty())) {
        push(
            false,
            unsupported(n, "NAT, portvidarebefordran och standardbrandväggen"),
        );
    }
    if n.ns
        .firewall_zones
        .iter()
        .any(|z| z.ifaces.iter().any(|i| in_vrf(i)))
    {
        push(false, unsupported(n, "Brandväggens zoner"));
    }
    if n.ns.vrrp.iter().any(|v| in_vrf(&v.iface)) {
        push(false, unsupported(n, "VRRP"));
    }
    // EIGRP körs bara i huvudtabellen: gränssnitten i VRF:er tas inte med.
    if let Some(e) = &n.ns.eigrp
        && ifaces
            .iter()
            .any(|x| !effective(n, &x.1).is_empty() && e.covers(&x.2))
    {
        push(false, unsupported(n, "EIGRP"));
    }
    if n.ns.hsrp.iter().any(|g| in_vrf(&g.iface)) {
        push(false, unsupported(n, "HSRP"));
    }
    if n.ns.dhcp_servers.iter().any(|s| in_vrf(&s.iface))
        || n.ns
            .dhcp_relay
            .as_ref()
            .is_some_and(|r| r.ifaces.iter().any(|i| in_vrf(i)))
    {
        push(false, unsupported(n, "DHCP-server och DHCP-relä"));
    }
    if n.ns.ra.iter().any(|r| in_vrf(&r.iface)) {
        push(false, unsupported(n, "Router advertisements och DHCPv6"));
    }
    if n.ns
        .routing
        .rip
        .iter()
        .flat_map(|r| &r.ifaces)
        .any(|i| in_vrf(&i.iface))
    {
        push(false, unsupported(n, "RIP"));
    }
    if n.ns.vxlans.iter().any(|v| in_vrf(&v.dev)) {
        push(false, unsupported(n, "VXLAN-tunnlar"));
    }
    if !n.ns.services.is_empty() {
        push(
            false,
            format!(
                "Tjänsterna i `{name}` (VPN, IPsec, webb, DNS med flera) stöder inte VRF: de nås och \
                 ansluter bara genom den vanliga routingtabellen."
            ),
        );
    }
    for l in t.links_of(n.id) {
        let Some((me, _)) = l.ends_for(n.id) else {
            continue;
        };
        let in_one = !effective(n, &me.iface.vrf).is_empty();
        if in_one && n.kind == NodeKind::Host && me.iface.bridged {
            push(
                true,
                format!(
                    "{} i `{name}` sitter i värdens brygga och kan inte höra till en VRF.",
                    me.iface.name
                ),
            );
        }
        if in_one && (me.iface.dhcp || !me.iface.auto6.is_off()) {
            push(false, unsupported(n, "Adress från DHCP eller routerns annonser"));
        }
    }
}

/// Adresser som står på flera enheter som kan nå varandra: samma L2-segment,
/// direkt eller genom routrarnas tabeller. Skilda VRF:er håller isär dem.
pub fn duplicate_addrs(t: &Topology) -> Vec<(IpAddr, Vec<NodeId>)> {
    // Union-find över (nod, VRF), hopkopplade av L2-segmenten.
    let mut index: BTreeMap<(NodeId, String), usize> = BTreeMap::new();
    let mut parent: Vec<usize> = Vec::new();
    let mut id = |parent: &mut Vec<usize>, key: (NodeId, String)| {
        *index.entry(key).or_insert_with(|| {
            parent.push(parent.len());
            parent.len() - 1
        })
    };
    fn root(parent: &[usize], mut i: usize) -> usize {
        while parent[i] != i {
            i = parent[i];
        }
        i
    }
    for seg in crate::addressing::l2_segments(t) {
        let mut first = None;
        for (link, node, vid) in seg.ends {
            let Some(n) = t.node(node) else { continue };
            let Some((me, _)) = t.link(link).and_then(|l| l.ends_for(node)) else {
                continue;
            };
            let vrf = match vid {
                Some(v) => me.iface.vlans.iter().find(|s| s.vid == v).map(|s| &s.vrf),
                None => Some(&me.iface.vrf),
            };
            let vrf = vrf.map_or("", |v| effective(n, v)).to_string();
            let i = id(&mut parent, (node, vrf));
            let at = root(&parent, i);
            match first {
                Some(f) => {
                    let f = root(&parent, f);
                    parent[at] = f;
                }
                None => first = Some(at),
            }
        }
    }
    let mut seen: BTreeMap<(usize, IpAddr), Vec<NodeId>> = BTreeMap::new();
    for n in &t.nodes {
        let mut list: Vec<(String, Vec<String>)> = ifaces(t, n)
            .into_iter()
            .map(|x| (effective(n, &x.1).to_string(), x.2))
            .collect();
        match n.kind {
            NodeKind::Vm => list = vec![(String::new(), n.vm.addrs.clone())],
            NodeKind::Azure => list = vec![(String::new(), n.azure.addrs.clone())],
            NodeKind::Aws => list = vec![(String::new(), n.aws.addrs.clone())],
            NodeKind::External => list.clear(),
            _ => {}
        }
        for (vrf, addrs) in list {
            let i = id(&mut parent, (n.id, vrf));
            let r = root(&parent, i);
            for a in addrs {
                let ip = a.trim().split('/').next().and_then(|x| x.parse::<IpAddr>().ok());
                if let Some(ip) = ip {
                    let nodes = seen.entry((r, ip)).or_default();
                    // Samma adress två gånger i samma nod är redan ett fel.
                    if !nodes.contains(&n.id) {
                        nodes.push(n.id);
                    }
                }
            }
        }
    }
    seen.into_iter().map(|((_, ip), nodes)| (ip, nodes)).collect()
}

/// Ligger `ip` på samma nät som adressen `a` (`10.0.0.1/24`)?
fn on_net(a: &str, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(x) => crate::frr::prefix_of(a).is_some_and(|(net, len)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(x) & mask == u32::from(net)
        }),
        IpAddr::V6(x) => crate::frr::prefix6_of(a).is_some_and(|(net, len)| {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(x) & mask == u128::from(net)
        }),
    }
}

/// VRF:erna som OSPF, BGP och kärnan får se, per nod: (namn, routing). Den
/// vanliga tabellen har tomt namn och står först.
pub fn instances(n: &Node) -> Vec<(&str, Option<&Ospf>, Option<&Bgp>)> {
    let r = &n.ns.routing;
    let mut out = vec![("", r.ospf.as_ref(), r.bgp.as_ref())];
    let mut seen = BTreeSet::new();
    out.extend(
        r.vrfs
            .iter()
            .filter(|v| defined(n, &v.vrf) && seen.insert(v.vrf.as_str()))
            .map(|v| (v.vrf.as_str(), v.ospf.as_ref(), v.bgp.as_ref())),
    );
    out
}

/// Alla BGP-instanser i noden, även i VRF:er.
pub fn bgp_instances(n: &Node) -> impl Iterator<Item = &Bgp> {
    n.ns.routing
        .bgp
        .iter()
        .chain(n.ns.routing.vrfs.iter().filter_map(|v| v.bgp.as_ref()))
}

/// Samma, för ändring.
pub fn bgp_instances_mut(n: &mut Node) -> impl Iterator<Item = &mut Bgp> {
    n.ns.routing
        .bgp
        .iter_mut()
        .chain(n.ns.routing.vrfs.iter_mut().filter_map(|v| v.bgp.as_mut()))
}

/// Tar bort allt som har med VRF att göra ur noden, även adresserna på
/// gränssnitten i VRF:er. För exporter som inte kan VRF. Sant om något togs bort.
pub fn strip(t: &mut Topology, id: NodeId) -> bool {
    let Some(n) = t.node(id) else { return false };
    let names: BTreeSet<String> = tables(n).iter().map(|x| x.0.to_string()).collect();
    if names.is_empty() {
        return false;
    }
    let Some(n) = t.node_mut(id) else { return false };
    n.ns.vrfs.clear();
    n.ns.routing.vrfs.clear();
    n.ns.routes.retain(|r| !names.contains(&r.vrf));
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node != id {
                continue;
            }
            if names.contains(&ep.iface.vrf) {
                ep.iface.addrs.clear();
                ep.iface.vrf.clear();
            }
            for sub in &mut ep.iface.vlans {
                if names.contains(&sub.vrf) {
                    sub.addrs.clear();
                    sub.vrf.clear();
                }
            }
        }
    }
    true
}

#[cfg(test)]
mod tests;
