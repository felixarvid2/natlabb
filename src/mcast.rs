//! IGMP snooping (och MLD) på switchar: switchen lyssnar på medlemsanmälningar
//! och skickar en multicastgrupp bara till portarna som vill ha den.
//!
//! - Linuxbrygga: snooping är på som standard i kärnan men filtrerar först när
//!   det finns en frågeställare (querier) på nätet. Bryggan kan själv vara den,
//!   släppa en port direkt vid `leave` (fast leave) och ha fasta grupper.
//!   MLD (IPv6) styrs av samma inställningar.
//! - Open vSwitch: snooping slås på per brygga och okända grupper går bara
//!   till multicastroutrar. OVS kan inte själv vara frågeställare och har
//!   varken fast leave-val eller fasta grupper.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Node, NodeId, NodeKind, Topology};
use crate::span;
use crate::validate::Severity;

fn yes() -> bool {
    true
}
fn no(v: &bool) -> bool {
    !*v
}

/// Multicastinställningarna på en switch. Saknas de rör Nätlabb ingenting.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct McastSwitch {
    /// IGMP/MLD snooping på.
    #[serde(default = "yes")]
    pub snooping: bool,
    /// Switchen skickar själv IGMP-frågor (bara Linuxbrygga).
    #[serde(default, skip_serializing_if = "no")]
    pub querier: bool,
    /// Porten tas ur gruppen direkt vid leave (bara Linuxbrygga, en mottagare
    /// per port).
    #[serde(default, skip_serializing_if = "no")]
    pub fast_leave: bool,
    /// Fasta grupper (bara Linuxbrygga).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<StaticGroup>,
}

impl Default for McastSwitch {
    fn default() -> Self {
        McastSwitch {
            snooping: true,
            querier: false,
            fast_leave: false,
            groups: Vec::new(),
        }
    }
}

/// En port som alltid får gruppen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct StaticGroup {
    pub group: String,
    pub port: String,
}

/// En grupp som går att sätta fast: multicast utanför 224.0.0.x.
pub fn group_ok(s: &str) -> Option<Ipv4Addr> {
    let a: Ipv4Addr = s.trim().parse().ok()?;
    (a.is_multicast() && a.octets()[..3] != [224, 0, 0]).then_some(a)
}

fn of(n: &Node) -> Option<&McastSwitch> {
    n.switch.multicast.as_ref().filter(|_| n.kind.is_switch())
}

/// Kommandona för själva bryggan.
pub fn bridge_argv(n: &Node) -> Vec<Vec<String>> {
    let Some(m) = of(n) else { return Vec::new() };
    let words = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    if n.kind == NodeKind::OvsSwitch {
        if !m.snooping {
            return Vec::new();
        }
        return vec![words(&[
            "ovs-vsctl",
            "set",
            "bridge",
            &n.name,
            "mcast_snooping_enable=true",
            "other_config:mcast-snooping-disable-flood-unregistered=true",
        ])];
    }
    let mut a = words(&["ip", "link", "set", &n.name, "type", "bridge"]);
    a.extend(words(&["mcast_snooping", if m.snooping { "1" } else { "0" }]));
    if m.snooping && m.querier {
        // Korta tider (hundradels sekunder), så att labbet svarar fort.
        a.extend(words(&[
            "mcast_querier",
            "1",
            "mcast_query_interval",
            "3000",
            "mcast_startup_query_interval",
            "500",
            "mcast_query_response_interval",
            "1000",
            "mcast_membership_interval",
            "7000",
        ]));
    }
    vec![a]
}

/// Kommandona för portarna (fast leave och fasta grupper), efter att kablarna
/// har kopplats in. `t` är ritningen med alla kablar och `wanted` säger vilka
/// portar som ska sättas upp.
pub fn port_argv(t: &Topology, n: &Node, wanted: impl Fn(&span::Port) -> bool) -> Vec<Vec<String>> {
    let Some(m) = of(n).filter(|m| m.snooping && n.kind == NodeKind::Switch) else {
        return Vec::new();
    };
    let words = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut out = Vec::new();
    for p in span::switch_ports(t, n).iter().filter(|p| wanted(p)) {
        if m.fast_leave {
            out.push(words(&[
                "bridge",
                "link",
                "set",
                "dev",
                &p.name,
                "fastleave",
                "on",
            ]));
        }
        for g in &m.groups {
            if let Some(a) = group_ok(&g.group)
                && p.aliases.contains(&g.port)
            {
                out.push(words(&[
                    "bridge",
                    "mdb",
                    "add",
                    "dev",
                    &n.name,
                    "port",
                    &p.name,
                    "grp",
                    &a.to_string(),
                    "permanent",
                ]));
            }
        }
    }
    out
}

/// Fel och varningar om switcharnas multicast. `t` är ritningen med alla
/// kablar.
pub fn problems(t: &Topology) -> Vec<(Severity, NodeId, String)> {
    let mut out = Vec::new();
    let segments = crate::addressing::l2_segments(t);
    for n in &t.nodes {
        let Some(m) = of(n) else { continue };
        let name = &n.name;
        let mut push = |s: Severity, t: String| out.push((s, n.id, t));
        if !m.snooping {
            if m.querier || m.fast_leave || !m.groups.is_empty() {
                push(
                    Severity::Warning,
                    format!("`{name}` har snooping avstängt: övriga multicastval gör ingenting."),
                );
            }
            continue;
        }
        if n.kind == NodeKind::OvsSwitch && (m.querier || m.fast_leave || !m.groups.is_empty()) {
            push(
                Severity::Error,
                format!(
                    "Open vSwitch `{name}` har varken egen querier, fast leave eller fasta grupper. \
                     Använd en Linuxbrygga eller en router med PIM som frågar."
                ),
            );
        }
        let ports = span::switch_ports(t, n);
        for g in &m.groups {
            if group_ok(&g.group).is_none() {
                push(
                    Severity::Error,
                    format!(
                        "\"{}\" på `{name}` är ingen multicastgrupp (224.0.1.0 till 239.255.255.255).",
                        g.group
                    ),
                );
            }
            if !ports.iter().any(|p| p.aliases.contains(&g.port)) {
                push(
                    Severity::Error,
                    format!("Den fasta gruppen på `{name}`: det finns ingen port {}.", g.port),
                );
            }
        }
        // Finns det någon som frågar på nätet?
        let querier = segments
            .iter()
            .find(|s| s.ends.iter().any(|e| ports.iter().any(|p| Some(e.1) == p.peer)))
            .is_none_or(|s| {
                s.ends
                    .iter()
                    .any(|e| t.node(e.1).is_some_and(|r| crate::pim::of(r).is_some()))
            });
        let switch_querier = t
            .nodes
            .iter()
            .any(|o| of(o).is_some_and(|m| m.snooping && m.querier));
        if !querier && !switch_querier {
            push(
                Severity::Warning,
                format!(
                    "`{name}` har snooping men ingen querier på nätet: utan IGMP-frågor översvämmas \
                     (Linuxbrygga) eller glöms (Open vSwitch) grupperna. Slå på querier på en \
                     Linuxswitch eller PIM på en router."
                ),
            );
        }
    }
    out
}

// ------------------------------------------------------------------ live

/// En grupp och porten den går till.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    pub group: String,
    pub port: String,
    /// `true` för en fast grupp.
    pub fixed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct SwitchLive {
    pub snooping: bool,
    pub querier: bool,
    /// IGMP- och MLD-version (bara Linuxbrygga).
    pub versions: String,
    pub groups: Vec<Member>,
    /// Portar mot en multicastrouter (eller en annan querier).
    pub routers: Vec<String>,
}

fn argv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

/// Läsande kommandon för en switch: (inställningar, grupper).
pub fn live_argv(n: &Node) -> (Vec<String>, Vec<String>) {
    if n.kind == NodeKind::OvsSwitch {
        (
            argv(&[
                "ovs-vsctl",
                "--bare",
                "--columns=mcast_snooping_enable",
                "list",
                "bridge",
                &n.name,
            ]),
            argv(&["ovs-appctl", "mdb/show", &n.name]),
        )
    } else {
        (
            argv(&["ip", "-d", "-j", "link", "show", "dev", &n.name]),
            argv(&["bridge", "-d", "-j", "mdb", "show", "dev", &n.name]),
        )
    }
}

fn parse_linux(link: &str, mdb: &str) -> SwitchLive {
    let mut out = SwitchLive::default();
    let link: Value = serde_json::from_str(link.trim()).unwrap_or_default();
    let data = &link[0]["linkinfo"]["info_data"];
    let on = |k: &str| data[k].as_u64() == Some(1) || data[k].as_bool() == Some(true);
    out.snooping = on("mcast_snooping");
    out.querier = on("mcast_querier");
    if let (Some(v4), Some(v6)) = (
        data["mcast_igmp_version"].as_u64(),
        data["mcast_mld_version"].as_u64(),
    ) {
        out.versions = format!("IGMPv{v4}, MLDv{v6}");
    }
    let mdb: Value = serde_json::from_str(mdb.trim()).unwrap_or_default();
    for doc in mdb.as_array().into_iter().flatten() {
        for e in doc["mdb"].as_array().into_iter().flatten() {
            let (Some(group), Some(port)) = (e["grp"].as_str(), e["port"].as_str()) else {
                continue;
            };
            // Länklokala grupper (IPv6-grannupptäckt och liknande) hoppas över.
            if group.starts_with("ff02:") || group.starts_with("224.0.0.") {
                continue;
            }
            out.groups.push(Member {
                group: group.into(),
                port: port.into(),
                fixed: e["state"].as_str() == Some("permanent"),
            });
        }
        let router = &doc["router"];
        let lists = router.as_object().into_iter().flat_map(|o| o.values());
        for r in lists.flat_map(|v| v.as_array().into_iter().flatten()) {
            out.routers.extend(r["port"].as_str().map(String::from));
        }
    }
    out
}

/// `ovs-appctl mdb/show`: `port VLAN GROUP Age` med portnummer. `querier` i
/// gruppkolumnen markerar en port mot en frågeställare.
fn parse_ovs(enabled: &str, mdb: &str, ports: &BTreeMap<u32, String>) -> SwitchLive {
    let mut out = SwitchLive {
        snooping: enabled.trim() == "true",
        ..SwitchLive::default()
    };
    for line in mdb.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [port, _, group, ..] = f.as_slice() else {
            continue;
        };
        let port = match port.parse::<u32>() {
            Ok(n) => ports.get(&n).cloned().unwrap_or_else(|| format!("port {n}")),
            Err(_) => port.to_string(),
        };
        if group.parse::<std::net::IpAddr>().is_ok() {
            out.groups.push(Member {
                group: group.to_string(),
                port,
                fixed: false,
            });
        } else {
            out.querier = true;
            out.routers.push(port);
        }
    }
    out
}

/// OpenFlow-numren ur `ovs-ofctl show`: rader som ` 2(eth1): addr:...`.
fn ofports(show: &str) -> BTreeMap<u32, String> {
    show.lines()
        .filter_map(|l| {
            let (nr, rest) = l.trim().split_once('(')?;
            let (name, _) = rest.split_once("):")?;
            Some((nr.parse().ok()?, name.to_string()))
        })
        .collect()
}

/// Läser en switchs läge. `run` ger `None` när kommandot misslyckas.
pub fn read(n: &Node, run: &dyn Fn(&[String]) -> Option<String>) -> Option<SwitchLive> {
    let (settings, mdb) = live_argv(n);
    let settings = run(&settings)?;
    let mdb = run(&mdb).unwrap_or_default();
    let mut out = if n.kind == NodeKind::OvsSwitch {
        let ports = run(&argv(&["ovs-ofctl", "show", &n.name])).unwrap_or_default();
        parse_ovs(&settings, &mdb, &ofports(&ports))
    } else {
        parse_linux(&settings, &mdb)
    };
    out.groups.sort();
    out.routers.sort();
    out.routers.dedup();
    Some(out)
}

#[cfg(test)]
mod tests;
