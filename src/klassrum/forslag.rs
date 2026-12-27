//! "Skapa mål ur facit": mål ur skillnaden mellan startnätet och lärarens rätta nät. Bara mål
//! som facit uppfyller och startnätet inte gör föreslås, och läraren väljer bland dem.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use crate::model::{Iface, Node, NodeKind, Topology, VlanMode};
use crate::uppdrag::{self, Check, Protokoll};

/// Högst så många förslag.
pub const MAX_SUGGESTIONS: usize = 60;

fn iface<'a>(t: &'a Topology, node: &str, name: &str) -> Option<&'a Iface> {
    let n = t.nodes.iter().find(|n| n.name == node)?;
    t.links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .map(|(e, _)| &e.iface)
        .find(|i| i.name == name)
}

fn ifaces<'a>(t: &'a Topology, n: &Node) -> impl Iterator<Item = &'a Iface> {
    t.links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .map(|(e, _)| &e.iface)
}

/// Nätet för en adress med prefix, `10.0.0.5/24` blir `10.0.0.0/24`.
fn network(a: &str) -> Option<String> {
    let (ip, len) = a.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok().filter(|l| *l <= 32)?;
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    Some(format!("{}/{len}", Ipv4Addr::from(u32::from(ip) & mask)))
}

fn settings(start: &Topology, facit: &Topology, out: &mut Vec<Check>) {
    for n in &facit.nodes {
        let enhet = n.name.clone();
        for i in ifaces(facit, n) {
            let before = iface(start, &n.name, &i.name);
            let changed = |f: &dyn Fn(&Iface) -> bool| before.is_none_or(f);
            if changed(&|b| b.addrs != i.addrs) {
                for nat in i.addrs.iter().filter_map(|a| network(a)) {
                    out.push(Check::Adress {
                        enhet: enhet.clone(),
                        granssnitt: i.name.clone(),
                        nat,
                    });
                }
            }
            if i.dhcp && changed(&|b| !b.dhcp) {
                let pool = facit.nodes.iter().flat_map(|o| &o.ns.dhcp_servers).next();
                if let Some(p) = pool {
                    out.push(Check::Lan {
                        enhet: enhet.clone(),
                        granssnitt: i.name.clone(),
                        forsta: p.pool_start.clone(),
                        sista: p.pool_end.clone(),
                    });
                }
            }
            if changed(&|b| b.vlan != i.vlan) {
                match &i.vlan {
                    VlanMode::Access(vlan) => out.push(Check::Vlan {
                        enhet: enhet.clone(),
                        port: i.name.clone(),
                        vlan: *vlan,
                    }),
                    VlanMode::Trunk(vlan) if !vlan.is_empty() => out.push(Check::Trunk {
                        enhet: enhet.clone(),
                        port: i.name.clone(),
                        vlan: vlan.clone(),
                    }),
                    _ => {}
                }
            }
        }
        let before = start.nodes.iter().find(|o| o.name == n.name);
        for r in &n.ns.routes {
            if !r.via.is_empty() && !before.is_some_and(|b| b.ns.routes.contains(r)) {
                out.push(Check::Rutt {
                    enhet: enhet.clone(),
                    mal: r.dest.clone(),
                    via: r.via.clone(),
                });
            }
        }
        for s in &n.ns.services {
            if !before.is_some_and(|b| b.ns.services.iter().any(|o| o.kind == s.kind)) {
                out.push(Check::Tjanst {
                    enhet: enhet.clone(),
                    tjanst: s.kind,
                });
            }
        }
    }
}

/// Datorerna: det som nåbarhetsmålen går mellan.
fn hosts(t: &Topology) -> Vec<&Node> {
    t.nodes
        .iter()
        .filter(|n| matches!(n.kind, NodeKind::Pc))
        .collect()
}

fn behaviour(start: &Topology, facit: &Topology, out: &mut Vec<Check>) {
    let hosts = hosts(facit);
    let routers: Vec<&Node> = facit
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Router)
        .collect();
    for a in &hosts {
        for b in &hosts {
            if a.id == b.id || !uppdrag::fixed_address(facit, &b.name) {
                continue;
            }
            let c = Check::reach(&a.name, &b.name);
            if uppdrag::check_drawing(facit, &c).is_ok() {
                out.push(c);
                out.extend(routers.iter().map(|r| Check::Vag {
                    fran: a.name.clone(),
                    till: b.name.clone(),
                    genom: r.name.clone(),
                }));
            } else {
                out.push(Check::Nar {
                    fran: a.name.clone(),
                    till: b.name.clone(),
                    port: None,
                    proto: uppdrag::Proto::Tcp,
                    byte: None,
                    ska: false,
                });
            }
        }
    }
    for (i, a) in routers.iter().enumerate() {
        for b in &routers[i + 1..] {
            for protokoll in [Protokoll::Ospf, Protokoll::Bgp] {
                out.push(Check::Granne {
                    enhet: a.name.clone(),
                    protokoll,
                    granne: b.name.clone(),
                });
            }
        }
    }
    let names: BTreeSet<(String, String)> = facit
        .nodes
        .iter()
        .flat_map(|n| &n.ns.services)
        .flat_map(|s| &s.zones)
        .flat_map(|z| {
            z.records
                .iter()
                .filter(|r| r.kind == crate::model::DnsRecordKind::A && r.name != "@")
                .map(move |r| (format!("{}.{}", r.name, z.name), r.value.clone()))
        })
        .collect();
    let https: BTreeSet<String> = facit
        .nodes
        .iter()
        .flat_map(|n| {
            n.ns.services
                .iter()
                .filter(|s| crate::webcert::enabled(s))
                .map(|s| crate::webcert::sans(facit, n, s))
        })
        .flat_map(|sans| {
            sans.split(',')
                .filter_map(|e| e.strip_prefix("DNS:").map(String::from))
                .collect::<Vec<_>>()
        })
        .collect();
    let _ = start;
    if let Some(a) = hosts.first() {
        out.extend(names.iter().map(|(namn, ip)| Check::Namn {
            fran: a.name.clone(),
            namn: namn.clone(),
            ip: ip.clone(),
        }));
        out.extend(https.iter().map(|namn| Check::Https {
            fran: a.name.clone(),
            namn: namn.clone(),
        }));
    }
}

/// Förslag på mål. Inställningar som ändrats kommer först, sedan beteendet.
pub fn suggest(start: &Topology, facit: &Topology) -> Vec<Check> {
    let mut all = Vec::new();
    settings(start, facit, &mut all);
    behaviour(start, facit, &mut all);
    let mut out: Vec<Check> = Vec::new();
    for c in all {
        let new = uppdrag::check_drawing(facit, &c).is_ok() && uppdrag::check_drawing(start, &c).is_err();
        if new && !out.contains(&c) {
            out.push(c);
        }
        if out.len() == MAX_SUGGESTIONS {
            break;
        }
    }
    out
}
