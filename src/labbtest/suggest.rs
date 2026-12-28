//! Förslag på tester ur ritningen: hur det är nu. Bara mål som ritningen uppfyller föreslås.

use std::collections::BTreeSet;

use crate::model::{Node, NodeKind, Service, ServiceKind, Topology};
use crate::uppdrag::{self, Check, Protokoll};

/// Flest förslag.
const MAX: usize = 20;

struct Found<'a> {
    t: &'a Topology,
    out: Vec<Check>,
    seen: BTreeSet<String>,
}

impl Found<'_> {
    /// Lägger till förslaget om det gäller nu och inte redan finns. `room` är hur många till
    /// av det här slaget som får plats.
    fn offer(&mut self, c: Check, room: &mut usize) {
        if *room == 0 || self.out.len() >= MAX || uppdrag::check_ok(&c).is_err() {
            return;
        }
        if self.seen.contains(&c.text()) || uppdrag::check_drawing(self.t, &c).is_err() {
            return;
        }
        self.seen.insert(c.text());
        self.out.push(c);
        *room -= 1;
    }
}

fn reach(from: &str, to: &str, port: Option<u16>, ska: bool) -> Check {
    Check::Nar {
        fran: from.into(),
        till: to.into(),
        port,
        proto: Default::default(),
        byte: None,
        ska,
    }
}

/// Tjänstens TCP-port, om det är en som går att ansluta till.
fn tcp_port(s: &Service) -> Option<u16> {
    // DNS frågas över UDP och DHCP, övervakning och VPN har ingen anslutning att prova.
    if matches!(
        s.kind,
        ServiceKind::Dns | ServiceKind::Vpn | ServiceKind::Snmp | ServiceKind::Ids
    ) {
        return None;
    }
    let port = if s.port == 0 { s.kind.port() } else { s.port };
    (port != 0).then_some(port)
}

/// Delar listorna eller brandväggarna på trafik i ritningen?
fn filters(t: &Topology) -> bool {
    t.nodes.iter().any(|n| {
        !n.ns.firewall_zones.is_empty()
            || !n.ns.firewall_rules.is_empty()
            || !n.ns.acl_bind.is_empty()
            || !n.ns.nft.trim().is_empty()
    })
}

pub fn suggest(t: &Topology) -> Vec<Check> {
    let mut f = Found {
        t,
        out: Vec::new(),
        seen: t.tests.iter().map(|x| x.check.text()).collect(),
    };
    let pcs: Vec<&Node> = t.nodes.iter().filter(|n| n.kind == NodeKind::Pc).collect();
    let servers: Vec<(&Node, u16)> = t
        .nodes
        .iter()
        .flat_map(|n| n.ns.services.iter().filter_map(move |s| Some((n, tcp_port(s)?))))
        .collect();
    let clients: Vec<&&Node> = pcs.iter().filter(|n| n.ns.services.is_empty()).collect();

    // Datorn når sin gateway, eller får sin adress.
    let mut room = 6;
    for pc in &pcs {
        if !pc.ns.gateway.is_empty() {
            f.offer(reach(&pc.name, &pc.ns.gateway, None, true), &mut room);
            continue;
        }
        for (end, _) in t.links_of(pc.id).filter_map(|l| l.ends_for(pc.id)) {
            if !end.iface.dhcp {
                continue;
            }
            for p in t.nodes.iter().flat_map(|n| &n.ns.dhcp_servers) {
                f.offer(
                    Check::Lan {
                        enhet: pc.name.clone(),
                        granssnitt: end.iface.name.clone(),
                        forsta: p.pool_start.clone(),
                        sista: p.pool_end.clone(),
                    },
                    &mut room,
                );
            }
        }
    }
    // Datorn når tjänsterna.
    let mut room = 6;
    for pc in &clients {
        for (s, port) in &servers {
            if s.id != pc.id {
                f.offer(reach(&pc.name, &s.name, Some(*port), true), &mut room);
            }
        }
    }
    // Det som listorna och brandväggarna stoppar.
    if filters(t) {
        let mut room = 5;
        for pc in &clients {
            for (s, port) in &servers {
                if s.id != pc.id {
                    f.offer(reach(&pc.name, &s.name, Some(*port), false), &mut room);
                    f.offer(reach(&pc.name, &s.name, None, false), &mut room);
                }
            }
        }
        for (s, _) in &servers {
            for pc in &clients {
                if s.id != pc.id {
                    f.offer(reach(&s.name, &pc.name, None, false), &mut room);
                }
            }
        }
    }
    // Routinggrannar.
    let mut room = 4;
    let routers: Vec<&Node> = t.nodes.iter().filter(|n| n.kind == NodeKind::Router).collect();
    for (i, a) in routers.iter().enumerate() {
        for b in &routers[i + 1..] {
            for protokoll in [Protokoll::Ospf, Protokoll::Bgp] {
                f.offer(
                    Check::Granne {
                        enhet: a.name.clone(),
                        protokoll,
                        granne: b.name.clone(),
                    },
                    &mut room,
                );
            }
        }
    }
    // Datorerna når varandra.
    let mut room = 3;
    for (i, a) in pcs.iter().enumerate() {
        for b in &pcs[i + 1..] {
            if uppdrag::fixed_address(t, &b.name) {
                f.offer(reach(&a.name, &b.name, None, true), &mut room);
            }
        }
    }
    f.out
}
