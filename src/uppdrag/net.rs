//! Målen om det byggda nätets beteende (väg, grannar, DHCP-lån, HTTPS), rättade mot ritningen.
//! Kommandona som prövar dem i det byggda nätet ligger i `super::probe`.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::model::{Node, Topology};
use crate::{addressing, pathtrace, scenario, webcert};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protokoll {
    #[default]
    Ospf,
    Bgp,
}

impl Protokoll {
    pub fn label(self) -> &'static str {
        match self {
            Protokoll::Ospf => "OSPF",
            Protokoll::Bgp => "BGP",
        }
    }
}

fn node<'a>(t: &'a Topology, name: &str) -> Result<&'a Node, String> {
    super::node(t, name).ok_or_else(|| format!("Enheten {name} finns inte i ritningen."))
}

/// Enhetens IPv4-adresser utan prefix.
pub fn node_addresses(t: &Topology, name: &str) -> Vec<String> {
    let Some(n) = super::node(t, name) else {
        return Vec::new();
    };
    let mut out: Vec<String> = t
        .links_of(n.id)
        .filter_map(|l| l.ends_for(n.id))
        .flat_map(|(e, _)| {
            e.iface
                .addrs
                .iter()
                .chain(e.iface.vlans.iter().flat_map(|v| &v.addrs))
        })
        .filter_map(|a| a.split('/').next())
        .filter(|a| a.parse::<Ipv4Addr>().is_ok())
        .map(String::from)
        .collect();
    out.sort();
    out.dedup();
    out
}

pub(super) fn path_through(t: &Topology, from: &str, to: &str, through: &str) -> Result<(), String> {
    let f = node(t, from)?.id;
    let via = node(t, through)?.id;
    if !scenario::reaches(t, f, to) {
        return Err(format!("{from} når inte {to} än."));
    }
    let hit = pathtrace::trace(t, f, to, None).is_ok_and(|tr| {
        tr.hops.iter().any(|h| {
            h.node == via
                || h.links
                    .iter()
                    .filter_map(|l| t.link(*l))
                    .any(|l| l.a.node == via || l.b.node == via)
        })
    });
    if hit {
        Ok(())
    } else {
        Err(format!(
            "Trafiken från {from} till {to} går inte genom {through}."
        ))
    }
}

/// Ligger enheterna på samma L2-segment med adresser i samma nät? Ger segmentens
/// gränssnittsnamn: (`a`:s, `b`:s).
fn shared_links(t: &Topology, a: &Node, b: &Node) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for seg in addressing::l2_segments(t) {
        let ends = |n: &Node| -> Vec<String> {
            seg.ends
                .iter()
                .filter(|e| e.1 == n.id)
                .filter_map(|&(l, id, vid)| {
                    let (me, _) = t.link(l)?.ends_for(id)?;
                    Some(match vid {
                        Some(v) => format!("{}.{v}", me.iface.name),
                        None => me.iface.name.clone(),
                    })
                })
                .collect()
        };
        for x in ends(a) {
            for y in ends(b) {
                out.push((x.clone(), y));
            }
        }
    }
    out
}

pub(super) fn neighbors(t: &Topology, a: &str, proto: Protokoll, b: &str) -> Result<(), String> {
    let (x, y) = (node(t, a)?, node(t, b)?);
    let not = || format!("{a} och {b} blir inte {}-grannar.", proto.label());
    if shared_links(t, x, y).is_empty() && proto == Protokoll::Ospf {
        return Err(not());
    }
    let ok = match proto {
        Protokoll::Ospf => {
            let (Some(p), Some(q)) = (&x.ns.routing.ospf, &y.ns.routing.ospf) else {
                return Err(not());
            };
            shared_links(t, x, y).iter().any(|(i, j)| {
                let pi = p.ifaces.iter().find(|f| &f.iface == i && !f.passive);
                let qj = q.ifaces.iter().find(|f| &f.iface == j && !f.passive);
                pi.zip(qj)
                    .is_some_and(|(m, n)| crate::frr::area_of(&m.area) == crate::frr::area_of(&n.area))
            }) && p.hello == q.hello
        }
        Protokoll::Bgp => {
            let (Some(p), Some(q)) = (&x.ns.routing.bgp, &y.ns.routing.bgp) else {
                return Err(not());
            };
            let has = |from: &crate::frr::Bgp, other: &str, asn: u32| {
                let addrs = node_addresses(t, other);
                from.neighbors
                    .iter()
                    .any(|n| n.remote_as == asn && addrs.contains(&n.address))
            };
            let reaches = node_addresses(t, b)
                .iter()
                .any(|ip| scenario::reaches(t, x.id, ip));
            has(p, b, q.asn) && has(q, a, p.asn) && reaches
        }
    };
    if ok { Ok(()) } else { Err(not()) }
}

pub(super) fn lease(t: &Topology, name: &str, iface: &str, first: &str, last: &str) -> Result<(), String> {
    let n = node(t, name)?;
    let (Ok(first), Ok(last)) = (first.parse::<Ipv4Addr>(), last.parse::<Ipv4Addr>()) else {
        return Err("Ogiltiga adresser i målet.".into());
    };
    let found = t.links_of(n.id).find_map(|l| {
        let (me, _) = l.ends_for(n.id)?;
        (me.iface.name == iface && me.iface.dhcp).then_some(l.id)
    });
    let Some(link) = found else {
        return Err(format!("{name}:{iface} hämtar inte adressen med DHCP."));
    };
    let inside = |s: &str| {
        s.trim()
            .parse::<Ipv4Addr>()
            .is_ok_and(|a| first <= a && a <= last)
    };
    let served = addressing::l2_segments(t)
        .iter()
        .filter(|s| s.ends.iter().any(|e| e.0 == link && e.1 == n.id))
        .any(|s| {
            let relayed = s
                .ends
                .iter()
                .any(|e| t.node(e.1).is_some_and(|o| o.ns.dhcp_relay.is_some()));
            let here = s.ends.iter().filter(|e| e.1 != n.id).map(|e| e.1);
            let pools: Vec<_> = if relayed {
                t.nodes.iter().flat_map(|o| &o.ns.dhcp_servers).collect()
            } else {
                here.filter_map(|id| t.node(id))
                    .flat_map(|o| &o.ns.dhcp_servers)
                    .collect()
            };
            pools.iter().any(|p| inside(&p.pool_start) && inside(&p.pool_end))
        });
    if served {
        Ok(())
    } else {
        Err(format!(
            "Ingen DHCP-server ger {name} en adress mellan {first} och {last}."
        ))
    }
}

pub(super) fn https(t: &Topology, from: &str, name: &str) -> Result<(), String> {
    let f = node(t, from)?;
    let server = t.nodes.iter().find_map(|n| {
        let s = n.ns.services.iter().find(|s| webcert::enabled(s))?;
        let sans = webcert::sans(t, n, s);
        sans.split(',')
            .any(|e| e.split_once(':').is_some_and(|(_, v)| v == name))
            .then_some((n, s))
    });
    let Some((n, s)) = server else {
        return Err(format!("Ingen webbserver har ett certifikat för {name}."));
    };
    if s.web_cert != crate::model::WebCert::Normal {
        return Err(format!("Certifikatet för {name} godtas inte."));
    }
    if !webcert::trusts(f) {
        return Err(format!("{from} litar inte på labbets CA."));
    }
    let ip = match name.parse::<IpAddr>() {
        Ok(ip) => Some(ip.to_string()),
        Err(_) => scenario::resolve_name(t, f.id, name).map(|i| i.to_string()),
    };
    let Some(ip) = ip.filter(|ip| node_addresses(t, &n.name).contains(ip)) else {
        return Err(format!("{from} får inte rätt adress för {name}."));
    };
    if scenario::reaches_port(t, f.id, &ip, false, webcert::HTTPS_PORT) {
        Ok(())
    } else {
        Err(format!("{from} når inte {name} på port 443."))
    }
}
