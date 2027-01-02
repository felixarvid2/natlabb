//! `show`, `ping` och `traceroute`: läser det byggda nätet med samma
//! kommandon och tolkar som liveinfon ([`crate::inspect`] med flera).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::Value;

use super::switching::vlan_name_of;
use super::{Env, Output, Reply, Show, ifname, running_config};
use crate::bond::BondMode;
use crate::i18n::{tr, trf, trl};
use crate::inspect::{self, FdbKind};
use crate::model::{Node, NodeKind, Topology};
use crate::{bond, dhcp, firewall, frr, nat, snoop, stp, vrf, vrrp};

type R = Result<Reply, String>;

#[path = "show_flow.rs"]
pub(super) mod flow;

#[path = "show_sr.rs"]
pub(super) mod sr;
#[path = "show_wlan.rs"]
pub(super) mod wlan;

const NOT_BUILT: &str = "% Nätet är inte byggt. Bygg det först; show running-config fungerar ändå.";

/// Det byggda nätet och enheten i det.
struct Live {
    t: Topology,
    n: Node,
    /// Noden är en switchs router: `eth0.10` visas som `Vlan10`.
    svi: bool,
}

impl Live {
    fn ns(&self) -> Option<&str> {
        self.n.netns()
    }

    /// Namnet i kärnan mot namnet som visas, för enhetens kabelportar.
    fn ports(&self) -> Vec<(String, String)> {
        let groups = ifname::bonds(&self.t, self.n.id);
        ifname::ports(&self.t, self.n.id)
            .iter()
            .filter_map(|p| {
                let kernel = stp::port_name(&self.t, p.link, self.n.id)?;
                let ours = groups
                    .iter()
                    .find(|g| g.2.contains(&p.link))
                    .map_or(p.name.clone(), |g| g.1.clone());
                Some((kernel, ifname::display(&self.t, self.n.id, &ours)))
            })
            .collect::<BTreeMap<_, _>>()
            .into_iter()
            .collect()
    }

    fn display(&self, kernel: &str) -> String {
        if self.svi {
            vlan_name_of(kernel)
        } else if self.n.kind.is_switch() {
            self.ports()
                .into_iter()
                .find(|p| p.0 == kernel)
                .map_or_else(|| kernel.to_string(), |p| p.1)
        } else {
            ifname::display(&self.t, self.n.id, kernel)
        }
    }

    fn inside(&self, args: &[&str]) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(ns) = self.ns() {
            v.extend(["ip", "netns", "exec", ns].map(String::from));
        }
        v.extend(args.iter().map(|s| s.to_string()));
        v
    }

    fn links_argv(&self) -> Vec<String> {
        let mut v = vec!["ip".to_string()];
        if let Some(ns) = self.ns() {
            v.extend(["-n".to_string(), ns.to_string()]);
        }
        v.extend(["-s", "-j", "addr", "show"].map(String::from));
        v
    }
}

fn live(e: &Env) -> Result<Live, String> {
    let built = e.ctx.built.ok_or(NOT_BUILT)?;
    let n = built
        .node(e.s.node)
        .ok_or("% Enheten finns inte i det byggda nätet. Bygg det igen.")?;
    Ok(Live {
        t: built.clone(),
        n: n.clone(),
        svi: false,
    })
}

/// En switchs router i det byggda nätet.
fn live_l3(e: &Env) -> Result<Live, String> {
    let built = e.ctx.built.ok_or(NOT_BUILT)?;
    let n = crate::l3switch::router_of(built, e.s.node)
        .and_then(|r| built.node(r))
        .ok_or("% Switchen har ingen routing i det byggda nätet (interface vlan N, bygg sedan).")?;
    Ok(Live {
        t: built.clone(),
        n: n.clone(),
        svi: true,
    })
}

/// En text utan avläsningar.
fn text(s: impl Into<String>) -> R {
    Ok(Reply::Text(trl(&s.into()).into_owned()))
}

/// En avläsning som blir text.
fn show(
    reads: Vec<Vec<String>>,
    render: impl FnOnce(&[Output]) -> Result<String, String> + Send + 'static,
) -> R {
    Ok(Reply::Show(Show::new(reads, move |out| {
        render(out).unwrap_or_else(|e| trl(&e).into_owned())
    })))
}

/// Svaret på avläsning `i`, eller vad som gick fel.
fn get(out: &[Output], i: usize) -> Result<&str, String> {
    match out.get(i) {
        Some(Ok(s)) => Ok(s),
        Some(Err(e)) => Err(format!("% Kunde inte läsa: {}", e.trim())),
        None => Err("% Kunde inte läsa.".into()),
    }
}

fn or_none(mut lines: Vec<String>, header: &str, empty: &str) -> String {
    if lines.is_empty() {
        return trl(empty).into_owned();
    }
    if !header.is_empty() {
        lines.insert(0, header.to_string());
    }
    lines.join("\n")
}

// ---------------------------------------------------------------- allmänt

pub(super) fn version(e: &mut Env, _: &[String]) -> R {
    let n = e.node();
    if let Some(v) = &e.s.vty {
        return text(super::ssh::version_text(
            &n.name,
            n.kind.label(),
            v.uptime,
            ifname::ports(e.ctx.topo, e.s.node).len(),
        ));
    }
    text(trf(format!(
        "Nätlabb {}, Kommandorad (IOS-lik)\nEnhet: {}, {}\nGränssnitt: {}\nNätet är {}.",
        env!("CARGO_PKG_VERSION"),
        n.name,
        n.kind.label(),
        ifname::ports(e.ctx.topo, e.s.node).len(),
        tr(if e.ctx.built.is_some() {
            "byggt"
        } else {
            "inte byggt"
        })
    )))
}

pub(super) fn history(e: &mut Env, _: &[String]) -> R {
    text(
        e.s.history
            .iter()
            .map(|l| super::masked(l))
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

pub(super) fn running(e: &mut Env, _: &[String]) -> R {
    text(running_config(e.ctx.topo, e.s.node))
}

// ---------------------------------------------------------------- gränssnitt

pub(super) fn ip_brief(e: &mut Env, _: &[String]) -> R {
    brief(e, false)
}

pub(super) fn ipv6_brief(e: &mut Env, _: &[String]) -> R {
    brief(e, true)
}

/// (namn i kärnan, visat namn) för det som ska räknas upp.
fn wanted(l: &Live, links: &[inspect::LinkInfo]) -> Vec<(String, String)> {
    if l.n.kind.is_switch() {
        l.ports()
    } else {
        links
            .iter()
            .filter(|x| x.name != "lo")
            .map(|x| (x.name.clone(), l.display(&x.name)))
            .collect()
    }
}

fn uses_dhcp(l: &Live, name: &str) -> bool {
    l.t.links_of(l.n.id)
        .filter_map(|x| x.ends_for(l.n.id))
        .any(|(m, _)| m.iface.name == name && m.iface.dhcp)
}

/// Raderna i `show ip interface brief` för en switchs SVI:er.
fn svi_rows(l: &Live, links: &[inspect::LinkInfo], v6: bool) -> Vec<String> {
    links
        .iter()
        .filter(|x| x.name == "eth0" || x.name.starts_with("eth0."))
        .filter(|x| x.name != "eth0" || !x.addrs.is_empty())
        .map(|x| {
            let addr = x
                .addrs
                .iter()
                .find(|a| a.contains(':') == v6 && !a.starts_with("fe80"));
            let shown = addr.map_or("unassigned", |a| {
                if v6 { a } else { a.split('/').next().unwrap_or(a) }
            });
            format!(
                "{:<24} {:<20} {:<3} {:<7} {:<22} {}",
                l.display(&x.name),
                shown,
                "YES",
                if addr.is_some() { "manual" } else { "unset" },
                if x.admin_up { "up" } else { "administratively down" },
                if x.oper_up { "up" } else { "down" },
            )
        })
        .collect()
}

fn brief(e: &mut Env, v6: bool) -> R {
    let l = live(e)?;
    // En switch med SVI:er visar också sin routers adresser.
    let l3 = if l.n.kind.is_switch() {
        live_l3(e).ok()
    } else {
        None
    };
    let mut reads = vec![l.links_argv()];
    reads.extend(l3.iter().map(Live::links_argv));
    show(reads, move |out| {
        let links = inspect::parse_links(get(out, 0)?).map_err(|e| format!("% {e}"))?;
        let mut rows = vec![format!(
            "{:<24} {:<20} {:<3} {:<7} {:<22} {}",
            "Interface", "IP-Address", "OK?", "Method", "Status", "Protocol"
        )];
        for (kernel, name) in wanted(&l, &links) {
            let Some(x) = links.iter().find(|x| x.name == kernel) else {
                rows.push(trf(format!("{name:<24} saknas i det byggda nätet")));
                continue;
            };
            let mut addrs: Vec<&String> = x.addrs.iter().filter(|a| a.contains(':') == v6).collect();
            let unset = "unassigned".to_string();
            if addrs.is_empty() {
                addrs.push(&unset);
            }
            for a in addrs {
                let method = match (a == &unset, uses_dhcp(&l, &kernel)) {
                    (true, _) => "unset",
                    (_, true) => "DHCP",
                    _ => "manual",
                };
                rows.push(format!(
                    "{:<24} {:<20} {:<3} {:<7} {:<22} {}",
                    name,
                    if v6 {
                        a.as_str()
                    } else {
                        a.split('/').next().unwrap_or(a)
                    },
                    "YES",
                    method,
                    if x.admin_up { "up" } else { "administratively down" },
                    if x.oper_up { "up" } else { "down" },
                ));
            }
        }
        if let Some(r) = &l3 {
            let routed = inspect::parse_links(get(out, 1)?).map_err(|e| format!("% {e}"))?;
            rows.extend(svi_rows(r, &routed, v6));
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn interfaces(e: &mut Env, w: &[String]) -> R {
    let l = live(e)?;
    let only = match w.get(2) {
        Some(input) => {
            let ours = ifname::resolve(&l.t, l.n.id, input)?;
            Some(ifname::display(&l.t, l.n.id, &ours))
        }
        None => None,
    };
    show(vec![l.links_argv()], move |out| {
        let raw = get(out, 0)?;
        let links = inspect::parse_links(raw).map_err(|e| format!("% {e}"))?;
        let all: Vec<Value> = serde_json::from_str(raw).unwrap_or_default();
        let mut rows = Vec::new();
        for (kernel, name) in wanted(&l, &links) {
            if only.as_ref().is_some_and(|o| *o != name) {
                continue;
            }
            let Some(x) = links.iter().find(|x| x.name == kernel) else {
                continue;
            };
            rows.push(format!(
                "{name} is {}, line protocol is {}",
                if x.admin_up { "up" } else { "administratively down" },
                if x.oper_up { "up" } else { "down" }
            ));
            rows.push(format!("  Hardware address is {}", x.mac));
            for a in &x.addrs {
                rows.push(format!("  Internet address is {a}"));
            }
            rows.push(format!("  MTU {} bytes", x.mtu));
            let stats = all.iter().find(|v| v["ifname"] == kernel.as_str());
            if let Some(s) = stats.map(|v| &v["stats64"]) {
                for (dir, word) in [("rx", "input"), ("tx", "output")] {
                    rows.push(format!(
                        "  {} packets {word}, {} bytes, {} errors, {} drops",
                        s[dir]["packets"], s[dir]["bytes"], s[dir]["errors"], s[dir]["dropped"]
                    ));
                }
            }
        }
        Ok(or_none(rows, "", "% Gränssnittet finns inte i det byggda nätet."))
    })
}

// ---------------------------------------------------------------- routing

#[path = "show_eigrp.rs"]
pub(super) mod eigrp;

fn distance(source: &str, proto: &str, metric: Option<u32>) -> (&'static str, u32) {
    match (source, proto) {
        ("EIGRP", _) if metric == Some(crate::eigrp::METRIC_EXTERNAL) => ("D EX", 170),
        ("EIGRP", _) => ("D", 90),
        ("OSPF", _) => ("O", 110),
        ("BGP", _) => ("B", 20),
        ("RIP" | "RIPng", _) => ("R", 120),
        (_, "kernel") => ("C", 0),
        (_, "dhcp" | "ra") => ("S", 254),
        _ => ("S", 1),
    }
}

fn routes(e: &mut Env, v6: bool, vrf_name: Option<String>) -> R {
    let l = if e.node().kind.is_switch() {
        live_l3(e)?
    } else {
        live(e)?
    };
    let ns = l.ns().map(String::from);
    if let Some(v) = &vrf_name
        && !vrf::defined(&l.n, v)
    {
        return Err(format!("% Det finns ingen VRF som heter {v}."));
    }
    show(vec![inspect::routes_argv(ns.as_deref())], move |out| {
        let mut all = inspect::parse_routes(get(out, 0)?).map_err(|e| format!("% {e}"))?;
        vrf::label_routes(Some(&l.n), &mut all);
        let table = vrf_name.as_deref().unwrap_or("main");
        all.retain(|r| {
            let t = if r.table.is_empty() { "main" } else { &r.table };
            let is6 = r.dst.contains(':') || r.via.contains(':');
            t == table && is6 == v6 && !r.dst.starts_with("fe80") && !r.dst.starts_with("ff")
        });
        let all_zero = if v6 { "::/0" } else { "0.0.0.0/0" };
        let mut rows = vec![
            tr("Koder: C ansluten, S statisk, O OSPF, B BGP, R RIP, D EIGRP, D EX EIGRP extern").to_string(),
        ];
        match all.iter().find(|r| r.dst == "default") {
            Some(d) => rows.push(format!(
                "Gateway of last resort is {} to network {all_zero}",
                d.via
            )),
            None => rows.push("Gateway of last resort is not set".into()),
        }
        rows.push(String::new());
        for r in &all {
            let (code, dist) = distance(r.source(), &r.proto, r.metric);
            let dst = if r.dst == "default" { all_zero } else { &r.dst };
            let star = if r.dst == "default" { "*" } else { "" };
            let code = format!("{code}{star}");
            let dev = l.display(&r.dev);
            rows.push(if r.via.is_empty() {
                format!("{code:<5} {dst} is directly connected, {dev}")
            } else {
                format!(
                    "{code:<5} {dst} [{dist}/{}] via {}, {dev}",
                    r.metric.unwrap_or(0),
                    r.via
                )
            });
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn ip_route(e: &mut Env, w: &[String]) -> R {
    let vrf = (w.len() > 3).then(|| w[w.len() - 1].clone());
    routes(e, false, vrf)
}

pub(super) fn ipv6_route(e: &mut Env, _: &[String]) -> R {
    routes(e, true, None)
}

pub(super) fn arp(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let ns = l.ns().map(String::from);
    show(vec![inspect::neigh_argv(ns.as_deref())], move |out| {
        let rows = inspect::parse_neigh(get(out, 0)?)
            .map_err(|e| format!("% {e}"))?
            .iter()
            .map(|n| {
                let mac = if n.mac.is_empty() { "Incomplete" } else { &n.mac };
                format!("{:<16} {:<18} {:<10} {}", n.ip, mac, n.state, l.display(&n.dev))
            })
            .collect();
        Ok(or_none(
            rows,
            &format!(
                "{:<16} {:<18} {:<10} {}",
                "Address", "Hardware Addr", "State", "Interface"
            ),
            "ARP-tabellen är tom.",
        ))
    })
}

fn daemon_error(out: &[Output], daemon: &str) -> String {
    match out.first() {
        Some(Err(e)) => trf(format!("% {daemon} svarar inte: {}", e.trim())),
        _ => trf(format!("% {daemon} svarar inte.")),
    }
}

pub(super) fn ospf_neighbors(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if l.n.ns.routing.ospf.is_none() && l.n.ns.routing.vrfs.iter().all(|v| v.ospf.is_none()) {
        return Err("% OSPF är inte påslaget i det byggda nätet.".into());
    }
    show(vec![frr::neighbors_argv_for(&l.n)], move |out| {
        let Some(Ok(s)) = out.first() else {
            return Err(daemon_error(out, "ospfd"));
        };
        let rows = frr::parse_neighbors(s)
            .iter()
            .map(|n| {
                format!(
                    "{:<16} {:<16} {:<16} {}",
                    n.router_id,
                    n.state,
                    n.address,
                    l.display(n.iface.split(':').next().unwrap_or(&n.iface))
                )
            })
            .collect();
        Ok(or_none(
            rows,
            &format!(
                "{:<16} {:<16} {:<16} {}",
                "Neighbor ID", "State", "Address", "Interface"
            ),
            "Inga OSPF-grannar.",
        ))
    })
}

pub(super) fn bgp_summary(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let Some(asn) = l.n.ns.routing.bgp.as_ref().map(|b| b.asn) else {
        return Err("% BGP är inte påslaget i det byggda nätet.".into());
    };
    show(vec![frr::bgp_summary_argv_for(&l.n)], move |out| {
        let Some(Ok(s)) = out.first() else {
            return Err(daemon_error(out, "bgpd"));
        };
        let rows = frr::parse_bgp_summary(s)
            .iter()
            .map(|p| {
                let state = if p.state == "Established" {
                    p.prefixes.to_string()
                } else {
                    p.state.clone()
                };
                format!("{:<20} {:<10} {:<12} {state}", p.address, p.remote_as, p.uptime)
            })
            .collect();
        Ok(or_none(
            rows,
            &format!(
                "Local AS number {asn}\n{:<20} {:<10} {:<12} {}",
                "Neighbor", "AS", "Up/Down", "State/PfxRcd"
            ),
            "Inga BGP-sessioner.",
        ))
    })
}

/// En del av RPKI-skriptets utskrift, om routern kontrollerar med RPKI.
fn rpki_show(e: &mut Env, render: impl FnOnce(&str) -> String + Send + 'static) -> R {
    let l = live(e)?;
    if l.n.ns.routing.bgp.as_ref().is_none_or(|b| !b.rpki.on()) {
        return Err("% RPKI är inte påslaget i det byggda nätet.".into());
    }
    show(vec![crate::rpki::show_argv(&l.n.name)], move |out| {
        let Some(Ok(s)) = out.first() else {
            return Err(daemon_error(out, "bgpd"));
        };
        Ok(render(s))
    })
}

pub(super) fn rpki_table(e: &mut Env, _: &[String]) -> R {
    rpki_show(e, |s| crate::rpki::section(s, "show rpki prefix-table"))
}

pub(super) fn rpki_cache(e: &mut Env, _: &[String]) -> R {
    rpki_show(e, |s| crate::rpki::section(s, "show rpki cache-connection"))
}

pub(super) fn rpki_routes(e: &mut Env, w: &[String]) -> R {
    let wanted = match w.last().map_or("", String::as_str) {
        "valid" => crate::rpki::State::Valid,
        "invalid" => crate::rpki::State::Invalid,
        _ => crate::rpki::State::NotFound,
    };
    rpki_show(e, move |s| {
        let rows: Vec<String> = crate::rpki::parse_status(s)
            .routes
            .into_iter()
            .filter(|r| r.0 == wanted)
            .map(|r| r.1)
            .collect();
        or_none(rows, "Network", "Inga rutter.")
    })
}

pub(super) fn rip_neighbors(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if l.n.ns.routing.rip.is_none() {
        return Err("% RIP är inte påslaget i det byggda nätet.".into());
    }
    show(vec![frr::rip_status_argv(&l.n.name)], move |out| {
        let Some(Ok(s)) = out.first() else {
            return Err(daemon_error(out, "ripd"));
        };
        let rows = frr::parse_rip_status(s)
            .iter()
            .map(|r| format!("{:<20} {}", r.address, r.last_update))
            .collect();
        Ok(or_none(
            rows,
            &format!("{:<20} {}", "Gateway", "Last Update"),
            "Inga RIP-grannar har hörts.",
        ))
    })
}

// ---------------------------------------------------------------- switch

pub(super) fn mac_table(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    show(vec![inspect::fdb_argv(&l.n)], move |out| {
        let rows = inspect::parse_fdb(&l.n, get(out, 0)?)
            .map_err(|e| format!("% {e}"))?
            .iter()
            .filter(|f| f.kind != FdbKind::Local)
            .map(|f| {
                let vlan = f.vlan.map_or_else(|| "-".into(), |v| v.to_string());
                let kind = if f.kind == FdbKind::Static {
                    "STATIC"
                } else {
                    "DYNAMIC"
                };
                format!("{vlan:<6} {:<18} {kind:<8} {}", f.mac, l.display(&f.port))
            })
            .collect();
        Ok(or_none(
            rows,
            &format!("{:<6} {:<18} {:<8} {}", "Vlan", "Mac Address", "Type", "Ports"),
            "MAC-tabellen är tom. Skicka trafik genom switchen.",
        ))
    })
}

/// En ports VLAN så som switchen har dem just nu.
#[derive(Debug, Default, PartialEq)]
pub(super) struct PortVlans {
    pub untagged: Option<u16>,
    pub tagged: Vec<u16>,
    /// Trunk för alla VLAN (Open vSwitch utan lista).
    pub all: bool,
}

/// `bridge -j vlan show`.
pub(super) fn parse_bridge_vlans(json: &str) -> BTreeMap<String, PortVlans> {
    let all: Vec<Value> = serde_json::from_str(json).unwrap_or_default();
    let mut out = BTreeMap::new();
    for p in &all {
        let Some(name) = p["ifname"].as_str() else {
            continue;
        };
        let mut v = PortVlans::default();
        for e in p["vlans"].as_array().into_iter().flatten() {
            let Some(from) = e["vlan"].as_u64() else {
                continue;
            };
            let to = e["vlanEnd"].as_u64().unwrap_or(from);
            let untagged = e["flags"]
                .as_array()
                .is_some_and(|f| f.iter().any(|x| x == "Egress Untagged"));
            for id in from..=to {
                if untagged {
                    v.untagged = Some(id as u16);
                } else {
                    v.tagged.push(id as u16);
                }
            }
        }
        out.insert(name.to_string(), v);
    }
    out
}

/// `ovs-vsctl --format=json -- --columns=name,tag,trunks list Port`.
pub(super) fn parse_ovs_vlans(json: &str) -> BTreeMap<String, PortVlans> {
    let v: Value = serde_json::from_str(json).unwrap_or_default();
    // Ett värde är ett tal, eller `["set",[..]]`.
    let numbers = |x: &Value| -> Vec<u16> {
        match x.as_u64() {
            Some(n) => vec![n as u16],
            None => x[1]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_u64().map(|n| n as u16))
                .collect(),
        }
    };
    v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let name = row[0].as_str()?.to_string();
            let tag = numbers(&row[1]).first().copied();
            let tagged = numbers(&row[2]);
            let all = tag.is_none() && tagged.is_empty();
            Some((
                name,
                PortVlans {
                    untagged: tag,
                    tagged,
                    all,
                },
            ))
        })
        .collect()
}

fn vlan_argv(n: &Node) -> Vec<String> {
    let argv: &[&str] = if n.kind == NodeKind::OvsSwitch {
        &[
            "ovs-vsctl",
            "--format=json",
            "--",
            "--columns=name,tag,trunks",
            "list",
            "Port",
        ]
    } else {
        &["bridge", "-j", "vlan", "show"]
    };
    argv.iter().map(|s| s.to_string()).collect()
}

/// Portarnas VLAN, med de visade namnen.
fn port_vlans(l: &Live, out: &[Output]) -> Result<Vec<(String, PortVlans)>, String> {
    let s = get(out, 0)?;
    let mut map = if l.n.kind == NodeKind::OvsSwitch {
        parse_ovs_vlans(s)
    } else {
        parse_bridge_vlans(s)
    };
    // En brygga utan VLAN-filter räknar inte upp något: porten är i VLAN 1.
    Ok(l.ports()
        .into_iter()
        .map(|(kernel, name)| (name, map.remove(&kernel).unwrap_or_default()))
        .collect())
}

pub(super) fn vlans(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let names = e.node().switch.vlan_names.clone();
    show(vec![vlan_argv(&l.n)], move |out| {
        let ports = port_vlans(&l, out)?;
        let mut vlans: BTreeMap<u16, Vec<&str>> = BTreeMap::from([(1, Vec::new())]);
        for (name, v) in &ports {
            for id in &v.tagged {
                vlans.entry(*id).or_default();
            }
            let access = v.tagged.is_empty() && !v.all;
            // Accessportar listas i sitt VLAN, som väntat; trunkar står i
            // show interfaces trunk.
            if access {
                vlans.entry(v.untagged.unwrap_or(1)).or_default().push(name);
            }
        }
        for id in names.keys() {
            vlans.entry(*id).or_default();
        }
        let mut rows = vec![format!("{:<6} {:<10} {}", "VLAN", "Name", "Ports")];
        for (id, members) in vlans {
            let name = match names.get(&id) {
                Some(n) => n.clone(),
                None if id == 1 => "default".to_string(),
                None => format!("VLAN{id:04}"),
            };
            rows.push(format!("{id:<6} {name:<10} {}", members.join(", ")));
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn trunks(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    show(vec![vlan_argv(&l.n)], move |out| {
        let rows = port_vlans(&l, out)?
            .into_iter()
            .filter(|(_, v)| v.all || !v.tagged.is_empty())
            .map(|(name, v)| {
                let native = v.untagged.map_or_else(|| "-".into(), |n| n.to_string());
                let allowed = if v.all {
                    tr("alla").into()
                } else {
                    v.tagged.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
                };
                format!("{name:<24} {native:<12} {allowed}")
            })
            .collect();
        Ok(or_none(
            rows,
            &format!(
                "{:<24} {:<12} {}",
                "Port",
                "Native vlan",
                tr("Vlans allowed (taggade)")
            ),
            "Inga trunkportar.",
        ))
    })
}

pub(super) fn lldp(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if !crate::lldp::applies(&l.n) {
        return text("% LLDP är inte påslaget (kommandot `lldp run`).");
    }
    show(vec![crate::lldp::show_argv(l.n.id)], move |out| {
        let seen =
            crate::lldp::parse_neighbors(get(out, 0)?).ok_or("% Svaret från lldpd gick inte att tolka.")?;
        let mut rows = vec![format!("{:<20} {:<24} {}", "Device ID", "Local Intf", "Port ID")];
        for n in &seen {
            rows.push(format!("{:<20} {:<24} {}", n.name, l.display(&n.local), n.port));
        }
        rows.push(format!("\nTotal entries displayed: {}", seen.len()));
        for d in crate::lldp::compare(&l.t, l.n.id, &seen, &crate::lldp::host_name()) {
            rows.push(trl(&d.text()).into_owned());
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn spanning_tree(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let s = &l.n.switch;
    if !s.stp {
        return text("Spanning tree är avstängt på switchen.");
    }
    let rstp = s.rstp;
    let priority = s.priority.unwrap_or(32768);
    let argv = if l.n.kind == NodeKind::OvsSwitch {
        stp::ovs_show_argv(rstp, &l.n.name)
    } else {
        bond::links_argv(None)
    };
    show(vec![argv], move |out| {
        let s = get(out, 0)?;
        let bridge = if l.n.kind == NodeKind::OvsSwitch {
            stp::parse_ovs(s)
        } else {
            stp::parse_links(s)
                .remove(&l.n.name)
                .ok_or("% Switchen har inget spanning tree i det byggda nätet.")?
        };
        let mut rows = vec![format!(
            "Protocol {}, bridge priority {priority}",
            if rstp { "rstp" } else { "ieee" }
        )];
        rows.push(if bridge.is_root {
            "This bridge is the root".into()
        } else {
            format!("Root address {}", bridge.root)
        });
        rows.push(format!("\n{:<24} {}", "Interface", "State"));
        for p in &bridge.ports {
            rows.push(format!("{:<24} {}", l.display(&p.name), p.state));
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn mst(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let Some(m) = l.n.switch.mstp.clone() else {
        return text("% MSTP är inte påslaget på switchen.");
    };
    show(vec![crate::rstpd::show_argv(l.n.id)], move |out| {
        let mut rows = vec![format!("Region {}, revision {}", m.region, m.revision)];
        for i in crate::rstpd::parse_instances(get(out, 0)?) {
            let vlans = m
                .instances
                .iter()
                .find(|x| x.id == i.id)
                .map_or_else(String::new, |x| {
                    x.vlans.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
                });
            rows.push(format!("\n##### MST{}  vlans mapped: {vlans}", i.id));
            rows.push(if i.is_root {
                "Root: this switch".into()
            } else {
                format!("Root address {}", i.root)
            });
            rows.push(format!("{:<24} {:<12} {}", "Interface", "Role", "State"));
            for (port, role, state) in &i.ports {
                rows.push(format!("{:<24} {role:<12} {state}", l.display(port)));
            }
        }
        Ok(rows.join("\n"))
    })
}

/// `show authentication sessions [interface X]`: vem som är inne på portarna,
/// ur vaktens lägesfiler.
pub(super) fn auth_sessions(e: &mut Env, w: &[String]) -> R {
    let l = live(e)?;
    let only = match w.get(4) {
        Some(input) => Some(ifname::resolve(&l.t, l.n.id, input)?),
        None => None,
    };
    let ports: Vec<(String, String)> = crate::dot1x::status_paths(&l.t, &l.n)
        .into_iter()
        .filter(|(p, _)| only.as_ref().is_none_or(|o| o == p))
        .map(|(p, path)| (ifname::display(&l.t, l.n.id, &p), path))
        .collect();
    if ports.is_empty() {
        return text("Ingen port med 802.1X.");
    }
    let reads = ports
        .iter()
        .map(|(_, path)| ["tail", "-n", "8", path].map(String::from).to_vec())
        .collect();
    show(reads, move |out| {
        let mut rows = vec![format!(
            "{:<24} {:<18} {:<7} {:<6} {:<12} {}",
            "Interface", "MAC Address", "Method", "VLAN", "User", "Status"
        )];
        for (i, (port, _)) in ports.iter().enumerate() {
            let status = get(out, i)?;
            let sessions = crate::nac::sessions(status);
            if sessions.is_empty() {
                rows.push(format!(
                    "{port:<24} {:<18} {:<7} {:<6} {:<12} Unauthorized",
                    "-", "-", "-", "-"
                ));
            }
            for s in sessions {
                rows.push(format!(
                    "{port:<24} {:<18} {:<7} {:<6} {:<12} Authorized",
                    s.mac,
                    s.method.label(),
                    s.vlan.map_or_else(|| "-".to_string(), |v| v.to_string()),
                    s.user
                ));
            }
        }
        Ok(rows.join("\n"))
    })
}

/// `show dot1x all`: inställningarna på portarna.
pub(super) fn dot1x_all(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = Vec::new();
    let server = t.node(id).and_then(|n| n.switch.dot1x.as_ref());
    for port in ifname::ports(t, id) {
        let Some(i) = t
            .link(port.link)
            .and_then(|l| l.ends_for(id))
            .map(|(m, _)| &m.iface)
            .filter(|i| i.dot1x)
        else {
            continue;
        };
        let nac = i.nac.clone().unwrap_or_default();
        let vlan = |v: Option<u16>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
        rows.push(format!("Dot1x Info for {}", ifname::display(t, id, &port.name)));
        rows.push("  PAE = AUTHENTICATOR".into());
        rows.push("  PortControl = AUTO".into());
        rows.push(format!(
            "  MAB = {}",
            if nac.mab { "enabled" } else { "disabled" }
        ));
        rows.push(format!("  Guest VLAN = {}", vlan(nac.guest_vlan)));
        rows.push(format!("  Auth-Fail VLAN = {}", vlan(nac.fail_vlan)));
    }
    if rows.is_empty() {
        return text("Ingen port med 802.1X.");
    }
    if let Some(d) = server {
        rows.insert(0, format!("RADIUS server = {}", d.server));
    }
    Ok(Reply::Text(rows.join("\n")))
}

pub(super) fn etherchannel(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let groups = ifname::bonds(&l.t, l.n.id);
    if groups.is_empty() {
        return text("Inga port-channels.");
    }
    let ovs = l.n.kind == NodeKind::OvsSwitch;
    let reads = if ovs {
        groups.iter().map(|g| bond::ovs_show_argv(&g.1)).collect()
    } else {
        vec![bond::links_argv(l.ns())]
    };
    show(reads, move |out| {
        let mut rows = vec![format!(
            "{:<8} {:<16} {:<14} {}",
            "Group", "Port-channel", "Protocol", "Ports"
        )];
        for (i, (n, name, links)) in groups.iter().enumerate() {
            let s = get(out, if ovs { i } else { 0 })?;
            let members = if ovs {
                bond::parse_ovs(s)
            } else {
                bond::parse_links(s, name)
            };
            let mode = links.first().and_then(|x| l.t.link(*x)).and_then(|x| x.bond);
            let protocol = match mode {
                Some(BondMode::Lacp) => "LACP",
                _ => "active-backup",
            };
            let ports: Vec<String> = members
                .iter()
                .map(|m| {
                    let flag = if m.active { "P" } else { "D" };
                    format!("{}({flag})", m.name)
                })
                .collect();
            rows.push(format!(
                "{n:<8} {:<16} {protocol:<14} {}",
                format!("Po{n} ({name})"),
                ports.join(" ")
            ));
        }
        rows.push(tr("P = bär trafik, D = gör det inte").into());
        Ok(rows.join("\n"))
    })
}

pub(super) fn snooping(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if !snoop::guard(&l.n).ipv4 {
        return text("DHCP snooping är avstängt i det byggda nätet.");
    }
    show(vec![snoop::show_argv(l.n.id)], move |out| {
        let trusted: Vec<String> =
            l.n.switch
                .snooping
                .iter()
                .flat_map(|s| &s.trusted)
                .map(|p| l.display(p))
                .collect();
        let mut rows = vec![
            "Switch DHCP snooping is enabled".to_string(),
            format!(
                "Trusted ports: {}",
                or_none(trusted, "", "inga").replace('\n', ", ")
            ),
            format!(
                "{:<18} {:<16} {:<6} {}",
                "MacAddress", "IpAddress", "VLAN", "Interface"
            ),
        ];
        for b in snoop::parse_show(get(out, 0)?) {
            rows.push(format!(
                "{:<18} {:<16} {:<6} {}",
                b.mac,
                b.ip,
                b.vlan,
                l.display(&b.port)
            ));
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn ra_guard(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let g = snoop::guard(&l.n);
    if !(g.ra || g.dhcp6) {
        return text("RA Guard och DHCPv6 Guard är avstängda i det byggda nätet.");
    }
    let ovs = l.n.kind == NodeKind::OvsSwitch;
    show(vec![snoop::counters_argv(&l.n)], move |out| {
        let trusted: Vec<String> =
            l.n.switch
                .snooping
                .iter()
                .flat_map(|s| &s.trusted)
                .map(|p| l.display(p))
                .collect();
        let on = |b: bool| if b { "enabled" } else { "disabled" };
        let mut rows = vec![
            format!("RA Guard is {}", on(g.ra)),
            format!("DHCPv6 Guard is {}", on(g.dhcp6)),
            format!(
                "Trusted ports: {}",
                or_none(trusted, "", "inga").replace('\n', ", ")
            ),
            format!("{:<16} {:<10} {}", "Interface", "Drop", "Packets"),
        ];
        let text = get(out, 0)?;
        let counts = if ovs {
            snoop::parse_ovs_counters(text)
        } else {
            snoop::parse_nft_counters(text)
        };
        for ((port, what), packets) in counts {
            if matches!(what.as_str(), "ra" | "dhcpv6" | "fragment") {
                rows.push(format!("{:<16} {what:<10} {packets}", l.display(&port)));
            }
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn monitor(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = Vec::new();
    for (i, m) in e.node().switch.mirrors.iter().enumerate() {
        rows.push(format!("Session {}", i + 1));
        for s in &m.sources {
            rows.push(format!(
                "  Source: {} ({})",
                ifname::display(t, id, &s.port),
                tr(s.direction.label())
            ));
        }
        rows.push(format!("  Destination: {}", ifname::display(t, id, &m.target)));
    }
    text(or_none(rows, "", "Ingen portspegling."))
}

// ---------------------------------------------------------------- router

pub(super) fn nat_translations(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let Some(ns) = l.ns().map(String::from) else {
        return Err("% Enheten har ingen egen NAT.".into());
    };
    if l.n.ns.nat_iface.is_empty() {
        return text("NAT är inte påslaget.");
    }
    show(vec![nat::conntrack_argv(&ns)], move |out| {
        let rows = nat::parse_conntrack(get(out, 0)?)
            .iter()
            .filter(|c| !c.masked.is_empty())
            .map(|c| format!("{:<6} {:<24} {:<24} {}", c.proto, c.masked, c.private, c.original))
            .collect();
        Ok(or_none(
            rows,
            &format!(
                "{:<6} {:<24} {:<24} {}",
                "Pro", "Inside global", "Inside local", "Riktning"
            ),
            "Inga aktiva översättningar.",
        ))
    })
}

pub(super) fn dns_policy(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let settings = crate::kryptdns::describe(&l.n);
    let Some(ns) = l.ns().map(String::from).filter(|_| !settings.is_empty()) else {
        return text("Inga regler för DNS.");
    };
    show(vec![crate::kryptdns::attempts_argv(&ns)], move |out| {
        let mut lines: Vec<String> = settings.iter().map(|s| trl(s).into_owned()).collect();
        let attempts = crate::kryptdns::parse_attempts(get(out, 0)?);
        if attempts.is_empty() {
            lines.push(trl("Ingen har försökt än.").into_owned());
        }
        lines.extend(attempts.iter().map(|a| trl(&a.line()).into_owned()));
        Ok(lines.join("\n"))
    })
}

pub(super) fn access_lists(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let rules: Vec<String> =
        l.n.ns
            .firewall_rules
            .iter()
            .enumerate()
            .map(|(i, r)| trl(&firewall::describe(r, i + 1)).into_owned())
            .collect();
    let zones: Vec<String> =
        l.n.ns
            .firewall_zones
            .iter()
            .map(|z| trf(format!("Zon {}: {}", z.name, z.ifaces.join(", "))))
            .collect();
    let Some(ns) = l.ns().map(String::from) else {
        return Err("% Enheten har ingen brandvägg.".into());
    };
    if rules.is_empty() && zones.is_empty() {
        return text("Inga brandväggsregler. De läggs till i inspektorn.");
    }
    show(vec![firewall::counters_argv(&ns)], move |out| {
        let mut rows = zones;
        rows.extend(rules);
        rows.push(tr("\nI kärnan:").into());
        rows.push(get(out, 0)?.trim_end().to_string());
        Ok(rows.join("\n"))
    })
}

pub(super) fn vrrp(e: &mut Env, _: &[String]) -> R {
    let l = if e.node().kind.is_switch() {
        live_l3(e)?
    } else {
        live(e)?
    };
    if l.n.ns.vrrp.is_empty() {
        return text("Inga VRRP-grupper.");
    }
    show(vec![vrrp::show_argv(&l.n.name)], move |out| {
        let status = vrrp::parse_status(get(out, 0)?, &l.n);
        let mut rows = vec![format!(
            "{:<20} {:<5} {:<5} {:<9} {}",
            "Interface", "Grp", "Pri", "State", "Virtual IP"
        )];
        for (i, st) in l.n.ns.vrrp.iter().zip(&status.states) {
            rows.push(format!(
                "{:<20} {:<5} {:<5} {:<9} {}",
                l.display(&i.iface),
                i.vrid,
                i.priority,
                tr(st.label()),
                i.address
            ));
        }
        Ok(rows.join("\n"))
    })
}

/// `show standby` och `show standby brief`.
pub(super) fn standby(e: &mut Env, w: &[String]) -> R {
    let brief = w.iter().any(|x| x == "brief");
    let l = if e.node().kind.is_switch() {
        live_l3(e)?
    } else {
        live(e)?
    };
    if l.n.ns.hsrp.is_empty() {
        return text("Inga HSRP-grupper.");
    }
    show(vec![crate::hsrp::show_argv(&l.n.name)], move |out| {
        let list = crate::hsrp::parse_status(get(out, 0)?);
        if list.is_empty() {
            return Ok(tr("HSRP-tjänsten kör inte.").into());
        }
        let mut rows = Vec::new();
        if brief {
            rows.push(format!(
                "{:<20} {:<5} {:<4} {:<2} {:<8} {:<16} {:<16} {}",
                "Interface", "Grp", "Pri", "P", "State", "Active", "Standby", "Virtual IP"
            ));
        }
        let or_unknown = |s: &str| {
            if s.is_empty() {
                "unknown".to_string()
            } else {
                s.to_string()
            }
        };
        for g in list {
            let iface = l.display(&g.iface);
            let (active, standby) = (or_unknown(&g.active), or_unknown(&g.standby));
            if brief {
                rows.push(format!(
                    "{:<20} {:<5} {:<4} {:<2} {:<8} {:<16} {:<16} {}",
                    iface,
                    g.group,
                    g.priority,
                    if g.preempt { "P" } else { "" },
                    g.state.label(),
                    active,
                    standby,
                    g.vip
                ));
                continue;
            }
            rows.push(format!("{iface} - Group {} (version {})", g.group, g.version));
            rows.push(format!("  State is {}", g.state.label()));
            rows.push(format!("  Virtual IP address is {}", g.vip));
            rows.push(format!("  Virtual MAC address is {}", g.mac));
            let preempt = if g.preempt { "enabled" } else { "disabled" };
            rows.push(format!("  Priority {}, preemption {preempt}", g.priority));
            rows.push(format!("  Active router is {active}"));
            rows.push(format!("  Standby router is {standby}"));
        }
        Ok(rows.join("\n"))
    })
}

pub(super) fn dhcp_bindings(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if l.n.ns.dhcp_servers.is_empty() {
        return text("Ingen DHCP-server.");
    }
    let file = format!("{}/{}.leases", dhcp::RUN_DIR, l.n.name);
    show(vec![vec!["cat".into(), file]], move |out| {
        // Filen skapas vid första lånet.
        let s = out
            .first()
            .and_then(|o| o.as_ref().ok())
            .map_or("", String::as_str);
        let rows = dhcp::parse_leases(s)
            .iter()
            .map(|x| format!("{:<16} {:<18} {}", x.ip, x.mac, x.hostname))
            .collect();
        Ok(or_none(
            rows,
            &format!("{:<16} {:<18} {}", "IP address", "Hardware address", "Hostname"),
            "Inga utdelade adresser.",
        ))
    })
}

pub(super) fn admission(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    if !crate::gastportal::enabled(&l.n) {
        return text("Ingen gästportal.");
    }
    let argv = crate::gastportal::in_ns(&l.n.name, crate::gastportal::show_argv(&l.n.name));
    let head = format!(
        "{:<12} {:<16} {:<18} {:<8} {}",
        "Interface", "IP address", "Hardware address", "Method", "Left"
    );
    show(vec![argv], move |out| {
        let guests: Vec<crate::gastportal::server::Guest> = out
            .first()
            .and_then(|o| o.as_ref().ok())
            .and_then(|s| serde_json::from_str(s.trim()).ok())
            .ok_or("Gästportalen svarar inte.")?;
        let rows = guests
            .iter()
            .map(|g| {
                let left = crate::gastportal::time_left(g.left);
                format!(
                    "{:<12} {:<16} {:<18} {:<8} {left}",
                    g.iface, g.ip, g.mac, g.method
                )
            })
            .collect();
        Ok(or_none(rows, &head, "Inga gäster är inloggade."))
    })
}

pub(super) fn dhcp_pools(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let rows = e
        .node()
        .ns
        .dhcp_servers
        .iter()
        .map(|s| {
            trf(format!(
                "Pool på {}: {} - {}, gateway {}",
                ifname::display(t, id, &s.iface),
                s.pool_start,
                s.pool_end,
                if s.gateway.is_empty() { "-" } else { &s.gateway }
            ))
        })
        .collect();
    text(or_none(rows, "", "Inga DHCP-pooler."))
}

pub(super) fn vrfs(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let n = e.node();
    let ifaces = vrf::ifaces(t, n);
    let rows =
        n.ns.vrfs
            .iter()
            .map(|v| {
                let members: Vec<String> = ifaces
                    .iter()
                    .filter(|i| vrf::effective(n, &i.1) == v.name)
                    .map(|i| ifname::display(t, n.id, &i.0))
                    .collect();
                format!("{:<16} {}", v.name, members.join(", "))
            })
            .collect();
    text(or_none(
        rows,
        &format!("{:<16} {}", "Name", "Interfaces"),
        "Inga VRF:er.",
    ))
}

// ---------------------------------------------------------------- ping

/// Adressen för `ping` och `traceroute`: en adress eller en enhets namn.
fn target(l: &Live, input: &str) -> Result<IpAddr, String> {
    if let Ok(ip) = input.parse() {
        return Ok(ip);
    }
    let n =
        l.t.nodes
            .iter()
            .find(|n| n.name == input)
            .ok_or_else(|| format!("% {input} är varken en adress eller en enhet."))?;
    l.t.links_of(n.id)
        .filter_map(|x| x.ends_for(n.id))
        .flat_map(|(m, _)| {
            m.iface
                .addrs
                .iter()
                .chain(m.iface.vlans.iter().flat_map(|v| &v.addrs))
        })
        .filter_map(|a| a.split('/').next()?.parse::<IpAddr>().ok())
        .next()
        .ok_or_else(|| format!("% {input} har ingen fast adress."))
}

fn from_here(l: &Live) -> Result<(), String> {
    if l.ns().is_none() {
        return Err("% En switch har ingen adress i Nätlabb; prova från en router eller dator.".into());
    }
    Ok(())
}

pub(super) fn ping(e: &mut Env, w: &[String]) -> R {
    let l = live(e)?;
    from_here(&l)?;
    let ip = target(&l, &w[1])?;
    let count: u32 = w.get(3).map_or(Ok(5), |c| c.parse()).unwrap_or(5);
    let count = count.clamp(1, 10).to_string();
    let argv = l.inside(&["ping", "-n", "-c", &count, "-W", "1", &ip.to_string()]);
    show(vec![argv], move |out| {
        // Utan svar slutar ping med fel, men utskriften är densamma.
        let s = match out.first() {
            Some(Ok(s) | Err(s)) => s.as_str(),
            None => "",
        };
        Ok(ping_summary(&ip.to_string(), s))
    })
}

/// pings utskrift som `!!!!.` och andelen svar.
pub(super) fn ping_summary(ip: &str, out: &str) -> String {
    let stats = out.lines().find(|l| l.contains("packets transmitted"));
    let number = |after: &str| -> Option<u32> {
        let part = stats?.split(',').find(|p| p.contains(after))?;
        part.split_whitespace().next()?.parse().ok()
    };
    let (Some(sent), Some(got)) = (number("transmitted"), number("received")) else {
        return format!("% {}", out.trim());
    };
    let marks: String = (1..=sent)
        .map(|seq| {
            if out.contains(&format!("icmp_seq={seq} ttl")) || out.contains(&format!("icmp_seq={seq} hlim")) {
                '!'
            } else {
                '.'
            }
        })
        .collect();
    let percent = (got * 100).checked_div(sent).unwrap_or(0);
    let mut s = format!(
        "Sending {sent} ICMP echos to {ip}\n{marks}\nSuccess rate is {percent} percent ({got}/{sent})"
    );
    if let Some(rtt) = out.lines().find_map(|l| l.strip_prefix("rtt ")) {
        s.push_str(&format!(", round-trip {}", rtt.trim()));
    }
    s
}

pub(super) fn traceroute(e: &mut Env, w: &[String]) -> R {
    let l = live(e)?;
    from_here(&l)?;
    let ip = target(&l, &w[1])?.to_string();
    let argv = l.inside(&["traceroute", "-n", "-w", "1", "-q", "1", "-m", "16", &ip]);
    show(vec![argv], |out| Ok(get(out, 0)?.trim_end().to_string()))
}
