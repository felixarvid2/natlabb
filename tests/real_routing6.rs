//! Riktiga tester av IPv6 i routingprotokollen: OSPFv3, BGP och RIPng, med
//! dual stack. Körs bara med `NATLABB_REAL=1` som root (se `common::real`) och
//! bara när FRR:s demoner finns. Namnen har prefixet `r6`.
//!
//! ```text
//!   r6pc1 -- r6r1 ---------- r6r2 -- r6pc2
//!                \            /
//!                 +-- r6r3 --+
//! ```

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use common::*;
use natlabb::frr::{self, Bgp, BgpNeighbor, Ospf, OspfIface, Rip, RipIface};
use natlabb::inspect::{self, LiveState};
use natlabb::model::{NodeId, NodeKind, Topology};
use natlabb::pathtrace::{self, Outcome};

/// Har datorn FRR:s demoner och IPv6? Annars skrivs en notis.
fn available(test: &str, daemons: &[&str]) -> bool {
    if !std::path::Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists() {
        eprintln!("SKIPPAR {test}: kärnan saknar IPv6");
        return false;
    }
    if !frr::installed(daemons) {
        eprintln!("SKIPPAR {test}: FRR saknar {}", daemons.join(", "));
        return false;
    }
    true
}

/// Kabel med en IPv4- och en IPv6-adress i varje ände. Tom adress utelämnas.
fn dual(t: &mut Topology, a: (NodeId, &str, [&str; 2]), b: (NodeId, &str, [&str; 2])) {
    let l = cable(t, (a.0, a.1, None), (b.0, b.1, None));
    for (node, addrs) in [(a.0, a.2), (b.0, b.2)] {
        end(t, l, node).addrs = addrs
            .iter()
            .filter(|x| !x.is_empty())
            .map(|x| x.to_string())
            .collect();
    }
}

/// Triangeln med två datorer. `v4` väljer om den har IPv4 bredvid IPv6.
/// Returnerar (ritningen, r1, r2, r3).
fn triangle(p: &str, v4: bool) -> (Topology, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, &format!("{p}r1"));
    let r2 = node(&mut t, NodeKind::Router, &format!("{p}r2"));
    let r3 = node(&mut t, NodeKind::Router, &format!("{p}r3"));
    let pc1 = node(&mut t, NodeKind::Pc, &format!("{p}pc1"));
    let pc2 = node(&mut t, NodeKind::Pc, &format!("{p}pc2"));
    let a = |s: &'static str| if v4 { s } else { "" };
    dual(
        &mut t,
        (pc1, "eth0", [a("10.86.1.10/24"), "fd00:1::10/64"]),
        (r1, "eth0", [a("10.86.1.1/24"), "fd00:1::1/64"]),
    );
    dual(
        &mut t,
        (pc2, "eth0", [a("10.86.2.10/24"), "fd00:2::10/64"]),
        (r2, "eth0", [a("10.86.2.1/24"), "fd00:2::1/64"]),
    );
    dual(
        &mut t,
        (r1, "eth1", [a("10.86.12.1/30"), "fd00:12::1/64"]),
        (r2, "eth1", [a("10.86.12.2/30"), "fd00:12::2/64"]),
    );
    dual(
        &mut t,
        (r1, "eth2", [a("10.86.13.1/30"), "fd00:13::1/64"]),
        (r3, "eth1", [a("10.86.13.2/30"), "fd00:13::2/64"]),
    );
    dual(
        &mut t,
        (r2, "eth2", [a("10.86.23.1/30"), "fd00:23::1/64"]),
        (r3, "eth2", [a("10.86.23.2/30"), "fd00:23::2/64"]),
    );
    for id in [r1, r2, r3, pc1, pc2] {
        let n = t.node_mut(id).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.forwarding = n.kind == NodeKind::Router;
    }
    for (id, gw) in [(pc1, 1), (pc2, 2)] {
        let n = t.node_mut(id).unwrap();
        n.ns.gateway6 = format!("fd00:{gw}::1");
        if v4 {
            n.ns.gateway = format!("10.86.{gw}.1");
        }
    }
    (t, r1, r2, r3)
}

const ROUTERS: [&str; 3] = ["r1", "r2", "r3"];

/// Vilka gränssnitt varje router har, och vilka som vetter mot en dator.
fn ifaces(router: usize) -> Vec<(&'static str, bool)> {
    match router {
        0 | 1 => vec![("eth0", true), ("eth1", false), ("eth2", false)],
        _ => vec![("eth1", false), ("eth2", false)],
    }
}

fn run_checked(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

/// Rutter (båda familjerna) och FRR:s filer, för felmeddelanden.
fn diag(p: &str) -> String {
    let mut out = String::new();
    for r in ROUTERS {
        let name = format!("{p}{r}");
        out.push_str(&format!(
            "--- {name} ---\n{}{}",
            ns(&name, &["ip", "route"]).stdout,
            ns(&name, &["ip", "-6", "route"]).stdout
        ));
        for d in frr::DAEMONS {
            for f in [format!("{d}.conf"), format!("{d}.log")] {
                if let Ok(body) = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(&name))) {
                    out.push_str(&format!("-- {f} --\n{body}\n"));
                }
            }
        }
    }
    out
}

/// Väntar tills `ok` säger ja.
fn wait(p: &str, what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(180), "{what}\n{}", diag(p));
        std::thread::sleep(Duration::from_millis(700));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

fn ping6(from: &str, ip: &str) -> bool {
    ns(from, &["ping", "-6", "-c", "1", "-W", "2", ip]).ok
}

fn ping4(from: &str, ip: &str) -> bool {
    ns(from, &["ping", "-c", "1", "-W", "2", ip]).ok
}

/// Kärnans rutt till `dst` i `node`.
fn route6(node: &str, dst: &str) -> String {
    ns(node, &["ip", "-6", "route", "show", dst]).stdout
}

/// (mål, gränssnitt) för IPv6-rutterna som protokollen gett i kärnan.
fn kernel6(node: &str) -> BTreeSet<(String, String)> {
    let o = ns(node, &["ip", "-j", "-6", "route", "show"]);
    inspect::parse_routes(&o.stdout)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| ["OSPF", "BGP", "RIPng"].contains(&r.source()))
        .map(|r| (r.dst, r.dev))
        .collect()
}

/// Samma sak enligt ritningen.
fn model6(t: &Topology, node: &str) -> BTreeSet<(String, String)> {
    let id = t.nodes.iter().find(|n| n.name == node).unwrap().id;
    pathtrace::model_routes(t, id)
        .into_iter()
        // Standardrutten heter `default` i båda familjerna; nästa hopp säger vilken.
        .filter(|r| r.dst.contains(':') || (r.dst == "default" && r.via.contains(':')))
        .filter(|r| ["ospf", "bgp", "rip"].contains(&r.proto.as_str()))
        .map(|r| (r.dst, r.dev))
        .collect()
}

/// Ritningen och kärnan har samma IPv6-mål, och kärnans väg är en av ritningens.
fn same_as_model(p: &str, t: &Topology, routers: &[&str]) {
    let dsts =
        |s: &BTreeSet<(String, String)>| -> BTreeSet<String> { s.iter().map(|x| x.0.clone()).collect() };
    for r in routers {
        let name = format!("{p}{r}");
        wait(p, &format!("{name}: som ritningen"), || {
            let (m, k) = (model6(t, &name), kernel6(&name));
            let same = dsts(&m) == dsts(&k) && k.is_subset(&m);
            if !same {
                println!("{name}: modellen {m:?}, kärnan {k:?}");
            }
            same
        });
    }
}

/// Vägspårningen på det avlästa nätet (med länklokala nästa hopp i kärnan)
/// och på ritningen når målet.
fn traces(t: &Topology, from: &str, to: &str, live: &LiveState) {
    let id = t.nodes.iter().find(|n| n.name == from).unwrap().id;
    for (what, live) in [("avläst", Some(live)), ("ritningen", None)] {
        let tr = pathtrace::trace(t, id, to, live).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{what}: {tr:?}");
    }
}

fn daemon_pids(p: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for r in ROUTERS {
        for d in frr::DAEMONS {
            let f = format!("{}/{d}.pid", frr::node_dir(&format!("{p}{r}")));
            if let Ok(s) = std::fs::read_to_string(f)
                && let Ok(pid) = s.trim().parse()
            {
                out.push(pid);
            }
        }
    }
    out
}

fn teardown(mut lab: Lab, pids: &[u32]) {
    lab.teardown();
    for p in pids {
        let state = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            state.is_empty() || state.contains(") Z "),
            "processen {p} lever kvar: {state}"
        );
    }
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
}

fn link(node: &str, iface: &str, state: &str) {
    let o = ns(node, &["ip", "link", "set", iface, state]);
    assert!(o.ok, "{}", o.text());
}

fn ospf_triangle(p: &str, v4: bool) -> Topology {
    let (mut t, r1, r2, r3) = triangle(p, v4);
    for (nr, id) in [r1, r2, r3].into_iter().enumerate() {
        t.node_mut(id).unwrap().ns.routing.ospf = Some(Ospf {
            ifaces: ifaces(nr)
                .into_iter()
                .map(|(i, passive)| OspfIface {
                    iface: i.into(),
                    passive,
                    ..OspfIface::default()
                })
                .collect(),
            hello: 1,
            ..Ospf::default()
        });
    }
    t
}

#[test]
fn ospfv3_och_ospfv2_i_dual_stack_byter_vag() {
    let p = "r6o";
    if !real("ospfv3_och_ospfv2_i_dual_stack_byter_vag") || !available("OSPFv3", &["ospfd", "ospf6d"]) {
        return;
    }
    let mut t = ospf_triangle(p, true);
    // r1 annonserar sin standardrutt (mot pc1) i båda familjerna.
    let r1 = t.nodes[0].id;
    let n = t.node_mut(r1).unwrap();
    n.ns.gateway6 = "fd00:1::10".into();
    n.ns.routing.ospf.as_mut().unwrap().default_originate = true;
    let mut lab = Lab::new();
    lab.apply(&t);
    let (r1, r2, r3, pc1) = ("r6or1", "r6or2", "r6or3", "r6opc1");

    wait(p, "OSPFv3 r1 lär nätet bakom r2", || {
        let r = route6(r1, "fd00:2::/64");
        r.contains("proto ospf") && r.contains("dev eth1")
    });
    wait(p, "ping -6 och ping", || {
        ping6(pc1, "fd00:2::10") && ping4(pc1, "10.86.2.10")
    });
    wait(p, "standardrutten i IPv6 till r3", || {
        route6(r3, "default").contains("proto ospf")
    });
    same_as_model(p, &t, &ROUTERS);

    let live = inspect::collect(&t, &run_checked);
    let full = |n: &str| {
        live.ospf[n]
            .iter()
            .filter(|x| x.address.contains("IPv6") && x.state.starts_with("Full"))
            .count()
    };
    assert_eq!((full(r1), full(r2), full(r3)), (2, 2, 2), "{:?}", live.ospf);
    traces(&t, pc1, "fd00:2::10", &live);
    let pids = daemon_pids(p);
    assert_eq!(pids.len(), 9, "zebra, ospfd och ospf6d per router");

    // Den direkta länken går ner: båda familjerna går via r3.
    link(r1, "eth1", "down");
    wait(p, "vägen via r3", || {
        route6(r1, "fd00:2::/64").contains("dev eth2") && ping6(pc1, "fd00:2::10") && ping4(pc1, "10.86.2.10")
    });
    link(r1, "eth1", "up");
    wait(p, "tillbaka på den direkta länken", || {
        route6(r1, "fd00:2::/64").contains("dev eth1")
    });

    // En ändrad kostnad startar om r1:s demoner och väljer vägen via r3.
    let mut dyr = t.clone();
    let id = dyr.nodes[0].id;
    dyr.node_mut(id).unwrap().ns.routing.ospf.as_mut().unwrap().ifaces[1].cost = 1000;
    lab.apply_diff(&t, &dyr);
    wait(p, "kostnaden styr OSPFv3", || {
        route6(r1, "fd00:2::/64").contains("dev eth2") && ping6(pc1, "fd00:2::10")
    });
    let mut all = pids;
    all.extend(daemon_pids(p));
    teardown(lab, &all);
}

#[test]
fn ospfv3_med_bara_ipv6_harleder_router_id() {
    let p = "r6s";
    if !real("ospfv3_med_bara_ipv6_harleder_router_id") || !available("OSPFv3", &["ospf6d"]) {
        return;
    }
    let t = ospf_triangle(p, false);
    let mut lab = Lab::new();
    lab.apply(&t);
    wait(p, "ping -6 utan IPv4", || ping6("r6spc1", "fd00:2::10"));
    same_as_model(p, &t, &ROUTERS);
    let live = inspect::collect(&t, &run_checked);
    let ids: BTreeSet<String> = live.ospf["r6sr1"].iter().map(|x| x.router_id.clone()).collect();
    let want: BTreeSet<String> = t.nodes[1..3]
        .iter()
        .map(|n| frr::derived_router_id(n).to_string())
        .collect();
    assert_eq!(ids, want);
    let pids = daemon_pids(p);
    assert_eq!(pids.len(), 6, "bara zebra och ospf6d");
    teardown(lab, &pids);
}

#[test]
fn ripng_och_rip_i_dual_stack() {
    let p = "r6r";
    if !real("ripng_och_rip_i_dual_stack") || !available("RIPng", &["ripd", "ripngd"]) {
        return;
    }
    let (mut t, r1, r2, r3) = triangle(p, true);
    for (nr, id) in [r1, r2, r3].into_iter().enumerate() {
        t.node_mut(id).unwrap().ns.routing.rip = Some(Rip {
            ifaces: ifaces(nr)
                .into_iter()
                .map(|(i, passive)| RipIface {
                    iface: i.into(),
                    passive,
                })
                .collect(),
            update: 3,
        });
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    let (r1, pc1) = ("r6rr1", "r6rpc1");
    wait(p, "RIPng ger rutten", || {
        let r = route6(r1, "fd00:2::/64");
        r.contains("dev eth1")
    });
    wait(p, "ping -6 och ping", || {
        ping6(pc1, "fd00:2::10") && ping4(pc1, "10.86.2.10")
    });
    same_as_model(p, &t, &ROUTERS);
    wait(p, "RIPng-grannarna syns", || {
        let live = inspect::collect(&t, &run_checked);
        let v6 = live.rip[r1]
            .iter()
            .filter(|x| x.address.starts_with("fe80"))
            .count();
        v6 == 2
    });
    let live = inspect::collect(&t, &run_checked);
    traces(&t, pc1, "fd00:2::10", &live);
    let pids = daemon_pids(p);
    assert_eq!(pids.len(), 9, "zebra, ripd och ripngd per router");

    link(r1, "eth1", "down");
    wait(p, "vägen via r3", || {
        route6(r1, "fd00:2::/64").contains("dev eth2") && ping6(pc1, "fd00:2::10")
    });
    teardown(lab, &pids);
}

/// `pc1 -- r1 -(eBGP)- r2 -(iBGP)- r3 -- pc2`, grannar i båda familjerna.
fn bgp_line(p: &str) -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, &format!("{p}r1"));
    let r2 = node(&mut t, NodeKind::Router, &format!("{p}r2"));
    let r3 = node(&mut t, NodeKind::Router, &format!("{p}r3"));
    let pc1 = node(&mut t, NodeKind::Pc, &format!("{p}pc1"));
    let pc2 = node(&mut t, NodeKind::Pc, &format!("{p}pc2"));
    dual(
        &mut t,
        (pc1, "eth0", ["10.87.1.10/24", "fd00:1::10/64"]),
        (r1, "eth0", ["10.87.1.1/24", "fd00:1::1/64"]),
    );
    dual(
        &mut t,
        (pc2, "eth0", ["10.87.3.10/24", "fd00:3::10/64"]),
        (r3, "eth0", ["10.87.3.1/24", "fd00:3::1/64"]),
    );
    dual(
        &mut t,
        (r1, "eth1", ["10.87.12.1/30", "fd00:12::1/64"]),
        (r2, "eth1", ["10.87.12.2/30", "fd00:12::2/64"]),
    );
    dual(
        &mut t,
        (r2, "eth2", ["10.87.23.1/30", "fd00:23::1/64"]),
        (r3, "eth1", ["10.87.23.2/30", "fd00:23::2/64"]),
    );
    for id in [r1, r2, r3, pc1, pc2] {
        let n = t.node_mut(id).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.forwarding = n.kind == NodeKind::Router;
    }
    for (id, net) in [(pc1, 1), (pc2, 3)] {
        let n = t.node_mut(id).unwrap();
        n.ns.gateway = format!("10.87.{net}.1");
        n.ns.gateway6 = format!("fd00:{net}::1");
    }
    let neighbor = |address: &str, remote_as, next_hop_self| BgpNeighbor {
        address: address.into(),
        remote_as,
        next_hop_self,
        ..BgpNeighbor::default()
    };
    for (id, asn, neighbors, networks) in [
        (
            r1,
            65001,
            vec![
                neighbor("10.87.12.2", 65002, false),
                neighbor("fd00:12::2", 65002, false),
            ],
            vec!["10.87.1.0/24", "fd00:1::/64"],
        ),
        (
            r2,
            65002,
            vec![
                neighbor("10.87.12.1", 65001, false),
                neighbor("fd00:12::1", 65001, false),
                neighbor("10.87.23.2", 65002, true),
                neighbor("fd00:23::2", 65002, true),
            ],
            vec![],
        ),
        (
            r3,
            65002,
            vec![
                neighbor("10.87.23.1", 65002, false),
                neighbor("fd00:23::1", 65002, false),
            ],
            vec!["10.87.3.0/24", "fd00:3::/64"],
        ),
    ] {
        t.node_mut(id).unwrap().ns.routing.bgp = Some(Bgp {
            asn,
            neighbors,
            networks: networks.into_iter().map(String::from).collect(),
            ..Bgp::default()
        });
    }
    t
}

#[test]
fn bgp_over_ipv6_ebgp_och_ibgp() {
    let p = "r6b";
    if !real("bgp_over_ipv6_ebgp_och_ibgp") || !available("BGP", &["bgpd"]) {
        return;
    }
    let t = bgp_line(p);
    let mut lab = Lab::new();
    lab.apply(&t);
    wait(p, "ping -6 och ping genom tre routrar", || {
        ping6("r6bpc1", "fd00:3::10") && ping4("r6bpc1", "10.87.3.10")
    });
    same_as_model(p, &t, &ROUTERS);
    wait(p, "alla sessioner uppe", || {
        let live = inspect::collect(&t, &run_checked);
        let up = |n: &str, count| {
            live.bgp[n].len() == count && live.bgp[n].iter().all(|x| x.state == "Established")
        };
        up("r6br1", 2) && up("r6br2", 4) && up("r6br3", 2)
    });
    let live = inspect::collect(&t, &run_checked);
    assert!(
        live.bgp["r6br1"].iter().any(|x| x.address == "fd00:12::2"),
        "{:?}",
        live.bgp
    );
    traces(&t, "r6bpc1", "fd00:3::10", &live);

    // Utan IPv6-grannen mellan r2 och r3 försvinner bara IPv6 hos r3.
    let mut new = t.clone();
    let r2 = new.nodes[1].id;
    let b = new.node_mut(r2).unwrap().ns.routing.bgp.as_mut().unwrap();
    b.neighbors.retain(|x| x.address != "fd00:23::2");
    lab.apply_diff(&t, &new);
    wait(p, "IPv4 kvar, IPv6 borta hos r3", || {
        kernel6("r6br3").is_empty() && ping4("r6bpc1", "10.87.3.10") && !ping6("r6bpc1", "fd00:3::10")
    });
    let pids = daemon_pids(p);
    teardown(lab, &pids);
}
