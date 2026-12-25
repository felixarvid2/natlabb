//! Riktigt test av BFD med FRR: vägen mellan två routrar går genom en switch,
//! och porten mot den ena spärras så att båda gränssnitten är kvar uppe. Utan
//! BFD ligger rutten kvar (OSPF väntar på dead-tiden och BGP på hold-tiden),
//! med BFD går trafiken snabbt den andra vägen genom en tredje router. Körs
//! bara med `NATLABB_REAL=1` som root. Namnen har prefixen `bfdo` och `bfdb`.
//!
//! ```text
//!   pc1 -- r1 -- sw -- r2 -- pc2
//!            \         /
//!             `-- r3 -'
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::frr::{self, Bgp, BgpNeighbor, Ospf, OspfIface};
use natlabb::model::{NodeId, NodeKind, Topology};

struct Net {
    t: Topology,
    routers: [NodeId; 3],
    /// Switchens port mot r2.
    port: String,
    p: String,
}

fn lab(p: &str) -> Net {
    let mut t = Topology::default();
    let [r1, r2, r3] = ["r1", "r2", "r3"].map(|n| node(&mut t, NodeKind::Router, &format!("{p}{n}")));
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let (port1, port2) = (format!("v-{p}r1"), format!("v-{p}r2"));
    cable(&mut t, (sw, &port1, None), (r1, "eth0", Some("10.71.12.1/24")));
    cable(&mut t, (sw, &port2, None), (r2, "eth0", Some("10.71.12.2/24")));
    cable(
        &mut t,
        (r1, "eth1", Some("10.71.13.1/30")),
        (r3, "eth0", Some("10.71.13.2/30")),
    );
    cable(
        &mut t,
        (r2, "eth1", Some("10.71.23.1/30")),
        (r3, "eth1", Some("10.71.23.2/30")),
    );
    for (i, router) in [(1, r1), (2, r2)] {
        let pc = node(&mut t, NodeKind::Pc, &format!("{p}pc{i}"));
        cable(
            &mut t,
            (pc, "eth0", Some(&format!("10.71.{i}.10/24"))),
            (router, "eth2", Some(&format!("10.71.{i}.1/24"))),
        );
        t.node_mut(pc).unwrap().ns.gateway = format!("10.71.{i}.1");
    }
    for id in [r1, r2, r3] {
        t.node_mut(id).unwrap().ns.forwarding = true;
    }
    t.node_mut(sw).unwrap().switch.stp = false;
    Net {
        t,
        routers: [r1, r2, r3],
        port: port2,
        p: p.into(),
    }
}

/// OSPF med hello 5 s (dead 20 s) på alla routerlänkar.
fn ospf(net: &mut Net, bfd: bool) {
    let [r1, r2, r3] = net.routers;
    for (id, ifaces) in [
        (r1, &["eth0", "eth1", "eth2"][..]),
        (r2, &["eth0", "eth1", "eth2"]),
        (r3, &["eth0", "eth1"]),
    ] {
        net.t.node_mut(id).unwrap().ns.routing.ospf = Some(Ospf {
            ifaces: ifaces
                .iter()
                .map(|i| OspfIface {
                    iface: (*i).into(),
                    passive: *i == "eth2",
                    bfd: bfd && *i != "eth2",
                    ..OspfIface::default()
                })
                .collect(),
            hello: 5,
            ..Ospf::default()
        });
    }
}

/// eBGP i var sitt AS, med r3 som omväg.
fn bgp(net: &mut Net, bfd: bool) {
    let [r1, r2, r3] = net.routers;
    let peer = |address: &str, remote_as| BgpNeighbor {
        address: address.into(),
        remote_as,
        bfd,
        ..BgpNeighbor::default()
    };
    for (id, asn, peers) in [
        (r1, 65001, [("10.71.12.2", 65002), ("10.71.13.2", 65003)]),
        (r2, 65002, [("10.71.12.1", 65001), ("10.71.23.2", 65003)]),
        (r3, 65003, [("10.71.13.1", 65001), ("10.71.23.1", 65002)]),
    ] {
        net.t.node_mut(id).unwrap().ns.routing.bgp = Some(Bgp {
            asn,
            neighbors: peers.iter().map(|(a, r)| peer(a, *r)).collect(),
            redistribute_connected: true,
            ..Bgp::default()
        });
    }
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn sessions(router: &str) -> Vec<natlabb::bfd::Session> {
    check(&natlabb::bfd::show_argv(router))
        .map(|o| natlabb::bfd::parse_show(&o))
        .unwrap_or_default()
}

fn diag(p: &str) -> String {
    let mut out = String::new();
    for r in ["r1", "r2"] {
        let r = format!("{p}{r}");
        out.push_str(&format!(
            "--- {r} ---\n{}{:?}\n",
            ns(&r, &["ip", "route"]).stdout,
            sessions(&r)
        ));
        for f in ["bfdd.log", "ospfd.log", "bgpd.log", "error.log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(&r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(20);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(p: &str, what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "väntade förgäves på {what}\n{}",
            diag(p)
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    start.elapsed()
}

/// Går r1:s rutt till pc2:s nät via `via`?
fn via(p: &str, via: &str) -> bool {
    let route = ns(&format!("{p}r1"), &["ip", "route", "show", "10.71.2.0/24"]).stdout;
    route.contains(&format!("via {via} "))
}

fn reaches(p: &str) -> bool {
    ns(
        &format!("{p}pc1"),
        &["ping", "-n", "-c", "1", "-W", "1", "10.71.2.10"],
    )
    .ok
}

fn block(port: &str, state: &str) {
    let o = run(&["bridge", "link", "set", "dev", port, "state", state]);
    assert!(o.ok, "{}", o.text());
}

/// Båda vägarna konvergerade: r1 går direkt och datorerna når varandra.
fn ready(p: &str) {
    wait_for(p, "rutten direkt genom switchen", || via(p, "10.71.12.2"));
    wait_for(p, "ping", || reaches(p));
}

fn bfd_and_without(prefix: &str, protocol: fn(&mut Net, bool), daemon: &str, direct: usize) {
    let mut net = lab(prefix);
    let p = net.p.clone();
    let p = p.as_str();
    protocol(&mut net, false);
    let without = net.t.clone();
    let mut lab = Lab::new();
    lab.apply(&without);
    ready(p);

    // Utan BFD: porten spärras, gränssnitten är uppe och rutten ligger kvar.
    block(&net.port, "0");
    std::thread::sleep(Duration::from_secs(8));
    let carrier = ns(&format!("{p}r1"), &["cat", "/sys/class/net/eth0/carrier"]);
    assert_eq!(carrier.stdout.trim(), "1", "gränssnittet ska vara uppe");
    assert!(via(p, "10.71.12.2"), "rutten byttes utan BFD\n{}", diag(p));
    assert!(!reaches(p), "trafiken gick fast porten är spärrad");
    block(&net.port, "3");

    // Med BFD.
    protocol(&mut net, true);
    let with = net.t.clone();
    for c in natlabb::plan::diff_plan(&without, &with, &lab.opts).cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
    lab.apply_diff(&without, &with);
    for router in ["r1", "r2"] {
        let r = format!("{p}{router}");
        wait_for(p, &format!("BFD-sessioner i {r}"), || {
            let s = sessions(&r);
            s.len() == direct && s.iter().all(|s| s.up)
        });
        assert!(frr::runs(&net.t, net.t.node(net.routers[0]).unwrap(), daemon));
    }
    ready(p);
    // FRR väntar upp till 5 s med att räkna om strax efter en ändring, så nätet
    // får vara stilla en stund, som i ett nät i drift.
    std::thread::sleep(Duration::from_secs(8));
    block(&net.port, "0");
    let start = Instant::now();
    wait_for(p, "rutten via r3", || via(p, "10.71.13.2"));
    let routed = start.elapsed();
    wait_for(p, "ping via r3", || reaches(p));
    eprintln!(
        "{daemon} med BFD: rutten bytt efter {routed:?}, ping efter {:?}",
        start.elapsed()
    );
    assert!(
        routed < Duration::from_secs(10),
        "för långsamt: {routed:?}\n{}",
        diag(p)
    );
    let lost = sessions(&format!("{p}r1"))
        .into_iter()
        .find(|s| s.peer == "10.71.12.2")
        .unwrap_or_else(|| panic!("sessionen syns inte\n{}", diag(p)));
    assert!(!lost.up && !lost.reason.is_empty(), "{lost:?}");
    let live = natlabb::inspect::collect(&net.t, &check);
    assert!(
        live.bfd.get(&format!("{p}r1")).is_some_and(|s| !s.is_empty()),
        "{:?}",
        live.bfd
    );

    block(&net.port, "3");
    wait_for(p, "tillbaka genom switchen", || via(p, "10.71.12.2"));
    lab.teardown();
    assert!(!netns_exists(&format!("{p}r1")));
    assert!(!std::path::Path::new(&frr::node_dir(&format!("{p}r1"))).exists());
}

#[test]
fn bfd_byter_vag_for_ospf() {
    if !real("bfd_byter_vag_for_ospf") {
        return;
    }
    if !frr::installed(&["zebra", "ospfd", "bfdd"]) {
        eprintln!("SKIPPAR bfd-ospf: FRR:s ospfd eller bfdd saknas");
        return;
    }
    // Grannar på båda routerlänkarna.
    bfd_and_without("bfdo", ospf, "ospfd", 2);
}

#[test]
fn bfd_byter_vag_for_bgp() {
    if !real("bfd_byter_vag_for_bgp") {
        return;
    }
    if !frr::installed(&["zebra", "bgpd", "bfdd"]) {
        eprintln!("SKIPPAR bfd-bgp: FRR:s bgpd eller bfdd saknas");
        return;
    }
    bfd_and_without("bfdb", bgp, "bgpd", 2);
}
