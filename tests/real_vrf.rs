//! Riktigt test av VRF: en router med två VRF:er som har samma adresser, OSPF i
//! den ena mot en granne och ett gränssnitt som flyttas mellan dem med
//! diffen. Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och
//! bara när kärnan har VRF. Namnen har prefixet `vrf`.
//!
//! ```text
//!   vrfpcr  -- eth0 (rod)                    eth1 (rod) -- vrfsrvr
//!   vrfpcb  -- eth2 (bla)      vrfr1         eth3 (bla) -- vrfsrvb
//!   vrfflytt -- eth5 (rod)     eth4 (bla) -- vrfr2 -- vrfpc2
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::frr::{self, Ospf, OspfIface};
use natlabb::model::{LinkId, NodeId, NodeKind, Topology};
use natlabb::vrf::{self, VrfRouting};

struct Net {
    t: Topology,
    r1: NodeId,
    /// Kabeln till `vrfflytt`.
    moved: LinkId,
}

fn ospf(ifaces: &[(&str, bool)]) -> Ospf {
    Ospf {
        ifaces: ifaces
            .iter()
            .map(|(i, passive)| OspfIface {
                iface: (*i).into(),
                passive: *passive,
                ..OspfIface::default()
            })
            .collect(),
        hello: 1,
        ..Ospf::default()
    }
}

fn lab() -> Net {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "vrfr1");
    let r2 = node(&mut t, NodeKind::Router, "vrfr2");
    // Samma adresser i båda VRF:erna.
    for (name, port, addr, gw, table) in [
        ("vrfpcr", "eth0", "10.66.1.10/24", "10.66.1.1/24", "rod"),
        ("vrfsrvr", "eth1", "10.66.2.10/24", "10.66.2.1/24", "rod"),
        ("vrfpcb", "eth2", "10.66.1.10/24", "10.66.1.1/24", "bla"),
        ("vrfsrvb", "eth3", "10.66.2.10/24", "10.66.2.1/24", "bla"),
    ] {
        let h = node(&mut t, NodeKind::Pc, name);
        let l = cable(&mut t, (h, "eth0", Some(addr)), (r1, port, Some(gw)));
        end(&mut t, l, r1).vrf = table.into();
        if port == "eth0" {
            end(&mut t, l, r1).addrs.push("fd00:66:1::1/64".into());
            end(&mut t, l, h).addrs.push("fd00:66:1::10/64".into());
        }
        t.node_mut(h).unwrap().ns.gateway = gw.split('/').next().unwrap().into();
    }
    // Servrarna har var sin egen adress också, för att se vem som når vem.
    for (name, extra) in [("vrfsrvr", "10.66.2.11/24"), ("vrfsrvb", "10.66.2.12/24")] {
        let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
        let l = t.links_of(id).next().unwrap().id;
        end(&mut t, l, id).addrs.push(extra.into());
    }
    let h = node(&mut t, NodeKind::Pc, "vrfflytt");
    let moved = cable(
        &mut t,
        (h, "eth0", Some("10.66.5.10/24")),
        (r1, "eth5", Some("10.66.5.1/24")),
    );
    end(&mut t, moved, r1).vrf = "rod".into();
    end(&mut t, moved, r1).addrs.push("fd00:66:5::1/64".into());
    t.node_mut(h).unwrap().ns.gateway = "10.66.5.1".into();

    let pc2 = node(&mut t, NodeKind::Pc, "vrfpc2");
    let l = cable(
        &mut t,
        (r1, "eth4", Some("10.66.12.1/30")),
        (r2, "eth0", Some("10.66.12.2/30")),
    );
    end(&mut t, l, r1).vrf = "bla".into();
    cable(
        &mut t,
        (pc2, "eth0", Some("10.66.9.10/24")),
        (r2, "eth1", Some("10.66.9.1/24")),
    );
    t.node_mut(pc2).unwrap().ns.gateway = "10.66.9.1".into();

    // IPv6 är avstängt i nya noder.
    for name in ["vrfr1", "vrfpcr"] {
        let n = t.nodes.iter_mut().find(|n| n.name == name).unwrap();
        n.ns.disable_ipv6 = false;
    }
    let n = t.node_mut(r1).unwrap();
    n.ns.forwarding = true;
    vrf::set_names(n, &["rod".into(), "bla".into()]);
    let n = t.node_mut(r2).unwrap();
    n.ns.forwarding = true;
    n.ns.routing.ospf = Some(ospf(&[("eth0", false), ("eth1", true)]));
    Net { t, r1, moved }
}

/// OSPF i VRF:en bla.
fn with_ospf(t: &mut Topology, r1: NodeId) {
    t.node_mut(r1).unwrap().ns.routing.vrfs = vec![VrfRouting {
        vrf: "bla".into(),
        ospf: Some(ospf(&[("eth4", false), ("eth2", true), ("eth3", true)])),
        bgp: None,
    }];
}

fn show(node: &str, args: &[&str]) -> String {
    ns(node, args).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["vrfr1", "vrfr2"] {
        for args in [
            &["ip", "-br", "addr"][..],
            &["ip", "route", "show", "table", "all"],
        ] {
            out.push_str(&format!("--- {r} {args:?} ---\n{}", show(r, args)));
        }
        for f in ["error.log", "zebra.log", "ospfd.log", "ospfd.conf"] {
            let body = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

#[test]
fn tva_vrf_med_samma_adresser_ospf_och_flytt() {
    if !real("tva_vrf_med_samma_adresser_ospf_och_flytt") {
        return;
    }
    let _ = run(&["modprobe", "vrf"]);
    let probe = "vrfprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    assert!(run(&["ip", "netns", "add", probe]).ok);
    let have = ns(
        probe,
        &["ip", "link", "add", "name", "p", "type", "vrf", "table", "1000"],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    if !have {
        eprintln!("SKIPPAR vrf: kärnan saknar VRF (modulen vrf)");
        return;
    }
    let mut net = lab();
    let ospf = frr::installed(&["ospfd"]);
    if ospf {
        with_ospf(&mut net.t, net.r1);
    } else {
        eprintln!("SKIPPAR vrf-ospf: FRR (zebra och ospfd) saknas");
        let id = net.t.nodes.iter().find(|n| n.name == "vrfr2").unwrap().id;
        net.t.node_mut(id).unwrap().ns.routing.ospf = None;
    }
    let mut lab = Lab::new();
    // Hjälpprocessen ska släppa igenom varje kommando.
    let allowed = |p: &natlabb::plan::Plan| {
        for c in p.cmds() {
            if let Err(e) = natlabb::allow::check(&c.argv) {
                panic!("nekas: {:?}: {e}", c.argv);
            }
        }
    };
    allowed(&natlabb::plan::build_plan(&net.t, &lab.opts));
    lab.apply(&net.t);

    // Varje dator når bara sin egen VRF:s server.
    for pc in ["vrfpcr", "vrfpcb"] {
        let o = ping_ok(pc, "10.66.2.10");
        assert!(o.ok, "{pc}: {}\n{}", o.text(), diag());
    }
    assert!(ping_ok("vrfpcr", "10.66.2.11").ok, "{}", diag());
    assert!(ping_ok("vrfpcb", "10.66.2.12").ok, "{}", diag());
    assert!(ping_fails("vrfpcr", "10.66.2.12"));
    assert!(ping_fails("vrfpcb", "10.66.2.11"));
    assert!(ping_ok("vrfpcr", "fd00:66:1::1").ok, "{}", diag());
    // Den vanliga tabellen har inget av det.
    let main = show("vrfr1", &["ip", "route"]);
    assert!(!main.contains("10.66."), "{main}");
    let rod = show("vrfr1", &["ip", "route", "show", "vrf", "rod"]);
    assert!(rod.contains("10.66.1.0/24") && !rod.contains("eth2"), "{rod}");

    // Avläsningen ger rutterna med VRF-namn.
    let live = natlabb::inspect::collect(&net.t, &check);
    let tables: Vec<(&str, &str)> = live.ns["vrfr1"]
        .routes
        .iter()
        .map(|r| (r.table.as_str(), r.dev.as_str()))
        .collect();
    assert!(
        tables.contains(&("rod", "eth1")) && tables.contains(&("bla", "eth3")),
        "{tables:?}"
    );

    if ospf {
        // OSPF i bla lär sig nätet bakom grannen, rod gör det inte.
        wait_for("OSPF-rutten i bla", || {
            show("vrfr1", &["ip", "route", "show", "vrf", "bla"]).contains("10.66.9.0/24 ")
        });
        wait_for("rutten tillbaka hos grannen", || {
            show("vrfr2", &["ip", "route"]).contains("10.66.1.0/24 ")
        });
        assert!(ping_ok("vrfpcb", "10.66.9.10").ok, "{}", diag());
        assert!(ping_fails("vrfpcr", "10.66.9.10"));
        let live = natlabb::inspect::collect(&net.t, &check);
        let n = &live.ospf["vrfr1"];
        assert!(
            n.iter().any(|x| x.vrf == "bla" && x.iface == "eth4"),
            "{n:?}\n{}",
            check(&frr::neighbors_argv_for(net.t.node(net.r1).unwrap())).unwrap_or_default()
        );
    }

    // Flytta vrfflytt från rod till bla med diffen.
    assert!(ping_ok("vrfflytt", "10.66.2.11").ok, "{}", diag());
    assert!(ping_fails("vrfflytt", "10.66.2.12"));
    let mut new = net.t.clone();
    end(&mut new, net.moved, net.r1).vrf = "bla".into();
    allowed(&natlabb::plan::diff_plan(&net.t, &new, &lab.opts));
    lab.apply_diff(&net.t, &new);
    let o = ping_ok("vrfflytt", "10.66.2.12");
    assert!(o.ok, "{}\n{}", o.text(), diag());
    assert!(ping_fails("vrfflytt", "10.66.2.11"));
    let link = show("vrfr1", &["ip", "-d", "link", "show", "eth5"]);
    assert!(link.contains("master bla"), "{link}");
    let six = show("vrfr1", &["ip", "-6", "addr", "show", "dev", "eth5"]);
    assert!(six.contains("fd00:66:5::1/64"), "{six}");
    // Resten fungerar fortfarande.
    assert!(ping_ok("vrfpcr", "10.66.2.11").ok, "{}", diag());
}
