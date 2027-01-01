//! Riktigt test av "Vad händer om?": förutsägelsen jämförs med feltestet i det
//! byggda nätet för OSPF- och VRRP-mallen. Körs bara med `NATLABB_REAL=1` som
//! root (se `common::real`). Namnen har prefixet `vh`.

mod common;

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use common::*;
use natlabb::faulttest::{self, Request};
use natlabb::model::Topology;
use natlabb::vadhanderom as wi;
use natlabb::{frr, vrrp};

/// En mall med egna namn på allt som hamnar i kärnan.
fn template(id: &str) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == id)
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("vh{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-vh{rest}");
            }
        }
    }
    t
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn reach(ns_name: &str, ip: &str) -> bool {
    ns(ns_name, &["ping", "-c", "1", "-W", "1", ip]).ok
}

/// Räknar ut vad som händer utan `part`, drar sedan ur den i det byggda nätet
/// och jämför varje mätt riktning.
fn compare(t: &Topology, part: &str, pair: &str, seconds: u32) {
    let item = wi::parse(t, part).unwrap();
    let predicted = wi::analyze(t, &[item]).unwrap();
    println!("{}", wi::text(&predicted));
    let fault = wi::fault_spec(t, item).expect("delen går att feltesta");
    let req = Request {
        faults: vec![faulttest::parse_fault(t, &fault).unwrap()],
        pairs: vec![faulttest::parse_pair(pair).unwrap()],
        seconds,
        services: Vec::new(),
    };
    let opts = natlabb::plan::PlanOptions::detect(None);
    let cancel = AtomicBool::new(false);
    let run = faulttest::run(t, &opts, &req, faulttest::local_exec(), &cancel, &mut |_| {})
        .unwrap_or_else(|e| panic!("{fault}: {e:#}"));
    println!("{}", run.text());
    assert!(!run.directions.is_empty(), "{fault}: inget mättes");
    for d in &run.directions {
        let lost = predicted
            .lost
            .iter()
            .any(|p| p.service.is_none() && p.from == d.from && p.to == d.to);
        assert_eq!(
            lost, !d.returned,
            "{fault}: {} till {}: förutsagt tappat {lost}, men {d:?}",
            d.from, d.to
        );
    }
}

#[test]
fn ospf_stammer_med_feltestet() {
    if !real("ospf_stammer_med_feltestet") {
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR vad händer om OSPF: FRR (zebra och ospfd) saknas");
        return;
    }
    let t = template("ospf");
    let mut lab = Lab::new();
    lab.apply(&t);
    let learned = || {
        ns("vhr1", &["ip", "route", "show", "10.2.0.0/24"])
            .stdout
            .contains("via 10.0.12.2")
            && reach("vhpc1", "10.2.0.10")
    };
    wait_for("OSPF kom inte igång", learned);
    // Kabeln mellan routrarna: vägen går om r3.
    compare(&t, "vhr1-vhr2", "vhpc1,vhpc2", 20);
    wait_for("vägen kom inte tillbaka", learned);
    // Routern framför pc2: ingen annan väg.
    compare(&t, "vhr2", "vhpc1,vhpc2", 8);
    wait_for("r2 kom inte tillbaka", learned);
}

#[test]
fn vrrp_stammer_med_feltestet() {
    if !real("vrrp_stammer_med_feltestet") {
        return;
    }
    if !vrrp::installed() {
        eprintln!("SKIPPAR vad händer om VRRP: keepalived saknas");
        return;
    }
    let t = template("vrrp");
    let mut lab = Lab::new();
    lab.apply(&t);
    let settled = || {
        let state = |r: &str| {
            let n = t.nodes.iter().find(|n| n.name == r).unwrap();
            let argv = vrrp::show_argv(r);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            vrrp::parse_status(&run(&argv).stdout, n).states[0]
        };
        state("vhr1") == vrrp::State::Master
            && state("vhr2") == vrrp::State::Backup
            && reach("vhpc1", "203.0.113.10")
    };
    wait_for("VRRP kom inte igång", settled);
    // Den aktiva routern: reserven tar över.
    compare(&t, "vhr1", "vhpc1,vhsrv", 15);
    wait_for("r1 tog inte tillbaka rollen", settled);
    // Datorns egen kabel: ingen annan väg.
    compare(&t, "vhpc1 eth0", "vhpc1,vhsrv", 8);
    wait_for("kabeln kom inte tillbaka", settled);
}
