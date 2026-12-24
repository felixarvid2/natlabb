//! Riktigt test av Academy-kursen "Säkerhet": felet syns i det byggda nätet, skyddet (lektionens
//! lösning) gör att de levande målen går igenom, och ingenting finns kvar efteråt.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::academy::{self, Goal, Lesson, apply_solution};
use natlabb::model::Topology;
use natlabb::{academy_sakerhet, allow, deps, pathtrace, plan, rstpd};

/// Klarar det levande målet just nu i det byggda nätet?
fn holds(goal: &Goal, t: &Topology) -> bool {
    let checked = |argv: Vec<String>| {
        if let Err(e) = allow::check(&argv) {
            panic!("{argv:?}: {e}");
        }
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&a);
        o.ok.then_some(o.stdout)
    };
    match goal {
        Goal::LivePing { from, to, expect } => {
            let ip = pathtrace::resolve_target(t, to).unwrap().0;
            let ns = t
                .node_ns(t.nodes.iter().find(|n| &n.name == from).unwrap().id)
                .unwrap();
            let argv = ["ip", "netns", "exec", &ns, "ping", "-c", "2", "-W", "1", &ip];
            run(&argv).ok == *expect
        }
        // Skyddet i ritningen avgörs inte här, bara det som mäts i nätet.
        Goal::AllOf(all) => all
            .iter()
            .filter(|g| !matches!(g, Goal::SnoopingOn { .. } | Goal::PortLocked { .. }))
            .all(|g| holds(g, t)),
        _ => academy::live_check(goal, t, &checked),
    }
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(90);
    while !f() {
        assert!(Instant::now() < end, "väntade förgäves på {what}");
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Bygger lektionens nät, väntar tills felet syns (`broken`), inför lösningen och väntar tills
/// alla levande mål går igenom.
fn run_lesson(test: &str, id: &str, broken: impl Fn(&Topology, &Lesson) -> bool) {
    if !real(test) {
        return;
    }
    if let Some(p) = ["dnsmasq", "dhclient", "nft", "tc"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let course = academy_sakerhet::course();
    let lesson = course.lessons.iter().find(|l| l.id == id).unwrap();
    let start = lesson.start_topology();
    let mut fixed = start.clone();
    assert!(apply_solution(&mut fixed, &lesson.tasks[0]));
    let mut lab = Lab::new();
    for c in plan::build_plan(&start, &lab.opts)
        .cmds()
        .chain(plan::diff_plan(&start, &fixed, &lab.opts).cmds())
    {
        if let Err(e) = allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    lab.apply(&start);
    wait("att felet syns", || broken(&start, lesson));
    lab.apply_diff(&start, &fixed);
    for task in &lesson.tasks[1..] {
        wait(&task.text, || holds(&task.goal, &fixed));
    }
    lab.teardown();
    for n in &start.nodes {
        if let Some(ns) = start.node_ns(n.id) {
            assert!(!netns_exists(&ns), "{ns} finns kvar");
        }
    }
    assert!(!link_exists("sw1"));
    assert!(!run(&["pgrep", "-f", "natlabb snoopd run"]).ok);
}

/// Utdatan från ett kommando i en namnrymd.
fn output(name: &str, argv: &[&str]) -> String {
    ns(name, argv).stdout
}

#[test]
fn sakerhet_falsk_dhcp_server() {
    run_lesson("sakerhet_falsk_dhcp_server", "sak-1", |_, _| {
        output("pc1", &["ip", "-4", "route", "show", "default"]).contains("via 10.84.0.66")
    });
}

#[test]
fn sakerhet_samma_adress_som_gatewayen() {
    run_lesson("sakerhet_samma_adress_som_gatewayen", "sak-2", |t, l| {
        // pc1 får skrivarens svar först, så målet är inte uppfyllt.
        let printer = output("skrivare", &["cat", "/sys/class/net/eth0/address"]);
        !holds(&l.tasks[1].goal, t)
            && output("pc1", &["ip", "neigh", "show", "10.85.0.1"]).contains(printer.trim())
    });
}

#[test]
fn sakerhet_obehorig_dator() {
    run_lesson("sakerhet_obehorig_dator", "sak-3", |t, l| {
        // gast når pc1, fast målet säger att den inte ska det.
        !holds(&l.tasks[1].goal, t) && ping_ok("gast", "10.86.0.10").ok
    });
}
