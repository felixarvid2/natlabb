//! Riktigt test av tidsservern och tidssynken (chrony).
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//!
//! En dator synkar mot en tidsserver över en kabel. Klienten ska välja
//! servern, och datorns klocka får inte ändras (`chronyd -x`).

mod common;

use std::time::{Duration, Instant, SystemTime};

use common::*;
use natlabb::model::{NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::{deps, ntp};

/// Väntar tills `chronyc sources` i katalogen `dir` har valt `server`.
fn wait_source(node: &str, dir: &str, server: &str) {
    let argv = ntp::show_argv(node, dir, "sources");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let end = Instant::now() + Duration::from_secs(120);
    let mut last = String::new();
    while Instant::now() < end {
        let o = run(&argv);
        last = o.text();
        if o.ok && ntp::selected_source(&o.stdout) == Some(server) {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let log = std::fs::read_to_string(format!("{dir}/log/chrony/chronyd.log")).unwrap_or_default();
    panic!("{node} valde aldrig {server}:\n{last}\nchronyd.log:\n{log}");
}

#[test]
fn klienten_valjer_servern_utan_att_rora_klockan() {
    let test = "klienten_valjer_servern_utan_att_rora_klockan";
    if !real(test) {
        return;
    }
    if let Some(p) = ["chronyd", "chronyc", "nsenter", "unshare"]
        .into_iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: {p} saknas");
        return;
    }
    let mut t = Topology::default();
    let s = node(&mut t, NodeKind::Pc, "ntps");
    let c = node(&mut t, NodeKind::Pc, "ntpc");
    cable(
        &mut t,
        (s, "eth0", Some("10.78.1.1/24")),
        (c, "eth0", Some("10.78.1.2/24")),
    );
    t.node_mut(s).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Ntp,
        engine: ServiceEngine::Chrony,
        ..Service::default()
    }];
    t.node_mut(c).unwrap().ns.ntp_servers = vec!["10.78.1.1".into()];

    // Klockan jämfört med den monotona klockan, före och efter.
    let (wall, mono) = (SystemTime::now(), Instant::now());
    let before = pids("chronyd");
    let mut lab = Lab::new();
    lab.apply(&t);

    wait_source("ntpc", &ntp::client_dir("ntpc"), "10.78.1.1");
    let argv = ntp::show_argv("ntpc", &ntp::client_dir("ntpc"), "tracking");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let tracking = run(&argv);
    assert!(tracking.ok, "{}", tracking.text());
    let tracking = tracking.stdout;
    let lines = ntp::tracking_lines(&tracking);
    assert!(
        lines.iter().any(|l| l.contains("10.78.1.1")) && lines.iter().any(|l| l.contains("skillnad")),
        "{tracking}"
    );
    let drift = wall
        .elapsed()
        .map(|d| d.as_secs_f64() - mono.elapsed().as_secs_f64())
        .unwrap_or(f64::MAX);
    assert!(drift.abs() < 2.0, "datorns klocka har hoppat {drift} s");

    // En annan adress (ett diff-bygge) startar om bara klienten.
    let mut t2 = t.clone();
    t2.node_mut(c).unwrap().ns.ntp_servers = vec!["10.78.1.9".into()];
    lab.apply_diff(&t, &t2);
    let conf = std::fs::read_to_string(format!("{}/conf/chrony.conf", ntp::client_dir("ntpc"))).unwrap();
    assert!(conf.contains("server 10.78.1.9 "), "{conf}");

    lab.teardown();
    for n in ["ntps", "ntpc"] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
        assert!(!std::path::Path::new(&natlabb::services::node_dir(n)).exists());
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{n}/")]);
        assert!(!ps.ok, "processen körs kvar: {}", ps.text());
    }
    assert_eq!(pids("chronyd"), before, "bara datorns egen chronyd ska köra");
}
