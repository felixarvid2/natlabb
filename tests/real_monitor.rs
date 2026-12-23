//! Riktigt test av SNMP-agenterna och övervakningen (snmpd, snmpget).
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//!
//! Mallen `overvakning`: en övervakning frågar en router och en dator bakom
//! den. Utan fel finns inga larm, en avstängd länk ger larm och de försvinner
//! när länken slås på igen.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeId, Topology};
use natlabb::{deps, monitor, templates};

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Väntar tills larmen i en färsk avläsning uppfyller `want`.
fn wait_alarms(t: &Topology, what: &str, want: impl Fn(&[(NodeId, String)]) -> bool) {
    let path = monitor::status_file("mon1", 0);
    let end = Instant::now() + Duration::from_secs(120);
    let mut last = String::new();
    while Instant::now() < end {
        std::thread::sleep(Duration::from_secs(1));
        last = std::fs::read_to_string(&path).unwrap_or_default();
        let status = monitor::parse_status(&last);
        if status.targets.len() == 2 && want(&monitor::alarms(t, id(t, "mon1"), &status)) {
            return;
        }
    }
    panic!("väntade förgäves på {what}. Senaste status:\n{last}");
}

#[test]
fn avstangd_lank_ger_larm_som_forsvinner() {
    let test = "avstangd_lank_ger_larm_som_forsvinner";
    if !real(test) {
        return;
    }
    if let Some(p) = ["snmpd", "snmpget", "snmpwalk"]
        .into_iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: {p} saknas");
        return;
    }
    let t = templates::all()
        .into_iter()
        .find(|x| x.id == "overvakning")
        .map(|x| (x.build)())
        .unwrap();
    let before = pids("snmpd");
    let mut lab = Lab::new();
    lab.apply(&t);

    wait_alarms(&t, "en avläsning utan larm", |a| a.is_empty());
    // Fel communitysträng får inget svar.
    let wrong = ns(
        "mon1",
        &[
            "snmpget",
            "-v2c",
            "-c",
            "public",
            "-r",
            "0",
            "-t",
            "2",
            "10.90.1.1",
            "1.3.6.1.2.1.1.3.0",
        ],
    );
    assert!(!wrong.ok, "fel community ska inte svara: {}", wrong.text());

    assert!(ns("r1", &["ip", "link", "set", "eth1", "down"]).ok);
    let (r1, pc1) = (id(&t, "r1"), id(&t, "pc1"));
    wait_alarms(&t, "larm för länken", |a| {
        a.iter().any(|(n, m)| *n == r1 && m.contains("eth1")) && a.iter().any(|(n, _)| *n == pc1)
    });

    assert!(ns("r1", &["ip", "link", "set", "eth1", "up"]).ok);
    wait_alarms(&t, "att larmen försvinner", |a| a.is_empty());

    lab.teardown();
    for n in ["mon1", "r1", "pc1"] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
        assert!(!std::path::Path::new(&natlabb::services::node_dir(n)).exists());
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{n}/")]);
        assert!(!ps.ok, "processen körs kvar: {}", ps.text());
    }
    assert_eq!(pids("snmpd"), before, "bara datorns egen snmpd ska köra");
}
