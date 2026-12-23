//! Riktigt test av loggservern och loggsändarna (rsyslog).
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//!
//! En loggserver och två datorer. Den ena kör en webbserver och skickar med
//! UDP, den andra skickar med TCP. Webbserverns anropslogg och en
//! gränssnittshändelse ska komma fram till servern, märkta med nodens namn.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::{deps, syslog};

/// Väntar tills serverloggen har en rad från `node` som innehåller `text`.
/// `action` körs varje varv, så att en tidig händelse inte missas.
fn wait_line(path: &str, node: &str, text: &str, mut action: impl FnMut()) {
    let end = Instant::now() + Duration::from_secs(90);
    let mut log = String::new();
    while Instant::now() < end {
        action();
        std::thread::sleep(Duration::from_secs(1));
        log = std::fs::read_to_string(path).unwrap_or_default();
        if syslog::parse_log(&log)
            .iter()
            .any(|l| l.node == node && l.text.contains(text))
        {
            return;
        }
    }
    panic!("ingen rad från {node} med \"{text}\" i {path}:\n{log}");
}

#[test]
fn loggraderna_nar_servern_med_nodens_namn() {
    let test = "loggraderna_nar_servern_med_nodens_namn";
    if !real(test) {
        return;
    }
    if let Some(p) = ["rsyslogd", "unshare", "curl", "nginx"]
        .into_iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: {p} saknas");
        return;
    }
    let mut t = Topology::default();
    let server = node(&mut t, NodeKind::Router, "logs");
    let a = node(&mut t, NodeKind::Pc, "loga");
    let b = node(&mut t, NodeKind::Pc, "logb");
    cable(
        &mut t,
        (server, "eth0", Some("10.79.1.1/24")),
        (a, "eth0", Some("10.79.1.2/24")),
    );
    cable(
        &mut t,
        (server, "eth1", Some("10.79.2.1/24")),
        (b, "eth0", Some("10.79.2.2/24")),
    );
    t.node_mut(server).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Syslog,
        engine: ServiceEngine::Rsyslog,
        ..Service::default()
    }];
    let n = t.node_mut(a).unwrap();
    n.ns.syslog_server = "10.79.1.1".into();
    n.ns.services = vec![Service::default()];
    let n = t.node_mut(b).unwrap();
    n.ns.syslog_server = "10.79.2.1".into();
    n.ns.syslog_tcp = true;

    let before = ["rsyslogd", "ip"].map(|p| (p, pids(p)));
    let mut lab = Lab::new();
    lab.apply(&t);
    let path = syslog::log_file("logs", 0);

    // UDP: webbserverns anropslogg på loga.
    wait_line(&path, "loga", "GET /spar-loga", || {
        ns(
            "loga",
            &["curl", "-sS", "--max-time", "3", "http://10.79.1.2/spar-loga"],
        );
    });
    // TCP: en gränssnittshändelse på logb.
    let mut up = false;
    wait_line(&path, "logb", "lo:", || {
        up = !up;
        ns(
            "logb",
            &["ip", "link", "set", "lo", if up { "down" } else { "up" }],
        );
    });
    ns("logb", &["ip", "link", "set", "lo", "up"]);

    // Ändrad inställning (diff-bygge) startar om bara sändaren.
    let mut t2 = t.clone();
    t2.node_mut(b).unwrap().ns.syslog_tcp = false;
    lab.apply_diff(&t, &t2);
    let conf = std::fs::read_to_string(format!("{}/service.conf", syslog::client_dir("logb"))).unwrap();
    assert!(conf.contains("protocol=\"udp\""), "{conf}");

    lab.teardown();
    let end = Instant::now() + Duration::from_secs(20);
    for n in ["logs", "loga", "logb"] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
        assert!(!std::path::Path::new(&natlabb::services::node_dir(n)).exists());
        // Hjälpslingorna slutar inom ett par sekunder efter rsyslogd.
        let pattern = format!("/run/natlabb/svc/{n}/");
        while run(&["pgrep", "-f", &pattern]).ok {
            assert!(Instant::now() < end, "processer kvar för {n}");
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    for (p, before) in before {
        assert_eq!(pids(p), before, "bara datorns egen {p} ska köra");
    }
}
