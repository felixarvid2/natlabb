//! Riktiga tester av lastbalanseraren: två webbservrar, en lastbalanserare och
//! en klient på en switch. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`), och bara för de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{Backend, NodeKind, Service, ServiceEngine, ServiceKind, Topology};

/// Två webbservrar och en lastbalanserare på en switch, med en klient som
/// hämtar sidan genom lastbalanseraren.
fn balance_lab(p: &str, engine: ServiceEngine) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let w0 = node(&mut t, NodeKind::Pc, &format!("{p}w0"));
    let w1 = node(&mut t, NodeKind::Pc, &format!("{p}w1"));
    let lb = node(&mut t, NodeKind::Pc, &format!("{p}lb"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-w0"), None),
        (w0, "eth0", Some("10.74.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-w1"), None),
        (w1, "eth0", Some("10.74.1.2/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-lb"), None),
        (lb, "eth0", Some("10.74.1.10/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.74.1.20/24")),
    );
    for w in [w0, w1] {
        t.node_mut(w).unwrap().ns.services = vec![Service::default()];
    }
    let backend = |addr: &str| Backend {
        addr: addr.into(),
        port: 0,
    };
    t.node_mut(lb).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Balancer,
        engine,
        backends: vec![backend("10.74.1.1"), backend("10.74.1.2")],
        ..Service::default()
    }];
    t
}

/// Hämtar sidan från klienten, med några försök medan servern startar.
fn fetch(cli: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..12 {
        last = ns(cli, &["curl", "-fsS", "--max-time", "2", url]);
        if last.ok {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[test]
fn balancer_reaches_both_web_servers_for_both_engines() {
    if !real("balancer_reaches_both_web_servers_for_both_engines") {
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR balancer_reaches_both_web_servers_for_both_engines: `curl` saknas");
        return;
    }
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Balancer)
        .into_iter()
        .enumerate()
    {
        let missing: Vec<&str> = [engine.program(), "nginx"]
            .into_iter()
            .filter(|p| deps::find_in_path(p).is_none())
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "SKIPPAR lastbalanseraren med {}: {} saknas",
                engine.label(),
                missing.join(" och ")
            );
            continue;
        }
        tried += 1;
        // Egna prefix ("bal0", "bal1"): andra testfiler använder "itN" och
        // "dnsN", och kärnan tar bort veth-par asynkront efter
        // `ip netns del`, så återanvända namn kan krocka.
        let p = format!("bal{i}");
        let mut lab = Lab::new();
        let t = balance_lab(&p, engine);
        lab.apply(&t);

        // Upprepade anrop från klienten når båda webbservrarna.
        let mut seen: Vec<String> = Vec::new();
        let mut last = String::new();
        for _ in 0..12 {
            let r = fetch(&format!("{p}c"), "http://10.74.1.10/");
            assert!(r.ok, "{} svarade inte: {}", engine.label(), r.text());
            last = r.stdout;
            for w in [format!("{p}w0"), format!("{p}w1")] {
                if last.contains(&w) && !seen.contains(&w) {
                    seen.push(w);
                }
            }
            if seen.len() == 2 {
                break;
            }
        }
        assert_eq!(
            seen.len(),
            2,
            "{} nådde bara {:?}; sista svaret: {last}",
            engine.label(),
            seen
        );

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        for n in [format!("{p}lb"), format!("{p}w0"), format!("{p}w1")] {
            assert!(
                !std::path::Path::new(&natlabb::services::node_dir(&n)).exists(),
                "{}: tjänstens katalog för {n} finns kvar efter nedrivningen",
                engine.label()
            );
            assert!(
                !netns_exists(&n),
                "{}: namnrymden {n} finns kvar efter nedrivningen",
                engine.label()
            );
        }
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}lb/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR lastbalanseraren: varken haproxy eller nginx finns");
    }
}
