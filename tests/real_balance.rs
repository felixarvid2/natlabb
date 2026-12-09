//! Riktiga tester av lastbalanseraren i labben: HAProxy och Nginx framför
//! två webbservrar. Körs bara med `NATLABB_REAL=1` som root (se `common::real`),
//! och bara för de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{Backend, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};

/// Ett nät med en switch, två webbservrar, en lastbalanserare och en klient.
/// Lastbalanseraren har webbservrarna som backends.
fn balance_lab(p: &str, engine: ServiceEngine, web: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let w1 = node(&mut t, NodeKind::Pc, &format!("{p}w1"));
    let w2 = node(&mut t, NodeKind::Pc, &format!("{p}w2"));
    let lb = node(&mut t, NodeKind::Pc, &format!("{p}lb"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-w1"), None),
        (w1, "eth0", Some("10.74.1.11/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-w2"), None),
        (w2, "eth0", Some("10.74.1.12/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-lb"), None),
        (lb, "eth0", Some("10.74.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.74.1.2/24")),
    );
    for w in [w1, w2] {
        t.node_mut(w).unwrap().ns.services = vec![Service {
            engine: web,
            ..Service::default()
        }];
    }
    t.node_mut(lb).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Balancer,
        engine,
        health_check: true,
        backends: vec![
            Backend {
                addr: "10.74.1.11".into(),
                port: 0,
            },
            Backend {
                addr: "10.74.1.12".into(),
                port: 0,
            },
        ],
        ..Service::default()
    }];
    (t, lb)
}

/// Hämtar sidan genom lastbalanseraren, med några försök medan tjänsterna startar.
fn fetch(cli: &str, url: &str) -> Out {
    ns(cli, &["curl", "-fsS", "--max-time", "2", url])
}

#[test]
fn load_balancer_reaches_both_web_servers() {
    if !real("load_balancer_reaches_both_web_servers") {
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR load_balancer_reaches_both_web_servers: `curl` saknas");
        return;
    }
    // Backendserverarna kan vara Nginx eller Apache; välj den som finns.
    let web = match ServiceEngine::for_kind(ServiceKind::Web)
        .into_iter()
        .find(|e| deps::find_in_path(e.program()).is_some())
    {
        Some(e) => e,
        None => {
            eprintln!("SKIPPAR load_balancer_reaches_both_web_servers: varken nginx eller apache2 finns");
            return;
        }
    };
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Balancer)
        .into_iter()
        .enumerate()
    {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR lastbalanseraren med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        // Egna prefix ("lba0", "lba1"): andra testfiler använder andra namn,
        // och kärnan tar bort veth-par asynkront efter `ip netns del`.
        let p = format!("lba{i}");
        // Eget Lab per motor, så att nedrivningen bara gäller den här labben
        // (tjänstekatalogen delas av alla labb på datorn).
        let mut lab = Lab::new();
        let (t, _) = balance_lab(&p, engine, web);
        lab.apply(&t);

        // Upprepade anrop når båda webbservrarna, och sidan visar deras namn.
        let want = [format!("{p}w1"), format!("{p}w2")];
        let mut seen: Vec<String> = Vec::new();
        let mut last = Out::default();
        for _ in 0..40 {
            last = fetch(&format!("{p}c"), "http://10.74.1.1/");
            if last.ok {
                for name in &want {
                    if last.stdout.contains(name) && !seen.contains(name) {
                        seen.push(name.clone());
                    }
                }
                if seen.len() == want.len() {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        assert_eq!(
            seen.len(),
            want.len(),
            "{}: bara {:?} svarade genom lastbalanseraren: {}",
            engine.label(),
            seen,
            last.text()
        );

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}lb"))).exists(),
            "{}: lastbalanserarens katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}lb")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}lb/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR lastbalanseraren: varken haproxy eller nginx finns");
    }
}
