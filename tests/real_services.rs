//! Riktiga tester av tjänster i labben: en webbserver med Nginx och Apache.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{NodeKind, Service, ServiceEngine, ServiceKind, Topology};

/// Två datorer på en switch, där `p`w kör webbservern och `p`c hämtar sidan.
fn web_lab(p: &str, engine: ServiceEngine) -> (Topology, natlabb::model::NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let web = node(&mut t, NodeKind::Pc, &format!("{p}w"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-w"), None),
        (web, "eth0", Some("10.71.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.71.1.2/24")),
    );
    t.node_mut(web).unwrap().ns.services = vec![Service {
        engine,
        ..Service::default()
    }];
    (t, web)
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
fn web_server_answers_for_both_engines() {
    if !real("web_server_answers_for_both_engines") {
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR web_server_answers_for_both_engines: `curl` saknas");
        return;
    }
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Web).into_iter().enumerate() {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR webbservern med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        // Egna prefix ("web0", "web1"): andra testfiler använder "itN", och kärnan tar bort
        // veth-par asynkront efter `ip netns del`, så återanvända namn kan krocka.
        let p = format!("web{i}");
        // Eget Lab per motor, så att nedrivningen bara gäller den här labben
        // (tjänstekatalogen delas av alla labb på datorn).
        let mut lab = Lab::new();
        let (t, web) = web_lab(&p, engine);
        lab.apply(&t);

        // Servern svarar på nodens adress på port 80.
        let r = fetch(&format!("{p}c"), "http://10.71.1.1/");
        assert!(r.ok, "{} svarade inte: {}", engine.label(), r.text());
        // Startsidan visar nodens namn och IP.
        assert!(
            r.stdout.contains(&format!("{p}w")) && r.stdout.contains("10.71.1.1"),
            "{}: {}",
            engine.label(),
            r.stdout
        );

        // Egen HTML skrivs till startsidan, och tjänsten startas om när
        // inställningarna ändras (porten byts).
        let mut t2 = t.clone();
        let n = t2.node_mut(web).unwrap();
        n.ns.services[0].page = "<h1>egen sida</h1>".into();
        n.ns.services[0].port = 8080;
        lab.apply_diff(&t, &t2);
        let r = fetch(&format!("{p}c"), "http://10.71.1.1:8080/");
        assert!(r.ok, "{} på port 8080 svarade inte: {}", engine.label(), r.text());
        assert!(r.stdout.contains("egen sida"), "{}: {}", engine.label(), r.stdout);

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}w"))).exists(),
            "{}: tjänstens katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}w")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        // Processen är stoppad (pgrep hittar ingen med tjänstens katalog i kommandoraden).
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}w/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR webbservern: varken nginx eller apache2 finns");
    }
}
