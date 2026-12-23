//! Riktiga tester av IDS/IPS i labben: Suricata och Snort.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.
//!
//! En dator och en webbserver sitter på var sin sida av en router som kör
//! IDS/IPS:en. I IDS-läget ger en ping och ett HTTP-anrop som matchar en regel
//! ett larm, och trafiken går fram. Byts läget till IPS (som ett diff-bygge)
//! stoppas samma trafik, resten går fram, och larmet säger att paketet
//! stoppades. Byts läget tillbaka tas kö-regeln bort och pingen går igen.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::deps;
use natlabb::ids;
use natlabb::model::{IdsMode, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};

/// En dator (10.77.1.2), en router med IDS/IPS (10.77.1.1 på eth0 och 10.77.2.1
/// på eth1) och en webbserver (10.77.2.2). Namnen har prefixet `p`.
fn ids_lab(p: &str, engine: ServiceEngine, web: Option<ServiceEngine>) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let c = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let w = node(&mut t, NodeKind::Pc, &format!("{p}w"));
    cable(
        &mut t,
        (c, "eth0", Some("10.77.1.2/24")),
        (r, "eth0", Some("10.77.1.1/24")),
    );
    cable(
        &mut t,
        (w, "eth0", Some("10.77.2.2/24")),
        (r, "eth1", Some("10.77.2.1/24")),
    );
    t.node_mut(c).unwrap().ns.gateway = "10.77.1.1".into();
    t.node_mut(w).unwrap().ns.gateway = "10.77.2.1".into();
    t.node_mut(r).unwrap().ns.forwarding = true;
    t.node_mut(r).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Ids,
        engine,
        ids_mode: IdsMode::Ids,
        ids_rules: ids::default_rules(),
        ..Service::default()
    }];
    if let Some(web) = web {
        t.node_mut(w).unwrap().ns.services = vec![Service {
            engine: web,
            ..Service::default()
        }];
    }
    (t, r)
}

/// Webbservermotorn som finns på datorn, helst Nginx.
fn web_engine() -> Option<ServiceEngine> {
    [ServiceEngine::Nginx, ServiceEngine::Apache]
        .into_iter()
        .find(|e| deps::find_in_path(e.program()).is_some())
}

/// HTTP-koden som `who` får för `url`, eller `000` när anropet inte fick svar.
/// Några försök, så att webbservern hinner starta.
fn http_code(who: &str, url: &str, tries: u32) -> String {
    let mut last = String::new();
    for _ in 0..tries {
        let o = ns(
            who,
            &[
                "curl",
                "-sS",
                "--max-time",
                "2",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                url,
            ],
        );
        last = o.stdout.trim().to_string();
        if last != "000" && !last.is_empty() {
            return last;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    last
}

/// Larmen i IDS/IPS:ens larmfil, tills `want` är sant eller tiden är slut.
fn wait_alerts(
    t: &Topology,
    router: NodeId,
    what: &str,
    want: impl Fn(&[ids::Alert]) -> bool,
) -> Vec<ids::Alert> {
    let n = t.node(router).unwrap();
    let s = &n.ns.services[0];
    let (_, path) = ids::alert_file(&n.name, s, 0);
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let alerts = ids::parse_alerts(s.engine, &text);
        if want(&alerts) {
            return alerts;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    let raw = std::fs::read_to_string(&path).unwrap_or_default();
    let log = std::fs::read_to_string(natlabb::services::paths_of(&n.name, s, 0).error).unwrap_or_default();
    panic!(
        "{}: inga larm för {what} i {path} efter 15 s.\nlarmfilen:\n{raw}\nerror.log:\n{log}",
        s.engine.label()
    );
}

/// Finns kö-regeln i routerns namnrymd, som nft-tabellen `natlabb_ids` eller
/// (när kärnan saknar `nft_queue`) som iptables-kedjan `NATLABB_IDS`?
fn queue_rule_exists(router: &str) -> bool {
    nft_rule_exists(router) || ns(router, &["iptables", "-w", "-S", "NATLABB_IDS"]).ok
}

fn nft_rule_exists(router: &str) -> bool {
    ns(router, &["nft", "list", "table", "ip", ids::TABLE]).ok
}

/// Kontrollerar IDS-läget och IPS-läget för en motor.
fn check_engine(test: &str, prefix: &str, engine: ServiceEngine) {
    if !real(test) {
        return;
    }
    if deps::find_in_path(engine.program()).is_none() {
        eprintln!("SKIPPAR {test}: {} saknas", engine.program());
        return;
    }
    if engine == ServiceEngine::Snort && !ids::snort_has_nfq() {
        eprintln!("SKIPPAR {test}: Snort saknar NFQ-modulen (daq_nfq.so), så IPS-läget går inte att köra");
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR {test}: `curl` saknas");
        return;
    }
    let web = web_engine();
    if web.is_none() {
        eprintln!("{test}: varken nginx eller apache2 finns, så HTTP-anropet provas inte");
    }
    let label = engine.label();
    let mut lab = Lab::new();
    let (t, r) = ids_lab(prefix, engine, web);
    let (client, router) = (format!("{prefix}c"), format!("{prefix}r"));
    lab.apply(&t);

    // IDS: pingen går fram och ger ett larm som inte säger att paketet stoppades.
    let p = ping_ok(&client, "10.77.2.2");
    assert!(p.ok, "{label} (IDS): pingen ska gå fram: {}", p.text());
    let alerts = wait_alerts(&t, r, "ping", |a| a.iter().any(|x| x.text.contains("ICMP-ping")));
    assert!(
        alerts
            .iter()
            .filter(|a| a.text.contains("ICMP-ping"))
            .all(|a| !a.dropped),
        "{label} (IDS): en IDS stoppar inget: {alerts:?}"
    );
    if web.is_some() {
        let c = http_code(&client, "http://10.77.2.2/admin", 40);
        assert_eq!(c, "404", "{label} (IDS): anropet ska gå fram till webbservern");
        wait_alerts(&t, r, "HTTP-anrop mot /admin", |a| {
            a.iter().any(|x| x.text.contains("HTTP-anrop mot /admin"))
        });
    }
    assert!(
        !queue_rule_exists(&router),
        "{label} (IDS): ingen kö-regel ska finnas i IDS-läget"
    );

    // IPS: samma regler, men nu stoppas trafiken. Bygget är ett diff-bygge,
    // så det prövar också omstarten och kö-regeln.
    let mut t2 = t.clone();
    t2.node_mut(r).unwrap().ns.services[0].ids_mode = IdsMode::Ips;
    lab.apply_diff(&t, &t2);
    assert!(
        queue_rule_exists(&router),
        "{label} (IPS): kö-regeln saknas i {router}"
    );
    // Reservvägen med iptables får inte dölja att nft-regeln inte gick in: på
    // en dator utan iptables skulle IPS då inte fungera alls.
    if run(&["modprobe", "nft_queue"]).ok {
        assert!(
            nft_rule_exists(&router),
            "{label} (IPS): kärnan har nft_queue, men regeln ligger inte i nft-tabellen"
        );
    }
    assert!(
        ping_fails(&client, "10.77.2.2"),
        "{label} (IPS): pingen ska stoppas"
    );
    wait_alerts(&t2, r, "stoppad ping", |a| {
        a.iter().any(|x| x.dropped && x.text.contains("ICMP-ping"))
    });
    if web.is_some() {
        // Trafik som ingen regel träffar går fram, men anropet mot /admin stoppas.
        let ok = http_code(&client, "http://10.77.2.2/", 40);
        assert_eq!(ok, "200", "{label} (IPS): trafik utan regel ska gå fram");
        let c = http_code(&client, "http://10.77.2.2/admin", 2);
        assert!(
            c == "000" || c.is_empty(),
            "{label} (IPS): anropet mot /admin ska stoppas, men gav {c}"
        );
        wait_alerts(&t2, r, "stoppat HTTP-anrop", |a| {
            a.iter()
                .any(|x| x.dropped && x.text.contains("HTTP-anrop mot /admin"))
        });
    }

    // Tillbaka till IDS: kö-regeln tas bort och pingen går igen.
    lab.apply_diff(&t2, &t);
    assert!(
        !queue_rule_exists(&router),
        "{label}: kö-regeln ska vara borta när IDS-läget är tillbaka"
    );
    let p = ping_ok(&client, "10.77.2.2");
    assert!(p.ok, "{label}: pingen ska gå igen i IDS-läget: {}", p.text());

    // Nedrivningen stoppar motorn och tar bort filerna och namnrymden.
    lab.teardown();
    assert!(
        !std::path::Path::new(&natlabb::services::node_dir(&router)).exists(),
        "{label}: katalogen finns kvar efter nedrivningen"
    );
    assert!(
        !netns_exists(&router),
        "{label}: namnrymden finns kvar efter nedrivningen"
    );
    let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{router}/")]);
    assert!(!ps.ok, "{label}: processen körs kvar: {}", ps.text());
}

#[test]
fn suricata_alerts_in_ids_mode_and_drops_in_ips_mode() {
    check_engine(
        "suricata_alerts_in_ids_mode_and_drops_in_ips_mode",
        "ids0",
        ServiceEngine::Suricata,
    );
}

#[test]
fn snort_alerts_in_ids_mode_and_drops_in_ips_mode() {
    check_engine(
        "snort_alerts_in_ids_mode_and_drops_in_ips_mode",
        "ids1",
        ServiceEngine::Snort,
    );
}
