//! Riktiga tester av proxyservern i labben: Squid och Tinyproxy.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{
    DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology, Zone,
};

/// En A-post i zonen `exempel.se`.
fn record(name: &str, value: &str) -> DnsRecord {
    DnsRecord {
        kind: DnsRecordKind::A,
        name: name.into(),
        value: value.into(),
        priority: 0,
    }
}

/// En webbserver, en DNS-server, en proxyserver och en klient på en switch,
/// nät 10.75.1.0/24. Webbservern svarar både på `www.exempel.se` och på
/// `blockerad.exempel.se`, men proxyn nekar den andra.
fn proxy_lab(p: &str, engine: ServiceEngine, web: ServiceEngine, dns: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let web_n = node(&mut t, NodeKind::Pc, &format!("{p}w"));
    let dns_n = node(&mut t, NodeKind::Pc, &format!("{p}d"));
    let proxyn = node(&mut t, NodeKind::Pc, &format!("{p}p"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    for (i, (n, addr)) in [
        (web_n, "10.75.1.1/24"),
        (dns_n, "10.75.1.2/24"),
        (proxyn, "10.75.1.3/24"),
        (cli, "10.75.1.4/24"),
    ]
    .into_iter()
    .enumerate()
    {
        cable(&mut t, (sw, &format!("{p}-{i}"), None), (n, "eth0", Some(addr)));
    }
    t.node_mut(web_n).unwrap().ns.services = vec![Service {
        engine: web,
        ..Service::default()
    }];
    t.node_mut(dns_n).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Dns,
        engine: dns,
        zones: vec![Zone {
            name: "exempel.se".into(),
            records: vec![record("www", "10.75.1.1"), record("blockerad", "10.75.1.1")],
            ..Zone::default()
        }],
        ..Service::default()
    }];
    let n = t.node_mut(proxyn).unwrap();
    n.ns.services = vec![Service {
        kind: ServiceKind::Proxy,
        engine,
        allowed_networks: vec!["10.75.1.0/24".into()],
        blocked_domains: vec!["blockerad.exempel.se".into()],
        ..Service::default()
    }];
    // Proxyn frågar labbets DNS-server, så att den hittar namnen i zonen.
    n.ns.nameservers = vec!["10.75.1.2".into()];
    (t, proxyn)
}

/// Hämtar `url` från `who`, med några försök medan tjänsterna startar.
fn get(who: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..40 {
        last = ns(who, &["curl", "-fsS", "--max-time", "3", url]);
        if last.ok && !last.stdout.trim().is_empty() {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

/// Hämtar `url` genom proxyn, med några försök medan den startar.
fn through(who: &str, proxy: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..40 {
        last = ns(who, &["curl", "-fsS", "--max-time", "3", "-x", proxy, url]);
        if last.ok && !last.stdout.trim().is_empty() {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

/// HTTP-koden proxyn svarar med för `url`, med några försök medan den startar.
fn code(who: &str, proxy: &str, url: &str) -> String {
    let mut last = String::new();
    for _ in 0..40 {
        let r = ns(
            who,
            &[
                "curl",
                "-sS",
                "--max-time",
                "3",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "-x",
                proxy,
                url,
            ],
        );
        last = r.stdout.trim().to_string();
        // Ett nekande från filtret är svaret vi väntar på.
        if last == "403" {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

/// Webbservermotorn som finns på datorn, helst Nginx.
fn web_engine() -> Option<ServiceEngine> {
    [ServiceEngine::Nginx, ServiceEngine::Apache]
        .into_iter()
        .find(|e| deps::find_in_path(e.program()).is_some())
}

/// DNS-servermotorn som finns på datorn, helst dnsmasq.
fn dns_engine() -> Option<ServiceEngine> {
    [ServiceEngine::Dnsmasq, ServiceEngine::Bind9]
        .into_iter()
        .find(|e| deps::find_in_path(e.program()).is_some())
}

#[test]
fn proxy_answers_for_both_engines() {
    if !real("proxy_answers_for_both_engines") {
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR proxy_answers_for_both_engines: `curl` saknas");
        return;
    }
    let Some(web) = web_engine() else {
        eprintln!("SKIPPAR proxy_answers_for_both_engines: varken nginx eller apache2 finns");
        return;
    };
    let Some(dns) = dns_engine() else {
        eprintln!("SKIPPAR proxy_answers_for_both_engines: varken dnsmasq eller named finns");
        return;
    };
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Proxy)
        .into_iter()
        .enumerate()
    {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR proxyservern med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        // Eget prefix per motor ("px0", "px1"): andra testfiler använder andra
        // namn, och kärnan tar bort veth-par asynkront efter `ip netns del`.
        let p = format!("px{i}");
        let mut lab = Lab::new();
        let (t, proxyn) = proxy_lab(&p, engine, web, dns);
        lab.apply(&t);

        // Namnet svarar från proxyns egen dator, så att ett nekande genom
        // proxyn beror på dess filter och inte på namnuppslagningen.
        let r = get(&format!("{p}p"), "http://blockerad.exempel.se/");
        assert!(
            r.ok,
            "{}: den blockerade domänen svarar inte alls: {}",
            engine.label(),
            r.text()
        );

        // En dator hämtar sidan från webbservern genom proxyn.
        let proxy = format!(
            "http://10.75.1.3:{}",
            natlabb::services::port(&t.node(proxyn).unwrap().ns.services[0])
        );
        let r = through(&format!("{p}c"), &proxy, "http://www.exempel.se/");
        assert!(r.ok, "{}: sidan genom proxyn: {}", engine.label(), r.text());
        assert!(
            r.stdout.contains(&format!("{p}w")) && r.stdout.contains("10.75.1.1"),
            "{}: {}",
            engine.label(),
            r.stdout
        );

        // En blockerad domän nekas, fast den svarar utanför proxyn.
        let c = code(&format!("{p}c"), &proxy, "http://blockerad.exempel.se/");
        assert_eq!(c, "403", "{}: den blockerade domänen", engine.label());

        // Anropet syns i loggfilen som liveinfon läser.
        let node = t.node(proxyn).unwrap();
        let logs = natlabb::services::log_paths(node, 0);
        assert_eq!(logs[0].0, "access.log", "{}: {}", engine.label(), logs[0].0);
        let log = std::fs::read_to_string(&logs[0].1).unwrap_or_default();
        assert!(
            log.contains("www.exempel.se"),
            "{}: åtkomstloggen saknar anropet: {log}",
            engine.label()
        );

        // En ändrad port startar om proxyn med den nya porten.
        let mut t2 = t.clone();
        t2.node_mut(proxyn).unwrap().ns.services[0].port = 8080;
        lab.apply_diff(&t, &t2);
        let r = through(
            &format!("{p}c"),
            "http://10.75.1.3:8080",
            "http://www.exempel.se/",
        );
        assert!(
            r.ok && r.stdout.contains(&format!("{p}w")),
            "{} på port 8080: {}",
            engine.label(),
            r.text()
        );

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}p"))).exists(),
            "{}: proxyns katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}p")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}p/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR proxyservern: varken squid eller tinyproxy finns");
    }
}
