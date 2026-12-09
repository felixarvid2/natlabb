//! Riktiga tester av DNS-tjänster i labben: Bind9 och dnsmasq.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{
    DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology, Zone,
};

/// Två datorer på en switch: `p`-dns svarar på DNS och `p`-pc frågar.
fn dns_lab(p: &str, engine: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let dns = node(&mut t, NodeKind::Pc, &format!("{p}dns"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}pc"));
    cable(
        &mut t,
        (sw, &format!("{p}-d"), None),
        (dns, "eth0", Some("10.72.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.72.1.2/24")),
    );
    t.node_mut(dns).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Dns,
        engine,
        listen: "10.72.1.1".into(),
        zones: vec![Zone {
            name: "example.se".into(),
            records: vec![
                DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "www".into(),
                    value: "10.72.1.10".into(),
                    ..DnsRecord::default()
                },
                DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "mail".into(),
                    value: "10.72.1.11".into(),
                    ..DnsRecord::default()
                },
                DnsRecord {
                    kind: DnsRecordKind::Aaaa,
                    name: "v6".into(),
                    value: "fd00::10".into(),
                    ..DnsRecord::default()
                },
                DnsRecord {
                    kind: DnsRecordKind::Cname,
                    name: "alias".into(),
                    value: "www.example.se".into(),
                    ..DnsRecord::default()
                },
                DnsRecord {
                    kind: DnsRecordKind::Mx,
                    name: "@".into(),
                    value: "mail.example.se".into(),
                    priority: 10,
                },
                DnsRecord {
                    kind: DnsRecordKind::Ptr,
                    name: "10".into(),
                    value: "www.example.se".into(),
                    ..DnsRecord::default()
                },
            ],
        }],
        ..Service::default()
    }];
    (t, dns)
}

/// Frågar DNS-servern från klienten, med några försök medan servern startar.
fn lookup(cli: &str, name: &str, kind: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..16 {
        last = ns(
            cli,
            &["dig", "+time=1", "+tries=1", "+short", "@10.72.1.1", name, kind],
        );
        if last.ok && !last.stdout.trim().is_empty() {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[test]
fn dns_server_answers_for_both_engines() {
    if !real("dns_server_answers_for_both_engines") {
        return;
    }
    if deps::find_in_path("dig").is_none() {
        eprintln!("SKIPPAR dns_server_answers_for_both_engines: `dig` saknas");
        return;
    }
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Dns)
        .iter()
        .copied()
        .enumerate()
    {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR DNS-servern med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        let p = format!("it{}", 20 + i);
        let mut lab = Lab::new();
        let (t, _dns) = dns_lab(&p, engine);
        lab.apply(&t);
        let cli = format!("{p}pc");

        let r = lookup(&cli, "www.example.se", "A");
        assert!(r.ok, "{}: dig misslyckades: {}", engine.label(), r.text());
        assert_eq!(r.stdout.trim(), "10.72.1.10", "{}", engine.label());

        let r = lookup(&cli, "v6.example.se", "AAAA");
        assert_eq!(r.stdout.trim(), "fd00::10", "{}: {}", engine.label(), r.text());

        let r = lookup(&cli, "alias.example.se", "CNAME");
        assert!(
            r.stdout.trim().trim_end_matches('.') == "www.example.se",
            "{}: {}",
            engine.label(),
            r.text()
        );

        let r = lookup(&cli, "example.se", "MX");
        assert!(
            r.stdout.trim().contains("10") && r.stdout.contains("mail.example.se"),
            "{}: {}",
            engine.label(),
            r.text()
        );

        let r = lookup(&cli, "10.example.se", "PTR");
        assert!(
            r.stdout.trim().trim_end_matches('.') == "www.example.se",
            "{}: {}",
            engine.label(),
            r.text()
        );

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}dns"))).exists(),
            "{}: tjänstens katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}dns")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}dns/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR DNS-servern: varken named eller dnsmasq finns");
    }
}
