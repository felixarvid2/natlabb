//! Riktiga tester av DNS-tjänster i labben: Bind9 och dnsmasq.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{
    DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology, Zone,
};
use std::time::Duration;

/// En post i testzonen.
fn post(name: &str, kind: DnsRecordKind, value: &str, priority: u16) -> DnsRecord {
    DnsRecord {
        name: name.into(),
        kind,
        value: value.into(),
        priority,
    }
}

/// Två datorer på en switch, där `p`d kör DNS-servern och `p`c frågar den.
fn dns_lab(p: &str, engine: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let dns = node(&mut t, NodeKind::Pc, &format!("{p}d"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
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
        zones: vec![Zone {
            name: "example.se".into(),
            records: vec![
                post("www", DnsRecordKind::A, "10.72.1.2", 0),
                post("www", DnsRecordKind::Aaaa, "fd00::2", 0),
                post("alias", DnsRecordKind::Cname, "www", 0),
                post("@", DnsRecordKind::Mx, "mail", 10),
                post("1", DnsRecordKind::Ptr, "www", 0),
            ],
        }],
        listen: "10.72.1.1".into(),
        ..Service::default()
    }];
    (t, dns)
}

/// Frågar servern en gång från klienten.
fn dig(cli: &str, name: &str, typ: &str) -> Out {
    ns(
        cli,
        &["dig", "+short", "+time=2", "+tries=1", "@10.72.1.1", name, typ],
    )
}

/// Frågar tills svaret innehåller `want`, medan servern startar.
fn ask(cli: &str, name: &str, typ: &str, want: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..20 {
        last = dig(cli, name, typ);
        if last.ok && last.stdout.contains(want) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(250));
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
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Dns).into_iter().enumerate() {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR DNS-servern med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        let p = format!("it{}", 30 + i);
        // Eget Lab per motor, så att nedrivningen bara gäller den här labben
        // (tjänstekatalogen delas av alla labb på datorn).
        let mut lab = Lab::new();
        let (t, dnsnode) = dns_lab(&p, engine);
        lab.apply(&t);

        // Alla posttyper svarar, för båda motorerna.
        let a = ask(&format!("{p}c"), "www.example.se", "A", "10.72.1.2");
        assert_eq!(a.stdout.trim(), "10.72.1.2", "{}: {}", engine.label(), a.text());
        let aaaa = ask(&format!("{p}c"), "www.example.se", "AAAA", "fd00::2");
        assert_eq!(
            aaaa.stdout.trim(),
            "fd00::2",
            "{}: {}",
            engine.label(),
            aaaa.text()
        );
        let cname = ask(&format!("{p}c"), "alias.example.se", "CNAME", "www.example.se.");
        assert_eq!(
            cname.stdout.trim(),
            "www.example.se.",
            "{}: {}",
            engine.label(),
            cname.text()
        );
        let mx = ask(&format!("{p}c"), "example.se", "MX", "10 mail.example.se.");
        assert_eq!(
            mx.stdout.trim(),
            "10 mail.example.se.",
            "{}: {}",
            engine.label(),
            mx.text()
        );
        let ptr = ask(&format!("{p}c"), "1.example.se", "PTR", "www.example.se.");
        assert_eq!(
            ptr.stdout.trim(),
            "www.example.se.",
            "{}: {}",
            engine.label(),
            ptr.text()
        );
        // Ett okänt namn i zonen får inget svar.
        let okand = dig(&format!("{p}c"), "finns-inte.example.se", "A");
        assert!(
            okand.stdout.trim().is_empty(),
            "{} svarade på ett okänt namn: {}",
            engine.label(),
            okand.text()
        );

        // En ändrad zon startar bara om tjänsten, inte noden.
        let mut t2 = t.clone();
        let n = t2.node_mut(dnsnode).unwrap();
        n.ns.services[0].zones[0]
            .records
            .push(post("ny", DnsRecordKind::A, "10.72.1.9", 0));
        lab.apply_diff(&t, &t2);
        let ny = ask(&format!("{p}c"), "ny.example.se", "A", "10.72.1.9");
        assert_eq!(ny.stdout.trim(), "10.72.1.9", "{}: {}", engine.label(), ny.text());

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}d"))).exists(),
            "{}: tjänstens katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}d")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}d/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR DNS-servern: varken named eller dnsmasq finns");
    }
}
