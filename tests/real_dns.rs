//! Riktiga tester av DNS-servern i labben: Bind9 och dnsmasq.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{
    DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology, Zone,
};

fn record(kind: DnsRecordKind, name: &str, value: &str, priority: u16) -> DnsRecord {
    DnsRecord {
        kind,
        name: name.into(),
        value: value.into(),
        priority,
    }
}

/// Två datorer på en switch, där `s`w svarar på DNS och `p`c frågar.
fn dns_lab(p: &str, engine: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let dns = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-s"), None),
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
            name: "exempel.se".into(),
            records: vec![
                record(DnsRecordKind::A, "www", "10.72.1.10", 0),
                record(DnsRecordKind::Aaaa, "www", "fd00:72::10", 0),
                record(DnsRecordKind::Cname, "alias", "www", 0),
                record(DnsRecordKind::Mx, "@", "mail", 10),
                record(DnsRecordKind::Ptr, "10.1.72.10", "www", 0),
            ],
            ..Zone::default()
        }],
        ..Service::default()
    }];
    (t, dns)
}

/// Frågar `server` från `who` och väntar medan servern startar.
fn query(who: &str, server: &str, name: &str, kind: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..16 {
        last = ns(
            who,
            &[
                "dig",
                "+short",
                "+time=1",
                "+tries=1",
                &format!("@{server}"),
                name,
                kind,
            ],
        );
        if last.ok && !last.stdout.trim().is_empty() {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

fn answer(who: &str, server: &str, name: &str, kind: &str) -> String {
    let r = query(who, server, name, kind);
    assert!(
        r.ok && !r.stdout.trim().is_empty(),
        "{kind} {name} svarade inte: {}",
        r.text()
    );
    r.stdout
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
        // Egna prefix ("dns0", "dns1"): andra testfiler använder andra namn,
        // och kärnan tar bort veth-par asynkront efter `ip netns del`.
        let p = format!("dns{i}");
        // Eget Lab per motor, så att nedrivningen bara gäller den här labben.
        let mut lab = Lab::new();
        let (t, dns) = dns_lab(&p, engine);
        lab.apply(&t);

        // Servern svarar på alla posttyperna från en dator i labbet.
        let who = format!("{p}c");
        let server = "10.72.1.1";
        assert!(
            answer(&who, server, "www.exempel.se", "A").contains("10.72.1.10"),
            "{}",
            engine.label()
        );
        assert!(
            answer(&who, server, "www.exempel.se", "AAAA").contains("fd00:72::10"),
            "{}",
            engine.label()
        );
        assert!(
            answer(&who, server, "alias.exempel.se", "CNAME").contains("www.exempel.se"),
            "{}",
            engine.label()
        );
        let mx = answer(&who, server, "exempel.se", "MX");
        assert!(
            mx.contains("mail.exempel.se") && mx.contains("10"),
            "{}: {}",
            engine.label(),
            mx
        );
        assert!(
            answer(&who, server, "10.1.72.10.exempel.se", "PTR").contains("www.exempel.se"),
            "{}",
            engine.label()
        );

        // En ändrad post slås upp direkt när tjänsten startats om.
        let mut t2 = t.clone();
        t2.node_mut(dns).unwrap().ns.services[0].zones[0].records[0].value = "10.72.1.11".into();
        lab.apply_diff(&t, &t2);
        assert!(
            answer(&who, server, "www.exempel.se", "A").contains("10.72.1.11"),
            "{}: den ändrade posten gav inte nya adressen",
            engine.label()
        );

        // Nedrivningen stoppar processen och tar bort filerna. Bind9 skriver
        // under /var/cache/bind (AppArmors profil för named) och dnsmasq under
        // /run/natlabb/svc.
        lab.teardown();
        let dir = match engine {
            ServiceEngine::Bind9 => natlabb::services::bind_node_dir(&format!("{p}s")),
            _ => natlabb::services::node_dir(&format!("{p}s")),
        };
        assert!(
            !std::path::Path::new(&dir).exists(),
            "{}: tjänstens katalog {dir} finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}s"))).exists(),
            "{}: katalogen under /run/natlabb/svc finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}s")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("{dir}/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR DNS-servern: varken named eller dnsmasq finns");
    }
}

#[test]
fn node_nameserver_only_in_the_namespace() {
    if !real("node_nameserver_only_in_the_namespace") {
        return;
    }
    let host_before = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let p = "rsv0";
    let mut lab = Lab::new();
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (pc, "eth0", Some("10.73.0.2/24")),
    );
    // En giltig och en ogiltig namnserver: bara den giltiga skrivs.
    t.node_mut(pc).unwrap().ns.nameservers = vec!["10.73.0.1".into(), "inte-en-adress".into()];
    lab.apply(&t);

    let path = format!("/etc/netns/{p}c/resolv.conf");
    let text = std::fs::read_to_string(&path).expect("nodens resolv.conf saknas");
    assert!(text.contains("nameserver 10.73.0.1"), "fel innehåll: {text}");
    assert!(!text.contains("inte-en-adress"), "ogiltig adress skrevs: {text}");
    // Inuti namnrymden är det nodens egen fil som gäller.
    let o = ns(&format!("{p}c"), &["cat", "/etc/resolv.conf"]);
    assert!(
        o.ok && o.stdout.contains("nameserver 10.73.0.1"),
        "namnrymden ser inte sin egen resolv.conf: {}",
        o.text()
    );
    // Datorns egen fil rörs aldrig.
    let host_after = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    assert_eq!(host_before, host_after, "datorns /etc/resolv.conf ändrades");

    // Nedrivningen tar bort filen och den tomma mappen.
    lab.teardown();
    assert!(
        !std::path::Path::new(&path).exists(),
        "nodens resolv.conf finns kvar efter nedrivningen"
    );
    assert!(
        !std::path::Path::new(&format!("/etc/netns/{p}c")).exists(),
        "den tomma mappen finns kvar efter nedrivningen"
    );
}
