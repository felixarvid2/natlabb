//! Riktigt test av HTTPS med certifikat från labbets CA: Nginx, Apache och en
//! HAProxy-lastbalanserare svarar, datorn litar på CA:n i sin egen namnrymd
//! och nekar utgångna, felnamngivna och okända certifikat. Datorns eget
//! certifikatlager rörs inte. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `webc`.

mod common;

use std::os::unix::fs::PermissionsExt;

use common::*;
use natlabb::model::{
    Backend, DnsRecord, DnsRecordKind, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology,
    WebCert, Zone,
};
use natlabb::{deps, services, webcert};

const NODES: [&str; 5] = ["webcpc", "webcng", "webcap", "webclb", "webcdns"];

struct Ids {
    ng: NodeId,
    ap: NodeId,
    lb: NodeId,
}

/// En switch med en dator, en Nginx, en Apache, en HAProxy och en DNS-server.
fn lab() -> (Topology, Ids) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "webcsw");
    let ids: Vec<NodeId> = NODES.iter().map(|n| node(&mut t, NodeKind::Pc, n)).collect();
    for (i, id) in ids.iter().enumerate() {
        let port = format!("v-{}", NODES[i]);
        let addr = format!("10.87.0.{}/24", i + 1);
        cable(&mut t, (sw, &port, None), (*id, "eth0", Some(&addr)));
    }
    let [pc, ng, ap, lb, dns] = ids[..] else {
        unreachable!()
    };
    let web = |engine| Service {
        engine,
        https: true,
        ..Service::default()
    };
    t.node_mut(ng).unwrap().ns.services = vec![web(ServiceEngine::Nginx)];
    t.node_mut(ap).unwrap().ns.services = vec![web(ServiceEngine::Apache)];
    t.node_mut(lb).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Balancer,
        engine: ServiceEngine::Haproxy,
        backends: vec![Backend {
            address: "10.87.0.2".into(),
            port: 80,
        }],
        https: true,
        ..Service::default()
    }];
    let rec = |name: &str, value: &str| DnsRecord {
        kind: DnsRecordKind::A,
        name: name.into(),
        value: value.into(),
        priority: 0,
    };
    t.node_mut(dns).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Dns,
        engine: ServiceEngine::Bind9,
        zones: vec![Zone {
            name: "webc.test".into(),
            records: vec![
                rec("nginx", "10.87.0.2"),
                rec("apache", "10.87.0.3"),
                rec("lb", "10.87.0.4"),
            ],
            ..Zone::default()
        }],
        ..Service::default()
    }];
    t.node_mut(pc).unwrap().ns.nameservers = vec!["10.87.0.5".into()];
    (t, Ids { ng, ap, lb })
}

fn curl(url: &str) -> Out {
    ns(
        "webcpc",
        &["curl", "-sS", "--noproxy", "*", "--max-time", "20", url],
    )
}

/// Väntar tills `url` går att hämta och sidan nämner `text`.
fn wait_page(url: &str, text: &str) -> Out {
    let mut last = curl(url);
    for _ in 0..60 {
        if last.ok && last.stdout.contains(text) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        last = curl(url);
    }
    assert!(
        last.ok && last.stdout.contains(text),
        "{url}: {}\n{}",
        last.text(),
        logs()
    );
    last
}

fn logs() -> String {
    let mut out = String::new();
    for n in NODES {
        for f in ["s0/error.log", "s0/tls/info.txt"] {
            let p = format!("{}/{n}/{f}", services::RUN_DIR);
            if let Ok(s) = std::fs::read_to_string(&p) {
                out.push_str(&format!("--- {p} ---\n{s}\n"));
            }
        }
    }
    out
}

fn have_tools(test: &str) -> bool {
    for prog in ["openssl", "curl", "nginx", "apache2", "haproxy"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if !std::path::Path::new("/usr/sbin/named").exists() {
        eprintln!("SKIPPAR {test}: bind9 saknas");
        return false;
    }
    true
}

fn mode(path: &str) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .permissions()
        .mode()
        & 0o777
}

fn host_bundle() -> Vec<u8> {
    std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default()
}

#[test]
fn https_with_the_labs_ca() {
    let name = "https_with_the_labs_ca";
    if !real(name) || !have_tools(name) {
        return;
    }
    let before = host_bundle();
    let (t, ids) = lab();
    let mut lab_ = Lab::new();
    let start = std::time::Instant::now();
    let step = |what: &str| eprintln!("[{:?}] {what}", start.elapsed());
    lab_.apply(&t);
    step("byggt");

    // Alla tre svarar på namn och adress, och datorn litar på certifikaten.
    for (host, ip) in [("nginx", "10.87.0.2"), ("apache", "10.87.0.3")] {
        wait_page(&format!("https://{host}.webc.test/"), "Webbserver");
        wait_page(&format!("https://{ip}/"), "Webbserver");
        wait_page(&format!("http://{host}.webc.test/"), "Webbserver");
    }
    wait_page("https://lb.webc.test/", "webcng");

    step("alla svarar");
    // Utanför namnrymden (datorns eget lager) litar ingen på labbets CA.
    // Bara nodens nätverk (nsenter), alltså datorns eget `/etc/ssl`.
    let outside = run(&[
        "nsenter",
        "--net=/run/netns/webcpc",
        "curl",
        "-sS",
        "--noproxy",
        "*",
        "--max-time",
        "20",
        "https://10.87.0.2/",
    ]);
    assert!(
        !outside.ok && outside.stderr.contains("local issuer"),
        "datorns lager: {}",
        outside.text()
    );
    assert_eq!(host_bundle(), before, "datorns certifikatlager ändrades");
    assert!(!std::path::Path::new("/etc/ssl/certs/natlabb-ca.pem").exists());

    // Nycklarna är bara roots, och CA:ns nyckel sparas inte.
    for n in ["webcng", "webcap", "webclb"] {
        let d = format!("{}/{n}/s0/tls", services::RUN_DIR);
        assert_eq!(mode(&d), 0o700, "{n}");
        for f in ["web.key", "bundle.pem"] {
            assert_eq!(mode(&format!("{d}/{f}")), 0o600, "{n} {f}");
        }
    }
    assert_eq!(
        std::fs::read_dir(webcert::CA_DIR)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>(),
        ["ca.pem"]
    );

    // Felaktiga certifikat, ett per server i samma ändring: klienten nekar,
    // och rätt fel syns. Allt utfärdas om med en ny CA, som datorn litar på.
    let mut bad = t.clone();
    let faults = [
        (ids.ng, "nginx", WebCert::Expired, "expired"),
        (ids.ap, "apache", WebCert::WrongName, "subject"),
        (ids.lb, "lb", WebCert::UnknownCa, "local issuer"),
    ];
    for (id, _, cert, _) in faults {
        bad.node_mut(id).unwrap().ns.services[0].web_cert = cert;
    }
    lab_.apply_diff(&t, &bad);
    step("fel certifikat byggda");
    for (_, host, _, needle) in faults {
        let url = format!("https://{host}.webc.test/");
        let mut o = curl(&url);
        for _ in 0..60 {
            if o.stderr.contains(needle) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
            o = curl(&url);
        }
        assert!(!o.ok && o.stderr.contains(needle), "{host}: {}", o.text());
        // Med -k går det ändå: det är bara certifikatet som är fel.
        let k = ns("webcpc", &["curl", "-sSk", "--noproxy", "*", &url]);
        assert!(k.ok, "{}", k.text());
        step(host);
    }

    lab_.teardown();
    for n in NODES {
        assert!(!netns_exists(n));
        assert!(
            !std::path::Path::new(&format!("/etc/netns/{n}/ssl")).exists(),
            "{n}"
        );
    }
    assert!(!std::path::Path::new(webcert::CA_DIR).exists());
}
