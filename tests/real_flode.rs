//! Riktigt test av flödesanalysen: routrar (NetFlow v9 och IPFIX), en
//! Linuxbrygga och en Open vSwitch (sFlow) skickar till en insamlare, och
//! insamlaren visar rätt par och byte för känd trafik. En ändring startar bara
//! om exporten, och inget blir kvar efter nedrivningen.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::flode::view::{self, Filter, Summary};
use natlabb::flode::{self, Snapshot};
use natlabb::model::{FlowExport, FlowVersion, NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::rstpd;
use natlabb::speedtest::run_local;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !common::run(&["python3", "-c", "1"]).ok {
        eprintln!("SKIPPAR {test}: python3 saknas");
        return false;
    }
    rstpd::set_exe(Path::new(BIN));
    true
}

fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "flode")
        .unwrap();
    (t.build)()
}

fn id(t: &Topology, name: &str) -> u32 {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Flödesprocesserna som lever, med sina pid.
fn processes() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<&str> = cmd.split('\0').collect();
        if args.get(1).is_some_and(|a| a.starts_with("flode-")) {
            v.push((e.file_name().to_string_lossy().into_owned(), args[1].to_string()));
        }
    }
    v
}

fn assert_nobody(count: usize) {
    let p = processes();
    assert_eq!(p.len(), count, "{p:?}");
    for (pid, what) in p {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        let uid = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
        assert_eq!(uid.split_whitespace().nth(2), Some("65534"), "{what}: {uid}");
    }
}

/// `count` UDP-datagram med `size` byte data från `from` till `to`, och ett
/// uttag som tar emot dem så att ingen port unreachable skickas tillbaka.
fn send(from: &str, to_ns: &str, to: &str, port: u16, count: u32, size: u32) {
    let receiver = format!(
        "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('0.0.0.0',{port}))\n\
         s.settimeout(60)\nn=0\ntry:\n  while n<{count}:\n    s.recv(65535); n+=1\nexcept OSError: pass\nprint(n)"
    );
    let sender = format!(
        "import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         for i in range({count}):\n  s.sendto(bytes({size}),('{to}',{port})); time.sleep(0.01)"
    );
    std::thread::scope(|s| {
        let h = s.spawn(|| ns(to_ns, &["python3", "-c", &receiver]));
        // Skicka först när mottagaren lyssnar.
        let end = Instant::now() + Duration::from_secs(30);
        while !ns(to_ns, &["ss", "-lun"]).stdout.contains(&format!(":{port} ")) {
            assert!(Instant::now() < end, "mottagaren på {to} startade inte");
            std::thread::sleep(Duration::from_millis(100));
        }
        let out = ns(from, &["python3", "-c", &sender]);
        assert!(out.ok, "{}", out.text());
        let received = h.join().unwrap();
        let got: u32 = received.stdout.trim().parse().unwrap_or(0);
        assert!(
            got > count * 9 / 10,
            "bara {got} av {count} kom fram till {to}: {} ping: {}",
            received.text(),
            ping_ok(from, to).text()
        );
    });
}

fn snapshot(t: &Topology) -> Option<Snapshot> {
    flode::read(t, &run_local).ok().map(|s| s.0)
}

fn summary(t: &Topology, filter: Filter) -> Option<Summary> {
    Some(view::summarize(t, &snapshot(t)?, filter))
}

const WINDOW: Filter = Filter {
    minutes: 5,
    node: None,
    exporter: None,
};

/// Byten för paret och porten.
fn bytes(s: &Summary, from: &str, to: &str, port: u16) -> u64 {
    s.flows
        .iter()
        .filter(|f| f.src == from && f.dst == to && f.dport == port)
        .map(|f| f.bytes)
        .sum()
}

/// Väntar tills paret har minst `want` byte, inom toleransen.
fn expect(t: &Topology, filter: Filter, from: &str, to: &str, port: u16, want: u64, tolerance: f64) {
    let end = Instant::now() + Duration::from_secs(90);
    let low = (want as f64 * (1.0 - tolerance)) as u64;
    let high = (want as f64 * (1.0 + tolerance)) as u64;
    loop {
        let s = summary(t, filter);
        let got = s.as_ref().map_or(0, |s| bytes(s, from, to, port));
        if got >= low {
            // En sen dubblett skulle synas här.
            assert!(got <= high, "{from} till {to}: {got} byte, väntade {want}");
            eprintln!("{from} till {to} port {port}: {got} byte (skickade {want})");
            return;
        }
        if Instant::now() > end {
            for p in processes() {
                eprintln!("{p:?}");
            }
            for n in &t.nodes {
                let status = std::fs::read_to_string(flode::status_file(&n.name)).unwrap_or_default();
                let log = std::fs::read_to_string(format!("{}/error.log", flode::exporter_dir(&n.name)))
                    .unwrap_or_default();
                eprintln!("{}: {status} {log}", n.name);
            }
            panic!("{from} till {to} port {port}: {got} byte, väntade {want}; {s:?}");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn assert_gone() {
    let end = Instant::now() + Duration::from_secs(20);
    while !processes().is_empty() {
        assert!(Instant::now() < end, "processer kvar: {:?}", processes());
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!Path::new("/run/natlabb/svc").exists(), "filer kvar");
}

#[test]
fn flode_routrar_netflow_och_andring() {
    if !ready("flode routrar") {
        return;
    }
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    let end = Instant::now() + Duration::from_secs(60);
    while !ping_ok("dator1", "10.1.0.30").ok {
        assert!(Instant::now() < end, "kontoret når inte insamlaren");
    }
    assert_nobody(2);
    let problems = flode::problems(&t);
    assert!(problems.is_empty(), "{problems:?}");

    // Kända par: 200 datagram om 1000 byte (1028 med IP och UDP) och 100 om 500.
    send("dator1", "server", "10.1.0.10", 9999, 200, 1000);
    send("dator2", "vaxel", "10.1.0.20", 7777, 100, 500);
    expect(&t, WINDOW, "dator1", "server", 9999, 200 * 1028, 0.05);
    expect(&t, WINDOW, "dator2", "vaxel", 7777, 100 * 528, 0.05);
    let s = summary(&t, WINDOW).unwrap();
    assert_eq!(s.exporters.len(), 1, "{:?}", s.exporters);
    assert_eq!(s.exporters[0].name, "r-filial");
    assert_eq!(s.sources[0].name, "dator1", "{:?}", s.sources);
    assert!(s.ports.iter().any(|p| p.name == "7777/udp"), "{:?}", s.ports);
    assert!(
        s.series.iter().any(|x| x.name == "dator1 till server"),
        "{:?}",
        s.series
    );

    // Kommandoraden.
    let file = std::env::temp_dir().join(format!("natlabb-flode-{}.json", std::process::id()));
    t.save(&file).unwrap();
    let out = common::run(&[BIN, "flode", file.to_str().unwrap(), "--nod", "vaxel", "--json"]);
    let _ = std::fs::remove_file(&file);
    assert!(out.ok, "{}", out.text());
    let v: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert!(
        out.stdout.contains("7777/udp") && !out.stdout.contains("9999/udp"),
        "{v}"
    );

    // Ändring: IPFIX på filialen och en exportör till på huvudkontorets router.
    let mut new = t.clone();
    let (r, c) = (id(&t, "r-huvud"), id(&t, "insamlare"));
    let filial = id(&t, "r-filial");
    new.node_mut(filial)
        .unwrap()
        .flow_export
        .as_mut()
        .unwrap()
        .version = FlowVersion::Ipfix;
    let mut f = FlowExport::new(c);
    f.version = FlowVersion::Ipfix;
    new.node_mut(r).unwrap().flow_export = Some(f);
    let collector = processes()
        .into_iter()
        .find(|p| p.1 == "flode-insamlare")
        .unwrap();
    lab.apply_diff(&t, &new);
    assert_nobody(3);
    assert!(processes().contains(&collector), "insamlaren startades om");
    send("dator1", "server", "10.1.0.10", 8888, 100, 1000);
    // Två routrar ser samma paket, men de räknas en gång.
    expect(&new, WINDOW, "dator1", "server", 8888, 100 * 1028, 0.05);
    for name in ["r-filial", "r-huvud"] {
        let only = Filter {
            exporter: Some(id(&new, name)),
            ..WINDOW
        };
        expect(&new, only, "dator1", "server", 8888, 100 * 1028, 0.05);
    }

    // Exporten tas bort igen.
    lab.apply_diff(&new, &t);
    assert_nobody(2);
    lab.teardown();
    assert_gone();
    assert!(!netns_exists("insamlare"));
}

#[test]
fn flode_switchar_brygga_och_ovs() {
    if !ready("flode switchar") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR flode switchar: Open vSwitch saknas");
        return;
    }
    // fa - flsw (Linuxbrygga) - flovs (Open vSwitch) - fb, insamlaren på bryggan.
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, "flfa");
    let b = node(&mut t, NodeKind::Pc, "flfb");
    let c = node(&mut t, NodeKind::Pc, "flinsamlare");
    let sw = node(&mut t, NodeKind::Switch, "flsw");
    let ovs = node(&mut t, NodeKind::OvsSwitch, "flovs");
    cable(&mut t, (a, "eth0", Some("10.20.0.1/24")), (sw, "flsw-a", None));
    cable(&mut t, (c, "eth0", Some("10.20.0.9/24")), (sw, "flsw-c", None));
    cable(&mut t, (sw, "flsw-o", None), (ovs, "flovs-s", None));
    cable(&mut t, (b, "eth0", Some("10.20.0.2/24")), (ovs, "flovs-b", None));
    t.node_mut(c).unwrap().ns.services = vec![Service {
        kind: ServiceKind::FlowCollector,
        engine: ServiceEngine::Flowcollector,
        ..Service::default()
    }];
    for n in [sw, ovs] {
        t.node_mut(n).unwrap().flow_export = Some(FlowExport::new(c));
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    let end = Instant::now() + Duration::from_secs(60);
    while !ping_ok("flfa", "10.20.0.2").ok {
        assert!(Instant::now() < end, "datorerna når inte varandra");
    }
    assert_nobody(3);
    send("flfa", "flfb", "10.20.0.2", 9999, 200, 1000);
    send("flfb", "flfa", "10.20.0.1", 7777, 100, 500);
    for (name, tolerance) in [("flsw", 0.05), ("flovs", 0.15)] {
        let only = Filter {
            exporter: Some(id(&t, name)),
            ..WINDOW
        };
        expect(&t, only, "flfa", "flfb", 9999, 200 * 1028, tolerance);
        expect(&t, only, "flfb", "flfa", 7777, 100 * 528, tolerance);
    }
    // Båda switcharna såg samma paket; totalen räknar dem en gång.
    expect(&t, WINDOW, "flfa", "flfb", 9999, 200 * 1028, 0.15);
    let listening = common::run(&["ss", "-lun"]).stdout;
    assert!(
        listening
            .lines()
            .filter(|l| l.contains(&format!(":{}", flode::relay_port(id(&t, "flovs")))))
            .all(|l| l.contains("127.0.0.1:")),
        "{listening}"
    );

    lab.teardown();
    assert_gone();
    assert!(link_gone("flsw") && !ovs_bridge_exists("flovs"));
}
