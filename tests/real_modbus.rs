//! Riktigt test av industrinätet från mallen `industri`: operatörspanelen läser
//! och skriver styrenheterna över labbets nät och processen reagerar,
//! brandväggen stoppar kontoret, Modbusfiltret släpper läsning men nekar
//! skrivning med felkod och loggar den, inget program kör som root och inget
//! blir kvar efter nedrivning. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`).

mod common;

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use natlabb::modbus::agent::Answer;
use natlabb::modbus::state::{self, Report};
use natlabb::modbus::{FilterRule, device};
use natlabb::model::{Service, ServiceEngine, ServiceKind, Topology};
use natlabb::rstpd;
use natlabb::speedtest::run_local;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const NS: [&str; 7] = ["r1", "pc1", "hmi", "historik", "mfilter", "plc-tank", "plc-band"];

fn step(what: &str) {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    eprintln!("[{:.0} s] {what}", START.elapsed().as_secs_f64());
}

fn template(syslog: bool) -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "industri")
        .unwrap();
    let mut t = (t.build)();
    // Det filtret nekar skickas till en loggserver på historikservern.
    if syslog {
        for n in &mut t.nodes {
            if n.name == "historik" {
                n.ns.services.push(Service {
                    kind: ServiceKind::Syslog,
                    engine: ServiceEngine::Rsyslog,
                    ..Service::default()
                });
            }
            if n.name == "mfilter" {
                n.ns.syslog_server = "10.20.20.10".into();
            }
        }
    }
    t
}

fn logs() -> String {
    let mut out = String::new();
    for n in NS {
        for role in device::Role::ALL {
            let dir = device::dir(n, role);
            for f in ["modbus.log", "error.log"] {
                let Ok(text) = std::fs::read_to_string(format!("{dir}/{f}")) else {
                    continue;
                };
                let tail: Vec<&str> = text.lines().rev().take(8).collect();
                out.push_str(&format!("== {dir}/{f}\n"));
                out.extend(tail.into_iter().rev().flat_map(|l| [l, "\n"]));
            }
        }
    }
    out
}

/// Läser läget tills villkoret håller.
fn wait(t: &Topology, what: &str, ok: impl Fn(&Report) -> bool) -> Report {
    step(what);
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        let r = state::read(&run_local, t);
        if ok(&r) {
            return r;
        }
        assert!(Instant::now() < end, "{what}: {:?}\n{}", r.lines(), logs());
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn value(r: &Report, plc: &str, name: &str) -> Option<u16> {
    r.plcs.iter().find(|p| p.name == plc)?.value(name)
}

/// Den vanliga klienten från enheten `from`.
fn call(t: &Topology, from: &str, target: &str, register: &str, values: &[u16], port: Option<u16>) -> Answer {
    let (call, _) = state::resolve(t, from, target, register, values, 1, port).unwrap();
    let node = t.nodes.iter().find(|n| n.name == from).unwrap();
    state::call(&run_local, node, &call).unwrap_or_else(|e| panic!("{e}\n{}", logs()))
}

/// Inget av programmen i namnrymderna kör som root.
fn check_unprivileged() {
    step("utan rättigheter");
    let mut found = 0;
    for n in NS {
        for pid in common::run(&["ip", "netns", "pids", n]).stdout.split_whitespace() {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if !String::from_utf8_lossy(&cmdline).contains("modbus-agent") {
                continue;
            }
            found += 1;
            let uids: Vec<&str> = status
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .unwrap_or("")
                .split_whitespace()
                .collect();
            assert!(uids.len() == 4 && !uids.contains(&"0"), "{n}: {uids:?}");
        }
    }
    assert_eq!(found, 5, "två styrenheter, filtret och två paneler\n{}", logs());
}

/// Panelen skriver och processen följer med.
fn check_operation(t: &Topology) {
    step("börvärde");
    state::write(&run_local, t, "hmi", "plc-tank", "borvarde", 85).unwrap();
    wait(t, "nivån stiger mot 85 %", |r| {
        value(r, "plc-tank", "niva").is_some_and(|v| v >= 75)
    });
    state::write(&run_local, t, "hmi", "plc-tank", "nodstopp", 1).unwrap();
    wait(t, "nödstopp stoppar pumpen", |r| {
        value(r, "plc-tank", "pump_gar") == Some(0) && value(r, "plc-tank", "nodstopp") == Some(1)
    });
    wait(t, "bandet går", |r| {
        value(r, "plc-band", "hastighet") == Some(50)
    });
    state::write(&run_local, t, "hmi", "plc-band", "nodstopp", 1).unwrap();
    wait(t, "bandet står", |r| {
        value(r, "plc-band", "hastighet") == Some(0) && value(r, "plc-band", "larm") == Some(1)
    });
}

/// Rätt felkoder, och skräp stoppar inte styrenheten.
fn check_errors(t: &Topology) {
    step("felkoder");
    let code = |register: &str, values: &[u16]| call(t, "hmi", "plc-tank", register, values, None).code;
    assert_eq!(code("holding:99", &[]), 2);
    assert_eq!(code("borvarde", &[200]), 3);
    let mut other = t.clone();
    for n in &mut other.nodes {
        if let Some(c) = &mut n.ns.plc {
            c.unit = 9;
        }
    }
    assert_eq!(call(&other, "hmi", "plc-tank", "niva", &[], None).code, 0x0B);
    step("skräp");
    for junk in ["GET / HTTP/1.0", "\\x00\\x01\\x00\\x00\\xff\\xff\\x01", "\\x00"] {
        common::run(&[
            "ip",
            "netns",
            "exec",
            "hmi",
            "bash",
            "-c",
            &format!("printf '{junk}\\r\\n' > /dev/tcp/10.20.40.11/502"),
        ]);
    }
    assert!(call(t, "hmi", "plc-tank", "niva", &[], None).ok, "{}", logs());
}

/// Kontoret når varken styrenheterna eller filtret.
fn check_office(t: &Topology, file: &str) {
    step("kontoret stoppas");
    assert!(ping_ok("pc1", "10.20.20.5").ok, "kontoret når DMZ med ping");
    for target in ["plc-tank", "mfilter"] {
        let a = call(t, "pc1", target, "borvarde", &[10], None);
        assert!(!a.ok && a.code == 0 && a.error == "inget svar", "{target}: {a:?}");
    }
    let o = Command::new(BIN)
        .args(["modbus", "skriv", file, "pc1", "plc-tank", "borvarde", "10"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(call(t, "hmi", "plc-tank", "borvarde", &[], None).values == [85]);
}

/// Filtret släpper läsning från DMZ men nekar skrivning och loggar den.
fn check_filter(t: &Topology, syslog: bool) {
    step("filtret");
    let read = call(t, "historik", "mfilter", "borvarde", &[], Some(502));
    assert!(read.ok && read.values == [85], "{read:?}\n{}", logs());
    let write = call(t, "historik", "mfilter", "borvarde", &[10], Some(502));
    assert!(!write.ok && write.code == 1, "{write:?}");
    assert!(call(t, "hmi", "plc-tank", "borvarde", &[], None).values == [85]);
    // Direkt förbi filtret stoppar brandväggen.
    assert_eq!(
        call(t, "historik", "plc-tank", "borvarde", &[], None).error,
        "inget svar"
    );
    let r = wait(t, "det nekade syns i loggen", |r| {
        r.denied
            .iter()
            .any(|e| e.client == "historik" && e.plc == "plc-tank" && e.access.fc == 6)
    });
    assert!(
        r.log
            .iter()
            .any(|e| e.client == "hmi" && e.access.fc == 6 && e.access.values == [85]),
        "{:?}",
        r.log
    );
    assert!(
        r.log.iter().any(|e| e.client == "mfilter" && e.access.fc == 3),
        "{:?}",
        r.log
    );
    assert!(r.log.iter().all(|e| e.client != "pc1" && e.client != "historik"));
    // Historikservern själv får sina värden genom filtret.
    let mine = std::fs::read_to_string(device::log_path("historik", device::Role::Hmi)).unwrap();
    assert!(
        mine.lines().last().is_some_and(|l| !l.contains("error")),
        "{mine}"
    );
    if syslog {
        step("syslog");
        let file = "/run/natlabb/svc/historik/s0/log/natlabb.log";
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            if text
                .lines()
                .any(|l| l.contains("modbusfilter") && l.contains("10.20.20.10"))
            {
                break;
            }
            assert!(Instant::now() < end, "inget i loggservern:\n{text}\n{}", logs());
            // En ny nekad skrivning, ifall sändaren startade efter den förra.
            call(t, "historik", "mfilter", "borvarde", &[11], Some(502));
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

#[test]
fn modbus_styrning_brandvagg_och_filter() {
    if !real("modbus") {
        return;
    }
    rstpd::set_exe(Path::new(BIN));
    let syslog = natlabb::services::installed(ServiceEngine::Rsyslog);
    let before = pids("natlabb");
    let t = template(syslog);
    let mut lab = Lab::new();
    step("bygger");
    lab.apply(&t);
    let r = wait(&t, "panelen läser båda styrenheterna", |r| {
        r.plcs.len() == 2
            && r.plcs
                .iter()
                .all(|p| p.hmi == "hmi" && p.reading.as_ref().is_some_and(|x| x.error.is_empty()))
    });
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    check_unprivileged();
    check_operation(&t);
    check_errors(&t);
    let file = format!("/tmp/natlabb-modbus-{}.json", std::process::id());
    std::fs::write(&file, serde_json::to_string(&t).unwrap()).unwrap();
    check_office(&t, &file);
    check_filter(&t, syslog);

    step("kommandoraden");
    for args in [
        vec!["modbus", "status", &file],
        vec!["modbus", "zoner", &file],
        vec!["modbus", "las", &file, "hmi", "plc-tank", "borvarde"],
        vec!["modbus", "skriv", &file, "hmi", "plc-tank", "borvarde", "70"],
    ] {
        let o = Command::new(BIN).args(&args).output().unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            o.status.success(),
            "{args:?}: {text}{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!text.is_empty(), "{args:?}");
    }
    let _ = std::fs::remove_file(&file);

    step("regeln ändras");
    let mut open = t.clone();
    for n in &mut open.nodes {
        if let Some(f) = &mut n.ns.modbus_filter {
            f.rules = vec![FilterRule {
                allow: true,
                source: "10.20.20.10".into(),
                ..FilterRule::default()
            }];
        }
    }
    lab.apply_diff(&t, &open);
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        let a = call(&open, "historik", "mfilter", "borvarde", &[65], Some(502));
        if a.ok {
            break;
        }
        assert!(Instant::now() < end, "{a:?}\n{}", logs());
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(call(&open, "hmi", "plc-tank", "borvarde", &[], None).values, [65]);

    step("river");
    lab.teardown();
    for n in NS {
        assert!(!netns_exists(n), "{n}");
    }
    assert!(!Path::new(&device::dir("plc-tank", device::Role::Plc)).exists());
    let after = pids("natlabb");
    assert!(after.is_subset(&before), "{after:?}");
}
