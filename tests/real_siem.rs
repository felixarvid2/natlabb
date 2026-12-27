//! Riktigt test av SIEM:et: mallen byggs, brandväggens nflog-rader, syslog från
//! `logger`, RADIUS nej och IDS-larm når insamlaren och tolkas, tröskelregeln
//! larmar en gång (inte under gränsen), och inget blir kvar efter nedrivningen.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::rstpd;
use natlabb::siem::{self, Kind, Source, State};
use natlabb::speedtest::run_local;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "siem")
        .unwrap();
    (t.build)()
}

/// SIEM-processerna som lever.
fn processes() -> Vec<String> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) else {
            continue;
        };
        if let Some(a) = cmd.split('\0').nth(1)
            && a.starts_with("siem-")
        {
            v.push(a.to_string());
        }
    }
    v
}

/// Visar hur långt testet kommit, och när (virtuella maskiner utan KVM är
/// långsamma).
fn step(what: &str) {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let secs = START.get_or_init(Instant::now).elapsed().as_secs();
    eprintln!("siem +{secs} s: {what}");
}

fn state(t: &Topology) -> State {
    siem::read(t, &run_local).map(|s| s.0).unwrap_or_default()
}

/// Väntar tills villkoret gäller i SIEM:ets läge.
fn wait(t: &Topology, what: &str, ok: impl Fn(&State) -> bool) -> State {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let s = state(t);
        if ok(&s) {
            return s;
        }
        if Instant::now() > end {
            for e in &s.events {
                eprintln!("{e:?}");
            }
            for n in &t.nodes {
                let log = std::fs::read_to_string(format!("{}/error.log", siem::source_dir(&n.name)))
                    .unwrap_or_default();
                if !log.is_empty() {
                    eprintln!("{}: {log}", n.name);
                }
            }
            panic!("{what}; processer {:?}, larm {:?}", processes(), s.alarms);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Ett vanligt anslutningsprov mot en port.
fn connect(port: u16) {
    let url = format!("telnet://10.10.2.10:{port}");
    ns("pc1", &["curl", "-s", "-m", "1", &url]);
}

fn scans(s: &State) -> usize {
    s.alarms.iter().filter(|a| a.rule == "Portskanning").count()
}

#[test]
fn siem_samlar_larmar_och_stadar() {
    if !real("siem") {
        return;
    }
    for program in [
        "rsyslogd",
        "nft",
        "curl",
        "logger",
        "freeradius",
        "suricata",
        "nginx",
    ] {
        if !common::run(&[
            "sh",
            "-c",
            &format!("command -v {program} || test -x /usr/sbin/{program}"),
        ])
        .ok
        {
            eprintln!("SKIPPAR siem: {program} saknas");
            return;
        }
    }
    rstpd::set_exe(Path::new(BIN));
    step("börjar");
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    let end = Instant::now() + Duration::from_secs(60);
    while !ping_ok("pc1", "10.10.2.10").ok {
        assert!(Instant::now() < end, "kontoret når inte servernätet");
    }

    step("byggt");
    // En rad från `logger` i en nod: väntar tills insamlaren lyssnar.
    let line = "Failed password for bo from 10.10.1.21";
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let out = ns("pc1", &["logger", "-n", "10.10.2.20", "-P", "514", "-d", line]);
        assert!(out.ok, "{}", out.text());
        std::thread::sleep(Duration::from_millis(500));
        if state(&t).events.iter().any(|e| e.user == "bo") {
            break;
        }
        assert!(Instant::now() < end, "raden kom aldrig fram");
    }
    let s = state(&t);
    let e = s.events.iter().find(|e| e.user == "bo").unwrap();
    assert_eq!(
        (e.kind, e.src.as_str()),
        (Kind::LoginFailed, "10.10.1.21"),
        "{e:?}"
    );

    step("logger framme");
    // Tre nekade portar: händelserna tolkas, men inget larm.
    for port in [21, 22, 23] {
        connect(port);
    }
    let denied = |s: &State, port: u16| {
        s.events
            .iter()
            .any(|e| e.source == Source::Firewall && e.kind == Kind::Denied && e.dport == port)
    };
    let s = wait(&t, "brandväggens nekade paket saknas", |s| {
        [21, 22, 23].iter().all(|&p| denied(s, p))
    });
    let e = s
        .events
        .iter()
        .find(|e| e.kind == Kind::Denied && e.dport == 22)
        .unwrap();
    assert_eq!(
        (e.device.as_str(), e.src.as_str(), e.dst.as_str()),
        ("brandvagg", "10.10.1.21", "10.10.2.10"),
        "{e:?}"
    );
    assert_eq!(scans(&s), 0, "{:?}", s.alarms);

    step("under gränsen");
    // Över gränsen: ett enda larm, även när det fortsätter.
    for port in [25, 110, 143, 443, 3306, 3389, 8080] {
        connect(port);
    }
    let s = wait(&t, "portskanningen larmade inte", |s| {
        scans(s) > 0 && denied(s, 8080)
    });
    assert_eq!(scans(&s), 1, "{:?}", s.alarms);
    let a = s.alarms.iter().find(|a| a.rule == "Portskanning").unwrap();
    assert_eq!(a.who, "10.10.1.21");

    step("portskanningen larmade");
    // IDS-larm och en tillåten anslutning från samma adress.
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        ns("pc1", &["curl", "-s", "-m", "3", "http://10.10.2.10/admin"]);
        std::thread::sleep(Duration::from_secs(2));
        let s = state(&t);
        if s.alarms
            .iter()
            .any(|a| a.rule == "IDS-larm och tillåten anslutning")
        {
            break;
        }
        assert!(
            Instant::now() < end,
            "inget IDS-larm: {:?}",
            s.events
                .iter()
                .filter(|e| e.kind == Kind::Alert || e.kind == Kind::Allowed)
                .collect::<Vec<_>>()
        );
    }
    step("IDS-larmet kom");
    // RADIUS nekar pc2:s fel lösenord.
    wait(&t, "RADIUS nej saknas", |s| {
        s.events
            .iter()
            .any(|e| e.source == Source::Login && e.kind == Kind::LoginFailed && e.user == "anna")
    });

    step("RADIUS nej");
    // Kommandoraden.
    let file = std::env::temp_dir().join(format!("natlabb-siem-{}.json", std::process::id()));
    t.save(&file).unwrap();
    let out = common::run(&[BIN, "siem", file.to_str().unwrap(), "--larm", "--json"]);
    let _ = std::fs::remove_file(&file);
    assert!(out.ok && out.stdout.contains("Portskanning"), "{}", out.text());

    step("kommandoraden");
    // Ändrade regler startar om insamlaren: den gamla är borta och inget
    // dubbleras.
    let mut before = processes();
    before.sort();
    assert_eq!(before, ["siem-kalla", "siem-samlare"]);
    let mut changed = t.clone();
    let server = changed
        .nodes
        .iter_mut()
        .flat_map(|n| n.ns.services.iter_mut())
        .find(|s| siem::is_siem(s))
        .unwrap();
    server.siem_rules = siem::rules_of(server);
    server.siem_rules.truncate(1);
    lab.apply_diff(&t, &changed);
    let t = changed;
    wait(&t, "insamlaren kom inte igång igen", |s| {
        s.alarms.is_empty() && s.started_ms > 0
    });
    let mut after = processes();
    after.sort();
    assert_eq!(after, before);

    step("omstartad");
    lab.teardown();
    let end = Instant::now() + Duration::from_secs(20);
    while !processes().is_empty() {
        assert!(Instant::now() < end, "processer kvar: {:?}", processes());
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!Path::new("/run/natlabb/svc").exists(), "filer kvar");
}
