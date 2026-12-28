//! Riktigt test av IoT-nätet från mallen `iot`: Mosquitto bakom en brandvägg,
//! två sensorer och två styrdon i ett eget VLAN. Mätningarna når mäklaren över
//! TLS, fel lösenord och ACL-brott nekas, regeln tänder och släcker lampan,
//! IoT-enheterna når inte kontoret, sista viljan märker en stoppad enhet som
//! nere och inget blir kvar efter nedrivning. Körs bara med `NATLABB_REAL=1`
//! som root (se `common::real`).

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::iot::agent::DeviceConfig;
use natlabb::iot::state::{self, Report};
use natlabb::iot::{self, broker, device};
use natlabb::model::Topology;
use natlabb::rstpd;
use natlabb::speedtest::run_local;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const NS: [&str; 8] = ["mqtt", "temp", "rorelse", "lampa", "las", "pc1", "r1", "internet"];

fn step(what: &str) {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    eprintln!("[{:.0} s] {what}", START.elapsed().as_secs_f64());
}

/// Mallen, med en mätning i sekunden så att regeln hinner slå till och av.
fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "iot")
        .unwrap();
    let mut t = (t.build)();
    for n in &mut t.nodes {
        if let Some(c) = &mut n.ns.iot {
            c.interval = 1;
        }
    }
    t
}

fn logs() -> String {
    let mut out = String::new();
    let mut files = vec![
        "/run/natlabb/svc/mqtt/s0/error.log".to_string(),
        "/run/natlabb/svc/mqtt/s0/motor.log".to_string(),
    ];
    files.extend(["temp", "rorelse", "lampa", "las"].map(device::log_path));
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let tail: Vec<&str> = text.lines().rev().take(20).collect();
        out.push_str(&format!("== {f}\n"));
        out.extend(tail.into_iter().rev().flat_map(|l| [l, "\n"]));
    }
    out
}

/// Läser läget tills villkoret håller.
fn wait(t: &Topology, what: &str, ok: impl Fn(&Report) -> bool) -> Report {
    step(what);
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let r = state::read(&run_local, t);
        if ok(&r) {
            return r;
        }
        assert!(Instant::now() < end, "{what}: {:?}\n{}", r.lines(), logs());
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn value<'a>(r: &'a Report, name: &str) -> &'a str {
    r.devices
        .iter()
        .find(|d| d.name == name)
        .map_or("", |d| d.value.as_str())
}

fn online(r: &Report, name: &str) -> Option<bool> {
    r.devices.iter().find(|d| d.name == name).and_then(|d| d.online)
}

/// `natlabb iot-agent` i en namnrymd med enhetens inställningar på stdin.
fn agent(netns: &str, config: &DeviceConfig, args: &[&str]) -> (bool, String) {
    let mut child = Command::new("ip")
        .args(["netns", "exec", netns, BIN, "iot-agent"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let line = serde_json::to_string(config).unwrap();
    writeln!(child.stdin.take().unwrap(), "{line}").unwrap();
    let out = child.wait_with_output().unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn config(t: &Topology, name: &str) -> DeviceConfig {
    let n = t.nodes.iter().find(|n| n.name == name).unwrap();
    device::config(t, n).unwrap()
}

/// Varken Mosquitto eller agenterna kör som root, och en annan användare kan
/// inte läsa lösenorden.
fn check_unprivileged() {
    let mut found = 0;
    for n in NS {
        for pid in common::run(&["ip", "netns", "pids", n]).stdout.split_whitespace() {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let field = |k: &str| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix(k))
                    .unwrap_or("")
                    .trim()
            };
            if !matches!(field("Name:"), "mosquitto" | "natlabb") {
                continue;
            }
            found += 1;
            let uids: Vec<&str> = field("Uid:").split_whitespace().collect();
            assert!(uids.len() == 4 && !uids.contains(&"0"), "{n}: {uids:?}");
        }
    }
    assert_eq!(found, 6, "mäklaren, motorn och fyra enheter\n{}", logs());
    let device_config = format!("{}/config.json", device::dir("temp"));
    for f in [
        "/run/natlabb/svc/mqtt/s0/etc/passwd",
        "/run/natlabb/svc/mqtt/s0/etc/motor.pw",
        "/run/natlabb/svc/mqtt/s0/motor.json",
        &device_config,
    ] {
        assert!(Path::new(f).exists(), "{f} saknas");
        let o = common::run(&[
            "setpriv",
            "--reuid=daemon",
            "--regid=daemon",
            "--clear-groups",
            "cat",
            f,
        ]);
        assert!(!o.ok, "{f} går att läsa av andra");
    }
}

fn check_refusals(t: &Topology) {
    step("fel lösenord");
    let mut wrong = config(t, "temp");
    wrong.password = "fel-losenord".into();
    let (ok, text) = agent("temp", &wrong, &["send", "iot/temp/data", "{}"]);
    assert!(!ok && text.contains("inte behörig"), "{text}");
    wrong.user = String::new();
    wrong.password = String::new();
    let (ok, text) = agent("temp", &wrong, &["send", "iot/temp/data", "{}"]);
    assert!(!ok, "anonym: {text}");

    step("ACL");
    // Temperatursensorn får inte styra lampan eller låset. Mosquitto kvitterar
    // meddelandet men kastar det, så låset får inte röra sig.
    let right = config(t, "temp");
    let (ok, text) = agent("temp", &right, &["send", "iot/las/cmd", "unlock"]);
    assert!(ok, "{text}");
    let (ok, text) = agent("temp", &right, &["send", "iot/temp/data", r#"{"temperatur":99}"#]);
    assert!(ok, "{text}");
    let r = wait(t, "temperaturen 99 syns", |r| {
        r.messages
            .iter()
            .any(|m| m.topic == "iot/temp/data" && m.payload.contains("99"))
    });
    assert_eq!(value(&r, "las"), "locked", "{:?}", r.lines());
    assert!(
        !r.messages.iter().any(|m| m.topic == "iot/las/cmd"),
        "ACL-brottet nådde mäklaren"
    );
    // Och den får bara läsa sina egna ämnen, fast den ber om alla.
    let (ok, text) = agent("temp", &right, &["listen", "iot/#", "3"]);
    assert!(ok, "{text}");
    assert!(text.contains("iot/temp/"), "{text}");
    assert!(
        !text.contains("iot/las/") && !text.contains("iot/rorelse/"),
        "{text}"
    );
}

fn check_tls(t: &Topology) {
    step("TLS");
    let o = common::run(&["ip", "netns", "exec", "mqtt", "ss", "-ltnH"]).stdout;
    assert!(o.contains(":8883") && !o.contains(":1883"), "{o}");
    // Utan TLS på porten får man inget svar.
    let mut plain = config(t, "temp");
    plain.tls = false;
    let (ok, text) = agent("temp", &plain, &["send", "iot/temp/data", "{}"]);
    assert!(!ok, "{text}");
    // Certifikatet gäller mäklarens adress, inte en annan.
    let mut other = config(t, "temp");
    other.name = "10.0.40.99".into();
    let (ok, text) = agent("temp", &other, &["send", "iot/temp/data", "{}"]);
    assert!(!ok && text.contains("certificate"), "{text}");
}

fn check_isolation() {
    step("isolering");
    assert!(ping_ok("pc1", "10.0.10.1").ok);
    assert!(ping_ok("pc1", "10.0.40.10").ok, "kontoret når mäklaren");
    assert!(ping_ok("pc1", "10.0.30.11").ok, "kontoret når enheterna");
    assert!(ping_ok("pc1", "203.0.113.10").ok);
    assert!(ping_fails("temp", "10.0.10.10"), "IoT når kontoret");
    assert!(ping_fails("temp", "203.0.113.10"), "IoT når Internet");
    // Bara TCP 8883 till mäklaren är öppet.
    assert!(ping_fails("temp", "10.0.40.10"));
}

fn check_rule(t: &Topology) {
    wait(t, "regeln tänder lampan", |r| value(r, "lampa") == "on");
    wait(t, "regeln släcker lampan", |r| value(r, "lampa") == "off");
}

fn check_commands(t: &Topology) {
    step("kommando");
    state::send(&run_local, t, "las", "unlock").unwrap();
    wait(t, "låset är olåst", |r| value(r, "las") == "unlocked");
    assert!(state::send(&run_local, t, "temp", "on").is_err());

    step("kommandoraden");
    let file = format!("/tmp/natlabb-iot-{}.json", std::process::id());
    std::fs::write(&file, serde_json::to_string(t).unwrap()).unwrap();
    let out = |args: &[&str]| {
        let o = Command::new(BIN)
            .arg("iot")
            .arg(&file)
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(o.status.success(), "{text}{}", String::from_utf8_lossy(&o.stderr));
        text
    };
    out(&["--till", "las", "--kommando", "lock"]);
    wait(t, "låset är låst", |r| value(r, "las") == "locked");
    let json: serde_json::Value = serde_json::from_str(&out(&["--json"])).unwrap();
    assert_eq!(json["devices"].as_array().unwrap().len(), 4, "{json}");
    let _ = std::fs::remove_file(&file);
}

/// Hur många gånger varje enhet har anslutit till mäklaren.
fn connections() -> Vec<(&'static str, usize)> {
    ["temp", "rorelse", "lampa", "las"]
        .map(|n| {
            let log = std::fs::read_to_string(format!("/run/natlabb/svc/{n}/iot/device.log")).unwrap();
            (n, log.lines().filter(|l| l.ends_with("ansluten")).count())
        })
        .to_vec()
}

/// Enheterna håller sin anslutning. En klient som inte pingar mäklaren tror
/// efter 15 sekunder att den är borta, så det räcker inte att de kom upp.
fn check_steady(before: &[(&'static str, usize)], since: Instant) {
    step("anslutningarna håller");
    std::thread::sleep(Duration::from_secs(40).saturating_sub(since.elapsed()));
    assert_eq!(connections(), before, "en enhet anslöt på nytt\n{}", logs());
}

fn check_last_will(t: &Topology) {
    step("sista viljan");
    let pids: Vec<i32> = common::run(&["ip", "netns", "pids", "temp"])
        .stdout
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .filter(|p| {
            std::fs::read(format!("/proc/{p}/cmdline"))
                .is_ok_and(|c| String::from_utf8_lossy(&c).contains("iot-agent"))
        })
        .collect();
    assert!(!pids.is_empty(), "ingen agent i temp");
    for pid in pids {
        // SAFETY: stoppar testets egen enhet i dess namnrymd.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    wait(t, "temp är nere", |r| {
        online(r, "temp") == Some(false) && online(r, "rorelse") == Some(true)
    });
}

#[test]
fn iot_maklare_sensorer_regler_och_isolering() {
    if !real("iot") {
        return;
    }
    if !broker::installed() {
        eprintln!("SKIPPAR iot: mosquitto saknas");
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR iot: kärnan saknar 8021q");
        return;
    }
    rstpd::set_exe(Path::new(BIN));
    let before = ["mosquitto", "natlabb"].map(pids);
    let t = template();
    let mut lab = Lab::new();
    step("bygger");
    lab.apply(&t);
    let r = wait(&t, "alla enheter uppe med värden", |r| {
        r.devices.len() == 4
            && r.devices
                .iter()
                .all(|d| d.online == Some(true) && !d.value.is_empty())
    });
    assert!(r.problems.is_empty(), "{:?}", r.problems);
    let (steady, since) = (connections(), Instant::now());
    // Värdet visas med enheten efter.
    let shown = value(&r, "temp");
    let temp: f64 = shown.split_whitespace().next().unwrap().parse().unwrap();
    assert!((10.0..35.0).contains(&temp), "{temp}");
    assert!(iot::used(&t));
    check_unprivileged();
    check_tls(&t);
    check_isolation();
    check_refusals(&t);
    check_rule(&t);
    check_commands(&t);
    check_steady(&steady, since);
    check_last_will(&t);

    step("mäklaren stoppas");
    let engine = std::fs::read_to_string("/run/natlabb/svc/mqtt/s0/motor.pid").unwrap();
    let engine = format!("/proc/{}/cmdline", engine.trim());
    let running = || std::fs::read(&engine).is_ok_and(|c| !c.is_empty());
    assert!(running(), "{}", logs());
    // Så ångras ett bygge: bara mäklaren stoppas, och motorn följer med.
    assert!(common::run(&["pkill", "-F", "/run/natlabb/svc/mqtt/s0/service.pid"]).ok);
    let end = Instant::now() + Duration::from_secs(30);
    while running() {
        assert!(Instant::now() < end, "regelmotorn blev kvar\n{}", logs());
        std::thread::sleep(Duration::from_millis(200));
    }

    step("river");
    lab.teardown();
    for n in NS {
        assert!(!netns_exists(n), "{n}");
    }
    assert!(link_gone("v-temp"));
    let after = ["mosquitto", "natlabb"].map(pids);
    assert!(
        after.iter().zip(&before).all(|(a, b)| a.is_subset(b)),
        "{after:?}"
    );
}
