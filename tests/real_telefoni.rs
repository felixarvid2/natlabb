//! Riktigt test av IP-telefonin i nätet från mallen `telefoni`: Asterisk och
//! fyra baresip-telefoner på röst-VLAN, med datorer bakom två av dem. Telefonerna
//! registrerar sig, samtal går fram med ljud, MOS blir sämre när WAN-länken
//! tappar paket, taggen syns med tcpdump och inget blir kvar efter nedrivning.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};
use natlabb::speedtest::run_local;
use natlabb::trafik::run::run_lines_local;
use natlabb::voip::calls::{self, CallReport};
use natlabb::voip::{effective, pbx, phone};
use natlabb::{deps, rstpd};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const NS: [&str; 10] = [
    "vaxel", "tel1", "tel2", "tel3", "tel4", "pc1", "pc3", "server", "r-a", "r-b",
];

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !pbx::installed() || !phone::installed() {
        eprintln!("SKIPPAR {test}: asterisk eller baresip saknas");
        return false;
    }
    if deps::find_in_path("tcpdump").is_none() {
        eprintln!("SKIPPAR {test}: tcpdump saknas");
        return false;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR {test}: kärnan saknar 8021q");
        return false;
    }
    for m in ["sch_netem", "sch_htb", "sch_fq_codel", "cls_flower"] {
        let _ = common::run(&["modprobe", m]);
    }
    rstpd::set_exe(Path::new(BIN));
    true
}

/// Mallen utan webbservern (nginx behövs inte här).
fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "telefoni")
        .unwrap();
    let mut t = (t.build)();
    for n in &mut t.nodes {
        n.ns.services
            .retain(|s| s.kind != natlabb::model::ServiceKind::Web);
    }
    t
}

fn step(what: &str) {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    eprintln!("[{:.0} s] {what}", START.elapsed().as_secs_f64());
}

/// Bygger och väntar tills alla fyra telefonerna är registrerade.
fn lab_up(lab: &mut Lab, t: &Topology) {
    step("bygger");
    lab.apply(t);
    step("registrerar");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let s = calls::status(&run_lines_local, t);
        if s.len() == 4 && s.iter().all(|p| p.registered) {
            break;
        }
        assert!(
            Instant::now() < end,
            "inte registrerade: {:?}\n{}",
            s.iter().map(|p| p.line()).collect::<Vec<_>>(),
            logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    check_unprivileged();
}

/// Varken Asterisk eller baresip kör som root, och en annan användare kan inte
/// läsa lösenorden.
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
            if !matches!(field("Name:"), "asterisk" | "baresip") {
                continue;
            }
            found += 1;
            let uids: Vec<&str> = field("Uid:").split_whitespace().collect();
            assert!(uids.len() == 4 && !uids.contains(&"0"), "{n}: {uids:?}");
        }
    }
    assert_eq!(found, 5, "en växel och fyra telefoner");
    for f in [
        "/run/natlabb/svc/vaxel/s0/etc/pjsip.conf",
        "/run/natlabb/svc/tel1/tel/accounts",
    ] {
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

fn logs() -> String {
    let mut out = String::new();
    for f in [
        "/run/natlabb/svc/vaxel/s0/error.log",
        "/run/natlabb/svc/vaxel/s0/log/messages",
        "/run/natlabb/svc/tel1/tel/phone.log",
    ] {
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let tail: Vec<&str> = text.lines().rev().take(30).collect();
        out.push_str(&format!("== {f}\n"));
        out.extend(tail.into_iter().rev().flat_map(|l| [l, "\n"]));
    }
    out
}

fn call(t: &Topology, from: &str, to: &str, seconds: u32) -> CallReport {
    step(&format!("ringer {from} till {to}"));
    let never = AtomicBool::new(false);
    let r = calls::ring(&run_lines_local, t, from, to, seconds, &never, &mut |_| {}).unwrap();
    eprintln!("{}", r.lines().join("\n"));
    assert!(r.answered, "{}\n{}", r.lines().join("\n"), logs());
    r
}

/// Längden i sekunder och effektivvärdet för en wav med 16 bitar mono.
fn wav_level(path: &str) -> (f64, f64) {
    let b = std::fs::read(path).unwrap();
    assert_eq!(&b[..4], b"RIFF", "{path}");
    let rate = u32::from_le_bytes(b[24..28].try_into().unwrap());
    let channels = u16::from_le_bytes(b[22..24].try_into().unwrap());
    let data = b.windows(4).position(|w| w == b"data").unwrap() + 8;
    let samples: Vec<f64> = b[data..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| i16::from_le_bytes([c[0], c[1]]) as f64)
        .collect();
    let seconds = samples.len() as f64 / (rate as f64 * channels as f64);
    let rms = (samples.iter().map(|s| s * s).sum::<f64>() / samples.len().max(1) as f64).sqrt();
    (seconds, rms)
}

fn assert_audio(r: &CallReport, seconds: u32) {
    let heard: Vec<_> = r
        .directions
        .iter()
        .filter_map(|d| d.recording.as_deref())
        .collect();
    assert!(!heard.is_empty(), "ingen inspelning: {:?}", r.lines());
    for path in heard {
        let (length, rms) = wav_level(path);
        let dir = Path::new(path).parent().unwrap().to_string_lossy().into_owned();
        eprintln!("{}", common::run(&["ls", "-l", &dir]).stdout);
        eprintln!("{path}: {length:.1} s, rms {rms:.0}");
        assert!(
            length > seconds as f64 * 0.6 && length < seconds as f64 + 4.0,
            "{length}"
        );
        assert!(rms > 300.0, "tyst inspelning: rms {rms}");
    }
}

fn worst(r: &CallReport) -> (f64, f64) {
    let mos = r.directions.iter().map(|d| d.mos).fold(5.0, f64::min);
    let loss = r.directions.iter().map(|d| d.loss_percent).fold(0.0, f64::max);
    (mos, loss)
}

/// Ramarna på switchporten mot `tel1` medan något skickas. De skrivs till en
/// fil, så att `tcpdump` inte stannar på ett fullt rör.
fn frames(run: impl FnOnce()) -> String {
    let file = format!("/tmp/natlabb-telefoni-{}.pcap", std::process::id());
    let child = Command::new("tcpdump")
        .args(["-n", "-U", "-Z", "root", "-i", "v-tel1", "-w", &file])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id() as libc::pid_t;
    let dump = listening(child);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
    std::thread::sleep(Duration::from_secs(1));
    // SAFETY: skickar SIGINT till den egna barnprocessen.
    unsafe { libc::kill(pid, libc::SIGINT) };
    dump.text();
    let text = common::run(&["tcpdump", "-n", "-e", "-v", "-r", &file]).stdout;
    let _ = std::fs::remove_file(&file);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
    text
}

/// Datorn bakom telefonen når sin router otaggat, telefonens trafik är taggad
/// med röst-VLAN:et och ljudet märkt EF.
fn check_voice_vlan(t: &Topology) {
    step("tcpdump");
    let mut report = None;
    let text = frames(|| {
        assert!(ping_ok("pc1", "10.1.10.1").ok);
        report = Some(call(t, "tel1", "tel2", 3));
    });
    let tagged: Vec<&str> = text.lines().filter(|l| l.contains("vlan 20,")).collect();
    assert!(!tagged.is_empty(), "inga taggade ramar:\n{text}");
    assert!(text.contains("10.1.20.11.5060"), "{text}");
    assert!(text.contains("ICMP echo request"), "{text}");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        !lines
            .windows(2)
            .any(|w| w[1].contains("ICMP echo") && w[0].contains("vlan")),
        "datorns ping ska vara otaggad:\n{text}"
    );
    assert!(
        lines
            .windows(2)
            .any(|w| w[0].contains("tos 0x60") && w[1].contains("10.1.20.11.5060 >")),
        "telefonens SIP är inte märkt CS3:\n{text}"
    );
    assert!(text.contains("tos 0xb8"), "ljudet är inte märkt EF:\n{text}");
}

#[test]
fn telefoni_samtal_ljud_rost_vlan_och_forlust() {
    if !ready("telefoni") {
        return;
    }
    let before: Vec<_> = ["asterisk", "baresip"].map(pids).into();
    let t = template();
    let mut lab = Lab::new();
    lab_up(&mut lab, &t);
    for n in ["pc1", "pc3"] {
        let gw = if n == "pc1" { "10.1.10.1" } else { "10.2.10.1" };
        assert!(ping_ok(n, gw).ok, "{n}");
    }
    assert!(ping_ok("pc1", "10.2.10.10").ok, "över WAN");
    check_voice_vlan(&t);

    // Över WAN-länken, åt båda hållen.
    let clean = call(&t, "tel1", "tel3", 9);
    assert_eq!(clean.directions.len(), 2, "{:?}", clean.lines());
    assert_audio(&clean, 9);
    let (mos, loss) = worst(&clean);
    assert!(mos > 3.8 && loss < 2.0, "{:?}", clean.lines());

    // Ekotestet (växeln är andra änden), med numret.
    let echo = call(&t, "102", "*43", 8);
    assert_eq!(echo.directions.len(), 1, "{:?}", echo.lines());
    assert_audio(&echo, 8);

    let list = calls::cdr(&run_local, &t);
    assert!(
        list.iter()
            .any(|c| c.from == "101" && c.to == "103" && c.result == "besvarat"),
        "{list:?}"
    );

    // Förlust på WAN-länken ger lägre MOS.
    step("lägger på förlust");
    let mut lossy = t.clone();
    let wan = lossy.links.iter_mut().find(|l| l.netem.is_some()).unwrap();
    wan.netem.as_mut().unwrap().loss_hundredths = 1500;
    lab.apply_diff(&t, &lossy);
    let bad = call(&lossy, "tel1", "tel3", 10);
    let (bad_mos, bad_loss) = worst(&bad);
    assert!(bad_loss > 4.0 && bad_mos < mos - 0.4, "{:?}", bad.lines());

    step("river");
    lab.teardown();
    for n in NS {
        assert!(!netns_exists(n), "{n}");
    }
    assert!(link_gone("v-tel1"));
    let after: Vec<_> = ["asterisk", "baresip"].map(pids).into();
    assert!(
        after.iter().zip(&before).all(|(a, b)| a.is_subset(b)),
        "{after:?}"
    );
}

#[test]
fn telefoni_med_open_vswitch() {
    if !ready("telefoni ovs") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR telefoni ovs: Open vSwitch saknas");
        return;
    }
    let mut t = template();
    for n in &mut t.nodes {
        if n.kind == NodeKind::Switch {
            n.kind = NodeKind::OvsSwitch;
        }
    }
    assert!(!matches!(effective(&t), std::borrow::Cow::Borrowed(_)));
    let mut lab = Lab::new();
    lab_up(&mut lab, &t);
    assert!(ping_ok("pc1", "10.1.10.1").ok);
    check_voice_vlan(&t);
    let r = call(&t, "tel1", "tel3", 8);
    assert_eq!(r.directions.len(), 2, "{:?}", r.lines());
    assert_audio(&r, 8);
    step("river");
    lab.teardown();
    for n in NS {
        assert!(!netns_exists(n), "{n}");
    }
}
