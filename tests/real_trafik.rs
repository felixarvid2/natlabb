//! Riktigt test av trafikgeneratorn: alla slag samtidigt i nätet från mallen
//! `trafik`, takten nära den önskade, netems förlust syns, ett samtal får klart
//! bättre MOS med QoS än utan på en full länk, och inget blir kvar efter
//! stopp och nedrivning.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{LinkId, Topology};
use natlabb::netem::Netem;
use natlabb::speedtest::run_local;
use natlabb::trafik::run::{Report, run, run_lines_local};
use natlabb::trafik::{Kind, Profile, Stream, Traffic};
use natlabb::{deps, rstpd};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const NAMES: [&str; 9] = [
    "telefon",
    "dator1",
    "dator2",
    "r-filial",
    "r-huvud",
    "server",
    "vaxel",
    "sw-filial",
    "sw-huvud",
];

/// Har datorn det testet behöver?
fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    for p in ["nginx", "dnsmasq"] {
        if deps::find_in_path(p).is_none() && !Path::new("/usr/sbin").join(p).exists() {
            eprintln!("SKIPPAR {test}: {p} saknas");
            return false;
        }
    }
    for m in ["sch_netem", "sch_htb", "sch_fq_codel", "cls_flower"] {
        let _ = run_cmd(&["modprobe", m]);
    }
    let probe = "tfprobe";
    let _ = run_cmd(&["ip", "netns", "del", probe]);
    if !run_cmd(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = [
        "tc qdisc add dev lo root handle 1: htb",
        "tc class add dev lo parent 1: classid 1:1 htb rate 1mbit",
        "tc qdisc add dev lo parent 1:1 handle 10: netem delay 1ms",
        "tc filter add dev lo parent 1: protocol ip prio 1 flower ip_tos 0xb8/0xfc classid 1:1",
    ]
    .iter()
    .all(|c| ns(probe, &c.split(' ').collect::<Vec<_>>()).ok);
    let _ = run_cmd(&["ip", "netns", "del", probe]);
    if !ok {
        eprintln!("SKIPPAR {test}: kärnan saknar sch_netem, sch_htb eller cls_flower");
        return false;
    }
    rstpd::set_exe(Path::new(BIN));
    true
}

fn run_cmd(argv: &[&str]) -> Out {
    common::run(argv)
}

fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "trafik")
        .unwrap();
    (t.build)()
}

fn wan(t: &Topology) -> LinkId {
    t.links.iter().find(|l| l.netem.is_some()).unwrap().id
}

/// Mallens nät med annan WAN-länk, med eller utan QoS.
fn variant(t: &Topology, netem: Netem, qos: bool) -> Topology {
    let mut t = t.clone();
    let l = wan(&t);
    let link = t.link_mut(l).unwrap();
    link.netem = Some(netem);
    if !qos {
        link.a.iface.qos = None;
        link.b.iface.qos = None;
    }
    t
}

fn rate(kbit: u32) -> Netem {
    Netem {
        rate_kbit: kbit,
        ..Netem::default()
    }
}

/// Trafikens processer som lever i labbets namnrymder.
fn agents() -> Vec<String> {
    let mut v = Vec::new();
    for n in NAMES {
        for pid in run_cmd(&["ip", "netns", "pids", n]).stdout.split_whitespace() {
            let cmd = std::fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            if cmd.contains("trafik-") {
                v.push(pid.to_string());
            }
        }
    }
    v
}

fn assert_no_agents() {
    let end = Instant::now() + Duration::from_secs(20);
    while !agents().is_empty() {
        assert!(Instant::now() < end, "processer kvar: {:?}", agents());
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn measure(t: &Topology, traffic: &Traffic, seconds: u32) -> Report {
    let never = AtomicBool::new(false);
    let r = run(
        &run_local,
        &run_lines_local,
        t,
        traffic,
        seconds,
        &never,
        &mut |_| {},
    )
    .unwrap();
    eprintln!("{}", r.lines().join("\n"));
    assert_no_agents();
    r
}

/// Alla sju slagen: mallens fem, en video och en egen ström.
fn everything(t: &Topology) -> Traffic {
    let mut traffic = t.traffic.clone();
    let id = |n: &str| t.nodes.iter().find(|x| x.name == n).unwrap().id;
    for s in &mut traffic.streams {
        match s.kind {
            Kind::Nedladdning => s.kbit = 8_000,
            Kind::Sakerhetskopia => s.kbit = 4_000,
            _ => {}
        }
    }
    let mut video = Stream::new("video 1", Kind::Video, id("dator2"), id("vaxel"));
    video.kbit = 2_000;
    let mut own = Stream::new("eget 1", Kind::Eget, id("dator1"), id("vaxel"));
    own.kbit = 1_000;
    own.port = 47050;
    own.dscp = Some(10);
    traffic.streams.extend([video, own]);
    traffic.profile = Profile::Eget;
    traffic
}

/// Förloppet, så att det syns var ett långsamt test står.
fn step(what: &str) {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    eprintln!("[{:.0} s] {what}", START.elapsed().as_secs_f64());
}

fn lab_up(lab: &mut Lab, t: &Topology) {
    step("bygger");
    lab.apply(t);
    step("pingar");
    for a in ["10.1.0.10", "10.1.0.20"] {
        assert!(ping_ok("telefon", a).ok, "{a}");
    }
    assert!(ping_ok("dator1", "10.1.0.10").ok);
}

#[test]
fn trafik_alla_slag_takt_och_forlust() {
    if !ready("trafik") {
        return;
    }
    let base = template();
    let t = variant(&base, rate(100_000), true);
    let mut lab = Lab::new();
    lab_up(&mut lab, &t);

    let traffic = everything(&t);
    // Under körningen går processerna som nobody.
    let r = std::thread::scope(|s| {
        let h = s.spawn(|| measure_running(&t, &traffic, 10));
        let end = Instant::now() + Duration::from_secs(30);
        while agents().is_empty() {
            assert!(Instant::now() < end, "ingen process startade");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_secs(2));
        for pid in agents() {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            if let Some(uid) = status.lines().find(|l| l.starts_with("Uid:")) {
                assert_eq!(uid.split_whitespace().nth(2), Some("65534"), "{pid}: {uid}");
            }
        }
        h.join().unwrap()
    });
    assert_no_agents();
    assert_eq!(r.streams.len(), 7);
    let get = |n: &str| r.stream(n).unwrap();
    for s in &r.streams {
        assert!(s.error.is_none() || s.answered > 0, "{s:?}");
        assert!(s.answered > 0 && s.rtt_ms.is_some(), "{s:?}");
        assert!(s.kbit > 0.0, "{s:?}");
    }
    let near = |n: &str, from: f64, to: f64| {
        let k = get(n).kbit;
        assert!((from..=to).contains(&k), "{n}: {k} kbit/s");
    };
    near("samtal 1", 55.0, 85.0);
    near("video 1", 1500.0, 2500.0);
    near("eget 1", 700.0, 1200.0);
    near("nedladdning 1", 5000.0, 10_000.0);
    near("säkerhetskopia 1", 2500.0, 5200.0);
    assert!(get("samtal 1").mos.unwrap() > 4.0, "{:?}", get("samtal 1"));
    assert!(get("samtal 1").loss_percent.unwrap() < 2.0);

    // 5 % förlust på WAN-länken (båda hållen) syns i mätningen.
    let lossy = variant(
        &base,
        Netem {
            loss_hundredths: 500,
            ..rate(100_000)
        },
        true,
    );
    lab.apply_diff(&t, &lossy);
    let mut traffic = lossy.traffic.clone();
    traffic.streams.retain(|s| s.kind == Kind::Samtal);
    let r = measure(&lossy, &traffic, 14);
    let loss = r.streams[0].loss_percent.unwrap();
    assert!((3.0..30.0).contains(&loss), "{loss} % förlust");
    assert!(r.streams[0].mos.unwrap() < 4.2, "{:?}", r.streams[0]);
    lab.teardown();
    assert!(!netns_exists("telefon"));
}

/// Som [`measure`] men utan att kräva tomt efteråt (anroparen tittar under tiden).
fn measure_running(t: &Topology, traffic: &Traffic, seconds: u32) -> Report {
    let never = AtomicBool::new(false);
    let r = run(
        &run_local,
        &run_lines_local,
        t,
        traffic,
        seconds,
        &never,
        &mut |_| {},
    )
    .unwrap();
    eprintln!("{}", r.lines().join("\n"));
    r
}

#[test]
fn trafik_qos_stopp_och_nedrivning() {
    if !ready("trafik qos") {
        return;
    }
    let base = template();
    assert_eq!(
        base.link(wan(&base)).unwrap().netem.unwrap().rate_kbit,
        2_000,
        "mallen"
    );
    let mut lab = Lab::new();
    lab_up(&mut lab, &base);

    // Samma trafik med och utan QoS på den fulla länken.
    step("med QoS");
    let with = measure(&base, &base.traffic, 16);
    let without_t = variant(&base, rate(2_000), false);
    step("utan QoS");
    lab.apply_diff(&base, &without_t);
    let without = measure(&without_t, &without_t.traffic, 16);
    let call = |r: &Report| r.stream("samtal 1").unwrap().mos.unwrap();
    let (good, bad) = (call(&with), call(&without));
    assert!(good > 3.8, "med QoS: MOS {good}");
    assert!(good - bad > 0.8, "med QoS {good}, utan {bad}");
    // Nedladdningen får ändå länken.
    let bulk = with.stream("nedladdning 1").unwrap().kbit;
    assert!(bulk > 1_500.0, "{bulk}");

    // Stopp mitt i: snabbt svar och inget blir kvar.
    step("stopp");
    let cancel = AtomicBool::new(false);
    let start = Instant::now();
    std::thread::scope(|s| {
        s.spawn(|| {
            let end = Instant::now() + Duration::from_secs(40);
            while agents().len() < 2 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(100));
            }
            std::thread::sleep(Duration::from_secs(3));
            cancel.store(true, Ordering::SeqCst);
        });
        run(
            &run_local,
            &run_lines_local,
            &without_t,
            &without_t.traffic,
            600,
            &cancel,
            &mut |_| {},
        )
        .unwrap();
    });
    assert!(start.elapsed() < Duration::from_secs(60), "{:?}", start.elapsed());
    assert_no_agents();

    // Kommandoraden, som JSON.
    step("kommandoraden");
    let file = std::env::temp_dir().join(format!("natlabb-trafik-{}.json", std::process::id()));
    without_t.save(&file).unwrap();
    let out = run_cmd(&[
        BIN,
        "trafik",
        file.to_str().unwrap(),
        "--profil",
        "hemma",
        "--intensitet",
        "lag",
        "--tid",
        "6",
        "--json",
    ]);
    let _ = std::fs::remove_file(&file);
    assert!(out.ok, "{}", out.text());
    let r: Report = serde_json::from_str(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", out.text()));
    assert_eq!(r.profile, Profile::Hemma);
    assert!(
        !r.streams.is_empty() && r.streams.iter().any(|s| s.answered > 0),
        "{r:?}"
    );
    assert_no_agents();

    // Nätet rivs medan trafiken går: allt slutar.
    step("rivning");
    let pids = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let never = AtomicBool::new(false);
            let _ = run(
                &run_local,
                &run_lines_local,
                &without_t,
                &without_t.traffic,
                600,
                &never,
                &mut |_| {},
            );
        });
        let end = Instant::now() + Duration::from_secs(40);
        while agents().len() < 3 {
            assert!(Instant::now() < end, "trafiken startade inte");
            std::thread::sleep(Duration::from_millis(100));
        }
        let pids = agents();
        lab.teardown();
        // Körningen skulle annars pågå i tio minuter.
        let start = Instant::now();
        h.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(40), "{:?}", start.elapsed());
        pids
    });
    let end = Instant::now() + Duration::from_secs(20);
    while pids.iter().any(|p| {
        Path::new("/proc").join(p).join("cmdline").exists()
            && std::fs::read_to_string(format!("/proc/{p}/cmdline")).is_ok_and(|c| c.contains("trafik-"))
    }) {
        assert!(Instant::now() < end, "processer kvar efter nedrivning: {pids:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(!netns_exists("telefon") && !netns_exists("server"));
    step("klart");
}
