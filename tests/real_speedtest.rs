//! Riktigt test av hastighetstestet: en begränsad kabel ger ungefär sin
//! bandbredd, en obegränsad mycket mer, ett avbrott och en blockerad port
//! hanteras, och ingen process blir kvar.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use natlabb::deps;
use natlabb::model::{NodeKind, Topology};
use natlabb::netem::Netem;
use natlabb::speedtest::{self, Direction, Options, Report};

/// Stöder kärnan netem på riktigt?
fn have_netem() -> bool {
    let _ = run(&["modprobe", "sch_netem"]);
    let probe = "spprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(
        probe,
        &[
            "tc", "qdisc", "replace", "dev", "lo", "root", "netem", "delay", "1ms",
        ],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// a, b och c på en switch; b:s kabel är begränsad till 20 Mbit/s.
fn lab() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "spsw");
    for (i, name) in ["spa", "spb", "spc"].into_iter().enumerate() {
        let n = node(&mut t, NodeKind::Pc, name);
        let addr = format!("10.66.0.{}/24", i + 1);
        let l = cable(&mut t, (n, "eth0", Some(&addr)), (sw, &format!("v-{name}"), None));
        if name == "spb" {
            t.link_mut(l).unwrap().netem = Some(Netem {
                rate_kbit: 20_000,
                ..Netem::default()
            });
        }
    }
    t
}

/// Inga processer kvar i labbets namnrymder.
fn assert_clean() {
    for n in ["spa", "spb", "spc"] {
        let o = run(&["ip", "netns", "pids", n]);
        assert!(o.ok, "{}", o.text());
        assert_eq!(o.stdout.trim(), "", "processer kvar i {n}");
    }
}

fn measure(t: &Topology, to: &str, o: Options) -> Result<Report, String> {
    let never = AtomicBool::new(false);
    speedtest::test(&speedtest::run_local, t, "spa", to, &o, &never, &|p| {
        eprintln!("{p}")
    })
}

fn options(udp: bool) -> Options {
    Options {
        udp,
        seconds: 6,
        udp_kbit: 40_000,
        ..Options::default()
    }
}

#[test]
fn hastighetstest_mot_begransad_och_obegransad_kabel() {
    if !real("hastighetstest") {
        return;
    }
    if deps::find_in_path("iperf3").is_none() {
        eprintln!("SKIPPAR hastighetstest: iperf3 saknas");
        return;
    }
    if !have_netem() {
        eprintln!("SKIPPAR hastighetstest: kärnan saknar sch_netem");
        return;
    }
    let t = lab();
    let mut l = Lab::new();
    l.apply(&t);
    assert!(ping_ok("spa", "10.66.0.2").ok);
    assert!(ping_ok("spa", "10.66.0.3").ok);

    // TCP åt båda hållen genom den begränsade kabeln.
    let r = measure(
        &t,
        "spb",
        Options {
            direction: Direction::Both,
            ..options(false)
        },
    )
    .unwrap();
    eprintln!("{}", r.lines().join("\n"));
    assert_eq!(r.limit_kbit, Some(20_000), "{r:?}");
    assert_eq!(r.limit_cable.as_deref(), Some("spb - spsw"), "{r:?}");
    assert_eq!(r.runs.len(), 2);
    for run in &r.runs {
        assert!((8.0..=23.0).contains(&run.mbit), "{} Mbit/s", run.mbit);
        assert!(run.intervals.len() >= 3, "{run:?}");
        assert!(run.retransmits.is_some(), "{run:?}");
        assert!(run.loaded.is_some(), "{run:?}");
    }
    let idle = r.idle.expect("ping utan last").avg_ms;
    let loaded = r.runs[0].loaded.unwrap().avg_ms;
    assert!(loaded > idle + 5.0, "utan last {idle} ms, under last {loaded} ms");
    assert_clean();

    // UDP med mer än kabeln klarar: förlust, och ungefär 20 Mbit/s fram.
    let r = measure(&t, "spb", options(true)).unwrap();
    eprintln!("{}", r.lines().join("\n"));
    let u = &r.runs[0];
    assert!((8.0..=23.0).contains(&u.mbit), "{} Mbit/s", u.mbit);
    assert!(u.jitter_ms.is_some() && u.loss_percent.unwrap() > 20.0, "{u:?}");
    assert_clean();

    // Utan gräns går det mycket fortare.
    let r = measure(
        &t,
        "spc",
        Options {
            streams: 4,
            ..options(false)
        },
    )
    .unwrap();
    eprintln!("{}", r.lines().join("\n"));
    assert_eq!(r.limit_kbit, None);
    assert!(r.runs[0].mbit > 50.0, "{} Mbit/s", r.runs[0].mbit);
    assert_clean();

    // Avbrott mitt i: svaret kommer snart och inget blir kvar.
    let cancel = AtomicBool::new(false);
    let start = Instant::now();
    let err = std::thread::scope(|s| {
        s.spawn(|| {
            // Vänta tills klienten och servern verkligen kör.
            for _ in 0..200 {
                if !run(&["ip", "netns", "pids", "spa"]).stdout.trim().is_empty()
                    && !run(&["ip", "netns", "pids", "spc"]).stdout.trim().is_empty()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            std::thread::sleep(Duration::from_secs(2));
            cancel.store(true, Ordering::SeqCst);
        });
        let o = Options {
            seconds: 60,
            ..Options::default()
        };
        speedtest::test(&speedtest::run_local, &t, "spa", "spc", &o, &cancel, &|_| {})
    })
    .unwrap_err();
    assert!(err.contains("avbröts"), "{err}");
    assert!(start.elapsed() < Duration::from_secs(50), "{:?}", start.elapsed());
    assert_clean();

    // Porten stoppad i målet: tydligt besked, och regeln ligger kvar.
    for rule in [
        "add table inet sptest",
        "add chain inet sptest in { type filter hook input priority 0 ; }",
        "add rule inet sptest in tcp dport 47011 drop",
    ] {
        let o = ns("spc", &["nft", rule]);
        assert!(o.ok, "{}", o.text());
    }
    let err = measure(&t, "spc", options(false)).unwrap_err();
    eprintln!("{err}");
    assert!(err.contains("47011") && err.contains("brandvägg"), "{err}");
    assert!(
        ns("spc", &["nft", "list", "table", "inet", "sptest"])
            .stdout
            .contains("drop")
    );
    assert_clean();
    assert!(ns("spc", &["nft", "delete", "table", "inet", "sptest"]).ok);

    // Kommandoraden, som JSON.
    let file = std::env::temp_dir().join(format!("natlabb-speed-{}.json", std::process::id()));
    t.save(&file).unwrap();
    let out = run(&[
        env!("CARGO_BIN_EXE_natlabb"),
        "speedtest",
        file.to_str().unwrap(),
        "--fran",
        "spa",
        "--till",
        "spb",
        "--tid",
        "4",
        "--json",
    ]);
    let _ = std::fs::remove_file(&file);
    assert!(out.ok, "{}", out.text());
    let r: Report = serde_json::from_str(&out.stdout).unwrap();
    assert!((8.0..=23.0).contains(&r.runs[0].mbit), "{r:?}");
    assert_clean();
}
