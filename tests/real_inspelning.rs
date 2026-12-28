//! Riktigt test av inspelningen: två routrar med OSPF och en dator bakom varje.
//! `natlabb spela-in` spelar in medan en ping går, kabeln mellan routrarna dras
//! ur och sätts i igen. Sedan ska händelserna komma i rätt ordning och läget
//! före, under och efter stämma. Körs bara med `NATLABB_REAL=1` som root.
//! Namnen har prefixet `insp`.
//!
//! ```text
//!   insppc1 -- inspr1 -- inspr2 -- insppc2
//! ```

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::frr::{Ospf, OspfIface};
use natlabb::inspelning::{self, EventKind, Recording, State};
use natlabb::model::{NodeKind, Topology};

fn lab() -> Topology {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "inspr1");
    let r2 = node(&mut t, NodeKind::Router, "inspr2");
    cable(
        &mut t,
        (r1, "eth1", Some("10.93.12.1/30")),
        (r2, "eth1", Some("10.93.12.2/30")),
    );
    for (i, r) in [(1, r1), (2, r2)] {
        let pc = node(&mut t, NodeKind::Pc, &format!("insppc{i}"));
        cable(
            &mut t,
            (pc, "eth0", Some(&format!("10.93.{i}.10/24"))),
            (r, "eth0", Some(&format!("10.93.{i}.1/24"))),
        );
        t.node_mut(pc).unwrap().ns.gateway = format!("10.93.{i}.1");
        let n = t.node_mut(r).unwrap();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(Ospf {
            ifaces: ["eth0", "eth1"]
                .map(|i| OspfIface {
                    iface: i.into(),
                    passive: i == "eth0",
                    ..OspfIface::default()
                })
                .to_vec(),
            hello: 1,
            ..Ospf::default()
        });
    }
    t
}

/// Barnprocesserna stoppas även när testet panikar.
struct Running(Vec<Child>);

impl Drop for Running {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn spawn(argv: &[&str]) -> Child {
    Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

/// Väntar tills inspelningen uppfyller villkoret.
fn wait_for(file: &std::path::Path, what: &str, ok: impl Fn(&Recording) -> bool) -> Recording {
    let start = Instant::now();
    loop {
        if let Ok(rec) = Recording::load(file)
            && ok(&rec)
        {
            return rec;
        }
        if start.elapsed() > Duration::from_secs(240) {
            let rec = Recording::load(file);
            panic!(
                "{what} kom aldrig: {:#?}",
                rec.map(|r| (r.duration, r.problem.clone(), r.events.clone()))
            );
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn full(s: &State) -> bool {
    inspelning::peers_of(s, "inspr1")
        .iter()
        .any(|(p, _, up, _)| p == "OSPF" && *up)
        && inspelning::routes(s, "inspr1")
            .iter()
            .any(|r| r.dst == "10.93.2.0/24" && r.source == "OSPF")
}

#[test]
fn it_recording_follows_a_broken_link() {
    if !real("it_recording_follows_a_broken_link") {
        return;
    }
    if !run(&["sh", "-c", "test -x /usr/lib/frr/ospfd"]).ok {
        eprintln!("SKIPPAR it_recording_follows_a_broken_link: FRR (ospfd) saknas");
        return;
    }
    let t = lab();
    let state = StateDir::new("insp");
    let mut built = Lab::new();
    built.apply(&t);
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();

    // Grannskapet ska finnas innan det går att dra ur kabeln.
    let start = Instant::now();
    while !ns("insppc1", &["ping", "-c", "1", "-W", "1", "10.93.2.10"]).ok {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "nätet konvergerade inte"
        );
        std::thread::sleep(Duration::from_secs(1));
    }

    let mut children = Running(vec![spawn(&[
        env!("CARGO_BIN_EXE_natlabb"),
        "spela-in",
        file.to_str().unwrap(),
        "--sekunder",
        "900",
    ])]);
    let start = Instant::now();
    let recording = loop {
        let (all, _) = inspelning::list(&file).unwrap();
        if let Some(e) = all.first() {
            break e.path.clone();
        }
        assert!(start.elapsed() < Duration::from_secs(60), "ingen inspelningsfil");
        std::thread::sleep(Duration::from_millis(500));
    };
    children.0.push(spawn(&[
        "ip",
        "netns",
        "exec",
        "insppc1",
        "ping",
        "-q",
        "-i",
        "0.2",
        "-s",
        "1000",
        "10.93.2.10",
    ]));

    let rec = wait_for(&recording, "trafiken och grannen", |r| {
        let s = r.state_at(r.duration);
        full(&s) && inspelning::rate(&s, "inspr1", "eth1").1 > 1000
    });
    let before = rec.duration;

    assert!(ns("inspr1", &["ip", "link", "set", "eth1", "down"]).ok);
    let rec = wait_for(&recording, "avbrottet", |r| {
        r.events.iter().any(|e| e.kind == EventKind::LinkDown)
            && r.events.iter().any(|e| e.kind == EventKind::NeighborLost)
            // Grannen kan vara borta en avläsning innan rutten är det.
            && !inspelning::routes(&r.state_at(r.duration), "inspr1")
                .iter()
                .any(|x| x.dst == "10.93.2.0/24")
    });
    let during = rec.duration;

    assert!(ns("inspr1", &["ip", "link", "set", "eth1", "up"]).ok);
    let rec = wait_for(&recording, "återhämtningen", |r| {
        r.events.iter().any(|e| e.kind == EventKind::NeighborBack) && full(&r.state_at(r.duration))
    });
    let after = rec.duration;

    // Stoppa inspelaren; filen ska gå att läsa även utan slutrad.
    drop(children);
    let rec = Recording::load(&recording).unwrap();
    assert_eq!(rec.problem, None, "{:?}", rec.problem);

    let first = |kind| {
        rec.events
            .iter()
            .find(|e| e.kind == kind)
            .unwrap_or_else(|| panic!("{kind:?} saknas: {:#?}", rec.events))
            .t
    };
    let (down, lost) = (first(EventKind::LinkDown), first(EventKind::NeighborLost));
    let (up, back) = (first(EventKind::LinkUp), first(EventKind::NeighborBack));
    assert!(
        before <= down && down <= lost && lost <= during,
        "{before} {down} {lost} {during}"
    );
    assert!(
        during <= up && up <= back && back <= after,
        "{during} {up} {back} {after}"
    );
    assert!(
        rec.events
            .iter()
            .any(|e| e.kind == EventKind::Route && e.device == "inspr1")
    );
    assert!(rec.events.iter().any(|e| e.text.contains("10.93.2.0/24")));

    let (a, b, c) = (rec.state_at(before), rec.state_at(during), rec.state_at(after));
    assert!(full(&a) && full(&c));
    assert_eq!(inspelning::iface_up(&a, "inspr1", "eth1"), Some(true));
    assert_eq!(inspelning::iface_up(&b, "inspr1", "eth1"), Some(false));
    assert_eq!(inspelning::iface_up(&c, "inspr1", "eth1"), Some(true));
    assert!(
        !inspelning::routes(&b, "inspr1")
            .iter()
            .any(|r| r.dst == "10.93.2.0/24")
    );
    let diff = rec.diff(before, during).lines().join("\n");
    // Jämförelsen är ögonblicksbildernas: kabeln nämns, inte rutterna som
    // försvinner med den.
    assert!(diff.contains("eth1") && diff.contains("OSPF-grannen"), "{diff}");

    // Kommandoraden visar samma sak.
    let o = run(&[
        env!("CARGO_BIN_EXE_natlabb"),
        "inspelning",
        "visa",
        recording.to_str().unwrap(),
        "--tid",
        &format!("{}", during as f64 / 1000.0),
        "--json",
    ]);
    assert!(o.ok, "{}", o.text());
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert!(v["events"].as_array().unwrap().len() >= 4);
    assert_eq!(v["at"]["devices"]["inspr1"]["interfaces"]["eth1"], "nere");
}
