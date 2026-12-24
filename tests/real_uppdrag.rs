//! Slumpade fel på riktigt: för fasta frön på varje svårighet byggs det trasiga nätet, symtomet
//! syns i det byggda nätet, felet ångras, skillnaden byggs (hela nätet efter ett DHCP-fel) och alla
//! mål nås.
//! Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::process::Command;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::slump::{self, Fault, Level};
use natlabb::uppdrag::{self, Probe, Task};

fn natlabb(args: &[&str], state: &std::path::Path) -> Out {
    let o = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(args)
        .env("NATLABB_STATE_DIR", state)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn passes(p: &Probe) -> bool {
    let argv: Vec<&str> = p.argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    p.passed(o.ok.then_some(o.stdout.as_str()))
}

/// Målens nummer och om de går igenom i det byggda nätet.
fn live(t: &Topology, task: &Task) -> Vec<(usize, bool)> {
    uppdrag::probes(t, task)
        .into_iter()
        .map(|(i, p)| (i, passes(&p)))
        .collect()
}

/// Väntar tills de mål i `want` går igenom (routing, spanning tree och DHCP tar en stund).
fn wait_for(t: &Topology, task: &Task, want: &[usize]) -> Vec<(usize, bool)> {
    let start = Instant::now();
    loop {
        let r = live(t, task);
        let late: Vec<&usize> = r
            .iter()
            .filter(|(i, ok)| !ok && want.contains(i))
            .map(|(i, _)| i)
            .collect();
        if late.is_empty() || start.elapsed() > Duration::from_secs(60) {
            eprintln!("  väntade {:?}, inte klara: {late:?}", start.elapsed());
            return r;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn exercise(level: Level, seed: u64) {
    let tag = format!("frö {seed} {level:?}");
    let g = slump::generate(level, seed).unwrap();
    let task = g.exercise.tasks[0].clone();
    let what: Vec<_> = g.faults.iter().map(|f| f.0.label()).collect();
    eprintln!("{tag}: mall {}, {what:?}", g.template);
    let start = Instant::now();
    let phase = |s: &str| eprintln!("  {s} efter {:?}", start.elapsed());

    let state = StateDir::new("itup");
    let file = state.0.join("uppdrag.natuppdrag");
    let broken_file = state.0.join("lab.json");
    let fixed_file = state.0.join("facit.json");
    g.exercise.save(&file).unwrap();
    // Startnätet som CLI:t skriver det är det som byggs.
    let o = natlabb(
        &[
            "uppdrag",
            "start",
            file.to_str().unwrap(),
            broken_file.to_str().unwrap(),
        ],
        &state.0,
    );
    assert!(o.ok, "{}", o.text());
    let broken = Topology::load(&broken_file).unwrap();
    g.base.save(&fixed_file).unwrap();
    let mut guard = Lab::new();
    guard.topos_register(&broken);
    guard.topos_register(&g.base);

    let o = natlabb(&["apply", broken_file.to_str().unwrap(), "--yes"], &state.0);
    assert!(o.ok, "{tag}: {}", o.text());
    // Det som ritningen säger fortfarande går ska komma igång innan symtomet mäts.
    let drawing = uppdrag::grade(&task, &broken, &Default::default());
    let (good, bad): (Vec<usize>, Vec<usize>) = (0..drawing.len()).partition(|&i| drawing[i].ok);
    phase("byggt");
    // Spanning tree och routing kan behöva en stund även för det som redan går.
    std::thread::sleep(Duration::from_secs(5));
    wait_for(&broken, &task, &good);
    let r = live(&broken, &task);
    let seen: Vec<_> = r.iter().filter(|(i, _)| bad.contains(i)).collect();
    assert!(!seen.is_empty(), "{tag}: inget trasigt mål går att pröva");
    for (i, ok) in seen {
        assert!(!ok, "{tag}: symtomet syns inte: {}", task.goals[*i].text());
    }
    let o = natlabb(
        &[
            "uppdrag",
            "check",
            file.to_str().unwrap(),
            broken_file.to_str().unwrap(),
            "--live",
        ],
        &state.0,
    );
    assert!(!o.ok, "{tag}: {}", o.text());

    phase("symtomet sett");
    // Ångra felet och bygg skillnaden. Efter ett DHCP-fel behåller klienterna det gamla lånet, så
    // då rivs nätet och byggs om, som en användare gör.
    let o = if g.faults.iter().any(|f| f.0 == Fault::Dhcp) {
        let o = natlabb(&["teardown", broken_file.to_str().unwrap()], &state.0);
        assert!(o.ok, "{tag}: {}", o.text());
        natlabb(&["apply", fixed_file.to_str().unwrap(), "--yes"], &state.0)
    } else {
        natlabb(
            &[
                "apply",
                fixed_file.to_str().unwrap(),
                "--from",
                broken_file.to_str().unwrap(),
                "--yes",
            ],
            &state.0,
        )
    };
    assert!(o.ok, "{tag}: {}", o.text());
    phase("rättat");
    let all: Vec<usize> = (0..task.goals.len()).collect();
    let r = wait_for(&g.base, &task, &all);
    for (i, ok) in &r {
        assert!(ok, "{tag}: nås inte efter rättningen: {}", task.goals[*i].text());
    }
    assert!(!r.is_empty(), "{tag}");
    let o = natlabb(
        &[
            "uppdrag",
            "check",
            file.to_str().unwrap(),
            fixed_file.to_str().unwrap(),
            "--live",
        ],
        &state.0,
    );
    assert!(o.ok && o.stdout.contains("löst"), "{tag}: {}", o.text());
    phase("kontrollerat");
    let o = natlabb(&["teardown", fixed_file.to_str().unwrap()], &state.0);
    assert!(o.ok, "{tag}: {}", o.text());
    phase("rivet");
}

#[test]
fn it_uppdrag_latt() {
    if !real("it_uppdrag_latt") {
        return;
    }
    // Avstängt gränssnitt, och fel gateway bakom en brandvägg.
    exercise(Level::Latt, 9);
    exercise(Level::Latt, 3);
}

#[test]
fn it_uppdrag_medel() {
    if !real("it_uppdrag_medel") {
        return;
    }
    // Port security, MTU och spärrad port.
    exercise(Level::Medel, 5);
    exercise(Level::Medel, 7);
    exercise(Level::Medel, 8);
}

#[test]
fn it_uppdrag_svar() {
    if !real("it_uppdrag_svar") {
        return;
    }
    // Flera fel som döljer varandra: port security, kabel och vidarebefordran; och DHCP.
    exercise(Level::Svar, 2);
    exercise(Level::Svar, 1);
}
