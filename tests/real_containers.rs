//! Riktiga tester av Docker- och Podman-containrar som noder. Körs bara med `NATLABB_REAL=1`
//! som root, och bara för de motorer som fungerar på datorn (installerade, med en demon som
//! svarar och med avbilden `alpine:latest`, som hämtas om den saknas).

mod common;

use common::*;
use natlabb::backend::{ApplyMode, NetworkBackend};
use natlabb::model::{Engine, NodeKind, Topology};
use natlabb::plan::{self, PlanOptions};

const IMAGE: &str = "alpine:latest";

/// Fungerar motorn, och finns avbilden (eller går den att hämta)?
fn usable(e: Engine) -> bool {
    let p = e.program();
    if !run(&[p, "info"]).ok {
        eprintln!("SKIPPAR {p}: finns inte eller har ingen demon som svarar");
        return false;
    }
    if run(&[p, "image", "inspect", IMAGE]).ok {
        return true;
    }
    // En övre gräns, så att ett nätverk som hänger inte stoppar hela testkörningen.
    let o = run(&["timeout", "300", p, "pull", IMAGE]);
    if !o.ok {
        eprintln!("SKIPPAR {p}: kan inte hämta {IMAGE}: {}", o.text().trim());
    }
    o.ok
}

fn exists(e: Engine, name: &str) -> bool {
    run(&[e.program(), "inspect", "--type", "container", name]).ok
}

fn running(e: Engine, name: &str) -> bool {
    run(&[
        e.program(),
        "inspect",
        "--type",
        "container",
        "-f",
        "{{.State.Running}}",
        name,
    ])
    .stdout
    .trim()
        == "true"
}

fn label(e: Engine, name: &str) -> String {
    run(&[
        e.program(),
        "inspect",
        "--type",
        "container",
        "-f",
        "{{index .Config.Labels \"natlabb\"}}",
        name,
    ])
    .stdout
    .trim()
    .to_string()
}

/// Tar bort containrarna när testet slutar, även om det panikar.
struct Cleanup(Engine, Vec<String>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for n in &self.1 {
            let _ = run(&[self.0.program(), "rm", "-f", n]);
        }
    }
}

fn containers_lab(e: Engine, p: &str, existing: &str) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let c1 = node(&mut t, NodeKind::Container, &format!("{p}c1"));
    let c2 = node(&mut t, NodeKind::Container, &format!("{p}c2"));
    let ex = node(&mut t, NodeKind::Container, &format!("{p}ex"));
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}pc"));
    for c in [c1, c2] {
        let n = t.node_mut(c).unwrap();
        n.container.engine = e;
        n.container.image = IMAGE.into();
    }
    {
        let n = t.node_mut(ex).unwrap();
        n.container.engine = e;
        n.container.existing = true;
        n.container.name = existing.into();
        n.container.image.clear();
    }
    let ip = |i: u8| Some(format!("10.77.5.{i}/24"));
    for (i, n) in [(1u8, c1), (2, c2), (3, ex), (4, pc)] {
        let a = ip(i);
        cable(&mut t, (sw, &format!("{p}-{i}"), None), (n, "eth0", a.as_deref()));
    }
    t.node_mut(c1).unwrap().ns.gateway = "10.77.5.4".into();
    t
}

fn engine_test(e: Engine) {
    let p = if e == Engine::Docker { "itcd" } else { "itcp" };
    if !usable(e) {
        return;
    }
    let prog = e.program();
    let existing = format!("{p}-existing");
    // En container som någon annan skapat: ingen etikett, inget nätverk.
    let _ = run(&[prog, "rm", "-f", &existing]);
    let o = run(&[
        prog,
        "run",
        "-d",
        "-i",
        "-t",
        "--name",
        &existing,
        "--network",
        "none",
        IMAGE,
        "sleep",
        "600",
    ]);
    assert!(o.ok, "kunde inte skapa den befintliga containern: {}", o.text());
    let c1 = format!("{p}c1");
    let c2 = format!("{p}c2");
    let _clean = Cleanup(e, vec![existing.clone(), c1.clone(), c2.clone()]);

    let t = containers_lab(e, p, &existing);
    let lab_name = format!("natlabb:{p}");
    let state = StateDir::new(p);
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let problems = natlabb::validate::validate(&t);
    assert!(!natlabb::validate::has_errors(&problems), "{problems:?}");

    let plan = plan::build_plan(&t, &PlanOptions::detect(None).with_lab(p));
    // Kommandona ska också klara tillåtelselistan: backend använder `local_runner`.
    let mut b = state.backend(p);
    let r = b.apply(&plan, ApplyMode::StopAndRollback);
    assert!(r.ok, "bygget misslyckades:\n{}", r.report());

    // Containrarna finns, är märkta och körs; den befintliga är orörd (ingen etikett).
    for n in [&c1, &c2] {
        assert!(running(e, n), "{n} kör inte");
        assert_eq!(label(e, n), lab_name);
    }
    assert!(running(e, &existing));
    assert_eq!(label(e, &existing), "");
    for ns_name in [&c1, &c2, &format!("{p}ex"), &format!("{p}pc")] {
        assert!(netns_exists(ns_name), "namnrymd {ns_name} saknas");
    }

    // Trafik åt båda håll, och sedd inifrån containern.
    let pc = format!("{p}pc");
    assert!(ping_ok(&c1, "10.77.5.4").ok, "container -> dator");
    assert!(ping_ok(&pc, "10.77.5.1").ok, "dator -> container");
    assert!(ping_ok(&c1, "10.77.5.2").ok, "container -> container");
    assert!(ping_ok(&pc, "10.77.5.3").ok, "dator -> befintlig container");
    let o = run(&[prog, "exec", &c1, "ping", "-c", "1", "-W", "2", "10.77.5.4"]);
    assert!(o.ok, "ping inifrån containern: {}", o.text());
    let o = run(&[prog, "exec", &existing, "ping", "-c", "1", "-W", "2", "10.77.5.1"]);
    assert!(o.ok, "ping inifrån den befintliga containern: {}", o.text());
    // Gatewayen och adressen sattes i containerns namnrymd.
    let o = run(&[prog, "exec", &c1, "ip", "route"]);
    assert!(o.stdout.contains("default via 10.77.5.4"), "{}", o.text());

    // Nedrivning: egna containrar tas bort, den befintliga lämnas igång, inget annat blir kvar.
    let td = b.teardown(&t, false);
    assert!(td.ok, "{}", td.report());
    assert!(
        !exists(e, &c1) && !exists(e, &c2),
        "skapade containrar finns kvar"
    );
    assert!(
        exists(e, &existing) && running(e, &existing),
        "den befintliga ska leva kvar"
    );
    for ns_name in [&c1, &c2, &format!("{p}ex"), &pc] {
        assert!(!netns_exists(ns_name), "namnrymd {ns_name} blev kvar");
    }
    for l in [
        format!("{p}sw"),
        format!("{p}-1"),
        format!("{p}-2"),
        format!("{p}-3"),
        format!("{p}-4"),
    ] {
        assert!(link_gone(&l), "{l} blev kvar");
    }
    // Den befintliga containern har bara loopback kvar (veth-änden togs bort).
    let o = run(&[prog, "exec", &existing, "ip", "-o", "link"]);
    assert!(
        !o.stdout.contains("eth0"),
        "eth0 blev kvar i den befintliga containern: {}",
        o.text()
    );
}

#[test]
fn docker_containers_in_a_lab() {
    if !real("docker_containers_in_a_lab") {
        return;
    }
    engine_test(Engine::Docker);
}

#[test]
fn podman_containers_in_a_lab() {
    if !real("podman_containers_in_a_lab") {
        return;
    }
    engine_test(Engine::Podman);
}

/// En befintlig container som inte kör: bygget misslyckas med ett tydligt fel, ångras helt och
/// containern rörs inte.
fn stopped_test(e: Engine) {
    let p = if e == Engine::Docker { "itsd" } else { "itsp" };
    if !usable(e) {
        return;
    }
    let prog = e.program();
    let name = format!("{p}-stopped");
    let _ = run(&[prog, "rm", "-f", &name]);
    let o = run(&[
        prog,
        "create",
        "--name",
        &name,
        "--network",
        "none",
        IMAGE,
        "sleep",
        "600",
    ]);
    assert!(o.ok, "{}", o.text());
    let _clean = Cleanup(e, vec![name.clone()]);

    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}pc"));
    let ex = node(&mut t, NodeKind::Container, &format!("{p}ex"));
    {
        let n = t.node_mut(ex).unwrap();
        n.container.engine = e;
        n.container.existing = true;
        n.container.name = name.clone();
    }
    cable(
        &mut t,
        (sw, &format!("{p}-1"), None),
        (pc, "eth0", Some("10.77.6.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-2"), None),
        (ex, "eth0", Some("10.77.6.2/24")),
    );
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let state = StateDir::new(p);
    let plan = plan::build_plan(&t, &PlanOptions::detect(None).with_lab(p));
    let mut b = state.backend(p);
    let r = b.apply(&plan, ApplyMode::StopAndRollback);
    assert!(!r.ok);
    assert!(r.report().contains("kör inte"), "{}", r.report());
    assert!(r.created().is_empty(), "{:?}", r.created());
    assert!(!netns_exists(&format!("{p}pc")) && !netns_exists(&format!("{p}ex")));
    assert!(link_gone(&format!("{p}sw")) && link_gone(&format!("{p}-1")));
    assert!(exists(e, &name) && !running(e, &name));
}

#[test]
fn docker_stopped_existing_container_fails_cleanly() {
    if !real("docker_stopped_existing_container_fails_cleanly") {
        return;
    }
    stopped_test(Engine::Docker);
}

#[test]
fn podman_stopped_existing_container_fails_cleanly() {
    if !real("podman_stopped_existing_container_fails_cleanly") {
        return;
    }
    stopped_test(Engine::Podman);
}
