//! Riktiga tester av transaktionerna: återställning vid fel, märken, nedrivning som bara
//! rör Nätlabbs egna saker, nytt försök och journal. Körs bara med `NATLABB_REAL=1` som root.

mod common;

use common::*;
use natlabb::backend::{ApplyMode, NetworkBackend, Pos};
use natlabb::journal::Phase;
use natlabb::model::{NodeKind, Topology};
use natlabb::plan::{self, PlanOptions};

/// Linuxswitch `{p}sw` med två datorer. Switchens portar heter `{p}-pa` och `{p}-pb`.
fn lab(p: &str) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(
        &mut t,
        (sw, &format!("{p}-pa"), None),
        (a, "eth0", Some("192.168.121.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-pb"), None),
        (b, "eth0", Some("192.168.121.2/24")),
    );
    t
}

fn opts(lab: &str) -> PlanOptions {
    PlanOptions::detect(None).with_lab(lab)
}

fn nothing_left(p: &str) -> bool {
    !netns_exists(&format!("{p}a"))
        && !netns_exists(&format!("{p}b"))
        && link_gone(&format!("{p}sw"))
        && link_gone(&format!("{p}-pa"))
        && link_gone(&format!("{p}-pb"))
}

#[test]
fn it_rollback_after_midbuild_failure_removes_everything() {
    if !real("it_rollback_after_midbuild_failure_removes_everything") {
        return;
    }
    let t = lab("itr");
    let state = StateDir::new("itr");
    let mut foreign = Foreign::new();
    // Ett främmande kort har samma namn som switchens andra port: kabeln till itrb kan inte skapas.
    foreign.link("itr-pb", "bridge");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let plan = plan::build_plan(&t, &opts("itr"));
    let mut b = state.backend("itr");
    let r = b.apply(&plan, ApplyMode::StopAndRollback);

    assert!(!r.ok, "bygget skulle misslyckas");
    let (si, _, err) = r.failed_at.clone().unwrap();
    assert_eq!(r.title(si), "Kablar");
    assert!(err.contains("File exists") || err.contains("exists"), "{err}");
    assert!(!r.rolled_back.is_empty());
    assert!(
        r.created().is_empty(),
        "allt som skapades ska vara ångrat: {:?}",
        r.created()
    );
    // Allt Nätlabb skapade är borta ...
    assert!(!netns_exists("itra") && !netns_exists("itrb"));
    assert!(link_gone("itrsw") && link_gone("itr-pa"));
    // ... men det främmande kortet rördes inte.
    assert!(link_exists("itr-pb"));
    assert_eq!(alias_of(None, "itr-pb").as_deref(), Some(""));

    // Journalen visar felet och ångrandet.
    let run = state.journal("itr").last_run().unwrap();
    assert_eq!(run.failed_at().map(|f| f.0), Some(si));
    assert!(run.undone() >= 3, "{}", run.summary());
    assert!(run.entries.iter().any(|e| e.phase == Phase::Undo));
    assert!(state.journal("itr").owned().is_empty());
    assert!(r.report().contains("Kablar"));
}

#[test]
fn it_foreign_bridge_with_same_name_aborts_cleanly_and_is_never_torn_down() {
    if !real("it_foreign_bridge_with_same_name_aborts_cleanly_and_is_never_torn_down") {
        return;
    }
    let t = lab("itb");
    let state = StateDir::new("itb");
    let mut foreign = Foreign::new();
    foreign.link("itbsw", "bridge");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let mut b = state.backend("itb");

    // Förhandsgranskningen varnar redan innan något körs.
    let owners = b.owners(&t);
    let pv = natlabb::preview::preview(None, &t, &opts("itb"), None, Some(&owners));
    assert!(
        pv.risks
            .iter()
            .any(|r| r.level == natlabb::preview::RiskLevel::Danger && r.text.contains("itbsw finns redan")),
        "{:?}",
        pv.risks
    );
    assert!(pv.needs_confirmation);

    let r = b.apply(&pv.plan, ApplyMode::StopAndRollback);
    assert!(!r.ok);
    assert_eq!(r.title(r.failed_at.as_ref().unwrap().0), "Switchar och bryggor");
    assert!(
        !netns_exists("itba") && !netns_exists("itbb"),
        "namnrymderna ångras"
    );
    assert!(link_exists("itbsw"), "den främmande bryggan finns kvar");

    // Nedrivning (utan force) lämnar den främmande bryggan.
    let down = b.teardown(&t, false);
    assert!(link_exists("itbsw"));
    assert!(
        down.skipped
            .iter()
            .any(|s| s.reason.contains("itbsw finns men skapades inte av Nätlabb")),
        "{:?}",
        down.skipped
    );
    // Med force rivs den (för labb utan märken).
    b.teardown(&t, true);
    assert!(link_gone("itbsw"));
}

#[test]
fn it_foreign_ovs_bridge_with_same_name_is_not_taken_over() {
    if !real("it_foreign_ovs_bridge_with_same_name_is_not_taken_over") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR: Open vSwitch saknas");
        return;
    }
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "itov");
    let a = node(&mut t, NodeKind::Pc, "itova");
    cable(
        &mut t,
        (sw, "itov-pa", None),
        (a, "eth0", Some("192.168.122.1/24")),
    );
    let state = StateDir::new("itov");
    let mut foreign = Foreign::new();
    foreign.ovs_bridge("itov");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let mut b = state.backend("itov");
    let r = b.apply(&plan::build_plan(&t, &opts("itov")), ApplyMode::StopAndRollback);
    assert!(!r.ok, "OVS-bryggan finns redan och ska inte tas över");
    assert!(ovs_bridge_exists("itov"));
    assert!(!netns_exists("itova"));
    let down = b.teardown(&t, false);
    assert!(ovs_bridge_exists("itov"), "främmande OVS-brygga ska ligga kvar");
    assert!(
        down.skipped.iter().any(|s| s.reason.contains("OVS-brygga itov")),
        "{:?}",
        down.skipped
    );
}

#[test]
fn it_markers_are_set_and_teardown_removes_only_marked() {
    if !real("it_markers_are_set_and_teardown_removes_only_marked") {
        return;
    }
    let t = lab("itm");
    let state = StateDir::new("itm");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let mut b = state.backend("itm");
    let r = b.apply(&plan::build_plan(&t, &opts("itm")), ApplyMode::StopAndRollback);
    assert!(r.ok, "{}", r.report());
    assert!(ping_ok("itma", "192.168.121.2").ok);

    // Märken: bryggan, switchportarna (värdens ände av kablarna) och namnrymdernas lo.
    assert_eq!(alias_of(None, "itmsw").as_deref(), Some("natlabb:itm"));
    assert_eq!(alias_of(None, "itm-pa").as_deref(), Some("natlabb:itm"));
    assert_eq!(alias_of(Some("itma"), "lo").as_deref(), Some("natlabb:itm"));
    assert!(
        run(&["ip", "-d", "link", "show", "itmsw"])
            .stdout
            .contains("alias natlabb:itm")
    );

    // Avläsningen känner igen dem.
    let o = b.owners(&t);
    use natlabb::backend::Ownership;
    use natlabb::plan::{ResKind, Resource};
    assert_eq!(
        o.ownership(&Resource::new(ResKind::Bridge, "itmsw", None)),
        Ownership::Ours
    );
    assert_eq!(o.namespace("itma"), Ownership::Ours);
    assert_eq!(
        o.ownership(&Resource::new(ResKind::Bridge, "finns-inte", None)),
        Ownership::Missing
    );

    let down = b.teardown(&t, false);
    assert!(down.ok && down.skipped.is_empty(), "{}", down.report());
    assert!(nothing_left("itm"));
    assert!(state.journal("itm").owned().is_empty());
}

#[test]
fn it_ovs_markers_and_unmarked_lab_needs_force() {
    if !real("it_ovs_markers_and_unmarked_lab_needs_force") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR: Open vSwitch saknas");
        return;
    }
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "itn-ov");
    let a = node(&mut t, NodeKind::Pc, "itna");
    cable(
        &mut t,
        (sw, "itn-pa", None),
        (a, "eth0", Some("192.168.123.1/24")),
    );
    let state = StateDir::new("itn");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let mut b = state.backend("itn");
    let r = b.apply(&plan::build_plan(&t, &opts("itn")), ApplyMode::StopAndRollback);
    assert!(r.ok, "{}", r.report());
    let ids = run(&["ovs-vsctl", "get", "bridge", "itn-ov", "external_ids"]).stdout;
    assert!(ids.contains("natlabb"), "{ids}");
    let ids = run(&["ovs-vsctl", "get", "port", "itn-pa", "external_ids"]).stdout;
    assert!(ids.contains("natlabb"), "{ids}");
    let down = b.teardown(&t, false);
    assert!(down.ok && down.skipped.is_empty(), "{}", down.report());
    assert!(!ovs_bridge_exists("itn-ov") && !netns_exists("itna"));

    // Ett labb byggt utan märken (som av 0.4.0): vanlig nedrivning lämnar allt, --force river.
    let t2 = lab("itu");
    let mut lab_guard2 = Lab::new();
    lab_guard2.topos_register(&t2);
    let plain = PlanOptions {
        mark: None,
        ..PlanOptions::detect(None)
    };
    let mut b2 = state.backend("itu-old");
    // Ingen journal för det här labbet: bygg med en tom journal.
    let r = b2.apply(&plan::build_plan(&t2, &plain), ApplyMode::StopAndRollback);
    assert!(r.ok, "{}", r.report());
    let mut fresh = state.backend("itu-fresh");
    let down = fresh.teardown(&t2, false);
    assert!(
        netns_exists("itua") && link_exists("itusw"),
        "omärkt labb ska ligga kvar utan --force"
    );
    assert!(!down.skipped.is_empty());
    let down = fresh.teardown(&t2, true);
    assert!(down.skipped.is_empty());
    assert!(nothing_left("itu"));
}

#[test]
fn it_resume_after_fixing_the_cause() {
    if !real("it_resume_after_fixing_the_cause") {
        return;
    }
    let t = lab("itz");
    let state = StateDir::new("itz");
    let mut foreign = Foreign::new();
    foreign.link("itz-pb", "bridge");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&t);
    let plan = plan::build_plan(&t, &opts("itz"));
    let mut b = state.backend("itz");
    let r = b.apply(&plan, ApplyMode::StopAndKeep);
    assert!(!r.ok && r.rolled_back.is_empty());
    let (si, ci, _) = r.failed_at.clone().unwrap();
    // Det som hann byggas ligger kvar.
    assert!(netns_exists("itza") && netns_exists("itzb") && link_exists("itzsw"));
    let run = state.journal("itz").last_run().unwrap();
    assert_eq!(run.failed_at(), Some((si, ci)));
    assert_eq!(run.undone(), 0);

    // Orsaken åtgärdas och journalen säger var det ska fortsätta.
    foreign.remove_link("itz-pb");
    let (rs, rc) = state.journal("itz").last_run().unwrap().failed_at().unwrap();
    let r2 = b.resume(&plan, Pos { step: rs, cmd: rc }, ApplyMode::StopAndRollback);
    assert!(r2.ok, "{}", r2.report());
    assert!(ping_ok("itza", "192.168.121.2").ok);
    assert_eq!(r2.done.len(), plan.cmds().count());
    let run = state.journal("itz").last_run().unwrap();
    assert!(run.ok());
    assert_eq!(run.header.kind, natlabb::journal::RunKind::Resume);

    let down = b.teardown(&t, false);
    assert!(down.ok && down.skipped.is_empty(), "{}", down.report());
    assert!(nothing_left("itz"));
}

#[test]
fn it_failed_diff_restores_the_old_network() {
    if !real("it_failed_diff_restores_the_old_network") {
        return;
    }
    let old = lab("itd");
    let state = StateDir::new("itd");
    let mut lab_guard = Lab::new();
    lab_guard.topos_register(&old);
    let mut b = state.backend("itd");
    let r = b.apply(&plan::build_plan(&old, &opts("itd")), ApplyMode::StopAndRollback);
    assert!(r.ok, "{}", r.report());
    assert!(ping_ok("itda", "192.168.121.2").ok);

    // Ny version: itda får en ny adress (kabeln byggs om) och en ny dator itdc kopplas på med ett
    // portnamn som är upptaget av ett främmande kort, så uppdateringen faller efter att kabeln byggts om.
    let mut foreign = Foreign::new();
    foreign.link("itd-pc", "bridge");
    let mut new = old.clone();
    let la = new.links[0].id;
    let pc_a = new.nodes[1].id;
    end(&mut new, la, pc_a).addrs = vec!["192.168.121.9/24".into()];
    let sw = new.nodes[0].id;
    let c = node(&mut new, NodeKind::Pc, "itdc");
    cable(
        &mut new,
        (sw, "itd-pc", None),
        (c, "eth0", Some("192.168.121.3/24")),
    );
    lab_guard.topos_register(&new);
    let diff = plan::diff_plan(&old, &new, &opts("itd"));
    let pv = natlabb::preview::preview(Some(&old), &new, &opts("itd"), None, None);
    assert!(pv.needs_confirmation, "kabeln byggs om, alltså tas något bort");
    let r = b.apply(&diff, ApplyMode::StopAndRollback);
    assert!(!r.ok && r.restored, "{}", r.report());
    // Det gamla nätet fungerar som förut: gamla adressen, ingen ny dator.
    assert!(!netns_exists("itdc"));
    let addrs = ns("itda", &["ip", "-o", "addr", "show", "dev", "eth0"]).stdout;
    assert!(
        addrs.contains("192.168.121.1/24") && !addrs.contains("192.168.121.9"),
        "{addrs}"
    );
    assert!(
        ping_ok("itda", "192.168.121.2").ok,
        "gamla nätet ska fungera efter återställningen"
    );
    assert!(ping_ok("itdb", "192.168.121.1").ok);
    // Den återskapade kabeln är märkt som Nätlabbs.
    assert_eq!(alias_of(None, "itd-pa").as_deref(), Some("natlabb:itd"));
    assert!(foreign.links_exist());
}
