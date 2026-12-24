//! Ögonblicksbilder på riktigt: bygg, spara, ändra en rutt och dra ur en kabel, se att
//! jämförelsen nämner just det, återställ och bygg om till en tom jämförelse.
//! Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::process::Command;
use std::time::Duration;

use common::*;
use natlabb::model::{NodeKind, Route, Topology};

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

/// Raderna i jämförelsen som `enhet: text`, utan upplysningar.
fn diff(file: &str, a: &str, state: &std::path::Path) -> Vec<String> {
    let o = natlabb(&["snapshot", "diff", file, a], state);
    assert!(o.ok, "{}", o.text());
    let mut device = String::new();
    let mut v = Vec::new();
    for l in o.stdout.lines() {
        if let Some(l) = l.strip_prefix("  ") {
            v.push(format!("{device}: {l}"));
        } else if !l.starts_with("Obs:") && l != "Inga skillnader." {
            device = l.to_string();
        }
    }
    v
}

/// Väntar tills jämförelsen är den väntade (länkar tar en stund att komma upp).
fn expect(file: &str, a: &str, want: &[&str], state: &std::path::Path) {
    let mut got = Vec::new();
    for _ in 0..30 {
        got = diff(file, a, state);
        if got == want {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(got, want);
}

/// Två datorer och en router på en switch av typen `kind`, med en statisk rutt
/// och en nft-regel med räknare på routern.
fn lab(kind: NodeKind, p: &str, net: u8) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, &format!("{p}sw"));
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    for (n, port, host) in [(a, "pa", 1), (b, "pb", 2), (r, "pr", 3)] {
        cable(
            &mut t,
            (sw, &format!("{p}-{port}"), None),
            (n, "eth0", Some(&format!("192.168.{net}.{host}/24"))),
        );
    }
    let ns = &mut t.node_mut(r).unwrap().ns;
    ns.routes.push(Route {
        dest: "10.99.0.0/24".into(),
        via: format!("192.168.{net}.1"),
        dev: String::new(),
        vrf: String::new(),
    });
    ns.nft = "table inet itsn {\n chain in {\n  type filter hook input priority 0;\n  icmp type echo-request counter accept\n }\n}"
        .into();
    t
}

#[test]
fn it_snapshot_names_exactly_the_changes_and_restores() {
    if !real("it_snapshot_names_exactly_the_changes_and_restores") {
        return;
    }
    let state = StateDir::new("itsn");
    let t = lab(NodeKind::Switch, "itsn", 231);
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let s = &state.0;

    let o = natlabb(&["apply", f, "--yes"], s);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itsna", "192.168.231.3").ok);
    let o = natlabb(&["snapshot", "save", f, "före"], s);
    assert!(o.ok, "{}", o.text());
    let o = natlabb(&["snapshot", "list", f], s);
    assert!(
        o.stdout.contains("före") && o.stdout.contains("ja"),
        "{}",
        o.text()
    );
    // Trafik, räknare och grannar räknas inte.
    assert!(ping_ok("itsna", "192.168.231.2").ok);
    assert!(ping_ok("itsnb", "192.168.231.3").ok);
    expect(f, "före", &[], s);

    // Någon ändrar för hand: rutten på routern och kabeln till b.
    let o = ns(
        "itsnr",
        &["ip", "route", "replace", "10.99.0.0/24", "via", "192.168.231.2"],
    );
    assert!(o.ok, "{}", o.text());
    assert!(ns("itsnb", &["ip", "link", "set", "eth0", "down"]).ok);
    let changed = [
        "itsnb: eth0 har stängts av (länken är nere)",
        "itsnr: rutten 10.99.0.0/24 går nu via 192.168.231.2 i stället för via 192.168.231.1",
    ];
    expect(f, "före", &changed, s);

    // Ritningen var oförändrad: riv och bygg om. Nya MAC-adresser räknas inte.
    let o = natlabb(&["snapshot", "restore", f, "före"], s);
    assert!(o.ok && o.stdout.contains("redan som"), "{}", o.text());
    assert!(natlabb(&["teardown", f], s).ok);
    let o = natlabb(&["apply", f, "--yes"], s);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itsna", "192.168.231.2").ok);
    expect(f, "före", &[], s);

    // Samma ändringar i ritningen, byggda med skillnaden.
    let mut t2 = t.clone();
    t2.nodes[3].ns.routes[0].via = "192.168.231.2".into();
    t2.links[1].b.iface.up = false;
    let old = state.0.join("gammal.json");
    t.save(&old).unwrap();
    t2.save(&file).unwrap();
    let o = natlabb(&["apply", f, "--from", old.to_str().unwrap(), "--yes"], s);
    assert!(o.ok, "{}", o.text());
    let got = diff(f, "före", s);
    for want in [
        "itsnb: ritningen: eth0 är nu avstängd",
        "itsnr: ritningen: rutten 10.99.0.0/24 går nu via 192.168.231.2 i stället för via 192.168.231.1",
        "itsnb: eth0 har stängts av (länken är nere)",
        "itsnr: rutten 10.99.0.0/24 går nu via 192.168.231.2 i stället för via 192.168.231.1",
    ] {
        assert!(got.iter().any(|l| l == want), "{want} saknas: {got:?}");
    }
    assert_eq!(got.len(), 4, "{got:?}");

    // Återställ och bygg skillnaden: inga skillnader kvar.
    let o = natlabb(&["snapshot", "restore", f, "före", "--apply", "--yes"], s);
    assert!(o.ok, "{}", o.text());
    assert_eq!(Topology::load(&file).unwrap(), t);
    assert!(ping_ok("itsna", "192.168.231.2").ok);
    expect(f, "före", &[], s);
    let o = natlabb(&["snapshot", "list", f], s);
    assert!(o.stdout.contains("före återställning"), "{}", o.text());

    let o = natlabb(&["snapshot", "delete", f, "före"], s);
    assert!(o.ok, "{}", o.text());
    assert!(!natlabb(&["snapshot", "diff", f, "före"], s).ok);
    let o = natlabb(&["teardown", f], s);
    assert!(o.ok, "{}", o.text());
    assert!(!netns_exists("itsna") && link_gone("itsnsw"));
}

#[test]
fn it_snapshot_open_vswitch_rebuild_is_equal() {
    if !real("it_snapshot_open_vswitch_rebuild_is_equal") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR it_snapshot_open_vswitch_rebuild_is_equal: Open vSwitch saknas");
        return;
    }
    let state = StateDir::new("itso");
    let t = lab(NodeKind::OvsSwitch, "itso", 232);
    let file = state.0.join("lab.json");
    t.save(&file).unwrap();
    let f = file.to_str().unwrap();
    let mut guard = Lab::new();
    guard.topos_register(&t);
    let s = &state.0;

    let o = natlabb(&["apply", f, "--yes"], s);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itsoa", "192.168.232.3").ok);
    let o = natlabb(&["snapshot", "save", f, "ovs"], s);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itsoa", "192.168.232.2").ok);
    expect(f, "ovs", &[], s);
    assert!(natlabb(&["teardown", f], s).ok);
    let o = natlabb(&["apply", f, "--yes"], s);
    assert!(o.ok, "{}", o.text());
    assert!(ping_ok("itsoa", "192.168.232.2").ok);
    expect(f, "ovs", &[], s);
    let o = natlabb(&["teardown", f], s);
    assert!(o.ok, "{}", o.text());
}
