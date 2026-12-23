//! Riktigt test av länkaggregeringen: LACP och aktiv/reserv, i Linuxbryggor
//! och Open vSwitch, och att trafiken fortsätter när en kabel dras ur.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::time::Duration;

use common::*;
use natlabb::bond::{self, BondMode, Member};
use natlabb::model::{NodeKind, Topology};

fn have_bonding() -> bool {
    let _ = run(&["modprobe", "bonding"]);
    let probe = "bdprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(probe, &["ip", "link", "add", "bdx", "type", "bond"]).ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// Kablarnas läge i bondet på `node` (0 = a, 1 = b).
fn members(t: &Topology, node: &str) -> Vec<Member> {
    let g = bond::groups(t)
        .into_iter()
        .find(|g| [g.a, g.b].iter().any(|n| t.node(*n).unwrap().name == node))
        .unwrap();
    let id = if t.node(g.a).unwrap().name == node {
        g.a
    } else {
        g.b
    };
    let name = bond::iface_name(t, id, g.primary());
    let ovs = bond::is_ovs(t, id);
    let argv = if ovs {
        bond::ovs_show_argv(&name)
    } else {
        bond::links_argv(t.node(id).unwrap().netns())
    };
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    if ovs {
        bond::parse_ovs(&o.stdout)
    } else {
        bond::parse_links(&o.stdout, &name)
    }
}

/// Väntar tills bondet har så många aktiva kablar.
fn wait_active(t: &Topology, node: &str, want: usize) -> Vec<Member> {
    let mut last = Vec::new();
    for _ in 0..80 {
        last = members(t, node);
        if last.iter().filter(|m| m.active).count() == want {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{node}: väntade på {want} aktiva kablar: {last:?}");
}

/// Väntar tills en annan kabel än den urdragna är den enda aktiva. Bara antalet
/// räcker inte: i aktiv/reserv är det ett både före och efter bytet.
fn wait_only(t: &Topology, node: &str, pulled: &str) {
    let mut last = Vec::new();
    for _ in 0..80 {
        last = members(t, node);
        if last.iter().all(|m| m.active == (m.name != pulled)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{node}: {pulled} är urdragen men den andra tog inte över: {last:?}");
}

fn ping_soon(from: &str, ip: &str) {
    for _ in 0..40 {
        if ns(from, &["ping", "-c", "1", "-W", "1", ip]).ok {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{from} når inte {ip}");
}

/// pc a - sw1 = sw2 - pc b, med två kablar mellan switcharna.
fn two_switches(p: &str, sw1: NodeKind, sw2: NodeKind, mode: BondMode) -> Topology {
    let mut t = Topology::default();
    let s1 = node(&mut t, sw1, &format!("{p}s1"));
    let s2 = node(&mut t, sw2, &format!("{p}s2"));
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    for i in 1..=2 {
        cable(
            &mut t,
            (s1, &format!("{p}1-{i}"), None),
            (s2, &format!("{p}2-{i}"), None),
        );
    }
    cable(
        &mut t,
        (s1, &format!("{p}-a"), None),
        (a, "eth0", Some("10.74.1.1/24")),
    );
    cable(
        &mut t,
        (s2, &format!("{p}-b"), None),
        (b, "eth0", Some("10.74.1.2/24")),
    );
    bond::set(&mut t, s1, s2, Some(mode)).unwrap();
    t
}

/// Drar ur kablarna en i taget (den på `s1`) och kontrollerar att trafiken går.
fn pull_cables(t: &Topology, p: &str, both_active: usize) {
    let (a, s1) = (format!("{p}a"), format!("{p}s1"));
    ping_soon(&a, "10.74.1.2");
    let m = wait_active(t, &s1, both_active);
    assert_eq!(m.len(), 2, "{m:?}");
    // Den kabel som bär trafiken (i aktiv/reserv den enda aktiva) dras först.
    let first = m.iter().find(|m| m.active).unwrap().name.clone();
    let second = m.iter().find(|m| m.name != first).unwrap().name.clone();
    for pull in [&first, &second] {
        assert!(run(&["ip", "link", "set", pull, "down"]).ok);
        wait_only(t, &s1, pull);
        ping_soon(&a, "10.74.1.2");
        assert!(run(&["ip", "link", "set", pull, "up"]).ok);
        wait_active(t, &s1, both_active);
    }
    // Med båda urdragna går inget igenom.
    for l in [&first, &second] {
        assert!(run(&["ip", "link", "set", l, "down"]).ok);
    }
    assert!(ping_fails(&a, "10.74.1.2"));
}

fn check(p: &str, sw1: NodeKind, sw2: NodeKind) {
    for (mode, both) in [(BondMode::Lacp, 2), (BondMode::ActiveBackup, 1)] {
        eprintln!("{p}: {}", mode.label());
        let t = two_switches(p, sw1, sw2, mode);
        let mut lab = Lab::new();
        lab.apply(&t);
        pull_cables(&t, p, both);
        lab.teardown();
        assert!(link_gone(&format!("{p}1-1")));
        for side in ['a', 'b'] {
            let g = bond::groups(&t)[0].primary();
            assert!(link_gone(&format!("nlbond{g}{side}")));
        }
        assert!(!netns_exists(&format!("{p}a")));
    }
}

#[test]
fn bond_mellan_linuxbryggor() {
    if !real("bond_mellan_linuxbryggor") {
        return;
    }
    if !have_bonding() {
        eprintln!("SKIPPAR bond_mellan_linuxbryggor: kärnan saknar bonding");
        return;
    }
    check("bdl", NodeKind::Switch, NodeKind::Switch);
}

#[test]
fn bond_med_open_vswitch() {
    if !real("bond_med_open_vswitch") {
        return;
    }
    if !have_bonding() || !have_ovs() {
        eprintln!("SKIPPAR bond_med_open_vswitch: bonding eller Open vSwitch saknas");
        return;
    }
    check("bdo", NodeKind::OvsSwitch, NodeKind::OvsSwitch);
    // Open vSwitch och en Linuxbrygga förhandlar LACP med varandra.
    check("bdm", NodeKind::OvsSwitch, NodeKind::Switch);
}

/// En server med två kablar till en switch, och ändringar i ett byggt nät.
#[test]
fn bond_mot_en_dator_och_diff() {
    if !real("bond_mot_en_dator_och_diff") {
        return;
    }
    if !have_bonding() {
        eprintln!("SKIPPAR bond_mot_en_dator_och_diff: kärnan saknar bonding");
        return;
    }
    let mut t = Topology::default();
    let s = node(&mut t, NodeKind::Switch, "bdcsw");
    let srv = node(&mut t, NodeKind::Pc, "bdcs");
    let pc = node(&mut t, NodeKind::Pc, "bdcp");
    cable(&mut t, (pc, "eth0", Some("10.74.2.1/24")), (s, "bdc-pc", None));
    cable(&mut t, (s, "bdc-1", None), (srv, "eth0", Some("10.74.2.2/24")));
    let plain = t.clone();
    cable(&mut t, (s, "bdc-2", None), (srv, "eth1", None));
    bond::set(&mut t, s, srv, Some(BondMode::Lacp)).unwrap();
    let primary = bond::groups(&t)[0].primary();
    let srv_bond = format!("bond{primary}");

    let mut lab = Lab::new();
    lab.apply(&plain);
    ping_soon("bdcp", "10.74.2.2");
    // En andra kabel och ett bond läggs till i det byggda nätet.
    lab.apply_diff(&plain, &t);
    ping_soon("bdcp", "10.74.2.2");
    wait_active(&t, "bdcs", 2);
    let addr = ns("bdcs", &["ip", "-4", "addr", "show", "dev", &srv_bond]);
    assert!(addr.stdout.contains("10.74.2.2/24"), "{}", addr.text());
    assert!(ns("bdcs", &["ip", "link", "set", "eth0", "down"]).ok);
    ping_soon("bdcp", "10.74.2.2");

    // Byte till aktiv/reserv bygger om bondet.
    let mut backup = t.clone();
    bond::set(&mut backup, s, srv, Some(BondMode::ActiveBackup)).unwrap();
    lab.apply_diff(&t, &backup);
    ping_soon("bdcp", "10.74.2.2");
    wait_active(&backup, "bdcs", 1);

    // Tillbaka till en kabel: bondet försvinner och adressen sitter på eth0 igen.
    let mut off = backup.clone();
    bond::set(&mut off, s, srv, None).unwrap();
    let extra = off.links.last().unwrap().id;
    off.remove_link(extra);
    lab.apply_diff(&backup, &off);
    ping_soon("bdcp", "10.74.2.2");
    assert!(!ns("bdcs", &["ip", "link", "show", "dev", &srv_bond]).ok);
}
