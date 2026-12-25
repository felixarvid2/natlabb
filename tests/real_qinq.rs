//! Riktigt test av QinQ (802.1ad): två kunder med samma VLAN-nummer genom ett
//! operatörsnät i Linuxbryggor, i Open vSwitch och blandat. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::process::{Command, Stdio};

use common::*;
use natlabb::model::{NodeKind, Topology};
use natlabb::templates;

/// Mallen `qinq` med valda switchtyper och namn med prefix.
fn lab(p: &str, ovs: [bool; 2]) -> Topology {
    let mut t = (templates::all()
        .into_iter()
        .find(|t| t.id == "qinq")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        let i = if n.name == "p2" { 1 } else { 0 };
        if n.kind == NodeKind::Switch && ovs[i] {
            n.kind = NodeKind::OvsSwitch;
        }
        n.name = format!("{p}{}", n.name);
    }
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if e.iface.name != "eth0" {
                e.iface.name = format!("{p}{}", e.iface.name);
            }
        }
    }
    t
}

fn ready(test: &str, ovs: bool) -> bool {
    if !real(test) {
        return false;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR {test}: kärnan saknar 8021q");
        return false;
    }
    if ovs && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch saknas");
        return false;
    }
    if !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR {test}: tcpdump saknas");
        return false;
    }
    true
}

/// Ramarna på trunken medan `ping` körs.
fn capture(dev: &str, ping: impl FnOnce()) -> String {
    let child = Command::new("timeout")
        .args(["20", "tcpdump", "-l", "-e", "-n", "-i", dev, "-c", "12"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dump = listening(child);
    ping();
    dump.text()
}

fn check(p: &str, ovs: [bool; 2]) {
    let t = lab(p, ovs);
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts)
        .cmds()
        .chain(natlabb::plan::teardown_plan(&t).cmds())
    {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);
    let (a1, b1) = (format!("{p}a1"), format!("{p}b1"));
    let ok = ping_ok(&a1, "10.1.10.2");
    assert!(ok.ok, "a1 -> a2: {}", ok.text());
    let ok = ping_ok(&b1, "10.1.10.4");
    assert!(ok.ok, "b1 -> b2: {}", ok.text());
    // Kunderna möts aldrig, fast de delar VLAN och nät.
    assert!(ping_fails(&a1, "10.1.10.3") && ping_fails(&a1, "10.1.10.4"));
    // Kundens fulla ramar går fram med MTU 1504 på trunken.
    let big = ns(
        &a1,
        &[
            "ping",
            "-c",
            "2",
            "-W",
            "2",
            "-s",
            "1472",
            "-M",
            "do",
            "10.1.10.2",
        ],
    );
    assert!(big.ok, "{}", big.text());
    let frames = capture(&format!("{p}p1-p2"), || {
        let _ = ns(&a1, &["ping", "-c", "6", "-i", "0.3", "-W", "2", "10.1.10.2"]);
    });
    assert!(
        frames.contains("0x88a8), length")
            && frames
                .lines()
                .any(|l| l.contains("vlan 100,") && l.contains("vlan 10,")),
        "{frames}"
    );
    lab.teardown();
    for n in ["p1", "p2"] {
        let name = format!("{p}{n}");
        assert!(link_gone(&name) && (!have_ovs() || !ovs_bridge_exists(&name)));
    }
    assert!(!netns_exists(&a1));
}

#[test]
fn qinq_i_linuxbryggor() {
    if ready("qinq_i_linuxbryggor", false) {
        check("ql", [false, false]);
    }
}

#[test]
fn qinq_i_open_vswitch() {
    if ready("qinq_i_open_vswitch", true) {
        check("qo", [true, true]);
    }
}

#[test]
fn qinq_mellan_brygga_och_open_vswitch() {
    if ready("qinq_mellan_brygga_och_open_vswitch", true) {
        check("qm", [false, true]);
    }
}
