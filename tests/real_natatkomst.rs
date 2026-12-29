//! Riktigt test av nätåtkomst efter användare: mallen `natatkomst` i en
//! Linuxbrygga och i Open vSwitch (kärnans dataväg och användarläge). Rätt VLAN
//! och adress för varje användare, MAC-inloggning, gäst-VLAN, fel lösenord,
//! okänd MAC-adress, lager 2 mellan VLAN, utloggning, urdragen kabel och en
//! vakt som dör. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeId, NodeKind, Topology};
use natlabb::{dhcp, dot1x, radius, rstpd};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

/// Portarna i namnordning: det numret har porten i switchens lägesfiler.
const ANSTALLD: usize = 0;
const ELEV: usize = 1;
const OKAND: usize = 2;
const SKRIVARE: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    Linux,
    Ovs,
    OvsUserspace,
}

fn template(kind: Switch) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "natatkomst")
        .unwrap()
        .build)();
    if kind != Switch::Linux {
        let sw = id(&t, "sw1");
        t.node_mut(sw).unwrap().kind = NodeKind::OvsSwitch;
    }
    t
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Ändrar datorns ände av kabeln.
fn pc(t: &mut Topology, name: &str, change: impl FnOnce(&mut natlabb::model::Iface)) {
    let node = id(t, name);
    let link = t.links_of(node).next().unwrap().id;
    change(end(t, link, node));
}

fn run_ns(name: &str, argv: &[&str]) {
    let out = ns(name, argv);
    assert!(out.ok, "{argv:?}: {}", out.text());
}

fn address(name: &str) -> String {
    ns(name, &["ip", "-4", "-o", "addr", "show", "dev", "eth0"]).stdout
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Vaktens filer och DHCP-klienternas läge, för felsökning.
fn logs(t: &Topology) -> String {
    let sw = id(t, "sw1");
    let dir = dot1x::switch_dir(sw);
    let mut out = String::new();
    for f in ["auth.log", "error.log", "hostapd.log"] {
        out.push_str(&format!("--- {f}\n{}", read(&format!("{dir}/{f}"))));
    }
    for i in 0..4 {
        out.push_str(&format!("--- eap{i}\n{}", read(&format!("{dir}/eap{i}.status"))));
    }
    let elev = id(t, "elev1");
    let client = dot1x::client_dir(elev);
    out.push_str(&format!("--- elev wpa\n{}", read(&format!("{client}/eth0.log"))));
    out.push_str(
        &run(&[
            "ip",
            "netns",
            "exec",
            "elev1",
            "wpa_cli",
            "-p",
            &format!("{client}/ctrl-eth0"),
            "-s",
            &client,
            "-i",
            "eth0",
            "status",
        ])
        .text(),
    );
    out.push_str(&run(&["ip", "-d", "link", "show", "v-elev1"]).stdout);
    out.push_str(&run(&["bridge", "vlan", "show"]).stdout);
    out.push_str(&run(&["nft", "list", "ruleset"]).stdout);
    for pc in ["anstalld1", "elev1", "skrivare1", "okand1"] {
        out.push_str(&format!("{pc}: {}", address(pc)));
    }
    out
}

/// Väntar tills villkoret gäller, annars panik med loggarna.
fn until(t: &Topology, what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !ok() {
        assert!(Instant::now() < end, "{what}\n{}", logs(t));
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn gets(t: &Topology, name: &str, vlan: u16) {
    let prefix = format!("192.168.{vlan}.");
    until(t, &format!("{name} får ingen adress i VLAN {vlan}"), 60, || {
        address(name).contains(&prefix)
    });
    let gateway = format!("{prefix}1");
    until(t, &format!("{name} når inte routern i VLAN {vlan}"), 30, || {
        ping_ok(name, &gateway).ok
    });
}

fn status(t: &Topology, port: usize) -> String {
    read(&format!("{}/eap{port}.status", dot1x::switch_dir(id(t, "sw1"))))
}

fn waits_for_status(t: &Topology, port: usize, needle: &str, secs: u64) {
    until(t, &format!("eap{port} säger inte {needle}"), secs, || {
        status(t, port).contains(needle)
    });
}

/// Portens VLAN så som switchen har det just nu.
fn port_vlan(kind: Switch, port: &str) -> String {
    if kind == Switch::Linux {
        run(&["bridge", "vlan", "show", "dev", port]).stdout
    } else {
        run(&["ovs-vsctl", "get", "port", port, "tag"]).stdout
    }
}

fn in_vlan(kind: Switch, port: &str, vlan: u16) -> bool {
    let shown = port_vlan(kind, port);
    shown.split_whitespace().any(|w| w == vlan.to_string().as_str())
}

fn wpa(t: &Topology, name: &str, command: &str) {
    let dir = dot1x::client_dir(id(t, name));
    let ctrl = format!("{dir}/ctrl-eth0");
    run_ns(name, &["wpa_cli", "-p", &ctrl, "-s", &dir, "-i", "eth0", command]);
}

fn kill_pid_file(path: &str, signal: &str) {
    let pid = read(path).trim().to_string();
    assert!(!pid.is_empty(), "{path} saknas");
    assert!(run(&["kill", signal, &pid]).ok);
}

/// `elev1` (VLAN 20) tar en adress i VLAN 10:s nät: utan lager 2 till VLAN 10
/// får den ändå inga svar.
fn no_layer_two(t: &Topology) {
    let other = address("anstalld1")
        .split_whitespace()
        .find(|w| w.starts_with("192.168.10."))
        .and_then(|a| a.split('/').next())
        .unwrap()
        .to_string();
    run_ns(
        "elev1",
        &["ip", "addr", "add", "192.168.10.200/24", "dev", "eth0"],
    );
    assert!(ping_fails("elev1", &other), "VLAN 20 når VLAN 10\n{}", logs(t));
    let neigh = ns("elev1", &["ip", "neigh", "show", &other]).stdout;
    assert!(!neigh.contains("lladdr"), "ARP går mellan VLAN: {neigh}");
    run_ns(
        "elev1",
        &["ip", "addr", "del", "192.168.10.200/24", "dev", "eth0"],
    );
}

fn access_by_user(test: &str, kind: Switch) {
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !radius::installed() || dhcp::installed_client().is_none() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant, freeradius eller en DHCP-klient saknas");
        return;
    }
    if kind != Switch::Linux && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch saknas");
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR {test}: kärnan saknar 8021q");
        return;
    }
    rstpd::set_exe(Path::new(BIN));
    let t = template(kind);
    let mut lab = Lab::new();
    lab.opts.ovs_userspace |= kind == Switch::OvsUserspace;
    lab.apply(&t);
    let sw = id(&t, "sw1");

    // Var och en i sitt nät: användarens VLAN, MAC-listans VLAN och gäst-VLAN.
    gets(&t, "anstalld1", 10);
    gets(&t, "elev1", 20);
    gets(&t, "skrivare1", 30);
    gets(&t, "okand1", 99);
    waits_for_status(&t, ANSTALLD, "godkänd: anna", 10);
    assert!(status(&t, ANSTALLD).contains("802.1X, VLAN 10"), "{}", logs(&t));
    assert!(status(&t, ELEV).contains("VLAN 20"), "{}", logs(&t));
    assert!(status(&t, SKRIVARE).contains("MAB, VLAN 30"), "{}", logs(&t));
    assert!(status(&t, OKAND).contains("gäst:"), "{}", logs(&t));
    assert!(
        in_vlan(kind, "v-anstalld1", 10),
        "{}",
        port_vlan(kind, "v-anstalld1")
    );
    assert!(in_vlan(kind, "v-okand1", 99), "{}", port_vlan(kind, "v-okand1"));
    no_layer_two(&t);

    // Utloggning: spärrad och portens eget VLAN igen.
    wpa(&t, "anstalld1", "logoff");
    waits_for_status(&t, ANSTALLD, "spärrad", 30);
    assert!(
        !in_vlan(kind, "v-anstalld1", 10),
        "{}",
        port_vlan(kind, "v-anstalld1")
    );
    until(&t, "porten är öppen efter utloggning", 20, || {
        ping_fails("anstalld1", "192.168.10.1")
    });
    wpa(&t, "anstalld1", "logon");
    waits_for_status(&t, ANSTALLD, "VLAN 10", 90);
    gets(&t, "anstalld1", 10);

    // Urdragen kabel och sedan isatt igen.
    run_ns("elev1", &["ip", "link", "set", "eth0", "down"]);
    waits_for_status(&t, ELEV, "spärrad", 30);
    assert!(!in_vlan(kind, "v-elev1", 20), "{}", port_vlan(kind, "v-elev1"));
    run_ns("elev1", &["ip", "link", "set", "eth0", "up"]);
    waits_for_status(&t, ELEV, "VLAN 20", 120);
    gets(&t, "elev1", 20);

    // Fel lösenord spärrar, och en MAC-adress utanför listan blir gäst.
    let mut t2 = t.clone();
    pc(&mut t2, "elev1", |i| {
        i.eap.as_mut().unwrap().password = "fel ord".into()
    });
    pc(&mut t2, "skrivare1", |i| i.mac = "02:00:00:00:00:31".into());
    lab.apply_diff(&t, &t2);
    let auth = format!("{}/auth.log", dot1x::switch_dir(sw));
    gets(&t2, "skrivare1", 99);
    waits_for_status(&t2, SKRIVARE, "gäst:", 30);
    until(&t2, "den nekade inloggningen loggas inte", 90, || {
        read(&auth).contains("nekades")
    });
    assert!(status(&t2, ELEV).contains("spärrad"), "{}", logs(&t2));
    assert!(ping_fails("elev1", "192.168.20.1"), "{}", logs(&t2));
    gets(&t2, "anstalld1", 10);

    // Med nekad-VLAN hamnar den nekade där.
    let mut t3 = t2.clone();
    let port = t3.links_of(id(&t3, "elev1")).next().map(|l| l.id).unwrap();
    end(&mut t3, port, sw).nac.as_mut().unwrap().fail_vlan = Some(99);
    lab.apply_diff(&t2, &t3);
    waits_for_status(&t3, ELEV, "nekad-VLAN:", 90);
    assert!(in_vlan(kind, "v-elev1", 99), "{}", port_vlan(kind, "v-elev1"));

    // Dör vakten utan att hinna stänga går öppningen ut av sig själv.
    gets(&t3, "anstalld1", 10);
    kill_pid_file(&format!("{}/watch.pid", dot1x::switch_dir(sw)), "-KILL");
    until(
        &t3,
        "porten är öppen utan vakt",
        u64::from(dot1x::LEASE_SECS) + 30,
        || ping_fails("anstalld1", "192.168.10.1"),
    );

    lab.teardown();
    assert!(!netns_exists(&dot1x::ns_name(sw)));
    assert!(link_gone(&dot1x::mgmt_link(sw)));
    let rules = run(&["nft", "list", "ruleset"]).stdout;
    assert!(!rules.contains("natlabb_1x_"), "{rules}");
    assert!(!Path::new(dot1x::RUN_DIR).exists());
    let left = run(&["pgrep", "-af", "nac-vakt run"]).stdout;
    assert!(left.trim().is_empty(), "vakten kör kvar: {left}");
}

#[test]
fn linux_bridge_access_by_user() {
    access_by_user("linux_bridge_access_by_user", Switch::Linux);
}

#[test]
fn open_vswitch_access_by_user() {
    access_by_user("open_vswitch_access_by_user", Switch::Ovs);
}

#[test]
fn open_vswitch_userspace_access_by_user() {
    access_by_user("open_vswitch_userspace_access_by_user", Switch::OvsUserspace);
}
