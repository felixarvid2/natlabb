//! Riktigt test av 802.1X: en switchport släpper igenom en dator först när den
//! loggat in mot RADIUS-servern med rätt lösenord. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `dx`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{
    Appliance, Dot1x, EapLogin, NodeId, NodeKind, PortSecurity, PortSecurityAction, Topology,
};
use natlabb::{dot1x, portsecurity, services};

const RADIUS: &str = "10.61.0.10";

struct Ids {
    sw: NodeId,
    good: NodeId,
    bad: NodeId,
}

/// En switch med en RADIUS-server och tre datorer: `dxpc` har rätt lösenord,
/// `dxfel` fel och `dxutan` loggar inte in. Alla tre portar kräver 802.1X och
/// har port security.
fn lab() -> (Topology, Ids) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "dxsw");
    let radius = t.add_appliance(Appliance::Radiusserver, [0.0, 0.0]);
    t.node_mut(radius).unwrap().name = "dxradius".into();
    cable(
        &mut t,
        (sw, "v-dxradius", None),
        (radius, "eth0", Some("10.61.0.10/24")),
    );
    let mut ids = Vec::new();
    for (name, addr, password) in [
        ("dxpc", "10.61.0.11/24", Some("annas hemliga ord")),
        ("dxfel", "10.61.0.12/24", Some("fel ord")),
        ("dxutan", "10.61.0.13/24", None),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let port = format!("v-{name}");
        let l = cable(&mut t, (sw, &port, None), (pc, "eth0", Some(addr)));
        let p = end(&mut t, l, sw);
        p.dot1x = true;
        p.port_security = Some(PortSecurity {
            max_macs: 1,
            sticky: true,
            violation: PortSecurityAction::Restrict,
            ..PortSecurity::default()
        });
        end(&mut t, l, pc).eap = password.map(|p| EapLogin {
            identity: "anna".into(),
            password: p.into(),
        });
        ids.push(pc);
    }
    t.node_mut(radius).unwrap().ns.services[0].accounts[0].password = "annas hemliga ord".into();
    t.node_mut(radius).unwrap().ns.services[0].radius_secret = "labbhemlis".into();
    t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
        address: "10.61.0.250/24".into(),
        server: RADIUS.into(),
        secret: "labbhemlis".into(),
        vlan: None,
    });
    let ids = Ids {
        sw,
        good: ids[0],
        bad: ids[1],
    };
    (t, ids)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"))
}

fn logs(ids: &Ids) -> String {
    let sw = dot1x::switch_dir(ids.sw);
    [
        format!("{}/dxradius/s0/log/radius.log", services::RUN_DIR),
        format!("{}/dxradius/s0/error.log", services::RUN_DIR),
        format!("{sw}/auth.log"),
        format!("{sw}/error.log"),
        format!("{sw}/hostapd.log"),
        format!("{}/eth0.log", dot1x::client_dir(ids.good)),
        format!("{}/eth0.log", dot1x::client_dir(ids.bad)),
    ]
    .iter()
    .map(|p| format!("--- {p} ---\n{}\n", read(p)))
    .collect::<String>()
        + &run(&["nft", "list", "ruleset"]).text()
}

/// Pingar tills det går, i högst `secs` sekunder.
fn reaches(from: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if run(&["ip", "netns", "exec", from, "ping", "-c1", "-W1", RADIUS]).ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// Väntar tills pingen slutar gå, i högst `secs` sekunder.
fn closes(from: &str, ip: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if !run(&["ip", "netns", "exec", from, "ping", "-c1", "-W1", ip]).ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// Skickar `signal` till labbets process i pid-filen (bara den).
fn kill_pid_file(path: &str, signal: &str) {
    let pid = read(path);
    let pid = pid.trim();
    assert!(pid.parse::<u32>().is_ok(), "{path}: {pid}");
    let out = run(&["kill", signal, pid]);
    assert!(out.ok, "{}", out.text());
}

/// Väntar tills `path` innehåller `text`.
fn wait_for(path: &str, text: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if read(path).contains(text) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn processes() -> String {
    run(&["pgrep", "-af", "hostapd|wpa_supplicant|freeradius|natlabb-1x"]).stdout
}

#[test]
fn a_port_opens_only_after_login() {
    let test = "a_port_opens_only_after_login";
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !natlabb::radius::installed() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant eller freeradius saknas");
        return;
    }
    let (t, ids) = lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    let status = |i: usize| format!("{}/eap{i}.status", dot1x::switch_dir(ids.sw));
    // Portarna i namnordning: v-dxfel, v-dxpc, v-dxutan.
    let (fel, pc, utan) = (status(0), status(1), status(2));

    assert!(
        reaches("dxpc", 90),
        "rätt lösenord släpps inte in\n{}",
        logs(&ids)
    );
    assert!(wait_for(&pc, "godkänd: anna", 10), "{}", logs(&ids));
    let auth = format!("{}/auth.log", dot1x::switch_dir(ids.sw));
    let radius_log = format!("{}/dxradius/s0/log/radius.log", services::RUN_DIR);
    assert!(wait_for(&radius_log, "Login OK: [anna]", 30), "{}", logs(&ids));
    assert!(
        wait_for(&radius_log, "Login incorrect", 60),
        "fel lösenord syns inte i RADIUS-loggen\n{}",
        logs(&ids)
    );
    assert!(
        ping_fails("dxfel", RADIUS),
        "fel lösenord släpptes in\n{}",
        logs(&ids)
    );
    assert!(
        ping_fails("dxutan", RADIUS),
        "utan inloggning släpptes in\n{}",
        logs(&ids)
    );
    // Inte heller datorerna emellan.
    assert!(ping_fails("dxpc", "10.61.0.13"), "{}", logs(&ids));
    assert!(read(&fel).contains("spärrad"), "{}", read(&fel));
    assert!(read(&utan).contains("spärrad"), "{}", read(&utan));
    assert!(read(&auth).contains("godkänd för anna"), "{}", read(&auth));
    assert!(wait_for(&auth, "inloggningen nekades", 30), "{}", logs(&ids));

    // Port security gäller fortfarande: den inloggade datorns adress är inlärd,
    // den nekades inte.
    let table = run(&[
        "nft",
        "list",
        "table",
        "bridge",
        &portsecurity::table_name(ids.sw),
    ]);
    let mac = ns("dxpc", &["cat", "/sys/class/net/eth0/address"]).stdout;
    let bad_mac = ns("dxfel", &["cat", "/sys/class/net/eth0/address"]).stdout;
    assert!(table.stdout.contains(mac.trim()), "{}", table.text());
    assert!(!table.stdout.contains(bad_mac.trim()), "{}", table.text());

    // Rätt lösenord i ritningen öppnar porten; utan inloggning stängs den.
    let mut t2 = t.clone();
    for l in &mut t2.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node == ids.bad {
                ep.iface.eap.as_mut().unwrap().password = "annas hemliga ord".into();
            }
            if ep.node == ids.good {
                ep.iface.eap = None;
            }
        }
    }
    // Ändringen tar aldrig bort spärren, så porten är inte öppen emellan.
    let plan = natlabb::plan::diff_plan(&t, &t2, &natlabb::plan::PlanOptions::default());
    let table = format!("delete table bridge {}", dot1x::table_name(ids.sw));
    assert!(plan.cmds().all(|c| c.argv.last() != Some(&table)));
    lab.apply_diff(&t, &t2);
    assert!(
        reaches("dxfel", 90),
        "rätt lösenord efter ändring\n{}",
        logs(&ids)
    );
    assert!(
        ping_fails("dxpc", RADIUS),
        "utan inloggning släpptes in\n{}",
        logs(&ids)
    );
    assert!(ping_fails("dxutan", RADIUS), "{}", logs(&ids));

    // En utloggning spärrar porten igen.
    let dir = dot1x::client_dir(ids.bad);
    let out = ns(
        "dxfel",
        &[
            "wpa_cli",
            "-p",
            &format!("{dir}/ctrl-eth0"),
            "-s",
            &dir,
            "-i",
            "eth0",
            "logoff",
        ],
    );
    assert!(out.ok, "{}", out.text());
    assert!(wait_for(&fel, "spärrad", 20), "{}", logs(&ids));
    assert!(
        ping_fails("dxfel", RADIUS),
        "porten är öppen efter utloggning\n{}",
        logs(&ids)
    );

    // Logga in igen och döda hostapd: porten ska stängas.
    let out = ns(
        "dxfel",
        &[
            "wpa_cli",
            "-p",
            &format!("{dir}/ctrl-eth0"),
            "-s",
            &dir,
            "-i",
            "eth0",
            "logon",
        ],
    );
    assert!(out.ok, "{}", out.text());
    assert!(reaches("dxfel", 120), "ny inloggning\n{}", logs(&ids));
    kill_pid_file(&format!("{}/hostapd.pid", dot1x::switch_dir(ids.sw)), "-KILL");
    assert!(
        closes("dxfel", RADIUS, 30),
        "porten är öppen utan hostapd\n{}",
        logs(&ids)
    );
    assert!(wait_for(&fel, "spärrad", 20), "{}", logs(&ids));
    assert!(read(&auth).contains("utloggad"), "{}", read(&auth));

    lab.teardown();
    let left = processes();
    assert!(!left.contains("natlabb"), "processer finns kvar: {left}");
    assert!(!netns_exists(&dot1x::ns_name(ids.sw)));
    assert!(link_gone(&dot1x::mgmt_link(ids.sw)));
    assert!(link_gone(&dot1x::eap_link(ids.sw, 0)));
    let rules = run(&["nft", "list", "ruleset"]).stdout;
    assert!(!rules.contains("natlabb_"), "{rules}");
    assert!(!std::path::Path::new(dot1x::RUN_DIR).exists());
}

/// Mallen "802.1X med RADIUS": `pc1` har rätt lösenord och `pc2` fel.
#[test]
fn the_template_works() {
    let test = "the_template_works";
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !natlabb::radius::installed() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant eller freeradius saknas");
        return;
    }
    let tpl = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "dot1x")
        .unwrap();
    let mut lab = Lab::new();
    lab.apply(&(tpl.build)());
    let server = "10.60.0.10";
    let end = Instant::now() + Duration::from_secs(90);
    while !run(&["ip", "netns", "exec", "pc1", "ping", "-c1", "-W1", server]).ok {
        assert!(Instant::now() < end, "pc1 når inte radius1");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(ping_fails("pc2", server), "pc2 har fel lösenord men släpptes in");
    // Dör vaktslingan utan att hinna stänga går öppningen ut av sig själv.
    let t = (tpl.build)();
    let sw = t.nodes.iter().find(|n| n.name == "br0").unwrap().id;
    kill_pid_file(&format!("{}/watch.pid", dot1x::switch_dir(sw)), "-KILL");
    assert!(
        closes("pc1", server, u64::from(dot1x::LEASE_SECS) + 30),
        "porten är öppen utan vaktslinga"
    );
    lab.teardown();
}
