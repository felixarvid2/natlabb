//! Riktigt test av 802.1X: en switchport släpper igenom en dator först när den
//! loggat in mot RADIUS-servern med rätt lösenord, i en Linuxbrygga och i Open
//! vSwitch (kärnans dataväg och användarläge). Körs bara med `NATLABB_REAL=1`
//! som root (se `common::real`). Namnen har prefixet `dx`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{
    Appliance, Dot1x, EapLogin, NodeId, NodeKind, PortSecurity, PortSecurityAction, Topology, VlanMode,
};
use natlabb::{dot1x, portsecurity, services};

const RADIUS: &str = "10.61.0.10";

struct Ids {
    sw: NodeId,
    good: NodeId,
    bad: NodeId,
}

/// Vilken switch testet bygger.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    Linux,
    /// Kärnans dataväg, med RSTP och alla portar och managementen i VLAN 10.
    Ovs,
    OvsUserspace,
}

impl Switch {
    fn kind(self) -> NodeKind {
        match self {
            Switch::Linux => NodeKind::Switch,
            _ => NodeKind::OvsSwitch,
        }
    }

    fn vlan(self) -> Option<u16> {
        (self == Switch::Ovs).then_some(10)
    }
}

/// En switch med en RADIUS-server och tre datorer: `dxpc` har rätt lösenord,
/// `dxfel` fel och `dxutan` loggar inte in. Alla tre portar kräver 802.1X och
/// har port security.
fn lab(kind: Switch) -> (Topology, Ids) {
    let mut t = Topology::default();
    let sw = node(&mut t, kind.kind(), "dxsw");
    if kind == Switch::Ovs {
        let s = &mut t.node_mut(sw).unwrap().switch;
        s.stp = true;
        s.rstp = true;
    }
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
        vlan: kind.vlan(),
    });
    if let Some(v) = kind.vlan() {
        for l in &mut t.links {
            for ep in [&mut l.a, &mut l.b] {
                if ep.node == sw {
                    ep.iface.vlan = VlanMode::Access(v);
                }
            }
        }
    }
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
        + &run(&["ovs-ofctl", "dump-flows", "dxsw"]).text()
        + &run(&["ovs-vsctl", "show"]).text()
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

/// Fångar ramarna som kommer in i `name` (utom EAPOL) medan `send` körs.
fn captured(name: &str, filter: &str, send: impl FnOnce()) -> String {
    let child = Command::new("ip")
        .args([
            "netns", "exec", name, "timeout", "12", "tcpdump", "-nn", "-e", "-l", "-Q", "in", "-i", "eth0",
        ])
        .arg(format!("not ether proto 0x888e and ({filter})"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(4));
    send();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("listening on eth0"), "tcpdump startade inte: {err}");
    // tcpdump skriver en tom rad när det avbryts.
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn mac_of(name: &str) -> String {
    ns(name, &["cat", "/sys/class/net/eth0/address"])
        .stdout
        .trim()
        .to_string()
}

/// Skickar broadcast och unicast till en adress switchen aldrig lärt sig (och
/// som den därför flödar till alla portar).
fn flood(from: &str) {
    ns(from, &["ping", "-b", "-c2", "-W1", "10.61.0.255"]);
    ns(
        from,
        &[
            "ip",
            "neigh",
            "replace",
            "10.61.0.99",
            "lladdr",
            "02:00:00:00:00:99",
            "dev",
            "eth0",
        ],
    );
    ns(from, &["ping", "-c2", "-W1", "10.61.0.99"]);
}

/// Extra kontroller för Open vSwitch medan `dxpc` är inloggad.
fn ovs_checks(kind: Switch, ids: &Ids) {
    // Ingenting når en spärrad port, inte heller flödad trafik ...
    let seen = captured("dxutan", "ether dst ff:ff:ff:ff:ff:ff or ip or arp", || {
        flood("dxpc")
    });
    assert!(seen.is_empty(), "flödad trafik till spärrad port:\n{seen}");
    let pc = mac_of("dxpc");
    // ... men den når en server på en öppen port (fångsten fungerar).
    let seen = captured("dxradius", &format!("ether src {pc}"), || flood("dxpc"));
    assert!(!seen.is_empty(), "servern ser inte broadcast\n{}", logs(ids));
    // Ingenting kommer heller in från en spärrad port.
    let other = mac_of("dxutan");
    let seen = captured("dxradius", &format!("ether src {other}"), || flood("dxutan"));
    assert!(seen.is_empty(), "spärrad port släpper in ramar:\n{seen}");

    // En annan MAC-adress på den inloggade porten stoppas.
    let set = |mac: &str| {
        let out = ns("dxpc", &["ip", "link", "set", "eth0", "address", mac]);
        assert!(out.ok, "{}", out.text());
        ns("dxpc", &["ip", "neigh", "flush", "all"]);
    };
    set("02:00:00:00:00:42");
    let seen = captured("dxradius", "ether src 02:00:00:00:00:42", || flood("dxpc"));
    assert!(seen.is_empty(), "annan MAC-adress släpps in:\n{seen}");
    assert!(ping_fails("dxpc", RADIUS), "annan MAC-adress når servern");
    set(&pc);
    assert!(reaches("dxpc", 30), "{}", logs(ids));

    // Bryggan har flödena i båda datavägarna, och `secure` bara i användarläge.
    let flows = run(&["ovs-ofctl", "dump-flows", "dxsw"]).stdout;
    assert!(flows.contains("cookie=0x4e41545800000001"), "{flows}");
    assert!(flows.contains("cookie=0x4e41545800000002"), "{flows}");
    let mode = run(&["ovs-vsctl", "get-fail-mode", "dxsw"]).stdout;
    assert_eq!(mode.trim() == "secure", kind == Switch::OvsUserspace, "{mode}");
}

fn port_opens_only_after_login(test: &str, kind: Switch) {
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !natlabb::radius::installed() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant eller freeradius saknas");
        return;
    }
    if kind != Switch::Linux && (!have_ovs() || !run(&["tcpdump", "--version"]).ok) {
        eprintln!("SKIPPAR {test}: Open vSwitch eller tcpdump saknas");
        return;
    }
    let (t, ids) = lab(kind);
    let mut lab = Lab::new();
    lab.opts.ovs_userspace |= kind == Switch::OvsUserspace;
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
    let learned = if kind == Switch::Linux {
        run(&[
            "nft",
            "list",
            "table",
            "bridge",
            &portsecurity::table_name(ids.sw),
        ])
        .stdout
    } else {
        run(&["ovs-ofctl", "dump-flows", "dxsw"])
            .stdout
            .lines()
            .filter(|l| l.contains("table=200"))
            .collect()
    };
    assert!(learned.contains(&mac_of("dxpc")), "{learned}");
    assert!(!learned.contains(&mac_of("dxfel")), "{learned}");

    if kind != Switch::Linux {
        ovs_checks(kind, &ids);
    }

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
    let plan = natlabb::plan::diff_plan(&t, &t2, &lab.opts);
    let table = format!("delete table {}", dot1x::table_spec(t.node(ids.sw).unwrap()));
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
    // Står vaktslingan still går öppningen ut av sig själv.
    let watch = format!("{}/watch.pid", dot1x::switch_dir(ids.sw));
    kill_pid_file(&watch, "-STOP");
    let closed = closes("dxfel", RADIUS, u64::from(dot1x::LEASE_SECS) + 30);
    let flows = run(&["ovs-ofctl", "dump-flows", "dxsw"]).stdout;
    kill_pid_file(&watch, "-CONT");
    assert!(closed, "porten är öppen utan vaktslinga\n{}", logs(&ids));
    assert!(!flows.contains("cookie=0x4e41545800000002"), "{flows}");
    assert!(reaches("dxfel", 60), "öppnas inte igen\n{}", logs(&ids));
    kill_pid_file(&format!("{}/hostapd.pid", dot1x::switch_dir(ids.sw)), "-KILL");
    assert!(
        closes("dxfel", RADIUS, 30),
        "porten är öppen utan hostapd\n{}",
        logs(&ids)
    );
    assert!(wait_for(&fel, "spärrad", 20), "{}", logs(&ids));
    assert!(read(&auth).contains("utloggad"), "{}", read(&auth));

    if kind != Switch::Linux {
        toggle(&mut lab, &t2, &ids, kind);
    }

    lab.teardown();
    let left = processes();
    assert!(!left.contains("natlabb"), "processer finns kvar: {left}");
    assert!(!netns_exists(&dot1x::ns_name(ids.sw)));
    assert!(link_gone(&dot1x::mgmt_link(ids.sw)));
    assert!(link_gone(&dot1x::eap_link(ids.sw, 0)));
    let rules = run(&["nft", "list", "ruleset"]).stdout;
    assert!(!rules.contains("natlabb_"), "{rules}");
    assert!(!std::path::Path::new(dot1x::RUN_DIR).exists());
    if kind != Switch::Linux {
        assert!(!run(&["ovs-vsctl", "br-exists", "dxsw"]).ok);
        assert!(link_gone("v-dxutan"));
    }
}

/// Förlorade flöden, och 802.1X av och på i ett nät som är igång. `dxutan`
/// loggar aldrig in och `hostapd` är död.
fn toggle(lab: &mut Lab, t: &Topology, ids: &Ids, kind: Switch) {
    // Utan Open vSwitchs flöden spärrar nftables ändå (kärnans dataväg); i
    // användarläge gör `secure` att ingenting går fram.
    let out = run(&["ovs-ofctl", "del-flows", "dxsw"]);
    assert!(out.ok, "{}", out.text());
    if kind == Switch::Ovs {
        assert!(run(&["ovs-ofctl", "add-flow", "dxsw", "priority=0,actions=NORMAL"]).ok);
    }
    let seen = captured("dxutan", "ip or arp", || flood("dxradius"));
    assert!(seen.is_empty(), "utan flöden når trafik porten:\n{seen}");
    assert!(ping_fails("dxutan", RADIUS), "{}", logs(ids));

    let dot1x_on = |t: &Topology, names: &[&str]| {
        let mut t = t.clone();
        let sw = t.nodes.iter().find(|n| n.name == "dxsw").unwrap().id;
        let pcs: Vec<NodeId> = t
            .nodes
            .iter()
            .filter(|n| names.contains(&n.name.as_str()))
            .map(|n| n.id)
            .collect();
        for l in &mut t.links {
            let pc = [l.a.node, l.b.node].into_iter().find(|id| pcs.contains(id));
            for ep in [&mut l.a, &mut l.b] {
                if ep.node == sw {
                    ep.iface.dot1x = pc.is_some();
                }
            }
        }
        t
    };
    // Först av på en port, sedan av på alla, sedan på igen.
    let one = dot1x_on(t, &["dxpc", "dxfel"]);
    let none = dot1x_on(t, &[]);
    let again = dot1x_on(t, &["dxutan"]);
    let port = "v-dxutan";
    lab.apply_diff(t, &one);
    assert!(
        reaches("dxutan", 90),
        "porten är spärrad utan 802.1X\n{}",
        logs(ids)
    );
    assert!(ping_fails("dxpc", RADIUS), "{}", logs(ids));
    lab.apply_diff(&one, &none);
    for pc in ["dxpc", "dxfel", "dxutan"] {
        assert!(reaches(pc, 90), "{pc} spärrad utan 802.1X\n{}", logs(ids));
    }
    let flows = run(&["ovs-ofctl", "dump-flows", "dxsw"]).stdout;
    assert!(!flows.contains("cookie=0x4e41545800000001"), "{flows}");
    assert!(
        !run(&["ovs-vsctl", "get-fail-mode", "dxsw"])
            .stdout
            .contains("secure")
    );
    let rules = run(&["nft", "list", "ruleset"]).stdout;
    assert!(!rules.contains("natlabb_1x_"), "{rules}");
    lab.apply_diff(&none, &again);
    assert!(
        closes("dxutan", RADIUS, 20),
        "{port} är öppen när 802.1X slås på\n{}",
        logs(ids)
    );
    assert!(reaches("dxpc", 90), "port utan 802.1X\n{}", logs(ids));
}

#[test]
fn a_port_opens_only_after_login() {
    port_opens_only_after_login("a_port_opens_only_after_login", Switch::Linux);
}

#[test]
fn an_open_vswitch_port_opens_only_after_login() {
    port_opens_only_after_login("an_open_vswitch_port_opens_only_after_login", Switch::Ovs);
}

#[test]
fn an_open_vswitch_in_userspace_opens_only_after_login() {
    port_opens_only_after_login(
        "an_open_vswitch_in_userspace_opens_only_after_login",
        Switch::OvsUserspace,
    );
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
