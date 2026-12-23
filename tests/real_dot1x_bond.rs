//! Riktigt test av 802.1X på ett länkaggregat: alla kablar är spärrade tills
//! datorn loggat in, och öppnas och stängs tillsammans. LACP och aktiv/reserv, i
//! en Linuxbrygga och i Open vSwitch (kärnans dataväg och användarläge). Körs
//! bara med `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet
//! `bx`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::bond::{self, BondMode};
use natlabb::model::{Appliance, Dot1x, EapLogin, NodeId, NodeKind, Topology};
use natlabb::{dot1x, services};

const RADIUS: &str = "10.62.0.10";
const PASSWORD: &str = "annas hemliga ord";

/// Vilken switch testet bygger.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    Linux,
    Ovs,
    OvsUserspace,
}

struct Ids {
    sw: NodeId,
    good: NodeId,
    bad: NodeId,
}

fn have_bonding() -> bool {
    let _ = run(&["modprobe", "bonding"]);
    let probe = "bxprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(probe, &["ip", "link", "add", "bxx", "type", "bond"]).ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// En kabel till i bondet mellan switchen och `pc`.
fn add_cable(t: &mut Topology, sw: NodeId, pc: NodeId, mode: BondMode, n: usize) {
    let name = t.node(pc).unwrap().name.clone();
    cable(
        t,
        (sw, &format!("v-{name}{n}"), None),
        (pc, &format!("eth{n}"), None),
    );
    bond::set(t, sw, pc, Some(mode)).unwrap();
}

/// En switch med en RADIUS-server på en vanlig kabel och två datorer med två
/// kablar var i ett bond: `bxpc` har rätt lösenord och `bxfel` fel.
fn lab(kind: Switch, mode: BondMode) -> (Topology, Ids) {
    let mut t = Topology::default();
    let k = if kind == Switch::Linux {
        NodeKind::Switch
    } else {
        NodeKind::OvsSwitch
    };
    let sw = node(&mut t, k, "bxsw");
    let radius = t.add_appliance(Appliance::Radiusserver, [0.0, 0.0]);
    t.node_mut(radius).unwrap().name = "bxradius".into();
    cable(
        &mut t,
        (sw, "v-bxradius", None),
        (radius, "eth0", Some("10.62.0.10/24")),
    );
    let mut ids = Vec::new();
    for (name, addr, password) in [
        ("bxpc", "10.62.0.11/24", PASSWORD),
        ("bxfel", "10.62.0.12/24", "fel ord"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let l = cable(
            &mut t,
            (sw, &format!("v-{name}0"), None),
            (pc, "eth0", Some(addr)),
        );
        end(&mut t, l, sw).dot1x = true;
        end(&mut t, l, pc).eap = Some(EapLogin {
            identity: "anna".into(),
            password: password.into(),
        });
        add_cable(&mut t, sw, pc, mode, 1);
        ids.push(pc);
    }
    let s = &mut t.node_mut(radius).unwrap().ns.services[0];
    s.accounts[0].password = PASSWORD.into();
    s.radius_secret = "labbhemlis".into();
    t.node_mut(sw).unwrap().switch.dot1x = Some(Dot1x {
        address: "10.62.0.250/24".into(),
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

/// Bondets första kabel till `pc`.
fn primary(t: &Topology, pc: NodeId) -> bond::Group {
    bond::groups(t)
        .into_iter()
        .find(|g| g.a == pc || g.b == pc)
        .unwrap()
}

/// Bondets gränssnitt i datorn.
fn bond_of(t: &Topology, pc: NodeId) -> String {
    bond::iface_name(t, pc, primary(t, pc).primary())
}

/// Switchens ändar av kablarna till `pc` (kärnenheterna).
fn switch_devs(t: &Topology, sw: NodeId, pc: NodeId) -> Vec<String> {
    bond::members(t, &primary(t, pc), sw)
        .into_iter()
        .map(|m| m.0)
        .collect()
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"))
}

fn logs(t: &Topology, ids: &Ids) -> String {
    let sw = dot1x::switch_dir(ids.sw);
    [
        format!("{}/bxradius/s0/log/radius.log", services::RUN_DIR),
        format!("{sw}/auth.log"),
        format!("{sw}/error.log"),
        format!("{sw}/hostapd.log"),
        format!("{}/{}.log", dot1x::client_dir(ids.good), bond_of(t, ids.good)),
        format!("{}/{}.log", dot1x::client_dir(ids.bad), bond_of(t, ids.bad)),
    ]
    .iter()
    .map(|p| format!("--- {p} ---\n{}\n", read(p)))
    .collect::<String>()
        + &run(&["nft", "list", "ruleset"]).text()
        + &run(&["ovs-ofctl", "dump-flows", "bxsw"]).text()
        + &run(&["ovs-appctl", "bond/show"]).text()
        + &run(&["ip", "netns", "exec", "bxpc", "ip", "-d", "link"]).text()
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
fn closes(from: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if !run(&["ip", "netns", "exec", from, "ping", "-c1", "-W1", RADIUS]).ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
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

/// Skickar `signal` till labbets process i pid-filen (bara den).
fn kill_pid_file(path: &str, signal: &str) {
    let pid = read(path);
    let pid = pid.trim();
    assert!(pid.parse::<u32>().is_ok(), "{path}: {pid}");
    let out = run(&["kill", signal, pid]);
    assert!(out.ok, "{}", out.text());
}

/// Fångar ramarna som kommer in på `iface` i `name` (utom EAPOL och LACP) medan
/// `send` körs.
fn captured(name: &str, iface: &str, filter: &str, send: impl FnOnce()) -> String {
    let child = Command::new("ip")
        .args([
            "netns", "exec", name, "timeout", "12", "tcpdump", "-nn", "-e", "-l", "-Q", "in", "-i", iface,
        ])
        .arg(format!(
            "not ether proto 0x888e and not ether proto 0x8809 and ({filter})"
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(4));
    send();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("listening on"), "tcpdump startade inte: {err}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Broadcast och unicast till en okänd adress, som switchen flödar.
fn flood(from: &str, dev: &str) {
    ns(from, &["ping", "-b", "-c2", "-W1", "10.62.0.255"]);
    ns(
        from,
        &[
            "ip",
            "neigh",
            "replace",
            "10.62.0.99",
            "lladdr",
            "02:00:00:00:00:99",
            "dev",
            dev,
        ],
    );
    ns(from, &["ping", "-c2", "-W1", "10.62.0.99"]);
}

/// Kör `wpa_cli` mot datorns inloggning.
fn wpa(t: &Topology, pc: NodeId, what: &str) {
    let dir = dot1x::client_dir(pc);
    let iface = bond_of(t, pc);
    let name = t.node(pc).unwrap().name.clone();
    let ctrl = format!("{dir}/ctrl-{iface}");
    let out = ns(&name, &["wpa_cli", "-p", &ctrl, "-s", &dir, "-i", &iface, what]);
    assert!(out.ok, "{}", out.text());
}

fn link(dev: &str, state: &str) {
    let out = run(&["ip", "link", "set", dev, state]);
    assert!(out.ok, "{}", out.text());
}

/// Den inloggade datorn når servern med var och en av `devs` urdragen.
fn pull_each(t: &Topology, ids: &Ids, devs: &[String]) {
    for dev in devs {
        link(dev, "down");
        assert!(reaches("bxpc", 60), "{dev} urdragen\n{}", logs(t, ids));
        link(dev, "up");
        assert!(reaches("bxpc", 60), "{dev} tillbaka\n{}", logs(t, ids));
        // Ge LACP tid att ta med kabeln igen innan nästa dras ur.
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// Stängd på varje kabel: med den ena urdragen går inget genom den andra.
fn closed_on_every_cable(t: &Topology, ids: &Ids) {
    assert!(ping_fails("bxpc", RADIUS), "öppen\n{}", logs(t, ids));
    for dev in switch_devs(t, ids.sw, ids.good) {
        link(&dev, "down");
        std::thread::sleep(Duration::from_secs(5));
        assert!(ping_fails("bxpc", RADIUS), "öppen utan {dev}\n{}", logs(t, ids));
        link(&dev, "up");
        std::thread::sleep(Duration::from_secs(5));
    }
}

fn run_case(test: &str, kind: Switch, mode: BondMode) {
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !natlabb::radius::installed() || !have_bonding() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant, freeradius eller bonding saknas");
        return;
    }
    if (kind != Switch::Linux && !have_ovs()) || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR {test}: Open vSwitch eller tcpdump saknas");
        return;
    }
    let (t, ids) = lab(kind, mode);
    let mut lab = Lab::new();
    lab.opts.ovs_userspace |= kind == Switch::OvsUserspace;
    lab.apply(&t);
    let sw_dir = dot1x::switch_dir(ids.sw);
    // Portarna i namnordning är bondet mot `bxpc` och sedan det mot `bxfel`.
    let status = |pc: NodeId| {
        let ports = dot1x::ports(&t, t.node(ids.sw).unwrap());
        let name = bond::iface_name(&t, ids.sw, primary(&t, pc).primary());
        let i = ports.iter().position(|p| *p == name).unwrap();
        format!("{sw_dir}/eap{i}.status")
    };
    let auth = format!("{sw_dir}/auth.log");
    let radius_log = format!("{}/bxradius/s0/log/radius.log", services::RUN_DIR);

    // Rätt lösenord öppnar, fel lösenord ger ingenting.
    assert!(
        reaches("bxpc", 120),
        "rätt lösenord släpps inte in\n{}",
        logs(&t, &ids)
    );
    assert!(
        wait_for(&status(ids.good), "godkänd: anna", 20),
        "{}",
        logs(&t, &ids)
    );
    assert!(wait_for(&radius_log, "Login incorrect", 90), "{}", logs(&t, &ids));
    assert!(wait_for(&auth, "inloggningen nekades", 30), "{}", logs(&t, &ids));
    assert!(ping_fails("bxfel", RADIUS), "{}", logs(&t, &ids));
    assert!(ping_fails("bxpc", "10.62.0.12"), "{}", logs(&t, &ids));
    assert!(read(&status(ids.bad)).contains("spärrad"));
    let pc_bond = bond_of(&t, ids.good);
    // Flödad trafik når ingen av den spärrade datorns kablar, men servern.
    for dev in ["eth0", "eth1"] {
        let seen = captured("bxfel", dev, "ether dst ff:ff:ff:ff:ff:ff or ip or arp", || {
            flood("bxpc", &pc_bond)
        });
        assert!(seen.is_empty(), "flödad trafik till spärrad kabel {dev}:\n{seen}");
    }
    let mac = ns("bxpc", &["cat", &format!("/sys/class/net/{pc_bond}/address")])
        .stdout
        .trim()
        .to_string();
    let seen = captured("bxradius", "eth0", &format!("ether src {mac}"), || {
        flood("bxpc", &pc_bond)
    });
    assert!(!seen.is_empty(), "servern ser inte broadcast\n{}", logs(&t, &ids));

    if kind != Switch::Linux {
        let rules = run(&["nft", "list", "ruleset"]).stdout;
        for dev in switch_devs(&t, ids.sw, ids.good) {
            assert!(rules.contains(&format!("device \"{dev}\"")), "{rules}");
        }
        assert_eq!(rules.contains("0x8809"), mode == BondMode::Lacp, "{rules}");
    }

    // En urdragen kabel stoppar inte trafiken, och inloggningen går genom
    // vilken som helst av kablarna.
    pull_each(&t, &ids, &switch_devs(&t, ids.sw, ids.good));
    for dev in switch_devs(&t, ids.sw, ids.good) {
        wpa(&t, ids.good, "logoff");
        assert!(closes("bxpc", 30), "öppen efter utloggning\n{}", logs(&t, &ids));
        link(&dev, "down");
        std::thread::sleep(Duration::from_secs(5));
        wpa(&t, ids.good, "logon");
        assert!(
            reaches("bxpc", 120),
            "ny inloggning utan {dev}\n{}",
            logs(&t, &ids)
        );
        link(&dev, "up");
        std::thread::sleep(Duration::from_secs(5));
    }

    // En utloggning stänger alla kablar.
    wpa(&t, ids.good, "logoff");
    assert!(wait_for(&status(ids.good), "spärrad", 20), "{}", logs(&t, &ids));
    closed_on_every_cable(&t, &ids);
    wpa(&t, ids.good, "logon");
    assert!(reaches("bxpc", 120), "{}", logs(&t, &ids));

    // Står vaktslingan still går öppningen ut av sig själv, på alla kablar.
    let watch = format!("{sw_dir}/watch.pid");
    kill_pid_file(&watch, "-STOP");
    let closed = closes("bxpc", u64::from(dot1x::LEASE_SECS) + 30);
    if closed {
        closed_on_every_cable(&t, &ids);
    }
    let flows = run(&["ovs-ofctl", "dump-flows", "bxsw"]).stdout;
    kill_pid_file(&watch, "-CONT");
    assert!(closed, "öppen utan vaktslinga\n{}", logs(&t, &ids));
    assert!(!flows.contains("cookie=0x4e41545800000002"), "{flows}");
    assert!(reaches("bxpc", 90), "öppnas inte igen\n{}", logs(&t, &ids));

    // En kabel till i bondet: spärren byggs om med den, och datorn loggar in.
    let mut t2 = t.clone();
    add_cable(&mut t2, ids.sw, ids.good, mode, 2);
    lab.apply_diff(&t, &t2);
    assert!(reaches("bxpc", 120), "tre kablar\n{}", logs(&t2, &ids));
    assert!(ping_fails("bxfel", RADIUS), "{}", logs(&t2, &ids));
    if kind != Switch::Linux {
        let rules = run(&["nft", "list", "ruleset"]).stdout;
        assert!(rules.contains("device \"v-bxpc2\""), "{rules}");
    }
    // Med tre kablar i aktiv/reserv väljer ändarna reserv var för sig när den
    // första dras ur (bondets egen gräns, även utan 802.1X), så då dras bara
    // de andra.
    let skip = usize::from(mode == BondMode::ActiveBackup);
    pull_each(&t2, &ids, &switch_devs(&t2, ids.sw, ids.good)[skip..]);
    // Och bort igen.
    lab.apply_diff(&t2, &t);
    assert!(reaches("bxpc", 120), "två kablar igen\n{}", logs(&t, &ids));
    assert!(link_gone("v-bxpc2"));
    assert!(ping_fails("bxfel", RADIUS), "{}", logs(&t, &ids));

    // Utan hostapd stängs alla kablar.
    kill_pid_file(&format!("{sw_dir}/hostapd.pid"), "-KILL");
    assert!(closes("bxpc", 30), "öppen utan hostapd\n{}", logs(&t, &ids));
    closed_on_every_cable(&t, &ids);

    lab.teardown();
    let left = run(&["pgrep", "-af", "hostapd|wpa_supplicant|freeradius|natlabb-1x"]).stdout;
    assert!(!left.contains("natlabb"), "processer finns kvar: {left}");
    assert!(!netns_exists(&dot1x::ns_name(ids.sw)));
    assert!(link_gone(&dot1x::mgmt_link(ids.sw)));
    assert!(link_gone(&dot1x::eap_link(ids.sw, 0)));
    assert!(link_gone(&dot1x::eap_link(ids.sw, 1)));
    assert!(link_gone("v-bxpc0") && link_gone("v-bxfel1"));
    let rules = run(&["nft", "list", "ruleset"]).stdout;
    assert!(!rules.contains("natlabb_"), "{rules}");
    assert!(!std::path::Path::new(dot1x::RUN_DIR).exists());
    if kind != Switch::Linux {
        assert!(!run(&["ovs-vsctl", "br-exists", "bxsw"]).ok);
    }
}

#[test]
fn a_linux_bridge_lacp_bond() {
    run_case("a_linux_bridge_lacp_bond", Switch::Linux, BondMode::Lacp);
}

#[test]
fn a_linux_bridge_backup_bond() {
    run_case(
        "a_linux_bridge_backup_bond",
        Switch::Linux,
        BondMode::ActiveBackup,
    );
}

#[test]
fn an_open_vswitch_lacp_bond() {
    run_case("an_open_vswitch_lacp_bond", Switch::Ovs, BondMode::Lacp);
}

#[test]
fn an_open_vswitch_backup_bond() {
    run_case("an_open_vswitch_backup_bond", Switch::Ovs, BondMode::ActiveBackup);
}

#[test]
fn an_open_vswitch_in_userspace_with_a_lacp_bond() {
    run_case(
        "an_open_vswitch_in_userspace_with_a_lacp_bond",
        Switch::OvsUserspace,
        BondMode::Lacp,
    );
}
