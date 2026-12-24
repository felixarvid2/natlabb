//! Riktigt test av länkaggregeringen: LACP och aktiv/reserv, i Linuxbryggor
//! och Open vSwitch, och att trafiken fortsätter när en kabel dras ur, också med
//! tre kablar i aktiv/reserv.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::process::{Command, Stdio};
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

/// Tre kablar i aktiv/reserv mellan `sw1` och `sw2`, med en dator på varje sida.
fn three_cables(p: &str, sw1: NodeKind, sw2: NodeKind) -> Topology {
    let mut t = two_switches(p, sw1, sw2, BondMode::ActiveBackup);
    let (s1, s2) = (t.nodes[0].id, t.nodes[1].id);
    cable(
        &mut t,
        (s1, &format!("{p}1-3"), None),
        (s2, &format!("{p}2-3"), None),
    );
    bond::set(&mut t, s1, s2, Some(BondMode::ActiveBackup)).unwrap();
    t
}

/// Vilken kabel (1 till 3) som `node`s bond skickar på, om det är precis en.
fn active_cable(t: &Topology, node: &str) -> Option<u32> {
    let m = members(t, node);
    let mut on = m.iter().filter(|m| m.active);
    let one = on.next()?;
    on.next()
        .is_none()
        .then(|| one.name.rsplit('-').next()?.parse().ok())?
}

/// Väntar tills båda ändar skickar på samma kabel, ingen av de urdragna.
fn wait_same(t: &Topology, p: &str, pulled: &[u32]) {
    let (one, two) = (format!("{p}s1"), format!("{p}s2"));
    let mut last = (None, None);
    for _ in 0..80 {
        last = (active_cable(t, &one), active_cable(t, &two));
        if let (Some(a), Some(b)) = last
            && a == b
            && !pulled.contains(&a)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("urdragna {pulled:?}, men ändarna skickar på {last:?}");
}

/// Utsändningar kommer fram exakt en gång, pingen utan dubbletter, och det är
/// tyst när ingen skickar (bryggorna ger ingen slinga över reservkablarna).
fn no_duplicates(p: &str) {
    let (a, b) = (format!("{p}a"), format!("{p}b"));
    let o = ns(&a, &["ping", "-c", "5", "-i", "0.3", "-W", "2", "10.74.1.2"]);
    assert!(
        o.stdout.contains(" 0% packet loss") && !o.stdout.contains("DUP!"),
        "{}",
        o.text()
    );
    let child = Command::new("ip")
        .args([
            "netns",
            "exec",
            &b,
            "timeout",
            "8",
            "tcpdump",
            "-nn",
            "-l",
            "-Q",
            "in",
            "-i",
            "eth0",
            "icmp[icmptype] = icmp-echo and dst host 10.74.1.255",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let _ = ns(
        &a,
        &["ping", "-b", "-c", "3", "-i", "0.3", "-W", "1", "10.74.1.255"],
    );
    let out = child.wait_with_output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("listening on"));
    let seen = String::from_utf8_lossy(&out.stdout);
    assert_eq!(seen.matches("echo request").count(), 3, "{seen}");
    let rx = || {
        ns(&b, &["cat", "/sys/class/net/eth0/statistics/rx_packets"])
            .stdout
            .trim()
            .parse::<u64>()
            .unwrap()
    };
    let before = rx();
    std::thread::sleep(Duration::from_secs(2));
    let idle = rx() - before;
    assert!(idle < 100, "{idle} paket på två sekunder: storm?");
}

/// Drar ur varje kabel i tur och ordning, och två samtidigt. Med Open vSwitch
/// ska ändarna alltid skicka på samma kabel.
fn three_case(p: &str, sw1: NodeKind, sw2: NodeKind) {
    let t = three_cables(p, sw1, sw2);
    let ovs = [sw1, sw2].contains(&NodeKind::OvsSwitch);
    let mut lab = Lab::new();
    lab.apply(&t);
    let a = format!("{p}a");
    ping_soon(&a, "10.74.1.2");
    let down = |i: u32, state: &str| {
        assert!(run(&["ip", "link", "set", &format!("{p}1-{i}"), state]).ok);
    };
    let settled = |pulled: &[u32]| {
        if ovs {
            wait_same(&t, p, pulled);
        }
        ping_soon(&a, "10.74.1.2");
    };
    settled(&[]);
    // Reservkablarna tar emot i Linux, så här skulle dubbletter synas.
    no_duplicates(p);
    for i in [1, 2, 3] {
        eprintln!("{p}: kabel {i} urdragen");
        down(i, "down");
        settled(&[i]);
        if i == 1 {
            no_duplicates(p);
        }
        down(i, "up");
        settled(&[]);
    }
    // En i taget utan att sätta tillbaka, så att ändarna byter två gånger.
    for (first, second) in [(1, 2), (1, 3), (2, 3)] {
        eprintln!("{p}: kabel {first} och {second} urdragna");
        down(first, "down");
        settled(&[first]);
        down(second, "down");
        settled(&[first, second]);
        down(second, "up");
        down(first, "up");
        settled(&[]);
    }
    lab.teardown();
    assert!(link_gone(&format!("{p}1-1")));
    assert!(!netns_exists(&a));
    let left = run(&["pgrep", "-af", "natlabb/bond/"]).stdout;
    assert!(left.is_empty(), "{left}");
}

fn three_test(test: &str, p: &str, sw1: NodeKind, sw2: NodeKind) {
    if !real(test) {
        return;
    }
    let ovs = [sw1, sw2].contains(&NodeKind::OvsSwitch);
    if !have_bonding() || (ovs && !have_ovs()) || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR {test}: bonding, Open vSwitch eller tcpdump saknas");
        return;
    }
    three_case(p, sw1, sw2);
}

#[test]
fn tre_kablar_mellan_linuxbryggor() {
    three_test(
        "tre_kablar_mellan_linuxbryggor",
        "tkl",
        NodeKind::Switch,
        NodeKind::Switch,
    );
}

#[test]
fn tre_kablar_mellan_open_vswitch() {
    three_test(
        "tre_kablar_mellan_open_vswitch",
        "tko",
        NodeKind::OvsSwitch,
        NodeKind::OvsSwitch,
    );
}

#[test]
fn tre_kablar_mellan_open_vswitch_och_linuxbrygga() {
    three_test(
        "tre_kablar_mellan_open_vswitch_och_linuxbrygga",
        "tkm",
        NodeKind::OvsSwitch,
        NodeKind::Switch,
    );
}
