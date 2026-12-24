//! Riktigt test av RSTP på Linuxbryggor: en triangel spärrar precis en port och
//! hittar en ny väg inom några sekunder, samarbetar med RSTP i Open vSwitch och
//! med kärnans STP, och en död tjänst ger ingen loop. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{LinkId, NodeId, NodeKind, Topology};
use natlabb::rstpd;
use natlabb::stp::{self, Bridge};

#[derive(Clone, Copy, PartialEq)]
enum Sw {
    /// Linuxbrygga med RSTP.
    Rstp,
    /// Linuxbrygga med kärnans STP.
    Kernel,
    /// Open vSwitch med RSTP.
    Ovs,
}

struct Ring {
    t: Topology,
    sw: Vec<NodeId>,
    /// Kablarna 0-1, 0-2 och 1-2.
    links: Vec<LinkId>,
    a: String,
    p: String,
}

/// Tre switchar i en ring, den första med lägst prioritet, och en dator på
/// var och en av de två andra.
fn triangle(p: &str, kinds: [Sw; 3], forward_delay: Option<u8>) -> Ring {
    let mut t = Topology::default();
    let sw: Vec<NodeId> = (0..3)
        .map(|i| {
            let kind = if kinds[i] == Sw::Ovs {
                NodeKind::OvsSwitch
            } else {
                NodeKind::Switch
            };
            node(&mut t, kind, &format!("{p}s{}", i + 1))
        })
        .collect();
    for (i, id) in sw.iter().enumerate() {
        let s = &mut t.node_mut(*id).unwrap().switch;
        s.stp = true;
        s.rstp = kinds[i] != Sw::Kernel;
        s.priority = Some(if i == 0 { 4096 } else { 32768 });
        s.forward_delay = forward_delay;
    }
    let links = [(0, 1), (0, 2), (1, 2)]
        .iter()
        .map(|&(a, b)| {
            let (x, y) = (format!("{p}{a}{b}"), format!("{p}{b}{a}"));
            cable(&mut t, (sw[a], &x, None), (sw[b], &y, None))
        })
        .collect();
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(
        &mut t,
        (sw[1], &format!("{p}-a"), None),
        (a, "eth0", Some("10.76.1.1/24")),
    );
    cable(
        &mut t,
        (sw[2], &format!("{p}-b"), None),
        (b, "eth0", Some("10.76.1.2/24")),
    );
    Ring {
        t,
        sw,
        links,
        a: format!("{p}a"),
        p: p.to_string(),
    }
}

/// Läser läget på alla switchar, som programmet gör.
fn read(t: &Topology) -> BTreeMap<String, Bridge> {
    let mut out = BTreeMap::new();
    for n in t.nodes.iter().filter(|n| n.kind.is_switch()) {
        let argv = if n.kind == NodeKind::OvsSwitch {
            stp::ovs_show_argv(true, &n.name)
        } else if n.switch.rstp {
            rstpd::show_argv(n.id)
        } else {
            continue;
        };
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&argv);
        if o.ok {
            let b = rstpd::parse_state(&o.stdout).unwrap_or_else(|| stp::parse_ovs(&o.stdout));
            out.insert(n.name.clone(), b);
        }
    }
    let o = run(&["ip", "-d", "-j", "link", "show"]);
    assert!(o.ok, "{}", o.text());
    for (name, b) in stp::parse_links(&o.stdout) {
        out.entry(name).or_insert(b);
    }
    out
}

/// Ringens spärrade ändar, när alla inkopplade ringportar är färdiga.
fn blocked(r: &Ring, down: Option<LinkId>) -> Option<Vec<(LinkId, NodeId)>> {
    let live = read(&r.t);
    let mut out = Vec::new();
    for l in r.links.iter().filter(|l| Some(**l) != down) {
        let link = r.t.link(*l).unwrap();
        for node in [link.a.node, link.b.node] {
            let port = stp::port_state(&r.t, &live, *l, node)?;
            match port.state.as_str() {
                "forwarding" => {}
                s if stp::is_blocked(s) => out.push((*l, node)),
                _ => return None,
            }
        }
    }
    Some(out)
}

fn wait_blocked(r: &Ring, down: Option<LinkId>, want: usize) -> Vec<(LinkId, NodeId)> {
    let start = Instant::now();
    let mut last = None;
    while start.elapsed() < Duration::from_secs(90) {
        last = blocked(r, down);
        if let Some(b) = &last
            && b.len() == want
        {
            eprintln!("{}: {want} spärrade efter {:.1?}", r.p, start.elapsed());
            return b.clone();
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let kernel = run(&[
        "sh",
        "-c",
        "bridge link show; nft list ruleset; cat /run/natlabb/rstp/*/log",
    ]);
    panic!(
        "{}: väntade på {want} spärrade: {last:?}\n{:#?}\n{}",
        r.p,
        read(&r.t),
        kernel.text()
    );
}

fn ping_soon(from: &str, ip: &str) {
    for _ in 0..90 {
        if ns(from, &["ping", "-c", "1", "-W", "1", ip]).ok {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{from} når inte {ip}");
}

fn port(r: &Ring, link: usize, sw: usize) -> String {
    stp::port_name(&r.t, r.links[link], r.sw[sw]).unwrap()
}

/// Ramar på ringens portar under ett par sekunder med några broadcaster. I en
/// loop blir det hundratusentals.
fn no_storm(r: &Ring) {
    let count = || -> u64 {
        [(0, 0), (0, 1), (1, 0), (1, 2), (2, 1), (2, 2)]
            .iter()
            .map(|&(l, s)| {
                std::fs::read_to_string(format!("/sys/class/net/{}/statistics/tx_packets", port(r, l, s)))
                    .ok()
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .unwrap_or(0)
            })
            .sum()
    };
    let before = count();
    let _ = ns(
        &r.a,
        &["ping", "-b", "-c", "3", "-i", "0.2", "-W", "1", "10.76.1.255"],
    );
    std::thread::sleep(Duration::from_secs(2));
    let sent = count().saturating_sub(before);
    eprintln!("{}: {sent} ramar i ringen på ett par sekunder", r.p);
    assert!(sent < 500, "{}: storm, {sent} ramar", r.p);
}

/// Drar ur den aktiva kabeln till b:s switch och mäter avbrottet.
fn failover(r: &Ring, limit: Duration) {
    let dev = port(r, 1, 0);
    ping_soon(&r.a, "10.76.1.2");
    assert!(run(&["ip", "link", "set", &dev, "down"]).ok);
    let start = Instant::now();
    while !ns(&r.a, &["ping", "-c", "1", "-W", "0.3", "10.76.1.2"]).ok {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{}: ingen ny väg\n{:#?}",
            r.p,
            read(&r.t)
        );
    }
    let gap = start.elapsed();
    eprintln!("{}: pingen tillbaka efter {gap:.2?}", r.p);
    assert!(gap <= limit, "{}: avbrottet var {gap:?}", r.p);
    wait_blocked(r, Some(r.links[1]), 0);
    no_storm(r);
    assert!(run(&["ip", "link", "set", &dev, "up"]).ok);
    wait_blocked(r, None, 1);
    ping_soon(&r.a, "10.76.1.2");
    no_storm(r);
}

fn rstpd_pid(id: NodeId) -> String {
    std::fs::read_to_string(format!("{}/{id}/pid", rstpd::RUN_DIR)).unwrap_or_default()
}

fn gone(r: &Ring) {
    for (i, id) in r.sw.iter().enumerate() {
        let name = format!("{}s{}", r.p, i + 1);
        assert!(link_gone(&name) && (!have_ovs() || !run(&["ovs-vsctl", "br-exists", &name]).ok));
        let table = rstpd::table_name(*id);
        assert!(!run(&["nft", "list", "table", "bridge", &table]).ok, "{table}");
        assert!(!Path::new(&format!("{}/{id}", rstpd::RUN_DIR)).exists());
    }
    let left = run(&["pgrep", "-af", &format!("rstpd run [0-9]+ {}s", r.p)]);
    assert!(!left.ok, "{}", left.text());
}

fn build(r: &Ring) -> Lab {
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    // Varje kommando ska gå igenom hjälpprocessens tillåtelselista.
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&r.t, &lab.opts)
        .cmds()
        .chain(natlabb::plan::teardown_plan(&r.t).cmds())
    {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    lab.apply(&r.t);
    lab
}

fn kernel_has_nft_bridge() -> bool {
    run(&["nft", "-c", &rstpd::script(1, "lo")]).ok
}

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !kernel_has_nft_bridge() {
        eprintln!("SKIPPAR {test}: nftables kan inte spärra portar i en brygga");
        return false;
    }
    true
}

#[test]
fn rstp_i_linuxbryggor() {
    if !ready("rstp_i_linuxbryggor") {
        return;
    }
    // Standardens forward delay 15: snabbheten kommer från RSTP, inte därifrån.
    let r = triangle("rsl", [Sw::Rstp; 3], None);
    let mut lab = build(&r);
    let b = wait_blocked(&r, None, 1);
    assert_eq!(b[0].0, r.links[2], "spärren ska sitta mellan sw2 och sw3");
    let live = read(&r.t);
    let root = &live["rsls1"];
    assert!(root.is_root, "{live:#?}");
    for s in ["rsls2", "rsls3"] {
        assert!(!live[s].is_root && live[s].root == root.root, "{live:#?}");
    }
    // Kärnans porttillstånd visar samma sak.
    let kernel = run(&["bridge", "link", "show"]).stdout;
    assert!(kernel.contains("state listening"), "{kernel}");
    ping_soon(&r.a, "10.76.1.2");
    no_storm(&r);
    // På riktig hårdvara under en sekund; gränsen tål en emulerad testmaskin.
    failover(&r, Duration::from_secs(5));

    // En högre kostnad hos sw3 mot roten flyttar spärren dit, i det byggda nätet.
    let mut dear = r.t.clone();
    end(&mut dear, r.links[1], r.sw[2]).stp_cost = Some(60000);
    lab.apply_diff(&r.t, &dear);
    let moved = Ring {
        t: dear,
        sw: r.sw.clone(),
        links: r.links.clone(),
        a: r.a.clone(),
        p: r.p.clone(),
    };
    let start = Instant::now();
    while blocked(&moved, None) != Some(vec![(r.links[1], r.sw[2])]) {
        assert!(start.elapsed() < Duration::from_secs(90), "{:#?}", read(&moved.t));
        std::thread::sleep(Duration::from_millis(300));
    }
    ping_soon(&r.a, "10.76.1.2");
    lab.teardown();
    gone(&r);
}

#[test]
fn rstp_med_open_vswitch() {
    if !ready("rstp_med_open_vswitch") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR rstp_med_open_vswitch: Open vSwitch saknas");
        return;
    }
    // Open vSwitch mitt i ringen, och som rot.
    for (p, kinds) in [
        ("rso", [Sw::Rstp, Sw::Ovs, Sw::Rstp]),
        ("rsr", [Sw::Ovs, Sw::Rstp, Sw::Rstp]),
    ] {
        let r = triangle(p, kinds, None);
        let mut lab = build(&r);
        wait_blocked(&r, None, 1);
        ping_soon(&r.a, "10.76.1.2");
        no_storm(&r);
        failover(&r, Duration::from_secs(5));
        lab.teardown();
        gone(&r);
    }
}

#[test]
fn rstp_med_karnans_stp() {
    if !ready("rstp_med_karnans_stp") {
        return;
    }
    let r = triangle("rsk", [Sw::Rstp, Sw::Kernel, Sw::Rstp], Some(4));
    let mut lab = build(&r);
    wait_blocked(&r, None, 1);
    ping_soon(&r.a, "10.76.1.2");
    no_storm(&r);
    failover(&r, Duration::from_secs(30));
    lab.teardown();
    gone(&r);
}

/// Tjänsten dödas: spärren ligger kvar, och det blir ingen loop vare sig det är
/// bryggan med den spärrade porten eller en annan.
#[test]
fn dod_tjanst_ger_ingen_loop() {
    if !ready("dod_tjanst_ger_ingen_loop") {
        return;
    }
    for (p, victim) in [("rsd", 2), ("rse", 1), ("rsf", 0)] {
        let r = triangle(p, [Sw::Rstp; 3], Some(4));
        let mut lab = build(&r);
        let b = wait_blocked(&r, None, 1);
        ping_soon(&r.a, "10.76.1.2");
        let pid = rstpd_pid(r.sw[victim]);
        assert!(!pid.is_empty() && run(&["kill", "-9", &pid]).ok);
        // Längre än det tar för grannarna att ge upp och räkna om.
        for _ in 0..8 {
            std::thread::sleep(Duration::from_secs(1));
            no_storm(&r);
        }
        let (link, sw) = b[0];
        if sw == r.sw[victim] {
            let dev = stp::port_name(&r.t, link, sw).unwrap();
            let set = run(&[
                "nft",
                "list",
                "set",
                "bridge",
                &rstpd::table_name(sw),
                "forwarding",
            ])
            .stdout;
            assert!(!set.contains(&format!("\"{dev}\"")), "{set}");
        }
        lab.teardown();
        gone(&r);
    }
}
