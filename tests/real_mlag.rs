//! Riktigt test av länkaggregeringen mot två switchar: LACP och aktiv/reserv.
//! Inga dubbla ramar, ingen storm, och trafiken fortsätter när en kabel, en
//! hel switch eller vaktslingan försvinner. Körs bara med `NATLABB_REAL=1` som
//! root (se `common::real`).

mod common;

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::bond::{self, BondMode, Member};
use natlabb::mlag;
use natlabb::model::{NodeKind, Topology};

const H: &str = "10.75.1.10";
const H2: &str = "10.75.1.11";
const A: &str = "10.75.1.1";
const B: &str = "10.75.1.2";
const BROADCAST: &str = "10.75.1.255";

fn have_bonding() -> bool {
    let _ = run(&["modprobe", "bonding"]);
    let probe = "mlprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(probe, &["ip", "link", "add", "bdx", "type", "bond"]).ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// Servrarna `mlh` och `mlg` mot switcharna `mls1` och `mls2`, som har en kabel
/// emellan. `mla` sitter bara på `mls1` och `mlb` bara på `mls2`. Switchportarna
/// mot servrarna heter `mlh1`, `mlh2`, `mlg1` och `mlg2`.
fn lab(mode: BondMode) -> Topology {
    let mut t = Topology::default();
    let s1 = node(&mut t, NodeKind::Switch, "mls1");
    let s2 = node(&mut t, NodeKind::Switch, "mls2");
    let h = node(&mut t, NodeKind::Pc, "mlh");
    let g = node(&mut t, NodeKind::Pc, "mlg");
    let a = node(&mut t, NodeKind::Pc, "mla");
    let b = node(&mut t, NodeKind::Pc, "mlb");
    for (host, name, ip) in [(h, "mlh", H), (g, "mlg", H2)] {
        let addr = format!("{ip}/24");
        cable(
            &mut t,
            (host, "eth0", Some(&addr)),
            (s1, &format!("{name}1"), None),
        );
        cable(&mut t, (host, "eth1", None), (s2, &format!("{name}2"), None));
    }
    cable(&mut t, (s1, "mlpeer1", None), (s2, "mlpeer2", None));
    cable(&mut t, (s1, "ml-a", None), (a, "eth0", Some("10.75.1.1/24")));
    cable(&mut t, (s2, "ml-b", None), (b, "eth0", Some("10.75.1.2/24")));
    for host in [h, g] {
        bond::set_dual(&mut t, host, s1, s2, Some(mode)).unwrap();
    }
    t
}

fn id(t: &Topology, name: &str) -> u32 {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Bondets gränssnitt på `node` (för servern `mlh`, eller en switchs bond mot den).
fn bond_name(t: &Topology, node: &str) -> String {
    let n = id(t, node);
    let h = id(t, "mlh");
    let p = bond::all_parts(t)
        .into_iter()
        .find(|(g, p)| g.a == h && p.node == n)
        .unwrap()
        .1;
    bond::iface_name(t, n, p.primary())
}

fn members(ns_name: &str, bond: &str) -> Vec<Member> {
    let argv = bond::links_argv(Some(ns_name));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    bond::parse_links(&run(&argv).stdout, bond)
}

fn wait_active(t: &Topology, host: &str, want: usize) {
    let bond = if host == "mlh" {
        bond_name(t, host)
    } else {
        let n = id(t, host);
        let p = bond::all_parts(t)
            .into_iter()
            .find(|(g, p)| g.a == n && p.node == n)
            .unwrap()
            .1;
        bond::iface_name(t, n, p.primary())
    };
    let mut last = Vec::new();
    for _ in 0..120 {
        last = members(host, &bond);
        if last.iter().filter(|m| m.active).count() == want {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{host}: väntade på {want} aktiva kablar: {last:?}");
}

/// Väntar tills vakterna spärrar alla par, alltså båda switcharna bär trafik.
/// Utan LACP finns inga filter.
fn wait_filters(t: &Topology) {
    let mut last = String::new();
    for _ in 0..120 {
        let missing = mlag::guards(t).into_iter().any(|(sw, pairs)| {
            let table = mlag::table_name(sw);
            last = run(&["nft", "list", "set", "bridge", &table, "up"]).stdout;
            pairs
                .iter()
                .any(|p| !last.contains(&format!("\"{}\" . \"{}\"", p.peer, p.member)))
        });
        if !missing {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("filtret kom aldrig på plats:\n{last}\n{}", state());
}

/// Väntar tills pingen går fram och ger hur lång tid det tog.
fn reaches(from: &str, ip: &str) -> Duration {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        if ns(from, &["ping", "-c", "1", "-W", "1", ip]).ok {
            return start.elapsed();
        }
    }
    let routes = ns(from, &["ip", "neigh"]).stdout;
    panic!("{from} når inte {ip}\n{routes}{}", state());
}

fn state() -> String {
    let mut s = String::new();
    for argv in [
        &["ip", "-br", "link"][..],
        &["bridge", "fdb", "show"],
        &["nft", "list", "ruleset"],
    ] {
        s.push_str(&run(argv).stdout);
    }
    s
}

/// Flera ping i rad utan en enda förlust eller dubblett.
fn clean_ping(from: &str, ip: &str) {
    let o = ns(from, &["ping", "-c", "5", "-i", "0.3", "-W", "2", ip]);
    assert!(
        o.stdout.contains(" 0% packet loss") && !o.stdout.contains("DUP!"),
        "{from} -> {ip}: {}\n{}",
        o.text(),
        state()
    );
}

/// En `tcpdump` som räknar ekofrågorna till utsändningsadressen in på `iface`.
struct Count(Child);

impl Count {
    fn start(netns: &str, iface: &str) -> Count {
        let filter = format!("icmp[icmptype] = icmp-echo and dst host {BROADCAST}");
        let mut child = Command::new("ip")
            .args([
                "netns", "exec", netns, "tcpdump", "-i", iface, "-nn", "-l", "-Q", "in",
            ])
            .arg("--immediate-mode")
            .arg(filter)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut err = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("listening on") {
            line.clear();
            assert!(err.read_line(&mut line).unwrap() > 0, "tcpdump startade inte");
        }
        // Stängs röret kan tcpdump dö när den skriver.
        std::thread::spawn(move || {
            let _ = err.read_to_string(&mut String::new());
        });
        Count(child)
    }

    fn stop(mut self) -> usize {
        let _ = self.0.kill();
        let mut out = String::new();
        let _ = self.0.stdout.take().unwrap().read_to_string(&mut out);
        let _ = self.0.wait();
        out.lines().filter(|l| l.contains("echo request")).count()
    }
}

/// Utsändningar kommer fram exakt en gång till alla andra och aldrig tillbaka
/// till avsändaren.
fn broadcast_once(t: &Topology, from: &str) {
    let listeners: Vec<(&str, Count)> = ["mla", "mlb", "mlh", "mlg"]
        .into_iter()
        .map(|n| {
            let iface = match n {
                "mlh" => bond_name(t, n),
                "mlg" => {
                    let g = id(t, "mlg");
                    let p = bond::all_parts(t)
                        .into_iter()
                        .find(|(_, p)| p.node == g)
                        .unwrap()
                        .1;
                    bond::iface_name(t, g, p.primary())
                }
                _ => "eth0".to_string(),
            };
            (n, Count::start(n, &iface))
        })
        .collect();
    let _ = ns(
        from,
        &["ping", "-b", "-c", "3", "-i", "0.3", "-W", "1", BROADCAST],
    );
    std::thread::sleep(Duration::from_secs(2));
    let counts: Vec<(&str, usize)> = listeners.into_iter().map(|(n, c)| (n, c.stop())).collect();
    for (n, c) in &counts {
        let want = if *n == from { 0 } else { 3 };
        assert_eq!(*c, want, "utsändning från {from}: {counts:?}\n{}", state());
    }
}

fn rx_packets(netns: &str) -> u64 {
    ns(netns, &["cat", "/sys/class/net/eth0/statistics/rx_packets"])
        .stdout
        .trim()
        .parse()
        .unwrap()
}

/// Allt i ett helt nät: alla når alla utan dubbletter, utsändningar kommer en
/// gång och det är tyst när ingen skickar.
fn healthy(t: &Topology, active: usize) {
    for host in ["mlh", "mlg"] {
        wait_active(t, host, active);
    }
    wait_filters(t);
    for (from, ip) in [("mla", H), ("mlb", H), ("mla", H2), ("mlb", H2)] {
        reaches(from, ip);
        clean_ping(from, ip);
    }
    for (from, ip) in [("mlh", A), ("mlh", B), ("mlh", H2), ("mlg", H), ("mla", B)] {
        reaches(from, ip);
        clean_ping(from, ip);
    }
    for from in ["mla", "mlb", "mlh", "mlg"] {
        broadcast_once(t, from);
    }
    let before = rx_packets("mla");
    std::thread::sleep(Duration::from_secs(3));
    let idle = rx_packets("mla") - before;
    assert!(idle < 100, "{idle} paket på tre sekunder: storm?");
}

fn link(name: &str, state: &str) {
    let o = run(&["ip", "link", "set", name, state]);
    assert!(o.ok, "{}", o.text());
}

/// Alla vägar till och från servern `mlh` efter ett avbrott.
fn still_reaches(what: &str, others: &[&str]) {
    for from in others {
        let t = reaches(from, H);
        eprintln!("{what}: {from} når servern efter {t:.1?}");
        assert!(t < Duration::from_secs(20), "{t:?}");
        clean_ping(from, H);
    }
}

fn torn_down(t: &Topology) {
    for n in &t.nodes {
        assert!(!netns_exists(&n.name), "{}", n.name);
    }
    for port in [
        "mlh1", "mlh2", "mlg1", "mlg2", "mlpeer1", "mlpeer2", "mls1", "mls2",
    ] {
        assert!(link_gone(port), "{port}");
    }
    for (_, p) in bond::all_parts(t) {
        assert!(link_gone(&bond::iface_name(t, p.node, p.primary())));
    }
    let tables = run(&["nft", "list", "tables"]).stdout;
    assert!(!tables.contains(mlag::TABLE_PREFIX), "{tables}");
    let watchers = run(&["pgrep", "-af", "natlabb/mlag/"]).stdout;
    assert!(watchers.is_empty(), "{watchers}");
}

#[test]
fn lacp_mot_tva_switchar() {
    if !real("lacp_mot_tva_switchar") {
        return;
    }
    if !have_bonding() || !run(&["nft", "--version"]).ok || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR lacp_mot_tva_switchar: bonding, nft eller tcpdump saknas");
        return;
    }
    let t = lab(BondMode::Lacp);
    let mut lab = Lab::new();
    lab.apply(&t);
    let bond = bond_name(&t, "mlh");
    wait_active(&t, "mlh", 2);
    let proc = ns("mlh", &["cat", &format!("/proc/net/bonding/{bond}")]).stdout;
    eprintln!("{proc}");
    // En aggregator med båda portarna.
    assert!(proc.contains("Number of ports: 2"), "{proc}");
    healthy(&t, 2);

    // Kabeln till mls1 dras ur.
    link("mlh1", "down");
    still_reaches("kabeln till mls1 urdragen", &["mla", "mlb"]);
    reaches("mlh", A);
    reaches("mlh", B);
    link("mlh1", "up");
    healthy(&t, 2);

    // Hela mls1 försvinner: dess bond mot servrarna, porten mot mls2 och bryggan.
    let s1 = id(&t, "mls1");
    let mut s1_links: Vec<String> = bond::all_parts(&t)
        .into_iter()
        .filter(|(_, p)| p.node == s1)
        .map(|(_, p)| bond::iface_name(&t, s1, p.primary()))
        .collect();
    assert_eq!(s1_links.len(), 2, "{s1_links:?}");
    s1_links.extend(["mlpeer1".to_string(), "mls1".to_string()]);
    for l in &s1_links {
        link(l, "down");
    }
    let took = reaches("mlb", H);
    eprintln!("mls1 nere: mlb når servern efter {took:.1?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    // Servrarnas kablar mot mls1 har kvar länken, så LACP överger dem först
    // efter tre sekunder. Till dess kan ett svar gå den döda vägen.
    for host in ["mlh", "mlg"] {
        wait_active(&t, host, 1);
    }
    clean_ping("mlb", H);
    for ip in [B, H2] {
        reaches("mlh", ip);
        clean_ping("mlh", ip);
    }
    for l in s1_links.iter().rev() {
        link(l, "up");
    }
    healthy(&t, 2);

    // Dör vaktslingan på mls2 släpps trafiken igenom när posterna gått ut.
    let pid_file = format!("{}/watch.pid", mlag::switch_dir(id(&t, "mls2")));
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    assert!(run(&["kill", "-9", "--", &format!("-{}", pid.trim())]).ok);
    link("mlh1", "down");
    let took = reaches("mla", H);
    eprintln!("vaktslingan död: mla når servern efter {took:.1?}");
    link("mlh1", "up");

    lab.teardown();
    torn_down(&t);
}

#[test]
fn aktiv_reserv_mot_tva_switchar_och_byte_av_lage() {
    if !real("aktiv_reserv_mot_tva_switchar_och_byte_av_lage") {
        return;
    }
    if !have_bonding() || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR aktiv_reserv_mot_tva_switchar_och_byte_av_lage: bonding eller tcpdump saknas");
        return;
    }
    let t = lab(BondMode::ActiveBackup);
    let mut lab_ = Lab::new();
    lab_.apply(&t);
    healthy(&t, 1);

    for port in ["mlh1", "mlh2"] {
        link(port, "down");
        still_reaches(port, &["mla", "mlb"]);
        reaches("mlh", A);
        reaches("mlh", B);
        link(port, "up");
        healthy(&t, 1);
    }

    // Hela mls1 försvinner: bryggan och alla dess portar.
    let ports = ["mlh1", "mlg1", "mlpeer1", "mls1"];
    for p in ports {
        link(p, "down");
    }
    still_reaches("mls1 nere", &["mlb"]);
    reaches("mlh", B);
    for p in ports {
        link(p, "up");
    }
    healthy(&t, 1);

    // Byte till LACP och tillbaka i det byggda nätet.
    let lacp = lab(BondMode::Lacp);
    lab_.apply_diff(&t, &lacp);
    healthy(&lacp, 2);
    lab_.apply_diff(&lacp, &t);
    healthy(&t, 1);

    lab_.teardown();
    torn_down(&t);
}
