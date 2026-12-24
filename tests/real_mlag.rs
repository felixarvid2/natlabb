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
    lab_first(mode, false)
}

/// Som [`lab`], med servrarnas första kabel (aktiv i aktiv/reserv) till `mls2`
/// om `second_first`.
fn lab_first(mode: BondMode, second_first: bool) -> Topology {
    lab_kinds(mode, second_first, [NodeKind::Switch; 2], 0)
}

/// Som [`lab_first`], med switchar av slagen `kinds` och `extra` kablar till
/// från `mlh` till `mls1` (`mlh3` och uppåt).
fn lab_kinds(mode: BondMode, second_first: bool, kinds: [NodeKind; 2], extra: usize) -> Topology {
    let mut t = Topology::default();
    let s1 = node(&mut t, kinds[0], "mls1");
    let s2 = node(&mut t, kinds[1], "mls2");
    let h = node(&mut t, NodeKind::Pc, "mlh");
    let g = node(&mut t, NodeKind::Pc, "mlg");
    let a = node(&mut t, NodeKind::Pc, "mla");
    let b = node(&mut t, NodeKind::Pc, "mlb");
    for (host, name, ip) in [(h, "mlh", H), (g, "mlg", H2)] {
        let addr = format!("{ip}/24");
        let (first, a, second, b) = if second_first {
            (s2, 2, s1, 1)
        } else {
            (s1, 1, s2, 2)
        };
        cable(
            &mut t,
            (host, "eth0", Some(&addr)),
            (first, &format!("{name}{a}"), None),
        );
        cable(
            &mut t,
            (host, "eth1", None),
            (second, &format!("{name}{b}"), None),
        );
    }
    cable(&mut t, (s1, "mlpeer1", None), (s2, "mlpeer2", None));
    cable(&mut t, (s1, "ml-a", None), (a, "eth0", Some("10.75.1.1/24")));
    cable(&mut t, (s2, "ml-b", None), (b, "eth0", Some("10.75.1.2/24")));
    for i in 0..extra {
        let n = i + 2;
        cable(
            &mut t,
            (h, &format!("eth{n}"), None),
            (s1, &format!("mlh{}", i + 3), None),
        );
    }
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
            let ovs = bond::is_ovs(t, sw);
            let family = if ovs { "netdev" } else { "bridge" };
            last = run(&["nft", "list", "set", family, &table, "up"]).stdout;
            pairs.iter().any(|p| {
                let e = if ovs {
                    format!("\"{}\"", p.member)
                } else {
                    format!("\"{}\" . \"{}\"", p.peer, p.member)
                };
                !last.contains(&e)
            })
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
    let all: Vec<&str> = ["mla", "mlb", "mlh", "mlg"]
        .into_iter()
        .filter(|n| *n != from)
        .collect();
    broadcast(t, from, &all);
}

/// En utsändning från `from` kommer fram exakt en gång till var och en i
/// `reached`, och inte alls till de andra.
fn broadcast(t: &Topology, from: &str, reached: &[&str]) {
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
        let want = if reached.contains(n) { 3 } else { 0 };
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

fn is_up(dev: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/flags"))
        .ok()
        .and_then(|f| u32::from_str_radix(f.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|f| f & 1 == 1)
}

/// Väntar tills alla portarna är uppe respektive nere.
fn wait_ports(ports: &[&str], up: bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        if ports.iter().all(|p| is_up(p) == up) {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let now: Vec<_> = ports.iter().map(|p| (p, is_up(p))).collect();
    panic!("väntade på portar uppe={up}: {now:?}\n{}", state());
}

/// Portarna ska vara uppe hela tiden.
fn stay_up(ports: &[&str]) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        assert!(ports.iter().all(|p| is_up(p)), "{ports:?}\n{}", state());
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn prerequisites(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !have_bonding() || !run(&["nft", "--version"]).ok || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR {test}: bonding, nft eller tcpdump saknas");
        return false;
    }
    true
}

/// Kabeln mellan switcharna går av: `mls2` (högst id) stänger sina portar mot
/// servrarna, som använder `mls1`, och öppnar dem när kabeln är tillbaka.
fn peer_cable_lost(t: &Topology, active: usize) {
    healthy(t, active);
    link("mlpeer1", "down");
    wait_ports(&["mlh2", "mlg2"], false);
    for host in ["mlh", "mlg"] {
        wait_active(t, host, 1);
    }
    assert!(is_up("mlh1") && is_up("mlg1"), "{}", state());
    for (from, ip) in [("mla", H), ("mla", H2), ("mlh", A), ("mlg", A), ("mlh", H2)] {
        reaches(from, ip);
        clean_ping(from, ip);
    }
    broadcast(t, "mla", &["mlh", "mlg"]);
    broadcast(t, "mlh", &["mla", "mlg"]);
    // Det som bara sitter på den stängda switchen är avskuret, och portarna
    // förblir stängda.
    assert!(ping_fails("mlb", H), "{}", state());
    std::thread::sleep(Duration::from_secs(3));
    assert!(!is_up("mlh2") && !is_up("mlg2"), "{}", state());

    link("mlpeer1", "up");
    wait_ports(&["mlh2", "mlg2"], true);
    healthy(t, active);
}

#[test]
fn lacp_kabeln_mellan_switcharna_av() {
    if !prerequisites("lacp_kabeln_mellan_switcharna_av") {
        return;
    }
    let t = lab(BondMode::Lacp);
    let mut lab = Lab::new();
    lab.apply(&t);
    peer_cable_lost(&t, 2);
    lab.teardown();
    torn_down(&t);
}

#[test]
fn aktiv_reserv_kabeln_mellan_switcharna_av() {
    if !prerequisites("aktiv_reserv_kabeln_mellan_switcharna_av") {
        return;
    }
    // Servrarnas aktiva kabel går till den switch som stänger.
    let t = lab_first(BondMode::ActiveBackup, true);
    let mut lab = Lab::new();
    lab.apply(&t);
    peer_cable_lost(&t, 1);
    lab.teardown();
    torn_down(&t);
}

/// En död switch (bryggan och alla portar nere) är inget avbrott på kabeln:
/// den andra behåller sina portar.
fn dead_switch(t: &Topology, active: usize, lacp: bool) {
    let by_ports = !lacp || t.nodes.iter().any(|n| n.kind == NodeKind::OvsSwitch);
    healthy(t, active);
    for (dead, alive, from, keep) in [
        ("mls1", "mls2", "mlb", ["mlh2", "mlg2"]),
        ("mls2", "mls1", "mla", ["mlh1", "mlg1"]),
    ] {
        let d = id(t, dead);
        let n = &dead[3..];
        let mut links: Vec<String> = if !by_ports {
            bond::all_parts(t)
                .into_iter()
                .filter(|(_, p)| p.node == d)
                .map(|(_, p)| bond::iface_name(t, d, p.primary()))
                .collect()
        } else {
            vec![format!("mlh{n}"), format!("mlg{n}")]
        };
        // Kabeln mellan dem går också av när switchen dör.
        links.extend([format!("mlpeer{n}"), dead.to_string()]);
        for l in &links {
            link(l, "down");
        }
        stay_up(&keep);
        if lacp {
            for host in ["mlh", "mlg"] {
                wait_active(t, host, 1);
            }
        }
        reaches(from, H);
        clean_ping(from, H);
        for l in links.iter().rev() {
            link(l, "up");
        }
        eprintln!("{dead} död, {alive} behöll portarna");
        healthy(t, active);
    }
}

#[test]
fn lacp_hel_switch_nere_portarna_kvar() {
    if !prerequisites("lacp_hel_switch_nere_portarna_kvar") {
        return;
    }
    let t = lab(BondMode::Lacp);
    let mut lab = Lab::new();
    lab.apply(&t);
    dead_switch(&t, 2, true);
    lab.teardown();
    torn_down(&t);
}

#[test]
fn aktiv_reserv_hel_switch_nere_portarna_kvar() {
    if !prerequisites("aktiv_reserv_hel_switch_nere_portarna_kvar") {
        return;
    }
    let t = lab(BondMode::ActiveBackup);
    let mut lab = Lab::new();
    lab.apply(&t);
    dead_switch(&t, 1, false);
    lab.teardown();
    torn_down(&t);
}

#[test]
fn lacp_vakten_dor_med_stangda_portar() {
    if !prerequisites("lacp_vakten_dor_med_stangda_portar") {
        return;
    }
    let t = lab(BondMode::Lacp);
    let mut lab = Lab::new();
    lab.apply(&t);
    healthy(&t, 2);
    let s2 = id(&t, "mls2");
    let watcher = mlag::watchers(&t).into_iter().find(|w| w.id == s2).unwrap();
    let start = mlag::watch_argv(&watcher);
    let start: Vec<&str> = start.iter().map(String::as_str).collect();
    let kill_watcher = || {
        let pid = std::fs::read_to_string(format!("{}/watch.pid", mlag::switch_dir(s2))).unwrap();
        assert!(run(&["kill", "-9", "--", &format!("-{}", pid.trim())]).ok);
    };

    link("mlpeer1", "down");
    wait_ports(&["mlh2", "mlg2"], false);
    // Dödas vakten ligger portarna kvar nere, tills stoppskriptet öppnar dem.
    kill_watcher();
    std::thread::sleep(Duration::from_secs(2));
    assert!(!is_up("mlh2") && !is_up("mlg2"), "{}", state());
    let stop = mlag::stop_argv(s2);
    let stop: Vec<&str> = stop.iter().map(String::as_str).collect();
    assert!(run(&stop).ok);
    assert!(is_up("mlh2") && is_up("mlg2"), "{}", state());

    // En ny vakt stänger igen, och en som tar över efter en dödad öppnar när
    // kabeln är tillbaka.
    assert!(run(&start).ok);
    wait_ports(&["mlh2", "mlg2"], false);
    kill_watcher();
    link("mlpeer1", "up");
    assert!(!is_up("mlh2"), "{}", state());
    assert!(run(&start).ok);
    wait_ports(&["mlh2", "mlg2"], true);
    healthy(&t, 2);

    // Stoppas vakten ordentligt öppnar den själv.
    link("mlpeer1", "down");
    wait_ports(&["mlh2", "mlg2"], false);
    let pid = std::fs::read_to_string(format!("{}/watch.pid", mlag::switch_dir(s2))).unwrap();
    assert!(run(&["kill", "-TERM", "--", &format!("-{}", pid.trim())]).ok);
    wait_ports(&["mlh2", "mlg2"], true);

    // Och rivningen med stängda portar lämnar inget kvar.
    assert!(run(&start).ok);
    wait_ports(&["mlh2", "mlg2"], false);
    lab.teardown();
    torn_down(&t);
}

/// Open vSwitch finns och går att bygga mot.
fn ovs_prerequisites(test: &str) -> bool {
    if !prerequisites(test) {
        return false;
    }
    if !have_ovs() || natlabb::plan::ovs_needs_userspace() {
        eprintln!("SKIPPAR {test}: Open vSwitch eller modulen openvswitch saknas");
        return false;
    }
    true
}

fn ovs_lab(second: NodeKind) -> Topology {
    lab_kinds(BondMode::Lacp, false, [NodeKind::OvsSwitch, second], 0)
}

/// LACP med Open vSwitch: allt i nätet, en urdragen kabel, en hel switch nere
/// och en död vaktslinga.
fn ovs_case(t: &Topology) {
    let mut lab = Lab::new();
    lab.apply(t);
    healthy(t, 2);
    for port in ["mlh1", "mlh2"] {
        link(port, "down");
        wait_active(t, "mlh", 1);
        still_reaches(port, &["mla", "mlb"]);
        reaches("mlh", A);
        reaches("mlh", B);
        broadcast_once(t, "mla");
        link(port, "up");
        healthy(t, 2);
    }
    // Vaktslingan död på mls2: posterna går ut och trafiken släpps igenom.
    let pid_file = format!("{}/watch.pid", mlag::switch_dir(id(t, "mls2")));
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    assert!(run(&["kill", "-9", "--", &format!("-{}", pid.trim())]).ok);
    link("mlh1", "down");
    reaches("mla", H);
    link("mlh1", "up");
    lab.teardown();
    torn_down(t);
    for name in ["mls1", "mls2"] {
        assert!(!run(&["ovs-vsctl", "br-exists", name]).ok);
    }
}

#[test]
fn lacp_mot_tva_open_vswitch() {
    if !ovs_prerequisites("lacp_mot_tva_open_vswitch") {
        return;
    }
    ovs_case(&ovs_lab(NodeKind::OvsSwitch));
}

#[test]
fn lacp_mot_open_vswitch_och_linuxbrygga() {
    if !ovs_prerequisites("lacp_mot_open_vswitch_och_linuxbrygga") {
        return;
    }
    ovs_case(&ovs_lab(NodeKind::Switch));
}

#[test]
fn lacp_mot_open_vswitch_i_vlan_med_tva_kablar_till_en_switch() {
    if !ovs_prerequisites("lacp_mot_open_vswitch_i_vlan_med_tva_kablar_till_en_switch") {
        return;
    }
    let mut t = lab_kinds(BondMode::Lacp, false, [NodeKind::OvsSwitch; 2], 1);
    let switches: Vec<u32> = ["mls1", "mls2"].iter().map(|n| id(&t, n)).collect();
    for l in &mut t.links {
        for (ep, other) in [(l.a.node, l.b.node), (l.b.node, l.a.node)] {
            // Portarna mot datorerna i VLAN 10; kabeln mellan switcharna bär alla.
            if switches.contains(&ep) && !switches.contains(&other) {
                let e = if l.a.node == ep { &mut l.a } else { &mut l.b };
                e.iface.vlan = natlabb::model::VlanMode::Access(10);
            }
        }
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    wait_active(&t, "mlh", 3);
    wait_active(&t, "mlg", 2);
    wait_filters(&t);
    for (from, ip) in [("mla", H), ("mlb", H), ("mlh", A), ("mlh", B), ("mlg", A)] {
        reaches(from, ip);
        clean_ping(from, ip);
    }
    broadcast_once(&t, "mla");
    broadcast_once(&t, "mlh");
    for port in ["mlh1", "mlh3"] {
        link(port, "down");
        wait_active(&t, "mlh", 2);
        still_reaches(port, &["mla", "mlb"]);
        broadcast_once(&t, "mlb");
        link(port, "up");
        wait_active(&t, "mlh", 3);
    }
    lab.teardown();
    torn_down(&t);
    assert!(link_gone("mlh3"));
}

#[test]
fn lacp_open_vswitch_kabeln_mellan_switcharna_av() {
    if !ovs_prerequisites("lacp_open_vswitch_kabeln_mellan_switcharna_av") {
        return;
    }
    let t = ovs_lab(NodeKind::OvsSwitch);
    let mut lab = Lab::new();
    lab.apply(&t);
    peer_cable_lost(&t, 2);
    lab.teardown();
    torn_down(&t);
}

#[test]
fn lacp_open_vswitch_hel_switch_nere() {
    if !ovs_prerequisites("lacp_open_vswitch_hel_switch_nere") {
        return;
    }
    let t = ovs_lab(NodeKind::OvsSwitch);
    let mut lab = Lab::new();
    lab.apply(&t);
    dead_switch(&t, 2, true);
    lab.teardown();
    torn_down(&t);
}
