//! Riktigt test av MACsec: trafiken går mellan switchar och routrar, på kabeln
//! (veth-änden under MACsec-enheten) syns bara krypterade ramar, olika nycklar
//! ger ingen trafik, statiska rutter överlever att porten stängs, och riv
//! lämnar ingenting. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `mx`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::macsec::{self, Cipher, Macsec};
use natlabb::model::{LinkId, NodeKind, Route, Topology, VlanMode};

const OTHER_KEY: &str = "00112233445566778899aabbccddeeff";

fn skip(test: &str) -> bool {
    if !real(test) {
        return true;
    }
    if !macsec::installed() || !macsec::module_available() || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR {test}: wpasupplicant, tcpdump eller kärnmodulen macsec saknas");
        return true;
    }
    false
}

/// Pingar tills det går, i högst `secs` sekunder.
fn reaches(from: &str, ip: &str, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if run(&["ip", "netns", "exec", from, "ping", "-c1", "-W1", ip]).ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// Läget i en ände av kabeln.
fn status(t: &Topology, link: LinkId, a: bool) -> macsec::Status {
    let ends = macsec::ends(t, t.link(link).unwrap());
    let e = &ends[usize::from(!a)];
    let argv = macsec::show_argv(e.ns.as_deref(), &e.dir, &e.under, &e.dev);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    macsec::parse_status(&run(&argv).stdout)
}

fn logs(t: &Topology, link: LinkId) -> String {
    let mut s = String::new();
    for e in macsec::ends(t, t.link(link).unwrap()) {
        let log = std::fs::read_to_string(format!("{}/log", e.dir)).unwrap_or_default();
        let tail: Vec<&str> = log.lines().rev().take(25).collect();
        s.push_str(&format!(
            "--- {} ---\n{}\n",
            e.dir,
            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
        ));
        let pre: Vec<&str> = match &e.ns {
            Some(ns) => vec!["ip", "netns", "exec", ns],
            None => Vec::new(),
        };
        for cmd in [
            &["ip", "-s", "macsec", "show"][..],
            &["ip", "-d", "addr"],
            &["ip", "route"],
        ] {
            let mut argv = pre.clone();
            argv.extend_from_slice(cmd);
            s.push_str(&run(&argv).text());
        }
    }
    s
}

/// Fångar ramar på `dev` medan `send` körs.
fn captured(ns: Option<&str>, dev: &str, filter: &str, send: impl FnOnce()) -> String {
    let mut argv: Vec<&str> = Vec::new();
    if let Some(ns) = ns {
        argv.extend(["ip", "netns", "exec", ns]);
    }
    argv.extend(["timeout", "8", "tcpdump", "-nn", "-e", "-l", "-i", dev]);
    let child = Command::new(argv[0])
        .args(&argv[1..])
        .arg(filter)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    send();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("listening on"), "tcpdump startade inte: {err}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// På kabeln går bara MACsec (0x88e5) och MKA (EAPOL, 0x888e).
fn encrypted_on_cable(t: &Topology, link: LinkId, from: &str, to: &str) {
    let ends = macsec::ends(t, t.link(link).unwrap());
    let e = &ends[0];
    let clear = captured(
        e.ns.as_deref(),
        &e.under,
        "not ether proto 0x88e5 and not ether proto 0x888e",
        || {
            assert!(reaches(from, to, 20), "{}", logs(t, link));
        },
    );
    assert!(clear.is_empty(), "okrypterade ramar på kabeln:\n{clear}");
    let secured = captured(e.ns.as_deref(), &e.under, "ether proto 0x88e5", || {
        ns(from, &["ping", "-c3", "-i0.2", "-W1", to]);
    });
    assert!(secured.contains("0x88e5"), "inga MACsec-ramar:\n{secured}");
    // På porten syns samma trafik i klartext.
    let inner = captured(e.ns.as_deref(), &e.dev, "icmp or (vlan and icmp)", || {
        ns(from, &["ping", "-c3", "-i0.2", "-W1", to]);
    });
    assert!(inner.contains("ICMP"), "porten visar inte klartext:\n{inner}");
}

/// Ingenting finns kvar efter riv.
fn nothing_left(t: &Topology, link: LinkId) {
    let end = Instant::now() + Duration::from_secs(5);
    let running = || {
        run(&[
            "pgrep",
            "-af",
            "natlabb/macsec|natlabb-macsec-watch|ip -o monitor link",
        ])
        .stdout
    };
    while !running().trim().is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(running().trim().is_empty(), "processer kvar:\n{}", running());
    assert!(!std::path::Path::new(macsec::RUN_DIR).exists(), "filer kvar");
    for a in [true, false] {
        assert!(link_gone(&macsec::underlay(link, a)));
    }
    for n in &t.nodes {
        assert!(!netns_exists(&n.name), "{}", n.name);
    }
}

/// Två switchar med en MACsec-trunk för VLAN 10 och 20.
fn trunk(kind: NodeKind) -> (Topology, LinkId) {
    let mut t = Topology::default();
    let sw1 = node(&mut t, kind, "mxsw1");
    let sw2 = node(&mut t, kind, "mxsw2");
    let l = cable(&mut t, (sw1, "mx-upp1", None), (sw2, "mx-upp2", None));
    for sw in [sw1, sw2] {
        end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    }
    t.link_mut(l).unwrap().macsec = Some(Macsec::default());
    for (name, sw, vlan, addr) in [
        ("mxpc1", sw1, 10, "10.62.10.1/24"),
        ("mxpc2", sw1, 20, "10.62.20.2/24"),
        ("mxpc3", sw2, 10, "10.62.10.3/24"),
        ("mxpc4", sw2, 20, "10.62.20.4/24"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let port = format!("v-{name}");
        let pl = cable(&mut t, (sw, &port, None), (pc, "eth0", Some(addr)));
        end(&mut t, pl, sw).vlan = VlanMode::Access(vlan);
    }
    (t, l)
}

fn switch_trunk(test: &str, kind: NodeKind) {
    if skip(test) {
        return;
    }
    if kind == NodeKind::OvsSwitch && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch saknas");
        return;
    }
    let (t, l) = trunk(kind);
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(reaches("mxpc1", "10.62.10.3", 30), "VLAN 10\n{}", logs(&t, l));
    assert!(reaches("mxpc2", "10.62.20.4", 10), "VLAN 20\n{}", logs(&t, l));
    assert!(ping_fails("mxpc1", "10.62.20.4"));
    encrypted_on_cable(&t, l, "mxpc1", "10.62.10.3");
    for a in [true, false] {
        let s = status(&t, l, a);
        assert!(
            s.secured && s.mode == "mka" && s.peers == 1,
            "{s:?}\n{}",
            logs(&t, l)
        );
        assert!(s.encrypt && s.out_protected > 0 && s.in_ok > 0, "{s:?}");
    }

    // Olika nycklar: ingen trafik. Enheterna ligger kvar (ingen ny kabel).
    let mut wrong = t.clone();
    wrong.link_mut(l).unwrap().macsec.as_mut().unwrap().cak_b = OTHER_KEY.into();
    lab.apply_diff(&t, &wrong);
    assert!(ping_fails("mxpc1", "10.62.10.3"), "trafik med olika nycklar");
    assert!(ping_fails("mxpc2", "10.62.20.4"));
    let s = status(&wrong, l, true);
    assert!(!s.secured && s.peers == 0, "{s:?}");

    // Samma nyckel igen, och bara signering.
    let mut signed = t.clone();
    signed.link_mut(l).unwrap().macsec.as_mut().unwrap().encrypt = false;
    lab.apply_diff(&wrong, &signed);
    assert!(reaches("mxpc1", "10.62.10.3", 30), "{}", logs(&signed, l));
    let s = status(&signed, l, true);
    assert!(s.secured && !s.encrypt, "{s:?}");

    lab.teardown();
    nothing_left(&t, l);
}

#[test]
fn trunk_mellan_linuxbryggor() {
    switch_trunk("trunk_mellan_linuxbryggor", NodeKind::Switch);
}

#[test]
fn trunk_mellan_ovs_bryggor() {
    switch_trunk("trunk_mellan_ovs_bryggor", NodeKind::OvsSwitch);
}

/// Två routrar med en MACsec-länk och en dator bakom vardera.
fn routers(cipher: Cipher) -> (Topology, LinkId) {
    let mut t = Topology::default();
    let r1 = node(&mut t, NodeKind::Router, "mxr1");
    let r2 = node(&mut t, NodeKind::Router, "mxr2");
    let l = cable(
        &mut t,
        (r1, "wan", Some("10.62.0.1/30")),
        (r2, "wan", Some("10.62.0.2/30")),
    );
    t.link_mut(l).unwrap().macsec = Some(Macsec {
        cipher,
        ..Default::default()
    });
    for (pc, r, net) in [("mxa", r1, 1), ("mxb", r2, 2)] {
        let id = node(&mut t, NodeKind::Pc, pc);
        cable(
            &mut t,
            (r, "lan", Some(&format!("10.62.{net}.1/24"))),
            (id, "eth0", Some(&format!("10.62.{net}.10/24"))),
        );
        t.node_mut(id).unwrap().ns.gateway = format!("10.62.{net}.1");
    }
    for (r, dest, via) in [
        (r1, "10.62.2.0/24", "10.62.0.2"),
        (r2, "10.62.1.0/24", "10.62.0.1"),
    ] {
        let n = &mut t.node_mut(r).unwrap().ns;
        n.forwarding = true;
        n.routes = vec![Route {
            dest: dest.into(),
            via: via.into(),
            ..Default::default()
        }];
    }
    (t, l)
}

#[test]
fn routrar_med_mka_och_rutter_som_overlever() {
    if skip("routrar_med_mka_och_rutter_som_overlever") {
        return;
    }
    let (t, l) = routers(Cipher::Aes128);
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(reaches("mxa", "10.62.2.10", 30), "{}", logs(&t, l));
    encrypted_on_cable(&t, l, "mxa", "10.62.2.10");

    // Kabeln går sönder tills MKA stänger porten, och rutterna försvinner.
    let under = macsec::underlay(l, true);
    let ok = |argv: &[&str]| {
        let out = ns("mxr1", argv);
        assert!(out.ok, "{}", out.text());
    };
    // Vakten har sett rutten medan porten var säker.
    let saved = format!("{}/routes", macsec::end_dir(l, false));
    let known = Instant::now() + Duration::from_secs(60);
    while !std::fs::read_to_string(&saved)
        .unwrap_or_default()
        .contains("10.62.1.0/24")
    {
        assert!(
            Instant::now() < known,
            "vakten såg aldrig rutten\n{}",
            logs(&t, l)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    ok(&["ip", "link", "set", &under, "down"]);
    let closed = Instant::now() + Duration::from_secs(30);
    while ns("mxr1", &["ip", "route", "show", "10.62.2.0/24"])
        .stdout
        .contains("via")
    {
        assert!(Instant::now() < closed, "porten stängdes aldrig\n{}", logs(&t, l));
        std::thread::sleep(Duration::from_millis(500));
    }
    ok(&["ip", "link", "set", &under, "up"]);
    assert!(
        reaches("mxa", "10.62.2.10", 40),
        "rutterna kom inte tillbaka\n{}",
        logs(&t, l)
    );

    lab.teardown();
    nothing_left(&t, l);
}

#[test]
fn routrar_med_fasta_nycklar_aes256() {
    if skip("routrar_med_fasta_nycklar_aes256") {
        return;
    }
    let (t, l) = routers(Cipher::Aes256);
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(reaches("mxa", "10.62.2.10", 20), "{}", logs(&t, l));
    encrypted_on_cable(&t, l, "mxa", "10.62.2.10");
    for a in [true, false] {
        let s = status(&t, l, a);
        assert!(s.secured && s.mode == "fast", "{s:?}");
        assert_eq!(s.cipher, "GCM-AES-256");
        assert!(s.out_protected > 0 && s.in_ok > 0, "{s:?}");
    }

    let mut wrong = t.clone();
    wrong.link_mut(l).unwrap().macsec.as_mut().unwrap().cak_b = OTHER_KEY.into();
    lab.apply_diff(&t, &wrong);
    assert!(ping_fails("mxa", "10.62.2.10"), "trafik med olika nycklar");
    let s = status(&wrong, l, false);
    assert!(s.in_dropped > 0, "{s:?}");
    lab.apply_diff(&wrong, &t);
    assert!(reaches("mxa", "10.62.2.10", 20), "{}", logs(&t, l));

    lab.teardown();
    nothing_left(&t, l);
}
