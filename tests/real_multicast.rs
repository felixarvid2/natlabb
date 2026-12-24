//! Riktigt test av multicast: IGMP snooping begränsar vilka portar som får
//! strömmen (Linuxbrygga och Open vSwitch), och PIM-SM bär den genom tre
//! routrar till två mottagare. Strömmen sänds med programmets eget test
//! (`natlabb multicast`). Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};
use natlabb::stream::{self, Options, Report};
use natlabb::{rstpd, speedtest};

fn renamed(mut t: Topology, prefix: &str) -> Topology {
    for n in &mut t.nodes {
        n.name = format!("{prefix}{}", n.name);
    }
    t
}

fn send(t: &Topology, from: &str, to: &[&str], group: &str) -> Report {
    let o = Options {
        group: group.into(),
        pps: 50,
        seconds: 6,
    };
    let to: Vec<String> = to.iter().map(|s| s.to_string()).collect();
    let never = AtomicBool::new(false);
    stream::test(&speedtest::run_local, t, from, &to, &o, &never, &|_| {})
        .unwrap_or_else(|e| panic!("{from} till {to:?}: {e}"))
}

/// Alla mottagare fick nästan allt (de första paketen kan gå förlorade medan
/// trädet byggs).
fn delivered(r: &Report) -> bool {
    r.sent >= 250
        && r.receivers
            .iter()
            .all(|x| x.error.is_none() && x.received * 10 >= r.sent * 8)
}

/// Räknar strömmens paket som når enhetens kabel, även utan anmälan.
fn count_stream(names: &[&str]) {
    for n in names {
        for args in [
            "add table ip mc",
            "add chain ip mc pre { type filter hook prerouting priority 0 ; }",
            "add rule ip mc pre udp dport 47012 counter",
        ] {
            let o = ns(n, &["nft", args]);
            assert!(o.ok, "{}", o.text());
        }
    }
}

/// Antalet av strömmens paket som hittills nått enheten.
fn rx(name: &str) -> u64 {
    let o = ns(name, &["nft", "list table ip mc"]);
    let mut words = o.stdout.split_whitespace().skip_while(|w| *w != "packets");
    words
        .nth(1)
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("kan inte läsa räknaren i {name}: {}", o.text()))
}

/// Skickar till `to` och ger (resultatet, paket som nådde `bystander`).
fn send_watching(t: &Topology, from: &str, to: &[&str], group: &str, bystander: &str) -> (Report, u64) {
    let before = rx(bystander);
    let r = send(t, from, to, group);
    (r, rx(bystander) - before)
}

/// En switch med en sändare och tre datorer (p1 till p4).
fn switch_lab(kind: NodeKind, prefix: &str, m: natlabb::mcast::McastSwitch) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "sw");
    for (i, name) in ["s", "a", "b", "c"].into_iter().enumerate() {
        let h = node(&mut t, NodeKind::Pc, name);
        let port = format!("p{}", i + 1);
        cable(
            &mut t,
            (h, "eth0", Some(&format!("10.9.0.{}/24", i + 1))),
            (sw, &port, None),
        );
    }
    t.node_mut(sw).unwrap().switch.multicast = Some(m);
    renamed(t, prefix)
}

#[test]
fn snooping_i_linuxbryggan() {
    if !real("snooping_i_linuxbryggan") {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let m = natlabb::mcast::McastSwitch {
        querier: true,
        fast_leave: true,
        groups: vec![natlabb::mcast::StaticGroup {
            group: "239.7.7.7".into(),
            port: "p4".into(),
        }],
        ..Default::default()
    };
    let t = switch_lab(NodeKind::Switch, "ml", m);
    let mut lab = Lab::new();
    lab.apply(&t);
    count_stream(&["mla", "mlb", "mlc"]);
    // Bryggan börjar filtrera först en stund efter att den blivit querier.
    std::thread::sleep(Duration::from_secs(12));

    let (r, other) = send_watching(&t, "mls", &["mla"], "239.1.1.1", "mlb");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(other == 0, "porten utan anmälan fick {other} paket");

    // En fast grupp går till sin port utan att någon har anmält sig.
    let (r, fixed) = send_watching(&t, "mls", &["mla"], "239.7.7.7", "mlc");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(fixed >= 250, "den fasta porten fick bara {fixed} paket");

    // Efter leave stannar strömmen: a tog emot nyss men får inget nu.
    let (r, left) = send_watching(&t, "mls", &["mlb"], "239.1.1.1", "mla");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(left == 0, "porten som lämnat fick {left} paket");

    // Kontroll av mätningen: utan snooping får alla allt.
    let mut off = t.clone();
    let sw = off.nodes.iter_mut().find(|n| n.kind == NodeKind::Switch).unwrap();
    sw.switch.multicast = Some(natlabb::mcast::McastSwitch {
        snooping: false,
        ..Default::default()
    });
    lab.apply_diff(&t, &off);
    std::thread::sleep(Duration::from_secs(2));
    let (r, flooded) = send_watching(&off, "mls", &["mla"], "239.1.1.1", "mlb");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(flooded >= 250, "utan snooping kom bara {flooded} paket");

    lab.teardown();
    assert!(!netns_exists("mla"));
    assert!(link_gone("mlsw"));
}

#[test]
fn snooping_i_open_vswitch() {
    if !real("snooping_i_open_vswitch") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR multicast: Open vSwitch saknas");
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let t = switch_lab(NodeKind::OvsSwitch, "mo", Default::default());
    let mut lab = Lab::new();
    lab.apply(&t);
    count_stream(&["moa", "mob"]);
    std::thread::sleep(Duration::from_secs(3));

    let (r, other) = send_watching(&t, "mos", &["moa"], "239.1.1.1", "mob");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(other == 0, "porten utan anmälan fick {other} paket");
    let (r, left) = send_watching(&t, "mos", &["mob"], "239.1.1.1", "moa");
    assert!(delivered(&r), "{:?}", r.lines());
    assert!(left == 0, "porten som lämnat fick {left} paket");
    let check = |argv: &[String]| {
        natlabb::allow::check(argv).ok()?;
        let v: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&v);
        o.ok.then_some(o.stdout)
    };
    let sw = t.nodes.iter().find(|n| n.name == "mosw").unwrap();
    let live = natlabb::mcast::read(sw, &check).expect("switchens läge");
    assert!(live.snooping, "{live:?}");

    lab.teardown();
    assert!(!netns_exists("moa"));
    assert!(!ovs_bridge_exists("mosw"));
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["mpr1", "mpr2", "mpr3"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}",
            ns(r, &["ip", "route"]).stdout,
            ns(r, &["ip", "mroute"]).stdout,
        ));
        let v = natlabb::pim::show_argv(r);
        let v: Vec<&str> = v.iter().map(String::as_str).collect();
        out.push_str(&run(&v).text());
        for f in ["pimd.conf", "pimd.log", "error.log"] {
            let body =
                std::fs::read_to_string(format!("{}/{f}", natlabb::frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(25);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn pim(router: &str) -> natlabb::pim::PimLive {
    let v = natlabb::pim::show_argv(router);
    natlabb::allow::check(&v).expect("show");
    let v: Vec<&str> = v.iter().map(String::as_str).collect();
    natlabb::pim::parse_show(&run(&v).stdout)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[test]
fn pim_genom_tre_routrar() {
    if !real("pim_genom_tre_routrar") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "ospfd", "pimd"]) {
        eprintln!("SKIPPAR multicast: FRR med pimd saknas");
        return;
    }
    if !Path::new("/proc/net/ip_mr_vif").exists() {
        eprintln!("SKIPPAR multicast: kärnan saknar multicastrouting");
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let tpl = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .unwrap();
    let t = renamed((tpl.build)(), "mp");
    let mut lab = Lab::new();
    lab.apply(&t);

    count_stream(&["mppc1", "mppc3"]);
    wait_for("PIM-grannarna", || pim("mpr2").neighbors.len() == 2);
    wait_for("unicastrutten till sändaren", || {
        ping_ok("mppc1", "10.1.0.10").ok
    });
    assert!(
        pim("mpr2").rp.iter().any(|r| r.contains("den här routern")),
        "{}",
        diag()
    );

    let start = Instant::now();
    let (r, other) = loop {
        let (r, other) = send_watching(&t, "mpsandare", &["mppc1", "mppc2"], "239.1.1.1", "mppc3");
        if delivered(&r) {
            break (r, other);
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{:?}\n{}",
            r.lines(),
            diag()
        );
    };
    eprintln!("{:?}", r.lines());
    assert!(other == 0, "pc3 är inte med men fick {other} paket");
    let live = natlabb::inspect::collect(&t, &|argv| {
        natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
        let v: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&v);
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    });
    assert_eq!(live.pim.get("mpr3").map(|p| p.neighbors.len()), Some(1));

    // Mottagarna har lämnat: strömmen ska inte längre nå mottagarnas nät.
    std::thread::sleep(Duration::from_secs(5));
    let (r, left) = send_watching(&t, "mpsandare", &["mppc3"], "239.2.2.2", "mppc1");
    assert!(delivered(&r), "{:?}\n{}", r.lines(), diag());
    assert!(left == 0, "en annan grupp nådde pc1: {left} paket");
    let before = rx("mppc1");
    let argv = stream::send_argv(
        "mpsandare",
        &Options {
            seconds: 6,
            ..Options::default()
        },
        "10.1.0.10".parse().unwrap(),
    );
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let sent = run(&v);
    assert!(sent.ok && sent.stdout.contains("\"sent\""), "{}", sent.text());
    let after = rx("mppc1") - before;
    assert!(after == 0, "efter leave kom ändå {after} paket\n{}", diag());

    lab.teardown();
    assert!(!netns_exists("mpr1"));
    assert!(!Path::new(&natlabb::frr::node_dir("mpr1")).exists());
    assert!(link_gone("mpsw1"));
}
