//! Riktigt test av DHCPv6 med prefixdelegering: mallen `prefixdelegering`
//! byggs. Kundens router får ett /56 av leverantören (kea-dhcp6), ger varje
//! LAN ett /64 och datorerna når servern bortom leverantören. Byts poolen får
//! LAN:en nya adresser och de gamla fasas ut; delegeras ett /64 räcker det
//! till ett LAN. Körs bara med `NATLABB_REAL=1` som root. Namnen har prefixet
//! `p6`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;

fn lab() -> Topology {
    let mut t = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "prefixdelegering")
        .map(|x| (x.build)())
        .unwrap();
    for n in &mut t.nodes {
        n.name = format!("p6{}", n.name);
        if let Some(s) = &mut n.ns.pd_server {
            // Kort lånetid, så att kunden förnyar snart.
            s.lease_secs = 60;
        }
    }
    t
}

fn server(t: &mut Topology) -> &mut natlabb::pd::PdServer {
    t.nodes.iter_mut().find_map(|n| n.ns.pd_server.as_mut()).unwrap()
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn live(node: &str) -> natlabb::pd::Live {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    natlabb::pd::parse_show(&check(&natlabb::pd::show_argv(node)).unwrap_or_default(), now)
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["p6isp", "p6cpe", "p6pc1", "p6pc2"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}",
            ns(r, &["ip", "-6", "addr"]).stdout,
            ns(r, &["ip", "-6", "route", "show", "table", "all"]).stdout,
        ));
    }
    for f in [
        "/run/natlabb/pd/p6isp/log/kea-dhcp6.log",
        "/run/natlabb/pd/p6isp/error.log",
        "/run/natlabb/pd/p6isp/routes",
        "/run/natlabb/pd/p6cpe/state",
        "/run/natlabb/pd/p6cpe/ra.log",
        "/run/dhclient-natlabb-p6cpe.wan.pd.leases",
    ] {
        let body = std::fs::read_to_string(f).unwrap_or_default();
        let lines: Vec<&str> = body.lines().collect();
        let from = lines.len().saturating_sub(40);
        out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Globala adresser på `dev` som börjar med `start`: `(adress, utfasad)`.
fn addrs(node: &str, dev: &str, start: &str) -> Vec<(String, bool)> {
    ns(
        node,
        &["ip", "-6", "-o", "addr", "show", "dev", dev, "scope", "global"],
    )
    .stdout
    .lines()
    .filter_map(|l| {
        let a = l.split_whitespace().nth(3)?;
        a.starts_with(start)
            .then(|| (a.to_string(), l.contains("deprecated")))
    })
    .collect()
}

fn reaches(pc: &str) -> bool {
    ns(pc, &["ping", "-c", "1", "-W", "2", "2001:db8:9::10"]).ok
}

#[test]
fn prefix_delegeras_delas_upp_och_byts() {
    if !real("prefix_delegeras_delas_upp_och_byts") {
        return;
    }
    if !natlabb::pd::server_installed() {
        eprintln!("SKIPPAR dhcpv6pd: kea-dhcp6-server är inte installerat");
        return;
    }
    let read = |f: &str| std::fs::read(f).unwrap_or_default();
    let (kea_conf, resolv) = (read("/etc/kea/kea-dhcp6.conf"), read("/etc/resolv.conf"));
    let kea_before = pids("kea-dhcp6");

    let t = lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    for (pc, dev) in [("p6pc1", "eth0"), ("p6pc2", "eth0")] {
        wait_for(&format!("adress i {pc}"), || {
            !addrs(pc, dev, "fd00:100:").is_empty()
        });
        wait_for(&format!("{pc} når servern"), || reaches(pc));
    }

    // Kunden har fått ett /56 och delat upp det, leverantören har rutten dit.
    let cpe = live("p6cpe");
    let prefix = cpe
        .prefix
        .clone()
        .unwrap_or_else(|| panic!("{cpe:?}\n{}", diag()));
    assert!(prefix.ends_with("/56"), "{prefix}");
    assert_eq!(cpe.lans.len(), 2, "{cpe:?}");
    assert_ne!(cpe.lans[0].1, cpe.lans[1].1);
    let isp = live("p6isp");
    assert_eq!(isp.leases.len(), 1, "{isp:?}\n{}", diag());
    assert_eq!(isp.leases[0].prefix, prefix);
    assert!(isp.routes.iter().any(|r| r.0 == prefix), "{isp:?}");
    let routes = || ns("p6isp", &["ip", "-6", "route", "show", "proto", "158"]).stdout;
    assert!(routes().starts_with("fd00:100:"), "{}", routes());

    // Ny pool: LAN:en får nya adresser, datorerna fasar ut de gamla.
    let mut moved = t.clone();
    server(&mut moved).pool = "fd00:200::/48".into();
    lab.apply_diff(&t, &moved);
    wait_for("nytt prefix på lan1", || {
        !addrs("p6cpe", "lan1", "fd00:200:").is_empty() && addrs("p6cpe", "lan1", "fd00:100:").is_empty()
    });
    wait_for("ny adress i pc1", || {
        !addrs("p6pc1", "eth0", "fd00:200:").is_empty()
    });
    wait_for("den gamla adressen fasas ut", || {
        addrs("p6pc1", "eth0", "fd00:100:").iter().all(|a| a.1)
    });
    wait_for("pc1 når servern med det nya", || reaches("p6pc1"));
    wait_for("bara den nya rutten", || {
        let r = routes();
        r.contains("fd00:200:") && !r.contains("fd00:100:")
    });

    // Ett /64 räcker bara till ett LAN.
    let mut small = moved.clone();
    server(&mut small).len = 64;
    lab.apply_diff(&moved, &small);
    wait_for("bara ett LAN får adress", || {
        live("p6cpe").prefix.is_some_and(|p| p.ends_with("/64"))
            && !addrs("p6cpe", "lan1", "fd00:200:").is_empty()
            && addrs("p6cpe", "lan2", "fd00:").is_empty()
    });

    lab.teardown();
    assert!(!netns_exists("p6isp"));
    assert_eq!(pids("kea-dhcp6"), kea_before, "kea lever kvar");
    assert!(!std::path::Path::new("/run/natlabb/pd/p6isp").exists());
    assert_eq!(read("/etc/kea/kea-dhcp6.conf"), kea_conf);
    assert_eq!(read("/etc/resolv.conf"), resolv);
}
