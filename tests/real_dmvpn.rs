//! Riktigt test av DMVPN (mallen "dmvpn": ett nav och tre kontor, OSPF i
//! tunneln): genvägen mellan kontor, ett nytt kontor med en diff, IPsec och
//! navet nere. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//! Namnen har prefixet `dm`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::pathtrace::Outcome;

const PSK: &str = "dmvpn-test-nyckel-4711";
const NAMES: [&str; 9] = [
    "dmisp", "dmnav", "dmk1", "dmk2", "dmk3", "dmpc0", "dmpc1", "dmpc2", "dmpc3",
];

fn lab(ipsec: bool) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "dmvpn")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("dm{}", n.name);
        if let Some(d) = &mut n.ns.dmvpn {
            d.ipsec = ipsec;
            d.psk = if ipsec { PSK.into() } else { String::new() };
            d.password = "hemlig".into();
        }
    }
    t
}

/// Ritningen utan det tredje kontoret.
fn without_k3(t: &Topology) -> Topology {
    let mut t = t.clone();
    for name in ["dmk3", "dmpc3"] {
        let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
        t.remove_node(id);
    }
    t
}

fn diag() -> String {
    let mut out = String::new();
    for n in ["dmnav", "dmk1", "dmk2"] {
        out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-d", "addr"]).stdout));
        out.push_str(&ns(n, &["ip", "route"]).stdout);
        out.push_str(&ns(n, &["ip", "neigh"]).stdout);
        out.push_str(&ns(n, &["nft", "list", "ruleset"]).stdout);
        for f in ["nhrpd.log", "error.log"] {
            let p = format!("{}/{f}", natlabb::frr::node_dir(n));
            out.push_str(&format!(
                "-- {f} --\n{}\n",
                std::fs::read_to_string(p).unwrap_or_default()
            ));
        }
        out.push_str(&show(n));
        let dir = natlabb::frr::node_dir(n);
        out.push_str(&run(&["vtysh", "--vty_socket", &dir, "-c", "show ip ospf neighbor"]).text());
        out.push_str(
            &run(&[
                "sh",
                "-c",
                &format!(
                    "swanctl --list-sas --uri unix://{0}/charon.vici; tail -40 {0}/*.log",
                    natlabb::gre::ipsec_dir(n)
                ),
            ])
            .text(),
        );
        out.push_str(&ns(n, &["ip", "xfrm", "policy"]).stdout);
    }
    out
}

/// Det liveinfon visar: NHRP-cachen och genvägarna.
fn show(node: &str) -> String {
    let argv = natlabb::dmvpn::nhrp_argv(node);
    natlabb::allow::check(&argv).unwrap();
    run(&argv.iter().map(String::as_str).collect::<Vec<_>>()).text()
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Andra hoppet på vägen från `dmpc1` till `to` (det första är `dmk1`).
fn second_hop(to: &str) -> String {
    let o = ns("dmpc1", &["ping", "-n", "-c", "1", "-W", "2", "-t", "2", to]).text();
    o.lines()
        .find(|l| l.contains("Time to live exceeded"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or_default()
        .to_string()
}

/// Det leverantören ser på kabeln mot k1 medan pc1 pingar pc2.
fn on_the_wire() -> String {
    let dump = listening(
        Command::new("ip")
            .args([
                "netns",
                "exec",
                "dmisp",
                "timeout",
                "30",
                "tcpdump",
                "-l",
                "-n",
                "-i",
                "eth1",
                "-c",
                "4",
                "ip proto 47 or ip proto 50",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let ping = ns("dmpc1", &["ping", "-c", "3", "-W", "2", "10.2.0.10"]);
    assert!(ping.ok, "{}\n{}", ping.text(), diag());
    dump.text()
}

fn outcome(t: &Topology) -> (Outcome, Vec<String>) {
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(t, &runner);
    let pc = t.nodes.iter().find(|n| n.name == "dmpc1").unwrap().id;
    let tr = natlabb::pathtrace::trace(t, pc, "10.2.0.10", Some(&live)).unwrap();
    (tr.outcome, tr.hops.iter().map(|h| format!("{h:?}")).collect())
}

/// pc1 når `lan` och går efter en stund direkt till `inner`.
fn shortcut(lan: u8, inner: &str) {
    let to = format!("10.{lan}.0.10");
    wait_for("ping mellan kontoren", || ping_ok("dmpc1", &to).ok);
    wait_for("genvägen går direkt", || {
        ping_ok("dmpc1", &to);
        second_hop(&to) == inner
    });
}

#[test]
fn kontoren_hittar_varandra_direkt_och_nya_kontor_laggs_till() {
    if !real("kontoren_hittar_varandra_direkt_och_nya_kontor_laggs_till") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "nhrpd", "ospfd"]) || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR DMVPN: FRR (med nhrpd) eller tcpdump saknas");
        return;
    }
    for m in ["ip_gre", "nfnetlink_log", "nft_log"] {
        let _ = run(&["modprobe", m]);
    }
    if !std::path::Path::new("/sys/module/ip_gre").exists() {
        eprintln!("SKIPPAR DMVPN: kärnan saknar modulen ip_gre");
        return;
    }
    let daemons = || (pids("zebra"), pids("nhrpd"), pids("ospfd"), pids("charon"));
    let before = daemons();
    let full = lab(false);
    let small = without_k3(&full);
    let mut lab_ = Lab::new();
    lab_.apply(&small);

    // OSPF genom tunneln: k2:s nät lärs via navet.
    wait_for("OSPF via navet", || {
        ns("dmk1", &["ip", "route", "show", "10.2.0.0/24"])
            .stdout
            .contains("via 10.255.0.1 dev dmvpn0")
    });
    // Före första trafiken går vägen genom navet.
    wait_for("första vägen går genom navet", || {
        second_hop("10.2.0.10") == "10.255.0.1"
    });
    shortcut(2, "10.255.0.3");
    let cache = show("dmk1");
    assert!(
        cache.contains("10.255.0.3") && cache.contains("198.51.100.10"),
        "{cache}"
    );
    let seen = on_the_wire();
    assert!(seen.contains("GREv0") && seen.contains("198.51.100.10"), "{seen}");
    let (o, hops) = outcome(&small);
    assert_eq!(o, Outcome::Reached, "{hops:#?}\n{}", diag());

    // Ett nytt kontor: bara det byggs, navet och de andra står kvar.
    let hub_daemon = std::fs::read_to_string(format!("{}/nhrpd.pid", natlabb::frr::node_dir("dmnav")));
    lab_.apply_diff(&small, &full);
    shortcut(3, "10.255.0.4");
    assert!(show("dmnav").contains("10.255.0.4"), "{}", show("dmnav"));
    assert_eq!(
        std::fs::read_to_string(format!("{}/nhrpd.pid", natlabb::frr::node_dir("dmnav"))).ok(),
        hub_daemon.ok(),
        "navet startades om"
    );

    // Kärnan glömmer k1 i navet: nhrpd i FRR 8 svarar då med 0.0.0.0, och
    // Nätlabb ska lägga in den registrerade adressen igen.
    assert!(ns("dmnav", &["ip", "neigh", "del", "10.255.0.2", "dev", "dmvpn0"]).ok);
    wait_for("navet hittar tillbaka till k1", || {
        ping_ok("dmnav", "10.255.0.2").ok
    });

    if natlabb::ipsec::installed() {
        let secret = lab(true);
        lab_.apply_diff(&full, &secret);
        wait_for("ping med IPsec", || ping_ok("dmpc1", "10.2.0.10").ok);
        shortcut(2, "10.255.0.3");
        wait_for("bara ESP på kabeln", || {
            let seen = on_the_wire();
            seen.contains("ESP") && !seen.contains("GREv0")
        });
    } else {
        eprintln!("SKIPPAR DMVPN med IPsec: strongSwan saknas");
    }

    // Navet försvinner: genvägen som finns lever kvar.
    assert!(ns("dmnav", &["ip", "link", "set", "dmvpn0", "down"]).ok);
    let o = ns("dmpc1", &["ping", "-c", "3", "-W", "2", "10.2.0.10"]);
    assert!(o.ok, "{}\n{}", o.text(), diag());

    lab_.teardown();
    for n in NAMES {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    wait_for("inga processer kvar", || {
        let now = daemons();
        now.0.is_subset(&before.0)
            && now.1.is_subset(&before.1)
            && now.2.is_subset(&before.2)
            && now.3.is_subset(&before.3)
    });
}

/// Mallen med IPv6 i tunneln och bakom kontoren: `fd00:ff::N` i tunneln,
/// `fd00:N::/64` bakom nod N och statiska rutter via navet.
fn lab6() -> Topology {
    let mut t = lab(false);
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            let more = e.iface.addrs.first().and_then(|a| {
                let rest = a.strip_prefix("10.")?.split('/').next()?;
                let (site, tail) = rest.split_once('.')?;
                Some(format!("fd00:{site}::{}/64", tail.strip_prefix("0.")?))
            });
            e.iface.addrs.extend(more);
        }
    }
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = false;
        if let Some(site) = n.ns.gateway.strip_prefix("10.").and_then(|r| r.split('.').next()) {
            n.ns.gateway6 = format!("fd00:{site}::1");
        }
        let Some(d) = &mut n.ns.dmvpn else { continue };
        let me: u8 = d.address.split(['.', '/']).nth(3).unwrap().parse().unwrap();
        d.address6 = format!("fd00:ff::{me}/64");
        for site in (0..4).filter(|s| s + 1 != me) {
            // Navet går till kontoret, kontoren via navet.
            let via = if me == 1 { site + 1 } else { 1 };
            n.ns.routes.push(natlabb::model::Route {
                dest: format!("fd00:{site}::/64"),
                via: format!("fd00:ff::{via}"),
                ..Default::default()
            });
        }
    }
    t
}

/// IPv6 genom DMVPN: kontoren registrerar sig med båda familjerna, IPv6 går
/// mellan kontoren över samma IPv4-underlag och navet hittar tillbaka när
/// kärnan glömmer en granne.
#[test]
fn ipv6_gar_genom_tunneln_mellan_kontoren() {
    if !real("ipv6_gar_genom_tunneln_mellan_kontoren") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "nhrpd", "ospfd", "ospf6d"]) {
        eprintln!("SKIPPAR DMVPN med IPv6: FRR (med nhrpd och ospf6d) saknas");
        return;
    }
    for m in ["ip_gre", "nfnetlink_log", "nft_log"] {
        let _ = run(&["modprobe", m]);
    }
    if !std::path::Path::new("/sys/module/ip_gre").exists() {
        eprintln!("SKIPPAR DMVPN med IPv6: kärnan saknar modulen ip_gre");
        return;
    }
    let t = lab6();
    let mut lab_ = Lab::new();
    lab_.apply(&t);
    let cache = || {
        let argv = natlabb::dmvpn::nhrp6_argv("dmnav");
        natlabb::allow::check(&argv).unwrap();
        run(&argv.iter().map(String::as_str).collect::<Vec<_>>()).text()
    };
    wait_for("kontoren registrerade med IPv6", || {
        let c = cache();
        ["fd00:ff::2", "fd00:ff::3", "fd00:ff::4"]
            .iter()
            .all(|a| c.contains(a))
    });
    for (from, to) in [
        ("dmpc1", "fd00:2::10"),
        ("dmpc0", "fd00:1::10"),
        ("dmpc1", "fd00:3::10"),
    ] {
        wait_for(&format!("IPv6-ping {from} -> {to}"), || ping_ok(from, to).ok);
    }
    // IPv4 går som förut bredvid.
    wait_for("IPv4 mellan kontoren", || ping_ok("dmpc1", "10.2.0.10").ok);

    // Kärnan glömmer k1 i navet.
    assert!(ns("dmnav", &["ip", "neigh", "del", "fd00:ff::2", "dev", "dmvpn0"]).ok);
    wait_for("navet hittar tillbaka till k1", || {
        ping_ok("dmnav", "fd00:ff::2").ok
    });
    // Trafiken ska hålla även efter en stund (genvägsförsöken stör inte).
    std::thread::sleep(Duration::from_secs(20));
    wait_for("IPv6 mellan kontoren igen", || ping_ok("dmpc1", "fd00:2::10").ok);
    let o = ns("dmpc1", &["ping", "-n", "-c", "5", "-W", "2", "fd00:2::10"]);
    assert!(o.text().contains(" 0% packet loss"), "{}\n{}", o.text(), diag());

    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(&t, &runner);
    let pc = t.nodes.iter().find(|n| n.name == "dmpc1").unwrap().id;
    let tr = natlabb::pathtrace::trace(&t, pc, "fd00:2::10", Some(&live)).unwrap();
    assert_eq!(tr.outcome, Outcome::Reached, "{:#?}\n{}", tr.hops, diag());

    lab_.teardown();
    for n in NAMES {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
}
