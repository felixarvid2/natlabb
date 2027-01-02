//! Riktigt test av SRv6: mallen `srv6` byggs. Kunderna når varandra genom
//! L3VPN över SRv6 (IPv4 och IPv6), den styrda vägen syns med tcpdump, en
//! ändrad väg läggs om utan att nätet rivs, brandväggen gäller även det som
//! packats upp och ingen utanför SRv6-länkarna får använda ett SID. Det andra
//! testet styr nät utan VRF över en viss grannlänk (End.X). Körs bara med
//! `NATLABB_REAL=1` som root. Namnen har prefixet `s6`.
//!
//! ```text
//!   kund1 -- pe1 --.-- p1 --------.-- pe2 -- kund2
//!                  `-- p2 -- p3 --'
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};

fn renamed(x: &str) -> String {
    x.split('>')
        .map(|p| format!("s6{p}"))
        .collect::<Vec<_>>()
        .join(">")
}

fn lab() -> Topology {
    let mut t = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "srv6")
        .map(|x| (x.build)())
        .unwrap();
    for n in &mut t.nodes {
        n.name = format!("s6{}", n.name);
        if let Some(s) = &mut n.ns.routing.srv6 {
            for p in &mut s.policies {
                p.endpoint = renamed(&p.endpoint);
                p.via = p.via.iter().map(|v| renamed(v)).collect();
            }
        }
    }
    t
}

fn srv6<'a>(t: &'a mut Topology, name: &str) -> &'a mut natlabb::srv6::Srv6 {
    let id = t.nodes.iter().find(|n| n.name == name).unwrap().id;
    t.node_mut(id).unwrap().ns.routing.srv6.as_mut().unwrap()
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

/// Kan datorns kärna SRv6 och VRF?
fn available() -> bool {
    let _ = run(&["modprobe", "vrf"]);
    let probe = "s6prov";
    let _ = run(&["ip", "netns", "del", probe]);
    assert!(run(&["ip", "netns", "add", probe]).ok);
    ns(probe, &["ip", "link", "set", "lo", "up"]);
    let route = ns(
        probe,
        &[
            "ip",
            "-6",
            "route",
            "add",
            "fc00::1/128",
            "encap",
            "seg6local",
            "action",
            "End",
            "dev",
            "lo",
        ],
    );
    let vrf = ns(probe, &["ip", "link", "add", "v", "type", "vrf", "table", "100"]);
    let _ = run(&["ip", "netns", "del", probe]);
    if !route.ok || !vrf.ok {
        eprintln!(
            "SKIPPAR srv6: kärnan saknar seg6 eller VRF ({}{})",
            route.text(),
            vrf.text()
        );
        return false;
    }
    true
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["s6pe1", "s6p2", "s6p3", "s6pe2"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}{}{}",
            ns(r, &["ip", "-br", "addr"]).stdout,
            ns(r, &["ip", "-6", "route", "show", "table", "all"]).stdout,
            ns(r, &["ip", "route", "show", "table", "all"]).stdout,
            ns(r, &["nft", "list", "ruleset"]).stdout,
        ));
    }
    out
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

fn ping(from: &str, to: &str) -> bool {
    ns(from, &["ping", "-c", "1", "-W", "2", to]).ok
}

/// Paketen med segmentlista som kommer in på `iface` medan `from` pingar `to`.
fn captured(router: &str, iface: &str, from: &str, to: &str) -> String {
    std::thread::scope(|s| {
        let cap = s.spawn(|| {
            ns(
                router,
                &[
                    "timeout",
                    "45",
                    "tcpdump",
                    "-l",
                    "-n",
                    "-v",
                    "-Q",
                    "in",
                    "-c",
                    "2",
                    "-i",
                    iface,
                    "ip6[6] == 43",
                ],
            )
            .stdout
        });
        let start = Instant::now();
        while !cap.is_finished() && start.elapsed() < Duration::from_secs(50) {
            ping(from, to);
            std::thread::sleep(Duration::from_millis(300));
        }
        cap.join().unwrap()
    })
}

#[test]
fn srv6_vpn_och_styrd_vag() {
    if !real("srv6_vpn_och_styrd_vag") || !available() {
        return;
    }
    let mut t = lab();
    // En dator som inte kör SRv6, kopplad till p3.
    let pc = node(&mut t, NodeKind::Pc, "s6utanfor");
    let p3 = t.nodes.iter().find(|n| n.name == "s6p3").unwrap().id;
    cable(
        &mut t,
        (pc, "eth0", Some("2001:db8:99::10/64")),
        (p3, "eth3", Some("2001:db8:99::1/64")),
    );
    let n = t.node_mut(pc).unwrap();
    n.ns.disable_ipv6 = false;
    n.ns.gateway6 = "2001:db8:99::1".into();

    let mut lab = Lab::new();
    lab.apply(&t);
    for to in ["10.1.2.10", "fd00:2::10"] {
        wait_for(&format!("ping till {to}"), || ping("s6kund1", to));
        wait_for(&format!("svar för {to}"), || {
            ping(
                "s6kund2",
                &to.replace("10.1.2.", "10.1.1.").replace("fd00:2:", "fd00:1:"),
            )
        });
    }
    // Paket i full storlek ryms, tack vare MTU 1600 i kärnan.
    let big = ns(
        "s6kund1",
        &[
            "ping",
            "-c",
            "1",
            "-W",
            "3",
            "-M",
            "do",
            "-s",
            "1472",
            "10.1.2.10",
        ],
    );
    assert!(big.ok, "{}\n{}", big.text(), diag());

    // Den styrda vägen: genom p2 och p3, med målets uppackande SID i listan.
    let seen = captured("s6p3", "eth0", "s6kund1", "10.1.2.10");
    assert!(
        seen.contains("fc00:0:5::d000") && seen.contains("RT6"),
        "{seen}\n{}",
        diag()
    );

    // Liveinfon visar SID och inkapslingen.
    let live = natlabb::srv6::parse_show(&check(&natlabb::srv6::show_argv("s6pe1")).unwrap());
    assert!(
        live.routes
            .iter()
            .any(|r| r.kind == "seg6local" && r.what == "End.DT46"),
        "{live:?}"
    );
    assert!(
        live.routes
            .iter()
            .any(|r| r.dst == "10.1.2.0/24" && r.what == "fc00:0:3::1, fc00:0:4::1, fc00:0:5::d000"),
        "{live:?}"
    );

    // Ingen utanför SRv6-länkarna får använda ett SID.
    assert!(ping_ok("s6utanfor", "2001:db8:99::1").ok);
    assert!(ping_fails("s6utanfor", "fc00:0:4::ffff"), "{}", diag());
    let live = natlabb::srv6::parse_show(&check(&natlabb::srv6::show_argv("s6p3")).unwrap());
    assert!(live.dropped > 0, "{live:?}\n{}", diag());
    // Grannarna når samma adress.
    assert!(ping_ok("s6pe2", "fc00:0:4::ffff").ok, "{}", diag());

    // Utan den styrda vägen går det kortaste hållet, genom p1. Nätet byggs inte om.
    assert!(ns("s6pe1", &["ip", "link", "add", "s6mark", "type", "dummy"]).ok);
    let mut short = t.clone();
    srv6(&mut short, "s6pe1").policies.clear();
    lab.apply_diff(&t, &short);
    assert!(
        ns("s6pe1", &["ip", "link", "show", "s6mark"]).ok,
        "pe1 byggdes om"
    );
    wait_for("ping efter ändringen", || ping("s6kund1", "10.1.2.10"));
    let seen = captured("s6p1", "eth0", "s6kund1", "10.1.2.10");
    assert!(seen.contains("fc00:0:5::d000"), "{seen}\n{}", diag());

    // Brandväggen på den andra PE:n gäller även det uppackade paketet.
    let mut fw = short.clone();
    let pe2 = fw.nodes.iter().find(|n| n.name == "s6pe2").unwrap().id;
    fw.node_mut(pe2).unwrap().ns.nft = "table inet prov {\n chain f {\n type filter hook forward priority 0;\n \
         ip saddr 10.1.1.10 ip daddr 10.1.2.10 counter drop\n ip6 saddr fd00:1::10 ip6 daddr fd00:2::10 counter drop\n }\n}\n"
        .into();
    lab.apply_diff(&short, &fw);
    wait_for("att p-nätet svarar igen", || ping("s6kund1", "10.1.2.1"));
    assert!(ping_fails("s6kund1", "10.1.2.10"), "{}", diag());
    assert!(ping_fails("s6kund1", "fd00:2::10"), "{}", diag());

    // Bygg om tillbaka: allt fungerar igen.
    lab.apply_diff(&fw, &t);
    wait_for("ping efter återställning", || ping("s6kund1", "10.1.2.10"));
    wait_for("IPv6 efter återställning", || ping("s6kund1", "fd00:2::10"));

    lab.teardown();
    assert!(!netns_exists("s6pe1"));
}

#[test]
fn srv6_grannlank_och_nat_utan_vrf() {
    if !real("srv6_grannlank_och_nat_utan_vrf") || !available() {
        return;
    }
    let mut t = lab();
    let ids: Vec<_> = t
        .links
        .iter()
        .flat_map(|l| [l.a.node, l.b.node])
        .filter(|id| t.node(*id).is_some_and(|n| n.name.starts_with("s6pe")))
        .collect();
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if ids.contains(&e.node) {
                e.iface.vrf = String::new();
            }
        }
    }
    for (pe, other, via, nets) in [
        ("s6pe1", "s6pe2", "s6p2>s6p3", ["10.1.2.0/24", "fd00:2::/64"]),
        ("s6pe2", "s6pe1", "s6p3>s6p2", ["10.1.1.0/24", "fd00:1::/64"]),
    ] {
        let s = srv6(&mut t, pe);
        s.vrfs.clear();
        s.policies = vec![natlabb::srv6::Policy {
            name: "runt".into(),
            endpoint: other.into(),
            via: vec![via.into()],
            prefixes: nets.map(String::from).to_vec(),
            vrfs: Vec::new(),
        }];
        let n = t.nodes.iter_mut().find(|n| n.name == pe).unwrap();
        n.ns.vrfs.clear();
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    wait_for("IPv4 genom grannlänken", || ping("s6kund1", "10.1.2.10"));
    wait_for("IPv6 genom grannlänken", || ping("s6kund1", "fd00:2::10"));
    let seen = captured("s6p3", "eth0", "s6kund1", "10.1.2.10");
    assert!(
        seen.contains("fc00:0:5::d4") && seen.contains("fc00:0:3::e0"),
        "{seen}\n{}",
        diag()
    );
    lab.teardown();
}
