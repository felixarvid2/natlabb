//! Riktigt test av RA Guard och DHCPv6 Guard i en Linuxbrygga och en Open
//! vSwitch. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//! Namnen har prefixet `rg`.
//!
//! ```text
//!   rgr   (riktig router, SLAAC fd00:10::/64)    --+          +-- rgpc1 (SLAAC)
//!   rgd   (riktig DHCPv6-server fd00:20::/64)    --+-- rgsw --+
//!   rgx   (router på fel port, SLAAC fd00:bad::) --+          +-- rgpc2 (DHCPv6)
//!   rgy   (DHCPv6-server på fel port, fd00:bad2) --+
//! ```
//!
//! Först utan skydd: datorerna tar de felplacerade enheternas adresser. Sedan
//! med skydden: bara de riktiga. `rgd` finns bara med skydden, för annars vet
//! man inte vilken DHCPv6-server som svarar först.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{Auto6, NodeKind, RaServer, Snooping, Topology};
use natlabb::{deps, snoop};

fn lab(kind: NodeKind, guarded: bool) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "rgsw");
    let routers = [
        ("rgr", "fd00:10::1/64", "", true),
        ("rgd", "fd00:20::1/64", "fd00:20::", guarded),
        ("rgx", "fd00:bad::1/64", "", true),
        ("rgy", "fd00:bad2::1/64", "fd00:bad2::", true),
    ];
    for (name, addr, pool, present) in routers {
        if !present {
            continue;
        }
        let id = node(&mut t, NodeKind::Router, name);
        let port = format!("v-{name}");
        cable(&mut t, (sw, &port, None), (id, "eth0", Some(addr)));
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.disable_ipv6 = false;
        n.ns.ra = vec![RaServer {
            iface: "eth0".into(),
            dhcp6: !pool.is_empty(),
            pool_start: if pool.is_empty() {
                String::new()
            } else {
                format!("{pool}100")
            },
            pool_end: if pool.is_empty() {
                String::new()
            } else {
                format!("{pool}200")
            },
            ..Default::default()
        }];
    }
    for (name, auto6) in [("rgpc1", Auto6::Slaac), ("rgpc2", Auto6::Dhcp6)] {
        let id = node(&mut t, NodeKind::Pc, name);
        let port = format!("v-{name}");
        let l = cable(&mut t, (sw, &port, None), (id, "eth0", None));
        end(&mut t, l, id).auto6 = auto6;
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    if guarded {
        let mut trusted = vec!["v-rgr".to_string(), "v-rgd".to_string()];
        trusted.sort();
        t.node_mut(sw).unwrap().switch.snooping = Some(Snooping {
            ipv4: false,
            ra_guard: true,
            dhcp6_guard: true,
            trusted,
            ..Default::default()
        });
    }
    t
}

fn addrs(node: &str) -> String {
    ns(
        node,
        &["ip", "-6", "-o", "addr", "show", "dev", "eth0", "scope", "global"],
    )
    .stdout
}

fn routes(node: &str) -> String {
    ns(node, &["ip", "-6", "route", "show", "default"]).stdout
}

fn link_local(node: &str) -> String {
    let o = ns(
        node,
        &["ip", "-6", "-o", "addr", "show", "dev", "eth0", "scope", "link"],
    )
    .stdout;
    o.split_whitespace()
        .skip_while(|w| *w != "inet6")
        .nth(1)
        .and_then(|a| a.split('/').next())
        .unwrap_or_default()
        .to_string()
}

fn diag(kind: NodeKind) -> String {
    let mut out = String::new();
    for n in ["rgpc1", "rgpc2"] {
        out.push_str(&format!("--- {n} ---\n{}{}", addrs(n), routes(n)));
    }
    if kind == NodeKind::OvsSwitch {
        out.push_str(&run(&["ovs-ofctl", "--names", "dump-flows", "rgsw"]).stdout);
    } else {
        out.push_str(&run(&["nft", "list", "ruleset"]).stdout);
    }
    out
}

fn wait(kind: NodeKind, what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{what}\n{}",
            diag(kind)
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

fn missing(test: &str, ovs: bool) -> bool {
    if !real(test) {
        return true;
    }
    if let Some(p) = ["dnsmasq", "dhclient", "nft"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return true;
    }
    if ovs && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch kör inte");
        return true;
    }
    false
}

fn check(test: &str, kind: NodeKind) {
    if missing(test, kind == NodeKind::OvsSwitch) {
        return;
    }
    // Utan skydd: de felplacerade enheterna når datorerna.
    let off = lab(kind, false);
    let mut labb = Lab::new();
    labb.apply(&off);
    wait(kind, "rgpc1 tar den felplacerade routerns nät", || {
        addrs("rgpc1").contains("fd00:bad:")
    });
    wait(kind, "rgpc2 får adress av den felplacerade servern", || {
        addrs("rgpc2").contains("fd00:bad2::")
    });
    labb.teardown();

    // Med skydd: bara de riktiga.
    let on = lab(kind, true);
    labb.apply(&on);
    wait(kind, "rgpc1 får adress ur det riktiga nätet", || {
        addrs("rgpc1").contains("fd00:10:")
    });
    wait(kind, "rgpc2 får adress av den riktiga servern", || {
        addrs("rgpc2").contains("fd00:20::")
    });
    // De felplacerade annonserar fortfarande: vänta in deras nästa annonser.
    let sw = on.nodes.iter().find(|n| n.name == "rgsw").unwrap();
    let dropped = |what: &str, port: &str| {
        let argv = snoop::counters_argv(sw);
        natlabb::allow::check(&argv).expect("allow");
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&argv).stdout;
        let counts = if kind == NodeKind::OvsSwitch {
            snoop::parse_ovs_counters(&o)
        } else {
            snoop::parse_nft_counters(&o)
        };
        counts
            .get(&(port.to_string(), what.to_string()))
            .is_some_and(|n| *n > 0)
    };
    wait(kind, "routerannonser kastas på fel port", || {
        dropped("ra", "v-rgx")
    });
    wait(kind, "DHCPv6-svar kastas på fel port", || {
        dropped("dhcpv6", "v-rgy")
    });
    for n in ["rgpc1", "rgpc2"] {
        let a = addrs(n);
        assert!(!a.contains("fd00:bad"), "{n}: {a}\n{}", diag(kind));
        for bad in ["rgx", "rgy"] {
            let via = link_local(bad);
            assert!(
                !via.is_empty() && !routes(n).contains(&format!("via {via} ")),
                "{n} {bad}"
            );
        }
    }

    // Grannupptäckt och vanlig trafik går igenom, även i fragment från en
    // obetrodd port.
    assert!(ping_ok("rgpc1", "fd00:10::1").ok, "{}", diag(kind));
    let o = ns(
        "rgpc1",
        &["ping", "-c", "3", "-W", "3", "-s", "4000", "fd00:10::1"],
    );
    assert!(o.ok, "fragmenterad ping: {}\n{}", o.text(), diag(kind));

    labb.teardown();
    for n in ["rgr", "rgd", "rgx", "rgy", "rgpc1", "rgpc2"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!link_exists("rgsw"));
}

#[test]
fn ra_guard_i_linuxbryggan() {
    check("ra_guard_i_linuxbryggan", NodeKind::Switch);
}

#[test]
fn ra_guard_i_open_vswitch() {
    check("ra_guard_i_open_vswitch", NodeKind::OvsSwitch);
}
