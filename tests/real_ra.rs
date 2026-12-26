//! Riktiga tester av router advertisements, SLAAC och DHCPv6. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`).

mod common;
#[path = "common/procs.rs"]
mod procs;

use std::time::Duration;

use common::*;
use natlabb::model::{Auto6, NodeKind, RaServer, Route, Topology};
use natlabb::{deps, dhclient, dhcp, inspect, pathtrace, templates};

/// Finns IPv6 i kärnan och programmen som behövs? Annars skrivs en notis.
fn have(test: &str, programs: &[&str]) -> bool {
    if !std::path::Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists() {
        eprintln!("SKIPPAR {test}: kärnan saknar IPv6");
        return false;
    }
    if let Some(p) = programs.iter().find(|p| deps::find_in_path(p).is_none()) {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return false;
    }
    true
}

/// De globala IPv6-adresserna på gränssnittet, utan prefix.
fn globals(ns_name: &str, iface: &str) -> Vec<String> {
    ns(
        ns_name,
        &["ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global"],
    )
    .stdout
    .lines()
    .filter_map(|l| {
        let mut w = l.split_whitespace();
        w.find(|x| *x == "inet6")?;
        Some(w.next()?.split('/').next()?.to_string())
    })
    .collect()
}

/// Väntar tills `f` ger ett värde. Annonser och DHCPv6 tar några sekunder.
fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    for _ in 0..240 {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("väntade förgäves på {what}");
}

fn address_in(ns_name: &str, iface: &str, prefix: &str) -> String {
    wait_for(&format!("en adress i {prefix} i {ns_name}"), || {
        globals(ns_name, iface)
            .into_iter()
            .find(|a| a.starts_with(prefix))
    })
}

fn default_route6(ns_name: &str) {
    wait_for(&format!("en IPv6-standardrutt i {ns_name}"), || {
        ns(ns_name, &["ip", "-6", "route", "show", "default"])
            .stdout
            .contains("via fe80:")
            .then_some(())
    });
}

fn live(t: &Topology) -> inspect::LiveState {
    inspect::collect(t, &|argv: &[String]| {
        let a: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&a);
        if o.ok {
            Ok(o.stdout)
        } else {
            Err(anyhow::anyhow!("{}", o.stderr))
        }
    })
}

fn dualstack() -> Topology {
    (templates::all()
        .into_iter()
        .find(|x| x.id == "dualstack")
        .unwrap()
        .build)()
}

/// Mallen Dual stack: två SLAAC-klienter når varandra genom två routrar med
/// båda familjerna.
#[test]
fn dualstack_template_with_slaac() {
    let test = "dualstack_template_with_slaac";
    if !real(test) || !have(test, &["dnsmasq"]) {
        return;
    }
    let mut t = dualstack();
    // En DHCPv4-server på samma gränssnitt som annonserna: båda dnsmasq ska
    // få lyssna.
    let r1 = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r1.ns.dhcp_servers = vec![natlabb::model::DhcpServer {
        iface: "eth0".into(),
        pool_start: "192.168.1.100".into(),
        pool_end: "192.168.1.150".into(),
        ..Default::default()
    }];
    let mut lab = Lab::new();
    lab.apply(&t);

    let a1 = address_in("pc1", "eth0", "fd00:1:");
    let a2 = address_in("pc2", "eth0", "fd00:2:");
    default_route6("pc1");
    default_route6("pc2");
    let o = ping_ok("pc1", &a2);
    assert!(o.ok, "pc1 nådde inte pc2 med IPv6: {}", o.text());
    let o = ping_ok("pc2", &a1);
    assert!(o.ok, "pc2 nådde inte pc1 med IPv6: {}", o.text());
    assert!(ping_ok("pc1", "192.168.2.10").ok, "IPv4 gick inte");
    for pid in [dhcp::server_paths("r1").0, dhcp::ra_paths("r1").0] {
        assert!(run(&["pgrep", "-F", &pid]).ok, "ingen process för {pid}");
    }

    // Följ vägen med avläsningen, där standardrutten går via en länklokal adress.
    let pc1 = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
    let state = live(&t);
    let tr = pathtrace::trace(&t, pc1, &a2, Some(&state)).unwrap();
    assert_eq!(tr.outcome, pathtrace::Outcome::Reached, "{:?}", tr.findings);
    let found = pathtrace::troubleshoot(&t, Some(&state));
    assert!(
        found
            .iter()
            .all(|f| f.certainty != pathtrace::Certainty::Verified),
        "felsökningen hittar fel i ett friskt nät: {found:?}"
    );

    // Utan annonsen i r2 byggs bara det om, och pc1 når pc2 på en fast adress.
    let mut fixed = t.clone();
    let pc2 = fixed.nodes.iter().find(|n| n.name == "pc2").unwrap().id;
    fixed
        .nodes
        .iter_mut()
        .find(|n| n.name == "r2")
        .unwrap()
        .ns
        .ra
        .clear();
    for l in &mut fixed.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node == pc2 {
                ep.iface.auto6 = Auto6::Off;
                ep.iface.addrs.push("fd00:2::10/64".into());
            }
        }
    }
    fixed.node_mut(pc2).unwrap().ns.gateway6 = "fd00:2::1".into();
    lab.apply_diff(&t, &fixed);
    let o = ping_ok("pc1", "fd00:2::10");
    assert!(o.ok, "ping efter diffen gick inte: {}", o.text());

    lab.teardown();
    for n in ["pc1", "r1", "r2", "pc2"] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
    }
    let (_, leasefile, _) = dhcp::ra_paths("r1");
    assert!(!std::path::Path::new(&leasefile).exists(), "lånefilen finns kvar");
}

/// DHCPv6: klienten får en adress ur poolen och når ett annat nät.
#[test]
fn dhcp6_client_gets_an_address() {
    let test = "dhcp6_client_gets_an_address";
    if !real(test) || !have(test, &["dnsmasq", "dhclient"]) {
        return;
    }
    let mut t = dualstack();
    let pc2 = t.nodes.iter().find(|n| n.name == "pc2").unwrap().id;
    let r2 = t.nodes.iter_mut().find(|n| n.name == "r2").unwrap();
    r2.ns.ra[0].dhcp6 = true;
    r2.ns.ra[0].pool_start = "fd00:2::100".into();
    r2.ns.ra[0].pool_end = "fd00:2::1ff".into();
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node == pc2 {
                ep.iface.auto6 = Auto6::Dhcp6;
            }
        }
    }
    let mut lab = Lab::new();
    lab.apply(&t);

    let a1 = address_in("pc1", "eth0", "fd00:1:");
    let a2 = address_in("pc2", "eth0", "fd00:2::1");
    default_route6("pc2");
    let (pid, leases_file) = dhclient::paths("pc2", "eth0", true);
    procs::check_dhclient_profile(&pid);
    let o = ping_ok("pc2", &a1);
    assert!(o.ok, "DHCPv6-klienten nådde inte pc1: {}", o.text());

    // Lånefilen visar den utdelade adressen.
    let (_, leasefile, _) = dhcp::ra_paths("r2");
    let leases = wait_for("ett DHCPv6-lån", || {
        let l = dhcp::parse_leases6(&std::fs::read_to_string(&leasefile).unwrap_or_default());
        (!l.is_empty()).then_some(l)
    });
    assert!(leases.iter().any(|l| l.ip == a2), "{leases:?} saknar {a2}");

    lab.teardown();
    assert!(!netns_exists("pc2"));
    assert!(procs::with_arg(&pid).is_empty(), "dhclient lever kvar");
    let helper = dhclient::apply_pid("pc2", "eth0", true);
    wait_for("att hjälpslingan slutar", || {
        procs::with_arg(&helper).is_empty().then_some(())
    });
    for f in [&pid, &leases_file, &helper] {
        assert!(!std::path::Path::new(f).exists(), "{f} finns kvar");
    }
}

/// Annonser på ett VLAN-gränssnitt, och en router som själv är SLAAC-klient
/// (kräver `accept_ra=2`).
#[test]
fn vlan_advertisements_and_a_forwarding_client() {
    let test = "vlan_advertisements_and_a_forwarding_client";
    if !real(test) || !have(test, &["dnsmasq"]) {
        return;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR {test}: kärnan saknar 8021q");
        return;
    }
    let p = "ra1";
    let mut t = Topology::default();
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let c = node(&mut t, NodeKind::Router, &format!("{p}c"));
    let v = node(&mut t, NodeKind::Pc, &format!("{p}v"));
    let l1 = cable(&mut t, (r, "eth0", Some("fd00:61:1::1/64")), (c, "eth0", None));
    end(&mut t, l1, c).auto6 = Auto6::Slaac;
    let l2 = cable(&mut t, (r, "eth1", None), (v, "eth0", None));
    for (id, addr) in [(r, "fd00:61:2::1/64"), (v, "fd00:61:2::2/64")] {
        end(&mut t, l2, id).vlans = vec![natlabb::model::SubIface {
            down: false,
            vid: 10,
            addrs: vec![addr.into()],
            mtu: None,
            vrf: String::new(),
        }];
    }
    for id in [r, c, v] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    t.node_mut(c).unwrap().ns.forwarding = true;
    t.node_mut(v).unwrap().ns.routes = vec![Route {
        dest: "fd00:61:1::/64".into(),
        via: "fd00:61:2::1".into(),
        dev: String::new(),
        vrf: String::new(),
    }];
    let ns_r = &mut t.node_mut(r).unwrap().ns;
    ns_r.forwarding = true;
    ns_r.ra = ["eth0", "eth1.10"]
        .map(|i| RaServer {
            iface: i.into(),
            ..Default::default()
        })
        .to_vec();
    let mut lab = Lab::new();
    lab.apply(&t);

    let a = address_in(&format!("{p}c"), "eth0", "fd00:61:1:");
    default_route6(&format!("{p}c"));
    let o = ping_ok(&format!("{p}v"), &a);
    assert!(o.ok, "VLAN-datorn nådde inte SLAAC-routern: {}", o.text());
    // VLAN-gränssnittet får också annonser (datorn har en fast adress men
    // kärnan tar ändå emot prefixet).
    wait_for("en annons på VLAN 10", || {
        ns(&format!("{p}v"), &["ip", "-6", "route", "show", "default"])
            .stdout
            .contains("eth0.10")
            .then_some(())
    });

    lab.teardown();
    assert!(!netns_exists(&format!("{p}r")));
}
