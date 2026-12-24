//! Riktiga tester av IPv6: adresser, gateway, statiska rutter, vidarebefordran
//! och brandvägg. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use common::*;
use natlabb::model::{
    FirewallAction, FirewallProto, FirewallRule, FirewallZone, NodeId, NodeKind, Route, Topology,
};
use natlabb::{inspect, pathtrace};

/// Kan kärnan köra IPv6 i en namnrymd? Annars skrivs en notis.
fn have_ipv6(test: &str) -> bool {
    if std::path::Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists() {
        return true;
    }
    eprintln!("SKIPPAR {test}: kärnan saknar IPv6");
    false
}

/// Två datorer bakom var sin router, bara IPv6. `p` är testets prefix.
fn v6_lab(p: &str) -> (Topology, NodeId, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let r1 = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let r2 = node(&mut t, NodeKind::Router, &format!("{p}s"));
    let pc2 = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(
        &mut t,
        (pc1, "eth0", Some("fd00:1::10/64")),
        (r1, "eth0", Some("fd00:1::1/64")),
    );
    cable(
        &mut t,
        (r1, "eth1", Some("fd00:12::1/64")),
        (r2, "eth0", Some("fd00:12::2/64")),
    );
    cable(
        &mut t,
        (r2, "eth1", Some("fd00:2::1/64")),
        (pc2, "eth0", Some("fd00:2::10/64")),
    );
    for id in [pc1, r1, r2, pc2] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    t.node_mut(pc1).unwrap().ns.gateway6 = "fd00:1::1".into();
    t.node_mut(pc2).unwrap().ns.gateway6 = "fd00:2::1".into();
    t.node_mut(r1).unwrap().ns.routes = vec![Route {
        dest: "fd00:2::/64".into(),
        via: "fd00:12::2".into(),
        dev: String::new(),
        vrf: String::new(),
    }];
    t.node_mut(r2).unwrap().ns.routes = vec![Route {
        dest: "default".into(),
        via: "fd00:12::1".into(),
        dev: String::new(),
        vrf: String::new(),
    }];
    (t, pc1, r1, r2, pc2)
}

/// Ett enda ping direkt efter bygget, utan omförsök: adresserna ska gå att
/// använda direkt (ingen väntan på grannkontrollen).
fn ping_once(from: &str, ip: &str) -> Out {
    ns(from, &["ping", "-c", "1", "-W", "5", ip])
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

#[test]
fn ipv6_only_ping_across_two_routers() {
    if !real("ipv6_only_ping_across_two_routers") || !have_ipv6("ipv6_only_ping_across_two_routers") {
        return;
    }
    let p = "v60";
    let mut lab = Lab::new();
    let (t, pc1, ..) = v6_lab(p);
    lab.apply(&t);

    let o = ping_once(&format!("{p}a"), "fd00:2::10");
    assert!(o.ok, "ping med IPv6 gick inte direkt efter bygget: {}", o.text());
    let o = ping_once(&format!("{p}b"), "fd00:1::10");
    assert!(o.ok, "ping tillbaka gick inte: {}", o.text());
    let a4 = ns(&format!("{p}a"), &["ip", "-4", "addr", "show", "dev", "eth0"]);
    assert!(
        a4.ok && a4.stdout.trim().is_empty(),
        "datorn har IPv4: {}",
        a4.stdout
    );

    // Avläsningen visar IPv6-rutter och -adresser, och felsökningen håller med.
    let state = live(&t);
    let router = &state.ns[&format!("{p}r")];
    assert_eq!(router.forwarding6, Some(true));
    assert!(
        router
            .routes
            .iter()
            .any(|r| r.dst == "fd00:2::/64" && r.via == "fd00:12::2"),
        "IPv6-rutten saknas: {:?}",
        router.routes
    );
    let tr = pathtrace::trace(&t, pc1, &format!("{p}b"), Some(&state)).unwrap();
    assert_eq!(tr.outcome, pathtrace::Outcome::Reached, "{:?}", tr.findings);
    let found = pathtrace::troubleshoot(&t, Some(&state));
    assert!(
        found
            .iter()
            .all(|f| f.certainty != pathtrace::Certainty::Verified),
        "felsökningen hittar fel i ett friskt nät: {found:?}"
    );

    lab.teardown();
    for n in ["a", "r", "s", "b"] {
        assert!(!netns_exists(&format!("{p}{n}")), "namnrymden {p}{n} finns kvar");
    }
}

/// Brandväggen gäller även IPv6, i en egen tabell, och släpper igenom ND.
#[test]
fn zone_firewall_filters_ipv6() {
    if !real("zone_firewall_filters_ipv6") || !have_ipv6("zone_firewall_filters_ipv6") {
        return;
    }
    if natlabb::deps::find_in_path("nft").is_none() {
        panic!("nft saknas, men testet behöver det");
    }
    let p = "v61";
    let mut lab = Lab::new();
    let (mut t, _, r1, ..) = v6_lab(p);
    let ns1 = &mut t.node_mut(r1).unwrap().ns;
    ns1.firewall_zones = vec![FirewallZone {
        name: "inside".into(),
        ifaces: vec!["eth0".into()],
        policy: FirewallAction::Allow,
    }];
    ns1.firewall_rules = vec![FirewallRule {
        in_zone: "inside".into(),
        destination: "fd00:2::/64".into(),
        proto: FirewallProto::Icmp,
        action: FirewallAction::Deny,
        ..FirewallRule::default()
    }];
    lab.apply(&t);

    let ok = ping_ok(&format!("{p}a"), "fd00:12::2");
    assert!(ok.ok, "zonen släppte inte igenom: {}", ok.text());
    assert!(
        ping_fails(&format!("{p}a"), "fd00:2::10"),
        "regeln stoppade inte ICMPv6"
    );
    let o = ns(&format!("{p}r"), &["nft", "list", "table", "ip6", "natlabb_fw"]);
    assert!(o.ok && o.stdout.contains("counter packets"), "{}", o.text());

    lab.teardown();
    assert!(!netns_exists(&format!("{p}r")));
}

/// Ett byggt IPv4-nät får IPv6 i efterhand: noderna byggs om så att sysctl sätts.
#[test]
fn adding_ipv6_to_a_built_lab() {
    if !real("adding_ipv6_to_a_built_lab") || !have_ipv6("adding_ipv6_to_a_built_lab") {
        return;
    }
    let p = "v62";
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let out = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    let l1 = cable(
        &mut t,
        (pc, "eth0", Some("10.62.1.10/24")),
        (r, "eth0", Some("10.62.1.1/24")),
    );
    let l2 = cable(
        &mut t,
        (r, "eth1", Some("10.62.2.1/24")),
        (out, "eth0", Some("10.62.2.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.62.1.1".into();
    t.node_mut(out).unwrap().ns.gateway = "10.62.2.1".into();
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(ping_ok(&format!("{p}a"), "10.62.2.10").ok);

    let mut dual = t.clone();
    for (l, n, a) in [
        (l1, pc, "fd00:62:1::10/64"),
        (l1, r, "fd00:62:1::1/64"),
        (l2, r, "fd00:62:2::1/64"),
        (l2, out, "fd00:62:2::10/64"),
    ] {
        end(&mut dual, l, n).addrs.push(a.into());
    }
    for n in [pc, r, out] {
        dual.node_mut(n).unwrap().ns.disable_ipv6 = false;
    }
    dual.node_mut(pc).unwrap().ns.gateway6 = "fd00:62:1::1".into();
    dual.node_mut(out).unwrap().ns.gateway6 = "fd00:62:2::1".into();
    lab.apply_diff(&t, &dual);

    let o = ping_ok(&format!("{p}a"), "fd00:62:2::10");
    assert!(o.ok, "IPv6 gick inte efter diffen: {}", o.text());
    assert!(ping_ok(&format!("{p}a"), "10.62.2.10").ok, "IPv4 slutade gå");

    lab.teardown();
    assert!(!netns_exists(&format!("{p}a")));
}
