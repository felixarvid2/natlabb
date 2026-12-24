//! IPv6 i planen, valideringen, vägen, paketflödet och översikten. Inget
//! byggs i kärnan.

use natlabb::control::{self, Edit};
use natlabb::model::{Auto6, NodeId, NodeKind, RaServer, Route, Topology};
use natlabb::pathtrace::{self, Outcome, Problem};
use natlabb::plan::{self, PlanOptions};
use natlabb::{overview, packetflow, validate};

fn node(t: &mut Topology, kind: NodeKind, name: &str) -> NodeId {
    let id = t.add_node(kind, [0.0, 0.0]);
    t.node_mut(id).unwrap().name = name.into();
    id
}

fn cable(t: &mut Topology, a: (NodeId, &str, &[&str]), b: (NodeId, &str, &[&str])) {
    let l = t.add_link(a.0, b.0);
    let link = t.link_mut(l).unwrap();
    for (ep, (_, name, addrs)) in [(&mut link.a, a), (&mut link.b, b)] {
        ep.iface.name = name.into();
        ep.iface.addrs = addrs.iter().map(|s| s.to_string()).collect();
    }
}

/// `pc1` - `r1` - `pc2`, med båda familjerna.
fn dual() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let pc1 = node(&mut t, NodeKind::Pc, "pc1");
    let r1 = node(&mut t, NodeKind::Router, "r1");
    let pc2 = node(&mut t, NodeKind::Pc, "pc2");
    cable(
        &mut t,
        (pc1, "eth0", &["10.1.0.10/24", "fd00:1::10/64"]),
        (r1, "eth0", &["10.1.0.1/24", "fd00:1::1/64"]),
    );
    cable(
        &mut t,
        (r1, "eth1", &["10.2.0.1/24", "fd00:2::1/64"]),
        (pc2, "eth0", &["10.2.0.10/24", "fd00:2::10/64"]),
    );
    for id in [pc1, r1, pc2] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    for (id, gw4, gw6) in [(pc1, "10.1.0.1", "fd00:1::1"), (pc2, "10.2.0.1", "fd00:2::1")] {
        let ns = &mut t.node_mut(id).unwrap().ns;
        ns.gateway = gw4.into();
        ns.gateway6 = gw6.into();
    }
    (t, pc1, pc2)
}

fn lines(t: &Topology) -> Vec<String> {
    plan::build_plan(t, &PlanOptions::default())
        .cmds()
        .map(|c| plan::cmd_line(&c.argv))
        .collect()
}

#[test]
fn planen_staller_in_ipv6_dar_den_anvands() {
    let (t, ..) = dual();
    let v = lines(&t);
    let has = |s: &str| v.iter().any(|l| l.contains(s));
    assert!(has("net.ipv6.conf.default.accept_dad=0"));
    assert!(has("ip netns exec r1 sysctl -w net.ipv6.conf.all.forwarding=1"));
    assert!(has("ip netns exec pc1 sysctl -w net.ipv6.conf.all.forwarding=0"));
    assert!(has("ip addr add fd00:1::10/64 dev eth0 nodad"));
    assert!(has("ip route add default via fd00:1::1 proto static"));
    assert!(has("ip route add default via 10.1.0.1 proto static"));
}

#[test]
fn avstangt_ipv6_hoppar_over_adresserna() {
    let (mut t, ..) = dual();
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = true;
    }
    let v = lines(&t);
    assert!(!v.iter().any(|l| l.contains("fd00:")), "{v:?}");
    assert!(!v.iter().any(|l| l.contains("forwarding=")), "{v:?}");
}

#[test]
fn labb_utan_ipv6_planeras_som_forut() {
    let (mut t, ..) = dual();
    for n in &mut t.nodes {
        n.ns.gateway6.clear();
    }
    for l in &mut t.links {
        l.a.iface.addrs.retain(|a| !a.contains(':'));
        l.b.iface.addrs.retain(|a| !a.contains(':'));
    }
    // Även med IPv6 påslaget i en nod utan IPv6-inställningar.
    let v = lines(&t);
    assert!(!v.iter().any(|l| l.contains("ipv6")), "{v:?}");
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("gateway6"));
}

#[test]
fn brandvaggen_far_en_tabell_for_ipv6() {
    let (mut t, ..) = dual();
    let r = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.nat_iface = "eth1".into();
    r.ns.firewall = true;
    r.ns.firewall_zones = vec![natlabb::firewall::parse_zone("inside:eth0:tillåt").unwrap()];
    let v = lines(&t);
    let has = |s: &str| v.iter().any(|l| l.contains(s));
    assert!(has("add table ip6 natlabb_fw"));
    assert!(has("add table ip6 natlabb\n"));
}

#[test]
fn validate_varnar_nar_ipv6_ar_avstangt_och_vid_fel_gateway() {
    let (mut t, pc1, _) = dual();
    t.node_mut(pc1).unwrap().ns.disable_ipv6 = true;
    let p = validate::validate(&t);
    assert!(
        p.iter()
            .any(|p| p.message.contains("`pc1` har IPv6-inställningar")),
        "{p:?}"
    );
    let ns = &mut t.node_mut(pc1).unwrap().ns;
    ns.disable_ipv6 = false;
    ns.gateway6 = "fe80::1".into();
    ns.routes = vec![Route {
        dest: "fd00:9::/64".into(),
        via: "10.1.0.1".into(),
        dev: String::new(),
        vrf: String::new(),
    }];
    let p = validate::validate(&t);
    assert!(p.iter().any(|p| p.message.contains("länklokal")), "{p:?}");
    assert!(
        p.iter().any(|p| p.message.contains("blandar IPv4 och IPv6")),
        "{p:?}"
    );
}

#[test]
fn vagen_och_paketflodet_foljer_ipv6() {
    let (mut t, pc1, _) = dual();
    let tr = pathtrace::trace(&t, pc1, "fd00:2::10", None).unwrap();
    assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    assert_eq!(tr.hops.len(), 3);
    let flow = packetflow::simulate_ping(&t, pc1, "fd00:2::10", None).unwrap();
    assert!(flow.summary.contains("lyckas"), "{}", flow.summary);
    assert!(flow.summary.contains("ND-fråga"), "{}", flow.summary);
    assert!(
        flow.steps
            .iter()
            .any(|s| s.text.contains("Neighbor Solicitation"))
    );
    assert!(!flow.steps.iter().any(|s| s.text.contains("ARP")));

    // Utan vidarebefordran i routern stannar paketet där.
    let r = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.forwarding = false;
    let tr = pathtrace::trace(&t, pc1, "fd00:2::10", None).unwrap();
    assert!(tr.findings.iter().any(|f| f.problem == Problem::ForwardingOff));
}

#[test]
fn felsokningen_slar_pa_ipv6_med_ett_klick() {
    let (mut t, pc1, _) = dual();
    t.node_mut(pc1).unwrap().ns.disable_ipv6 = true;
    let f = pathtrace::troubleshoot(&t, None);
    let off = f.iter().find(|f| f.problem == Problem::Ipv6Off).unwrap();
    for e in &off.fix {
        control::apply_edit(&mut t, e).unwrap();
    }
    assert!(!t.node(pc1).unwrap().ns.disable_ipv6);
}

#[test]
fn set_device_tar_gateway6_och_ipv6() {
    let (mut t, pc1, _) = dual();
    let e: Edit = serde_json::from_value(serde_json::json!(
        {"op": "set_device", "name": "pc1", "gateway6": "fd00:1::2", "ipv6": false}
    ))
    .unwrap();
    control::apply_edit(&mut t, &e).unwrap();
    let ns = &t.node(pc1).unwrap().ns;
    assert_eq!((ns.gateway6.as_str(), ns.disable_ipv6), ("fd00:1::2", true));
    let e: Edit = serde_json::from_value(serde_json::json!(
        {"op": "set_device", "name": "pc1", "gateway6": "10.0.0.1"}
    ))
    .unwrap();
    assert!(control::apply_edit(&mut t, &e).is_err());
}

#[test]
fn oversikten_visar_bada_familjerna() {
    let (t, ..) = dual();
    let s = overview::summary(&t, None, &[]);
    let nets: Vec<&str> = s.subnets.iter().map(|n| n.cidr.as_str()).collect();
    for net in ["10.1.0.0/24", "fd00:1::/64", "fd00:2::/64"] {
        assert!(nets.contains(&net), "{nets:?}");
    }
    assert!(
        overview::groups(&t)
            .iter()
            .any(|g| g.label == "10.1.0.0/24, fd00:1::/64")
    );
}

/// `pc1` får adressen av `r1`, med SLAAC eller DHCPv6.
fn auto(dhcp6: bool) -> (Topology, NodeId, NodeId) {
    let (mut t, pc1, pc2) = dual();
    let r = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.ra = vec![RaServer {
        iface: "eth0".into(),
        dhcp6,
        pool_start: if dhcp6 {
            "fd00:1::100".into()
        } else {
            String::new()
        },
        pool_end: if dhcp6 {
            "fd00:1::1ff".into()
        } else {
            String::new()
        },
        ..Default::default()
    }];
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node == pc1 {
                ep.iface.addrs.retain(|a| !a.contains(':'));
                ep.iface.auto6 = if dhcp6 { Auto6::Dhcp6 } else { Auto6::Slaac };
            }
        }
    }
    t.node_mut(pc1).unwrap().ns.gateway6.clear();
    (t, pc1, pc2)
}

#[test]
fn planen_startar_annonser_och_klienter() {
    let (t, ..) = auto(false);
    let v = lines(&t);
    let has = |s: &str| v.iter().any(|l| l.contains(s));
    assert!(has("--enable-ra"));
    assert!(has("--dhcp-range=set:r0,fd00:1::,ra-only,64,3600s"));
    assert!(has(
        "net/ipv6/conf/eth0/accept_ra=1 net/ipv6/conf/eth0/autoconf=1"
    ));
    assert!(!has("dhclient -6"));

    let (t, ..) = auto(true);
    let v = lines(&t);
    let has = |s: &str| v.iter().any(|l| l.contains(s));
    assert!(has("--dhcp-range=set:r0,fd00:1::100,fd00:1::1ff,64,3600s"));
    assert!(has("net/ipv6/conf/eth0/autoconf=0"));
    assert!(has("dhclient -6 -nw"));
}

#[test]
fn allow_godtar_bara_de_tva_sysctl_nycklarna() {
    let (t, ..) = auto(true);
    let ok = |cmd: &str| {
        let argv: Vec<String> = cmd.split(' ').map(String::from).collect();
        natlabb::allow::check(&argv).is_ok()
    };
    for c in plan::build_plan(&t, &PlanOptions::default()).cmds() {
        natlabb::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
    }
    assert!(ok(
        "ip netns exec pc1 sysctl -w net/ipv6/conf/eth0.10/accept_ra=2"
    ));
    assert!(!ok("ip netns exec pc1 sysctl -w net/ipv6/conf/eth0/forwarding=1"));
    assert!(!ok("sysctl -w net/ipv6/conf/eth0/accept_ra=1"));
    assert!(!ok(
        "ip netns exec pc1 sysctl -w net/ipv6/conf/../../x/accept_ra=1"
    ));
}

#[test]
fn vagen_antar_adressen_fran_routern() {
    for dhcp6 in [false, true] {
        let (t, pc1, _) = auto(dhcp6);
        let tr = pathtrace::trace(&t, pc1, "fd00:2::10", None).unwrap();
        assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    }
}

#[test]
fn validate_annonser() {
    let (mut t, ..) = auto(false);
    // Att den här datorns kärna saknar IPv6 är inget fel i ritningen.
    let mut p = validate::validate(&t);
    p.retain(|p| !p.message.contains("Kärnan saknar"));
    assert!(p.is_empty(), "{p:?}");
    let r = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.ra.clear();
    assert!(
        validate::validate(&t)
            .iter()
            .any(|p| p.message.contains("ingen router annonserar"))
    );
    let r = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    r.ns.ra = vec![RaServer {
        iface: "eth0".into(),
        dhcp6: true,
        pool_start: "fd00:9::1".into(),
        pool_end: "fd00:9::2".into(),
        ..Default::default()
    }];
    assert!(
        validate::validate(&t)
            .iter()
            .any(|p| p.message.contains("utanför"))
    );
}
