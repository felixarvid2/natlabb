use super::*;
use crate::control::Edit;
use crate::pathtrace::{Outcome, trace};
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn template(id: &str) -> Topology {
    let tpl = crate::templates::all().into_iter().find(|t| t.id == id).unwrap();
    (tpl.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn evpn_mut<'a>(t: &'a mut Topology, name: &str) -> &'a mut Evpn {
    let id = id(t, name);
    t.node_mut(id).unwrap().ns.routing.evpn.as_mut().unwrap()
}

fn lines(p: &crate::plan::Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn errors(t: &Topology) -> Vec<String> {
    crate::validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == crate::validate::Severity::Error)
        .map(|p| p.message)
        .collect()
}

#[test]
fn mallen_ar_ren_och_planen_tillats() {
    let t = template("spineleaf-gateway");
    assert!(errors(&t).is_empty(), "{:?}", errors(&t));
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let cmds = lines(&plan);
    let at = |s: &str| {
        cmds.iter()
            .position(|c| c.contains(s))
            .unwrap_or_else(|| panic!("saknar {s}: {cmds:#?}"))
    };
    let order = [
        at("netns exec leaf2 ip link add name br10010 type bridge"),
        at("netns exec leaf2 ip link add name tenant type vrf table 1900"),
        at("netns exec leaf2 ip link add name vx50000 type vxlan id 50000"),
        at("netns exec leaf2 ip link set br10010 address 02:00:00:00:00:fe"),
        at("netns exec leaf2 ip link set br10010 master tenant"),
        at("netns exec leaf2 ip addr add 192.168.10.254/24 dev br10010"),
        at("netns exec leaf2 sysctl -e -w net.ipv4.conf.br10010.arp_accept=1"),
        at("netns exec leaf2 bridge link set dev vx10010 neigh_suppress on"),
        at("natlabb-frr-start /run/natlabb/frr/leaf2"),
    ];
    assert!(order.is_sorted(), "{order:?}");
    assert!(!cmds.iter().any(|c| c.contains("accept_untracked_na")));
    // leaf1 har bara VNI 10010, spine ingen gateway.
    assert!(!cmds.iter().any(|c| c.contains("leaf1 ip link set br10020")));
    assert!(!cmds.iter().any(|c| c.contains("spine1 ip link add name tenant")));
}

#[test]
fn utan_gateway_byggs_inget_nytt() {
    let t = template("spineleaf");
    for n in &t.nodes {
        assert!(plan_argv(&t, n).is_empty());
        assert!(zebra_conf(&t, n).is_empty());
    }
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("gateways") && !json.contains("anycast_mac"));
    let cmds = lines(&build_plan(&t, &PlanOptions::default()));
    assert!(
        !cmds
            .iter()
            .any(|c| c.contains("type vrf") || c.contains("neigh_suppress"))
    );
}

#[test]
fn frr_far_vrf_l3vni_och_typ_5() {
    let t = template("spineleaf-gateway");
    let leaf = t.node(id(&t, "leaf2")).unwrap();
    let conf = crate::frr::configs(&t, leaf);
    let of = |d: &str| conf.iter().find(|c| c.0 == d).unwrap().1.clone();
    assert!(of("zebra").contains("vrf tenant\n vni 50000\nexit-vrf\n"));
    let bgp = of("bgpd");
    for x in [
        "advertise-all-vni",
        "router bgp 65000 vrf tenant",
        " address-family ipv4 unicast\n  redistribute connected",
        "  advertise ipv4 unicast",
    ] {
        assert!(bgp.contains(x), "saknar {x}: {bgp}");
    }
    assert!(!bgp.contains("advertise ipv6"), "{bgp}");
    let mut t = template("spineleaf-gateway");
    for leaf in ["leaf1", "leaf2", "leaf3"] {
        for g in &mut evpn_mut(&mut t, leaf).gateways {
            if g.vni == 10010 {
                g.addresses.push("fd00:10::254/64".into());
            }
        }
    }
    assert!(t.ipv6_on(id(&t, "leaf1")) || t.node(id(&t, "leaf1")).unwrap().ns.disable_ipv6);
    let leaf = t.node(id(&t, "leaf1")).unwrap();
    let bgp = crate::evpn::bgpd_conf(&t, leaf).unwrap();
    assert!(bgp.contains("advertise ipv6 unicast"), "{bgp}");
    assert!(
        plan_argv(&t, leaf)
            .iter()
            .any(|a| a.join(" ") == "ip addr add fd00:10::254/64 dev br10010 nodad")
    );
}

#[test]
fn vagen_gar_mellan_vni_utan_central_router() {
    let t = template("spineleaf-gateway");
    let (h1, h4) = (id(&t, "h1"), id(&t, "h4"));
    let tr = trace(&t, h1, "192.168.20.4", None).unwrap();
    assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    let path: Vec<NodeId> = tr.hops.iter().map(|h| h.node).collect();
    assert_eq!(path, [h1, id(&t, "leaf1"), h4], "{:?}", tr.findings);
    let flow = crate::packetflow::simulate_ping(&t, h1, "h4", None).unwrap();
    assert!(flow.delivered, "{} {:#?}", flow.summary, flow.findings);
    let same = trace(&t, h1, "192.168.10.2", None).unwrap();
    assert_eq!(same.outcome, Outcome::Reached, "{:?}", same.findings);
    // h3 sitter på leaf2: dess gateway är leaf2, inte en annan.
    let back = trace(&t, id(&t, "h3"), "192.168.10.1", None).unwrap();
    assert_eq!(back.hops.get(1).map(|h| h.node), Some(id(&t, "leaf2")));
    // Utan gateway når h1 inte h4.
    let plain = template("spineleaf");
    let tr = trace(&plain, id(&plain, "h1"), "192.168.20.4", None).unwrap();
    assert_ne!(tr.outcome, Outcome::Reached);
    assert!(
        crate::pathtrace::troubleshoot(&t, None)
            .iter()
            .all(|f| !f.message.contains("192.168.10.254")),
        "{:?}",
        crate::pathtrace::troubleshoot(&t, None)
    );
}

#[test]
fn flyttad_dator_behaller_sin_gateway() {
    let old = template("spineleaf-gateway");
    let mut new = old.clone();
    let (h1, leaf3) = (id(&new, "h1"), id(&new, "leaf3"));
    let link = new.links_of(h1).next().unwrap().id;
    new.links.retain(|l| l.id != link);
    let l = new.add_link(h1, leaf3);
    let link = new.link_mut(l).unwrap();
    link.a.iface.addrs = vec!["192.168.10.1/24".into()];
    link.b.iface.name = "eth3".into();
    evpn_mut(&mut new, "leaf1").vnis.clear();
    evpn_mut(&mut new, "leaf1").gateways.clear();
    let e = evpn_mut(&mut new, "leaf3");
    e.vnis.push(crate::evpn::Vni {
        vni: 10010,
        ifaces: vec!["eth3".into()],
    });
    e.gateways.push(Gateway {
        vni: 10010,
        addresses: vec!["192.168.10.254/24".into()],
        ..Default::default()
    });
    assert_eq!(new.node(h1).unwrap().ns.gateway, "192.168.10.254");
    let tr = trace(&new, h1, "192.168.20.3", None).unwrap();
    assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    assert_eq!(tr.hops[1].node, leaf3);
    let cmds = lines(&diff_plan(&old, &new, &PlanOptions::default()));
    assert!(cmds.iter().any(|c| c.contains("ip netns del leaf3")), "{cmds:#?}");
}

#[test]
fn fel_i_gatewayen_sags() {
    let mut t = template("spineleaf-gateway");
    evpn_mut(&mut t, "leaf2").gateways[0].addresses = vec!["192.168.10.253/24".into()];
    assert!(
        errors(&t).iter().any(|m| m.contains("olika gateway")),
        "{:?}",
        errors(&t)
    );
    let mut t = template("spineleaf-gateway");
    let e = evpn_mut(&mut t, "leaf2");
    e.gateways[0].addresses = vec!["192.168.10.0/24".into(), "x".into()];
    e.gateways[1].vrf = "annan".into();
    e.anycast_mac = "01:00:00:00:00:01".into();
    let all = errors(&t).join("\n");
    assert!(all.contains("unicastadress"), "{all}");
    evpn_mut(&mut t, "leaf2").anycast_mac.clear();
    let all = errors(&t).join("\n");
    for want in ["värdadress", "behöver ett L3VNI"] {
        assert!(all.contains(want), "{want}: {all}");
    }
    let mut t = template("spineleaf-gateway");
    evpn_mut(&mut t, "leaf2").l3vnis = vec![L3Vni {
        vrf: DEFAULT_VRF.into(),
        vni: 10010,
    }];
    let all = errors(&t).join("\n");
    assert!(all.contains("redan som L2-VNI"), "{all}");
    let mut t = template("spineleaf-gateway");
    let h1 = id(&t, "h1");
    let l = t.links_of(h1).next().unwrap().id;
    t.link_mut(l).unwrap().a.iface.addrs = vec!["192.168.10.254/24".into()];
    assert!(errors(&t).iter().any(|m| m.contains("är EVPN-gatewayens")));
}

#[test]
fn styrningen_tar_gatewayer() {
    let mut t = template("spineleaf");
    let apply = |t: &mut Topology, gw: serde_json::Value| {
        let e: Edit =
            serde_json::from_value(serde_json::json!({"op": "set_device", "name": "leaf1", "evpn": {
            "loopback": "10.255.0.11", "peers": ["10.255.0.1"],
            "vnis": [{"vni": 10010, "ifaces": ["eth2"]}], "gateways": gw}}))
            .unwrap();
        crate::control::apply_edit(t, &e)
    };
    apply(
        &mut t,
        serde_json::json!([{"vni": 10010, "addresses": ["192.168.10.254/24"]}]),
    )
    .unwrap();
    assert_eq!(evpn_mut(&mut t, "leaf1").gateways.len(), 1);
    assert!(apply(&mut t, serde_json::json!([{"vni": 10010, "addresses": ["x"]}])).is_err());
}
