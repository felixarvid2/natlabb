use super::*;
use crate::control::Edit;
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn template() -> Topology {
    let tpl = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "spineleaf")
        .unwrap();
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

#[test]
fn planen_bygger_bryggor_och_vxlan_fore_frr() {
    let t = template();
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
        at("netns exec leaf1 ip addr add 10.255.0.11/32 dev lo"),
        at("netns exec leaf1 ip link add name br10010 type bridge stp_state 0"),
        at(
            "netns exec leaf1 ip link add name vx10010 type vxlan id 10010 dstport 4789 local 10.255.0.11 nolearning",
        ),
        at("netns exec leaf1 bridge link set dev vx10010 learning off"),
        at("netns exec leaf1 ip link set eth2 master br10010"),
        at("natlabb-frr-start /run/natlabb/frr/leaf1"),
    ];
    assert!(order.is_sorted(), "{order:?}");
    assert!(
        !cmds
            .iter()
            .any(|c| c.contains("netns exec spine1 ip link add name br"))
    );
    assert!(crate::allow::check(&show_argv("leaf1")).is_ok());
}

#[test]
fn konfigurationen_har_evpn_reflector_och_loopback_i_underlaget() {
    let t = template();
    let spine = t.node(id(&t, "spine1")).unwrap();
    let leaf = t.node(id(&t, "leaf1")).unwrap();
    let s = bgpd_conf(&t, spine).unwrap();
    assert!(s.contains("neighbor 10.255.0.11 route-reflector-client"), "{s}");
    assert!(!s.contains("advertise-all-vni"), "{s}");
    let l = bgpd_conf(&t, leaf).unwrap();
    for x in [
        "router bgp 65000",
        "neighbor 10.255.0.1 update-source 10.255.0.11",
        "address-family l2vpn evpn",
        "advertise-all-vni",
    ] {
        assert!(l.contains(x), "saknar {x}: {l}");
    }
    assert!(!l.contains("route-reflector-client"));
    let ospf = crate::frr::ospfd_conf(&t, leaf);
    assert!(ospf.contains("interface lo\n ip ospf area 0.0.0.0\n"), "{ospf}");
}

#[test]
fn samma_vni_ar_samma_nat_i_ritningen() {
    let t = template();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let errors: Vec<_> = crate::validate::validate(&t)
        .into_iter()
        .filter(|p| p.severity == crate::validate::Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    let segments = crate::addressing::l2_segments(&t);
    let of = |name: &str| {
        segments
            .iter()
            .position(|s| s.ends.iter().any(|e| e.1 == id(&t, name)))
            .unwrap()
    };
    assert_eq!(of("h1"), of("h2"));
    assert_eq!(of("h3"), of("h4"));
    assert_ne!(of("h1"), of("h3"));
    let tr = crate::pathtrace::trace(&t, id(&t, "h1"), "192.168.10.2", None).unwrap();
    assert_eq!(
        tr.hops.last().map(|h| h.node),
        Some(id(&t, "h2")),
        "{:?}",
        tr.findings
    );
}

#[test]
fn flyttad_dator_bygger_om_leaferna() {
    let old = template();
    let mut new = old.clone();
    let h1 = id(&new, "h1");
    let leaf3 = id(&new, "leaf3");
    let link = new.links_of(h1).next().unwrap().id;
    new.links.retain(|l| l.id != link);
    let l = new.add_link(h1, leaf3);
    let link = new.link_mut(l).unwrap();
    link.a.iface.addrs = vec!["192.168.10.1/24".into()];
    link.b.iface.name = "eth3".into();
    evpn_mut(&mut new, "leaf1").vnis.clear();
    evpn_mut(&mut new, "leaf3").vnis.push(Vni {
        vni: 10010,
        ifaces: vec!["eth3".into()],
    });
    let cmds = lines(&diff_plan(&old, &new, &PlanOptions::default()));
    for s in [
        "ip netns del leaf1",
        "netns exec leaf3 ip link set eth3 master br10010",
    ] {
        assert!(cmds.iter().any(|c| c.contains(s)), "saknar {s}: {cmds:#?}");
    }
    assert!(!cmds.iter().any(|c| c.contains("ip netns del spine1")));
}

#[test]
fn fel_i_evpn_sags() {
    let mut t = template();
    {
        let e = evpn_mut(&mut t, "leaf2");
        e.loopback = "10.255.0.11".into();
        e.vnis[0].ifaces.push("eth0".into());
        e.vnis[1].ifaces.push("eth9".into());
        e.peers.push("x".into());
    }
    let text: Vec<String> = problems(&t).into_iter().filter(|p| p.0).map(|p| p.2).collect();
    for want in ["samma loopback", "egen adress", "eth9", "\"x\""] {
        assert!(text.iter().any(|m| m.contains(want)), "{want}: {text:?}");
    }
    // Vanlig BGP i samma router: ingen EVPN byggs.
    let mut t = template();
    let leaf = id(&t, "leaf1");
    t.node_mut(leaf).unwrap().ns.routing.bgp = Some(crate::frr::bgp_defaults());
    assert!(plan_argv(&t, t.node(leaf).unwrap()).is_empty());
    assert!(problems(&t).iter().any(|p| p.0 && p.2.contains("vanlig BGP")));
}

#[test]
fn zebras_svar_tolkas() {
    let out = r#"{ "110":{ "vni":110, "remoteVteps":["10.255.0.12"] } }
{ "110":{ "numMacs":2, "macs":{
  "66:2d:09:4e:0e:e3":{"type":"remote","remoteVtep":"10.255.0.12"},
  "ea:b6:41:c6:b7:6d":{"type":"local","intf":"a1"} } } }"#;
    let v = parse_show(out);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].vteps, ["10.255.0.12"]);
    assert_eq!(v[0].macs[0].vtep, "10.255.0.12");
    assert_eq!(v[0].macs[1].iface, "a1");
    assert!(parse_show("inget").is_empty());
}

#[test]
fn styrningen_staller_in_och_slar_av_evpn() {
    let mut t = template();
    let apply = |t: &mut Topology, v: serde_json::Value| {
        let e: Edit = serde_json::from_value(v).unwrap();
        crate::control::apply_edit(t, &e)
    };
    let set = |v: serde_json::Value| serde_json::json!({"op": "set_device", "name": "leaf1", "evpn": v});
    apply(
        &mut t,
        set(serde_json::json!({"loopback": "10.9.9.9", "peers": ["10.255.0.1"]})),
    )
    .unwrap();
    assert_eq!(evpn_mut(&mut t, "leaf1").loopback, "10.9.9.9");
    assert!(apply(&mut t, set(serde_json::json!({"loopback": "x"}))).is_err());
    apply(&mut t, set(serde_json::json!({"loopback": ""}))).unwrap();
    assert!(t.node(id(&t, "leaf1")).unwrap().ns.routing.evpn.is_none());
}
