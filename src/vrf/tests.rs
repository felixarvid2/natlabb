use super::*;
use crate::control::Edit;
use crate::frr::{Ospf, OspfIface};
use crate::model::{Route, Topology};
use crate::plan::{PlanOptions, build_plan, diff_plan};

/// En router med VRF:erna rod och bla, och på var sida en dator med samma
/// adresser i båda.
fn lab() -> (Topology, NodeId) {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    t.node_mut(r).unwrap().name = "r1".into();
    let mut port = 0;
    for vrf in ["rod", "bla"] {
        for (kind, net) in [("pc", 1), ("srv", 2)] {
            let h = t.add_node(NodeKind::Pc, [1.0, port as f32]);
            let n = t.node_mut(h).unwrap();
            n.name = format!("{kind}{vrf}");
            n.ns.gateway = format!("10.0.{net}.1");
            let l = t.add_link(h, r);
            let link = t.link_mut(l).unwrap();
            let (a, b) = if link.a.node == h {
                (&mut link.a, &mut link.b)
            } else {
                (&mut link.b, &mut link.a)
            };
            a.iface.name = "eth0".into();
            a.iface.addrs = vec![format!("10.0.{net}.10/24")];
            b.iface.name = format!("eth{port}");
            b.iface.addrs = vec![format!("10.0.{net}.1/24")];
            b.iface.vrf = vrf.into();
            port += 1;
        }
    }
    let n = t.node_mut(r).unwrap();
    n.ns.forwarding = true;
    set_names(n, &["rod".into(), "bla".into()]);
    (t, r)
}

fn lines(t: &Topology) -> Vec<String> {
    build_plan(t, &PlanOptions::default())
        .cmds()
        .map(|c| c.argv.join(" "))
        .collect()
}

#[test]
fn tabellnumren_ar_stabila() {
    let (mut t, r) = lab();
    let n = t.node_mut(r).unwrap();
    assert_eq!(tables(n), [("rod", 1000), ("bla", 1001)]);
    set_names(n, &["bla".into(), "gron".into()]);
    assert_eq!(tables(n), [("bla", 1001), ("gron", 1000)]);
}

#[test]
fn samma_adresser_i_olika_vrf_men_inte_i_samma() {
    let (mut t, r) = lab();
    let errors = |t: &Topology| {
        crate::validate::validate(t)
            .into_iter()
            .filter(|p| p.severity == crate::validate::Severity::Error)
            .map(|p| p.message)
            .collect::<Vec<_>>()
    };
    assert_eq!(errors(&t), Vec::<String>::new());
    let dup = |t: &Topology| {
        crate::validate::validate(t)
            .iter()
            .any(|p| p.message.contains("används på flera ställen"))
    };
    assert!(!dup(&t));
    // Flytta bla:s kablar till rod: då krockar adresserna.
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.node == r && ep.iface.vrf == "bla" {
                ep.iface.vrf = "rod".into();
            }
        }
    }
    assert!(
        errors(&t).iter().any(|m| m.contains("VRF:en `rod`")),
        "{:?}",
        errors(&t)
    );
}

#[test]
fn det_som_inte_stoder_vrf_sags() {
    let (mut t, r) = lab();
    t.node_mut(r).unwrap().ns.nat_iface = "eth0".into();
    t.node_mut(r).unwrap().ns.routes = vec![Route {
        dest: "default".into(),
        via: "10.0.9.1".into(),
        vrf: "saknas".into(),
        ..Route::default()
    }];
    let text: Vec<String> = problems(&t).into_iter().map(|i| i.message).collect();
    assert!(
        text.iter().any(|m| m.contains("NAT") && m.contains("VRF")),
        "{text:?}"
    );
    assert!(text.iter().any(|m| m.contains("som inte finns")), "{text:?}");
}

#[test]
fn planen_skapar_vrf_forst_och_adresser_efter_master() {
    let (mut t, r) = lab();
    t.node_mut(r).unwrap().ns.routes = vec![Route {
        dest: "10.5.0.0/24".into(),
        via: "10.0.2.10".into(),
        vrf: "bla".into(),
        ..Route::default()
    }];
    let cmds = lines(&t);
    let at = |s: &str| {
        cmds.iter()
            .position(|c| c.contains(s))
            .unwrap_or_else(|| panic!("saknar {s}: {cmds:#?}"))
    };
    let add = at("ip link add name rod type vrf table 1000");
    let up = at("ip link set rod up");
    let master = at("ip netns exec r1 ip link set eth0 master rod");
    let addr = cmds
        .iter()
        .position(|c| c.contains("r1 ip addr add 10.0.1.1/24 dev eth0"))
        .unwrap();
    assert!(add < up && up < master && master < addr, "{cmds:#?}");
    at("ip route add 10.5.0.0/24 via 10.0.2.10 vrf bla proto static");
    at("ip route add unreachable default metric 4278198272 vrf bla");
}

#[test]
fn utan_vrf_ar_ritningen_och_planen_som_forut() {
    let (mut t, r) = lab();
    let n = t.node_mut(r).unwrap();
    n.ns.vrfs.clear();
    for l in &mut t.links {
        l.a.iface.vrf.clear();
        l.b.iface.vrf.clear();
    }
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("vrf"), "{json}");
    assert!(
        lines(&t)
            .iter()
            .all(|c| !c.contains("vrf") && !c.contains("master rod"))
    );
}

#[test]
fn att_flytta_ett_granssnitt_gor_om_kabeln_med_ny_vrf() {
    let (t, r) = lab();
    let mut new = t.clone();
    let l = &mut new.links[0];
    let ep = if l.a.node == r { &mut l.a } else { &mut l.b };
    ep.iface.vrf = "bla".into();
    ep.iface.addrs = vec!["10.0.3.1/24".into()];
    let cmds: Vec<String> = diff_plan(&t, &new, &PlanOptions::default())
        .cmds()
        .map(|c| c.argv.join(" "))
        .collect();
    let master = cmds.iter().position(|c| c.contains("eth0 master bla"));
    let addr = cmds.iter().position(|c| c.contains("ip addr add 10.0.3.1/24"));
    assert!(master.is_some() && master < addr, "{cmds:#?}");
}

#[test]
fn frr_far_en_instans_per_vrf() {
    let (mut t, r) = lab();
    let ospf = |i: &str| Ospf {
        ifaces: vec![OspfIface {
            iface: i.into(),
            ..OspfIface::default()
        }],
        ..Ospf::default()
    };
    let n = t.node_mut(r).unwrap();
    n.ns.routing.vrfs = vec![VrfRouting {
        vrf: "bla".into(),
        ospf: Some(ospf("eth2")),
        bgp: Some(crate::frr::Bgp {
            asn: 65001,
            ..crate::frr::Bgp::default()
        }),
    }];
    let n = t.node(r).unwrap();
    let conf = crate::frr::ospfd_conf(&t, n);
    assert!(conf.contains("interface eth2\n"), "{conf}");
    assert!(
        conf.contains("router ospf vrf bla\n ospf router-id 10.0.2.1\n"),
        "{conf}"
    );
    assert!(!conf.contains("router ospf\n"), "{conf}");
    assert!(crate::frr::bgpd_conf(&t, n).contains("router bgp 65001 vrf bla\n"));
    assert_eq!(
        crate::frr::neighbors_argv_for(n)[2],
        crate::frr::neighbors_vrf_script()
    );
}

#[test]
fn grannarna_lases_per_vrf() {
    let out = r#"{"default":{"vrfName":"default","neighbors":{}},
        "bla":{"vrfName":"bla","neighbors":{"2.2.2.2":[{"nbrState":"Full/DR","ifaceAddress":"10.0.0.2","ifaceName":"eth2:10.0.0.1"}]}}}"#;
    let list = crate::frr::parse_neighbors(out);
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].vrf.as_str(), list[0].iface.as_str()), ("bla", "eth2"));
    let out = r#"{"default":{"ipv4Unicast":{"peers":{"10.0.0.9":{"remoteAs":1,"state":"Active"}}}},
        "rod":{"ipv4Unicast":{"peers":{"10.0.0.2":{"remoteAs":2,"state":"Established"}}}}}"#;
    let list = crate::frr::parse_bgp_summary(out);
    let got: Vec<_> = list
        .iter()
        .map(|p| (p.vrf.as_str(), p.address.as_str()))
        .collect();
    assert_eq!(got, [("", "10.0.0.9"), ("rod", "10.0.0.2")]);
}

#[test]
fn vagen_haller_sig_i_sin_vrf() {
    let (t, _) = lab();
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    for vrf in ["rod", "bla"] {
        let tr = crate::pathtrace::trace(&t, id(&format!("pc{vrf}")), "10.0.2.10", None).unwrap();
        let last = tr.hops.last().map(|h| h.node);
        assert_eq!(last, Some(id(&format!("srv{vrf}"))), "{vrf}: {:?}", tr.findings);
    }
    let r = crate::pathtrace::model_routes(&t, id("r1"));
    let tables: Vec<_> = r.iter().map(|r| (r.table.as_str(), r.dev.as_str())).collect();
    assert!(
        tables.contains(&("rod", "eth0")) && tables.contains(&("bla", "eth2")),
        "{tables:?}"
    );
}

#[test]
fn avlasta_tabeller_far_vrf_namn() {
    let json = r#"[
        {"dst":"default","type":"unreachable","table":"1000","metric":4278198272},
        {"dst":"10.0.1.0/24","dev":"eth0","table":"1000","protocol":"kernel"},
        {"dst":"10.0.9.0/24","dev":"eth9","table":"4000"}
    ]"#;
    let (t, r) = lab();
    let mut routes = crate::inspect::parse_routes(json).unwrap();
    label_routes(t.node(r), &mut routes);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].table, "rod");
}

#[test]
fn styrningen_satter_vrf() {
    let (mut t, r) = lab();
    let apply = |t: &mut Topology, e: serde_json::Value| {
        let e: Edit = serde_json::from_value(e).unwrap();
        crate::control::apply_edit(t, &e)
    };
    apply(
        &mut t,
        serde_json::json!({"op": "set_device", "name": "r1", "vrfs": ["rod", "bla", "gron"],
            "vrf_routes": [{"dest": "default", "via": "10.0.2.10", "vrf": "gron"}],
            "vrf_routing": [{"vrf": "gron", "bgp": {"asn": 65001}}]}),
    )
    .unwrap();
    apply(
        &mut t,
        serde_json::json!({"op": "set_interface", "device": "r1", "iface": "eth0", "vrf": "gron"}),
    )
    .unwrap();
    let n = t.node(r).unwrap();
    assert_eq!(tables(n)[2], ("gron", 1002));
    assert_eq!(of_iface(&t, n, "eth0"), "gron");
    assert_eq!(n.ns.routes.len(), 1);
    for bad in [
        serde_json::json!({"op": "set_device", "name": "r1", "vrfs": ["en tre"]}),
        serde_json::json!({"op": "set_device", "name": "r1", "vrf_routes": [{"dest": "default", "via": "10.0.0.1", "vrf": "x"}]}),
        serde_json::json!({"op": "set_interface", "device": "r1", "iface": "eth0", "vrf": "x"}),
    ] {
        assert!(apply(&mut t, bad.clone()).is_err(), "{bad}");
    }
}
