use super::*;
use crate::control::Edit;
use crate::model::NodeKind;
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn template() -> Topology {
    let tpl = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "tvaisp")
        .unwrap();
    (tpl.build)()
}

fn router(t: &Topology) -> &Node {
    t.nodes.iter().find(|n| n.name == "r1").unwrap()
}

fn router_mut(t: &mut Topology) -> &mut Node {
    let id = router(t).id;
    t.node_mut(id).unwrap()
}

fn lines(p: &crate::plan::Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

#[test]
fn planen_har_tabeller_regler_marken_och_vakt() {
    let t = template();
    let plan = build_plan(&t, &PlanOptions::default());
    let cmds = lines(&plan);
    let has = |s: &str| {
        assert!(cmds.iter().any(|c| c.contains(s)), "saknar {s}: {cmds:#?}");
    };
    has("ip route add default via 203.0.113.1 dev eth1 table 3000");
    has("ip route add default via 203.0.113.5 dev eth2 table 3001");
    has("ip rule add priority 1900 table main suppress_prefixlength 0");
    has("ip rule add priority 1951 fwmark 3001 table 3001");
    has("ip rule add priority 2900 from 203.0.113.2 table 3000");
    has("ip route add default via 203.0.113.5 dev eth2 table 2000");
    has("ip rule add priority 2000 from 192.168.10.0/24 ipproto tcp dport 8080 table 2000");
    has("ip route add default proto static via 203.0.113.1 dev eth1");
    has("oifname { \"eth1\", \"eth2\" } masquerade");
    has("meta nfproto ipv4 ct mark @live4 meta mark set ct mark");
    has("nft delete element inet natlabb_wan live$v");
    has("natlabb-wan-watch /run/natlabb/wan/r1 1 3 3 failover");
    has("eth2,203.0.113.5,,3001,198.51.100.10,,1,2000,");
    // Varje kommando går igenom hjälpprocessens kontroll.
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        if let Err(e) = crate::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
    let down = lines(&teardown_plan(&t));
    let stop = down.iter().position(|c| c.contains("natlabb-wan-stop")).unwrap();
    let ns = down.iter().position(|c| c.contains("ip netns del r1")).unwrap();
    assert!(stop < ns);
}

#[test]
fn lastdelning_ger_flera_nasta_hopp() {
    let mut t = template();
    let w = router_mut(&mut t).ns.wan.as_mut().unwrap();
    w.balance = true;
    w.uplinks[1].weight = 3;
    let cmds = lines(&build_plan(&t, &PlanOptions::default()));
    assert!(
        cmds.iter().any(|c| c.ends_with(
            "ip route add default proto static nexthop via 203.0.113.1 dev eth1 weight 1 \
             nexthop via 203.0.113.5 dev eth2 weight 3"
        )),
        "{cmds:#?}"
    );
    let diff = lines(&diff_plan(&template(), &t, &PlanOptions::default()));
    assert!(diff.iter().any(|c| c.contains("balance")), "{diff:#?}");
}

#[test]
fn gamla_labb_ar_oforandrade() {
    let mut t = template();
    let n = router_mut(&mut t);
    n.ns.wan = None;
    n.ns.policy.clear();
    let json = serde_json::to_string(&t).unwrap();
    assert!(
        !json.contains("\"wan\"") && !json.contains("\"policy\""),
        "{json}"
    );
    let cmds = lines(&build_plan(&t, &PlanOptions::default()));
    assert!(cmds.iter().all(|c| !c.contains("ip rule") && !c.contains("wan")));
}

#[test]
fn felaktiga_lankar_och_regler_sags() {
    let mut t = template();
    let n = router_mut(&mut t);
    n.ns.gateway = "203.0.113.1".into();
    n.ns.wan.as_mut().unwrap().uplinks[1].iface = "eth9".into();
    n.ns.policy.push(PolicyRule {
        port: 80,
        via: "10.0.0.1".into(),
        ..PolicyRule::default()
    });
    let text: Vec<String> = problems(&t).into_iter().filter(|p| p.0).map(|p| p.2).collect();
    for want in ["standardgateway", "eth9", "en port kräver"] {
        assert!(text.iter().any(|m| m.contains(want)), "{want}: {text:?}");
    }
    assert!(problems(&template()).iter().all(|p| !p.0));
}

#[test]
fn vaktens_argument_kontrolleras() {
    let n = template();
    let mut good: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
    good.extend(watch_argv(router(&n)));
    assert!(crate::allow::check(&good).is_ok());
    let show = show_argv("r1");
    assert!(crate::allow::check(&show).is_ok());
    let last = good.len() - 1;
    for (i, bad) in [
        (last, "eth2,203.0.113.5,,254,198.51.100.10,,1,,"),
        (last, "eth2;reboot,203.0.113.5,,3001,198.51.100.10,,1,,"),
        (last, "eth2,203.0.113.5,,3001,198.51.100.10,$(reboot),1,,"),
        (last, "eth2,203.0.113.5,,3001,198.51.100.10,,1,254,"),
        (last - 2, "annat"),
        (last - 6, "/tmp/x"),
    ] {
        let mut a = good.clone();
        a[i] = bad.into();
        assert!(crate::allow::check(&a).is_err(), "borde nekas: {bad}");
    }
    // Vakten körs aldrig på datorn själv.
    assert!(crate::allow::check(&watch_argv(router(&n))).is_err());
}

#[test]
fn ip_rule_bara_i_egna_former() {
    let ok = |s: &str| {
        let a: Vec<String> = s.split(' ').map(String::from).collect();
        crate::allow::check(&a)
    };
    assert!(ok("ip netns exec r1 ip rule add priority 2000 from 10.0.0.0/8 table 2000").is_ok());
    assert!(ok("ip netns exec r1 ip -6 rule del priority 1900 table main suppress_prefixlength 0").is_ok());
    assert!(ok("ip rule show").is_ok());
    for bad in [
        "ip rule add priority 2000 table 2000",
        "ip netns exec r1 ip rule add from 10.0.0.1 table 2000",
        "ip netns exec r1 ip rule add priority 10 table 2000",
        "ip netns exec r1 ip rule add priority 2000 table 254",
        "ip netns exec r1 ip rule del priority 2000",
        "ip netns exec r1 ip rule flush",
    ] {
        assert!(ok(bad).is_err(), "borde nekas: {bad}");
    }
}

#[test]
fn tillstandet_tolkas() {
    let s = parse_status("eth1 down -\neth2 up down\n--- logg ---\n12:00:00 eth1 svarar inte\n");
    assert_eq!(s.uplinks.len(), 2);
    assert!(!s.uplinks[0].up && s.uplinks[1].up);
    assert_eq!((s.uplinks[0].up6, s.uplinks[1].up6), (None, Some(false)));
    assert_eq!(s.log.len(), 1);
}

#[test]
fn vagen_gar_genom_den_foredragna_lanken() {
    let t = template();
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let tr = crate::pathtrace::trace(&t, id("pc1"), "198.51.100.10", None).unwrap();
    let nodes: Vec<_> = tr.hops.iter().map(|h| h.node).collect();
    assert!(
        nodes.contains(&id("isp1")) && !nodes.contains(&id("isp2")),
        "{:?}",
        tr.findings
    );
    assert_eq!(nodes.last(), Some(&id("server")));
    let routes = crate::pathtrace::model_routes(&t, id("r1"));
    assert!(
        routes
            .iter()
            .any(|r| r.dst == "default" && r.via == "203.0.113.1"),
        "{routes:?}"
    );
}

#[test]
fn styrningen_satter_lankar_och_regler() {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    t.node_mut(r).unwrap().name = "r1".into();
    let apply = |t: &mut Topology, v: serde_json::Value| {
        let e: Edit = serde_json::from_value(v).unwrap();
        crate::control::apply_edit(t, &e)
    };
    apply(
        &mut t,
        serde_json::json!({"op": "set_device", "name": "r1",
            "wan": {"uplinks": [{"iface": "eth1", "gateway": "10.0.0.1"}]},
            "policy": [{"proto": "tcp", "port": 22, "uplink": "eth1"}]}),
    )
    .unwrap();
    let n = t.node(r).unwrap();
    assert!(n.ns.wan.as_ref().unwrap().nat);
    assert_eq!(n.ns.policy.len(), 1);
    apply(
        &mut t,
        serde_json::json!({"op": "set_device", "name": "r1", "wan": {"uplinks": []}}),
    )
    .unwrap();
    assert!(t.node(r).unwrap().ns.wan.is_none());
    assert!(
        apply(
            &mut t,
            serde_json::json!({"op": "set_device", "name": "r1", "wan": {"uplinks": [{"iface": "eth1", "gateway": "x"}]}})
        )
        .is_err()
    );
}

#[test]
fn ipv6_provas_for_sig_och_lastdelningen_ser_portarna() {
    let mut t = template();
    let n = router_mut(&mut t);
    n.ns.disable_ipv6 = false;
    let w = n.ns.wan.as_mut().unwrap();
    w.balance = true;
    w.uplinks[0].gateway6 = "fd00:1::1".into();
    w.uplinks[0].check6 = "fd00:100::10".into();
    w.uplinks[1].gateway6 = "fd00:2::1".into();
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds() {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let cmds = lines(&plan);
    for s in [
        "net.ipv4.fib_multipath_hash_policy=1 net.ipv6.fib_multipath_hash_policy=1",
        ",3000,198.51.100.10,fd00:100::10,1,",
        ",3001,198.51.100.10,fd00:2::1,1,",
        "ip -6 route add default proto static nexthop via fd00:1::1 dev eth1 weight 1",
    ] {
        assert!(cmds.iter().any(|c| c.contains(s)), "saknar {s}: {cmds:#?}");
    }
    router_mut(&mut t).ns.wan.as_mut().unwrap().uplinks[0].gateway6 = "fe80::1".into();
    router_mut(&mut t).ns.wan.as_mut().unwrap().uplinks[0].check6 = String::new();
    assert!(problems(&t).iter().any(|p| p.0 && p.2.contains("länklokal")));
}
