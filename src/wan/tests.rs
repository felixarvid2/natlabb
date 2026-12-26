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

/// Regel `i` i mallens router får de nya fälten.
fn with_rules(rules: Vec<PolicyRule>) -> Topology {
    let mut t = template();
    router_mut(&mut t).ns.policy = rules;
    t
}

fn rule(uplink: &str) -> PolicyRule {
    PolicyRule {
        src: "192.168.10.0/24".into(),
        uplink: uplink.into(),
        ..PolicyRule::default()
    }
}

#[test]
fn nya_falt_ger_selektorer_rakare_marken_och_kast() {
    let t = with_rules(vec![
        PolicyRule {
            proto: "tcp".into(),
            sport: 1000,
            sport_to: 2000,
            port: 80,
            port_to: 90,
            ..rule("eth2")
        },
        PolicyRule {
            dscp: Some(46),
            ..rule("eth2")
        },
        PolicyRule {
            action: RuleAction::Ordinary,
            dst: "198.51.100.0/24".into(),
            ..rule("")
        },
        PolicyRule {
            action: RuleAction::Drop,
            proto: "udp".into(),
            port: 53,
            ..rule("")
        },
        PolicyRule {
            enabled: false,
            dscp: Some(8),
            ..rule("eth2")
        },
    ]);
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds() {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let cmds = lines(&plan);
    let has = |s: &str| assert!(cmds.iter().any(|c| c.contains(s)), "saknar {s}: {cmds:#?}");
    has("ip rule add priority 2000 from 192.168.10.0/24 ipproto tcp sport 1000-2000 dport 80-90 table 2000");
    has("ip rule add priority 2001 from 192.168.10.0/24 fwmark 4046 table 2001");
    has("ip rule add priority 2002 from 192.168.10.0/24 to 198.51.100.0/24 table main");
    has("ip saddr 192.168.10.0/24 ip dscp 46 meta mark set 4046 accept");
    has("meta l4proto tcp th sport 1000-2000 th dport 80-90 counter accept comment \"regel 1\"");
    has("meta l4proto udp th dport 53 counter drop comment \"regel 4\"");
    has("hook forward priority -5");
    assert!(
        !cmds
            .iter()
            .any(|c| c.contains("priority 2003 ") || c.contains("4008") || c.contains("regel 5"))
    );
}

#[test]
fn sparade_nasta_hopp_provas_av_vakten_aven_utan_lankar() {
    let mut t = with_rules(vec![PolicyRule {
        via: "203.0.113.5".into(),
        track: true,
        ..rule("")
    }]);
    router_mut(&mut t).ns.wan = None;
    let n = router(&t);
    let argv = watch_argv(n);
    assert_eq!(argv.last().unwrap(), "hop,203.0.113.5,2000");
    let mut full: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
    full.extend(argv);
    assert!(crate::allow::check(&full).is_ok());
    for bad in ["hop,203.0.113.5,3001", "hop,$(reboot),2000", "hop,203.0.113.5,"] {
        let mut a = full.clone();
        *a.last_mut().unwrap() = bad.into();
        assert!(crate::allow::check(&a).is_err(), "borde nekas: {bad}");
    }
    let s = parse_status("eth1 up -\nregel 2000:2002 down\n--- logg ---\n");
    assert_eq!(s.uplinks.len(), 1);
    assert_eq!(s.rules, vec![(2000, false), (2002, false)]);
}

#[test]
fn raknarna_tolkas_och_summeras_per_regel() {
    let out = "meta nfproto ipv4 counter packets 3 bytes 180 accept comment \"regel 1\"\n\
               meta nfproto ipv6 counter packets 2 bytes 100 accept comment \"regel 1\"\n\
               ip dscp ef counter packets 0 bytes 0 drop comment \"regel 3\"\n";
    assert_eq!(policy::parse_counters(out), vec![(1, 5, 280), (3, 0, 0)]);
}

#[test]
fn skuggade_regler_och_orimliga_nasta_hopp_sags() {
    let t = with_rules(vec![
        PolicyRule {
            via: "203.0.113.1".into(),
            ..rule("")
        },
        PolicyRule {
            action: RuleAction::Drop,
            proto: "tcp".into(),
            port: 23,
            ..rule("")
        },
        PolicyRule {
            via: "203.0.113.2".into(),
            ..rule("")
        },
        PolicyRule {
            via: "10.9.9.9".into(),
            src: "10.1.0.0/16".into(),
            ..rule("")
        },
    ]);
    let all = problems(&t);
    let has = |error: bool, s: &str| {
        assert!(
            all.iter().any(|p| p.0 == error && p.2.contains(s)),
            "{s}: {all:?}"
        );
    };
    has(false, "Regel 2 i `r1` används aldrig: regel 1");
    has(true, "routerns egen adress");
    has(false, "10.9.9.9 ligger inte på något anslutet nät");
    assert!(
        !all.iter().any(|p| p.2.contains("Regel 4 i `r1` används aldrig")),
        "{all:?}"
    );
    // En spårad regel får ha en reserv efter sig.
    let mut t = t;
    router_mut(&mut t).ns.policy[0].track = true;
    assert!(
        !problems(&t)
            .iter()
            .any(|p| p.2.contains("Regel 3 i `r1` används aldrig"))
    );
}

#[test]
fn vagsparningen_foljer_port_och_sager_annars_vad_som_kan_galla() {
    let t = template();
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let via = |to: &str| {
        let tr = crate::pathtrace::trace(&t, id("pc1"), to, None).unwrap();
        let nodes: Vec<_> = tr.hops.iter().map(|h| h.node).collect();
        let notes: Vec<String> = tr.findings.iter().map(|f| f.message.clone()).collect();
        (nodes, notes)
    };
    let (nodes, notes) = via("198.51.100.10 tcp/8080");
    assert!(nodes.contains(&id("isp2")), "{notes:?}");
    assert!(!notes.iter().any(|m| m.contains("kan gälla")), "{notes:?}");
    let (nodes, notes) = via("198.51.100.10 tcp/80");
    assert!(
        nodes.contains(&id("isp1")) && !nodes.contains(&id("isp2")),
        "{notes:?}"
    );
    let (_, notes) = via("198.51.100.10");
    assert!(
        notes.iter().any(|m| m.contains("Policyregel 1 i r1 kan gälla")),
        "{notes:?}"
    );
    let mut t2 = t.clone();
    let r = &mut router_mut(&mut t2).ns.policy[0];
    r.action = RuleAction::Drop;
    r.uplink.clear();
    let tr = crate::pathtrace::trace(&t2, id("pc1"), "server tcp/8080", None).unwrap();
    assert!(
        matches!(tr.outcome, crate::pathtrace::Outcome::Stopped { at } if at == id("r1")),
        "{tr:?}"
    );
}

/// En access-lista med raderna som i kommandoraden.
fn lista(name: &str, extended: bool, lines: &[&str]) -> crate::acl::Acl {
    let mut a = crate::acl::Acl {
        name: name.into(),
        extended,
        entries: Vec::new(),
    };
    for l in lines {
        a.insert(crate::acl::parse_entry(l, extended).unwrap()).unwrap();
    }
    a
}

#[test]
fn access_listan_blir_villkor() {
    let ok = |lines: &[&str]| routemap::from_acl(&lista("101", true, lines)).unwrap();
    let c = ok(&[
        "permit tcp 10.1.0.0 0.0.0.255 any neq 80 443",
        "deny udp any lt 1024 host 10.2.0.1",
    ]);
    let ports: Vec<_> = c.iter().map(|c| c.dport).collect();
    assert_eq!(ports, [(1, 79), (81, 442), (444, 65535), (0, 0)]);
    assert_eq!((c[0].src.as_str(), c[0].dst.as_str()), ("10.1.0.0/24", ""));
    assert_eq!(
        (c[3].permit, c[3].sport, c[3].dst.as_str()),
        (false, (1, 1023), "10.2.0.1/32")
    );
    // Det `ip rule` inte kan uttrycka får aldrig bli "allt".
    for bad in [
        "permit tcp any any established",
        "permit icmp any any echo",
        "permit gre any any",
        "permit ip 10.0.0.1 0.255.0.0 any",
        "permit ip any any dscp ef",
    ] {
        assert!(routemap::from_acl(&lista("101", true, &[bad])).is_err(), "{bad}");
    }
}

/// En `deny` i den första listan går vidare till nästa lista, inte till nästa klausul.
#[test]
fn flera_listor_i_en_klausul() {
    let mut n = crate::model::Topology::default();
    let id = n.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
    let node = n.node_mut(id).unwrap();
    node.ns.acls = vec![
        lista("1", false, &["deny host 10.1.0.5"]),
        lista("2", false, &["permit 10.1.0.0 0.0.0.255"]),
    ];
    node.ns.route_maps = vec![routemap::RouteMap {
        name: "M".into(),
        clauses: vec![routemap::Clause {
            seq: 10,
            match_address: vec!["1".into(), "2".into()],
            next_hop: "10.2.0.2".into(),
            ..Default::default()
        }],
    }];
    node.ns.ip_policy = vec![routemap::IfPolicy {
        iface: "eth0".into(),
        map: "M".into(),
    }];
    let e = routemap::expand(node);
    assert_eq!(e[0].kind, routemap::Kind::Skip(e[1].prio));
    assert_eq!(e[1].kind, routemap::Kind::NextHop);
    assert_ne!(e[0].chain, e[1].chain);
}

#[test]
fn route_map_blir_ip_rule_och_nft() {
    let mut n = crate::model::Topology::default();
    let id = n.add_node(crate::model::NodeKind::Router, [0.0, 0.0]);
    let node = n.node_mut(id).unwrap();
    node.ns.acls = vec![lista(
        "TEST_LISTA",
        false,
        &["deny host 10.1.0.5", "permit 10.1.0.0 0.0.0.255"],
    )];
    node.ns.route_maps = vec![routemap::RouteMap {
        name: "M".into(),
        clauses: vec![
            routemap::Clause {
                seq: 10,
                match_address: vec!["TEST_LISTA".into()],
                next_hop: "10.2.0.2".into(),
                ..Default::default()
            },
            routemap::Clause {
                seq: 20,
                default_next_hop: "10.3.0.2".into(),
                ..Default::default()
            },
        ],
    }];
    node.ns.ip_policy = vec![routemap::IfPolicy {
        iface: "eth0".into(),
        map: "M".into(),
    }];
    let node = n.node(id).unwrap().clone();
    let cmds = plan_argv(&node, &|_| Vec::new());
    let text: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
    let text = text.join("\n");
    // `deny` i listan hoppar förbi klausulen.
    assert!(
        text.contains("priority 1000 from 10.1.0.5/32 iif eth0 goto 1002"),
        "{text}"
    );
    assert!(
        text.contains("priority 1001 from 10.1.0.0/24 iif eth0 table "),
        "{text}"
    );
    assert!(
        text.contains("priority 1002 iif eth0 table main suppress_prefixlength 0"),
        "{text}"
    );
    for c in &cmds {
        let mut in_ns: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
        in_ns.extend(c.clone());
        crate::allow::check(&in_ns).unwrap_or_else(|e| panic!("{c:?}: {e}"));
    }
    let nft = policy::nft_script(&node);
    assert!(nft.contains("return"), "{nft}");
    assert!(
        nft.contains("jump klausul1") && nft.contains("comment \"rm M 10\""),
        "{nft}"
    );
    let rows = policy::parse_map_counters(
        "  meta nfproto ipv4 counter packets 3 bytes 180 accept comment \"rm M 10\"\n",
    );
    assert_eq!(rows, [("M".to_string(), 10, 3, 180)]);
}

/// Skalet har bara globala variabler: listan över reglernas nästa hopp får
/// bara skrivas när argumenten läses, aldrig när en länk växlar.
#[test]
fn vaktens_lista_skrivs_bara_i_borjan() {
    let s = watch_script();
    let (start, rest) = s.split_once("parse() {").unwrap();
    assert!(start.contains("hops=\"\""));
    assert!(!rest.contains("hops=\""), "hops skrivs över");
}
