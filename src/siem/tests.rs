use super::rules::{Engine, defaults};
use super::*;
use crate::model::{FirewallAction, FirewallRule, FirewallZone, NodeKind, ServiceEngine};
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn template() -> Topology {
    crate::templates::all()
        .into_iter()
        .find(|t| t.id == "siem")
        .map(|t| (t.build)())
        .unwrap()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn event(ms: u64, kind: Kind, src: &str, dport: u16) -> Event {
    Event {
        ms,
        device: "bv".into(),
        kind,
        src: src.into(),
        dport,
        ..Event::default()
    }
}

#[test]
fn troskeln_larmar_en_gang_och_inte_under_gransen() {
    let mut engine = Engine::new(defaults(), 0);
    // Sju olika portar, och samma port många gånger: under gränsen.
    for p in 1..=7 {
        engine.event(&event(u64::from(p), Kind::Denied, "10.0.0.5", p));
        engine.event(&event(u64::from(p), Kind::Denied, "10.0.0.5", p));
    }
    assert!(engine.alarms.is_empty());
    // En annan källa räknas för sig.
    engine.event(&event(8, Kind::Denied, "10.0.0.6", 8));
    assert!(engine.alarms.is_empty());
    engine.event(&event(9, Kind::Denied, "10.0.0.5", 8));
    assert_eq!(engine.alarms.len(), 1);
    // Fortsätter det fylls samma larm på.
    for p in 9..40 {
        engine.event(&event(100 + u64::from(p), Kind::Denied, "10.0.0.5", p));
    }
    assert_eq!(engine.alarms.len(), 1);
    let a = &engine.alarms[0];
    assert_eq!((a.who.as_str(), a.rule.as_str()), ("10.0.0.5", "Portskanning"));
    assert_eq!(a.events.len(), rules::ALARM_EVENTS);
    assert!(a.count > 40);
    // Utanför fönstret börjar det om.
    for p in 1..=8 {
        engine.event(&event(200_000 + u64::from(p), Kind::Denied, "10.0.0.5", p));
    }
    assert_eq!(engine.alarms.len(), 2);
}

#[test]
fn utspridda_forsok_larmar_inte() {
    let mut engine = Engine::new(defaults(), 0);
    for p in 1..=30 {
        engine.event(&event(u64::from(p) * 10_000, Kind::Denied, "10.0.0.5", p));
    }
    assert!(engine.alarms.is_empty());
}

#[test]
fn foljden_kraver_ordningen() {
    let login = |ms, kind, user: &str| Event {
        ms,
        kind,
        user: user.into(),
        ..Event::default()
    };
    let mut engine = Engine::new(defaults(), 0);
    engine.event(&login(1, Kind::LoginOk, "anna"));
    for ms in 2..5 {
        engine.event(&login(ms, Kind::LoginFailed, "anna"));
    }
    assert!(engine.alarms.is_empty());
    engine.event(&login(6, Kind::LoginOk, "bo"));
    assert!(engine.alarms.is_empty());
    engine.event(&login(7, Kind::LoginOk, "anna"));
    assert_eq!(engine.alarms.len(), 1);
    assert_eq!(engine.alarms[0].who, "anna");
    // IDS-larmet och den tillåtna anslutningen får komma i vilken ordning som helst.
    engine.event(&event(8, Kind::Allowed, "10.0.0.9", 80));
    engine.event(&event(9, Kind::Alert, "10.0.0.9", 80));
    assert_eq!(engine.alarms.len(), 2);
    assert_eq!(engine.alarms[1].rule, "IDS-larm och tillåten anslutning");
}

#[test]
fn nya_enheter_och_utfloden() {
    let mut rules = defaults();
    for r in &mut rules {
        r.off = false;
    }
    let mut engine = Engine::new(rules, 0);
    let lease = |ms, mac: &str| Event {
        ms,
        kind: Kind::Lease,
        mac: mac.into(),
        ..Event::default()
    };
    engine.event(&lease(1000, "aa"));
    engine.event(&lease(200_000, "aa"));
    assert!(engine.alarms.is_empty());
    engine.event(&lease(201_000, "bb"));
    assert_eq!(engine.alarms.len(), 1);

    let flow = |dst: &str, start| crate::flode::Snapshot {
        time_ms: 1_000_000,
        started_ms: 1,
        keys: vec![("10.0.0.5".parse().unwrap(), dst.parse().unwrap(), 6, 1, 2, 0)],
        buckets: vec![(start, vec![(0, 0, 20_000_000, 100)])],
        ..Default::default()
    };
    // Mottagaren sågs redan före fönstret.
    let mut old = flow("192.0.2.1", 500);
    old.buckets.push((990, vec![(0, 0, 20_000_000, 100)]));
    engine.flows(&old, 1_000_000);
    assert_eq!(engine.alarms.len(), 1);
    engine.flows(&flow("192.0.2.2", 990), 1_000_000);
    engine.flows(&flow("192.0.2.2", 990), 1_000_000);
    assert_eq!(engine.alarms.len(), 2);
    assert_eq!(engine.alarms[1].who, "10.0.0.5");
}

#[test]
fn mallen_samlar_fran_alla_och_bygger_tillatet() {
    let t = template();
    let siem = id(&t, "siem");
    for name in ["brandvagg", "radius", "pc1", "pc2", "webb"] {
        let n = t.node(id(&t, name)).unwrap();
        assert_eq!(n.ns.syslog_server, "10.10.2.20", "{name}");
        assert_eq!(sends(&t, n), Some(siem));
    }
    assert!(collect_all(&t, siem).is_empty());
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let errors: Vec<_> = crate::validate::validate(&t)
        .into_iter()
        .filter(|p| p.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");

    let setups = setups(&t);
    assert_eq!(setups.len(), 1);
    assert_eq!(setups[0].netns.as_deref(), Some("brandvagg"));

    let build = build_plan(&t, &PlanOptions::default());
    let lines: Vec<String> = build.cmds().map(|c| crate::plan::cmd_line(&c.argv)).collect();
    let all = lines.join("\n");
    assert!(
        all.contains("siem-samlare") && all.contains("siem-kalla"),
        "{all}"
    );
    assert!(all.contains("log group 71 snaplen 128 prefix \"siem neka fw \""));
    assert!(all.contains("log group 71 snaplen 128 prefix \"siem tillat fw \""));
    for p in [build, teardown_plan(&t)] {
        for c in p.cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
    }
    let stop = stop_argv("brandvagg");
    assert!(teardown_plan(&t).cmds().any(|c| c.argv == stop));
}

#[test]
fn andringar_startar_bara_om_det_som_behovs() {
    let t = template();
    let mut without = t.clone();
    for n in &mut without.nodes {
        n.ns.syslog_server.clear();
    }
    // Loggningen slås på: brandväggen skrivs om och källan startas, utan att
    // noden byggs om.
    let plan = diff_plan(&without, &t, &PlanOptions::default());
    let lines: Vec<String> = plan.cmds().map(|c| crate::plan::cmd_line(&c.argv)).collect();
    let all = lines.join("\n");
    assert!(
        all.contains("siem-kalla") && all.contains("log group 71"),
        "{all}"
    );
    assert!(!all.contains("ip netns add"), "{all}");
    // Och bort igen.
    let plan = diff_plan(&t, &without, &PlanOptions::default());
    let all: Vec<String> = plan.cmds().map(|c| crate::plan::cmd_line(&c.argv)).collect();
    let all = all.join("\n");
    assert!(!all.contains("log group"), "{all}");
    assert!(plan.cmds().any(|c| c.argv == stop_argv("brandvagg")));
    for c in plan.cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
    // En anteckning om ett larm bygger inte om något.
    let mut noted = t.clone();
    set_case(&mut noted, "x", Status::Closed, "klart");
    assert!(
        diff_plan(&t, &noted, &PlanOptions::default())
            .cmds()
            .next()
            .is_none()
    );
    set_case(&mut noted, "x", Status::New, "");
    assert_eq!(noted, t);
}

#[test]
fn gamla_labb_byggs_som_forut() {
    // Utan SIEM loggar varken brandvägg eller access-listor till nflog, även
    // med en loggserver.
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let n = t.node_mut(r).unwrap();
    n.ns.syslog_server = "10.0.0.9".into();
    n.ns.firewall_zones = vec![FirewallZone {
        name: "in".into(),
        ifaces: vec!["eth0".into()],
        policy: FirewallAction::Deny,
    }];
    n.ns.firewall_rules = vec![FirewallRule::default()];
    let plan = build_plan(&t, &PlanOptions::default());
    assert!(
        !plan
            .cmds()
            .any(|c| c.argv.iter().any(|a| a.contains("log group")))
    );
    assert!(setups(&t).is_empty());
    let json = serde_json::to_string(&Topology::default()).unwrap();
    assert!(!json.contains("siem"), "{json}");
}

#[test]
fn switchens_portskydd_lases_utanfor_labbet() {
    let mut t = template();
    let sw = id(&t, "sw-kontor");
    let pc = id(&t, "pc1");
    let link = t
        .links
        .iter_mut()
        .find(|l| (l.a.node == sw && l.b.node == pc) || (l.a.node == pc && l.b.node == sw))
        .unwrap();
    let port = if link.a.node == sw {
        &mut link.a.iface
    } else {
        &mut link.b.iface
    };
    port.port_security = Some(crate::model::PortSecurity {
        violation: crate::model::PortSecurityAction::Shutdown,
        ..Default::default()
    });
    let setup = setup(&t, t.node(sw).unwrap()).unwrap();
    assert!(setup.netns.is_none());
    assert_eq!(
        &setup.start[1..],
        [
            "siem-switch",
            "/run/natlabb/svc/sw-kontor/siem",
            "siem",
            "sw-kontor",
            "v-pc1"
        ]
    );
    for p in [build_plan(&t, &PlanOptions::default()), teardown_plan(&t)] {
        for c in p.cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
    }
}

#[test]
fn allow_nekar_andra_argument() {
    let ok = |argv: &[&str], in_ns| {
        let v: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        args_ok(argv[0], &v[1..], in_ns)
    };
    let dir = "/run/natlabb/svc/siem/s0";
    let config = Config {
        rules: defaults().into_iter().filter(|r| !r.off).collect(),
    }
    .encode();
    assert!(ok(&["siem-samlare", dir, &config], true));
    assert!(!ok(&["siem-samlare", dir, &config], false));
    assert!(!ok(&["siem-samlare", "/etc", &config], true));
    assert!(!ok(&["siem-samlare", dir, "{}"], true));
    let kalla = "/run/natlabb/svc/r/siem";
    assert!(ok(&["siem-kalla", kalla, "r", "10.0.0.1", "udp", "1", "0"], true));
    assert!(!ok(
        &["siem-kalla", kalla, "r", "10.0.0.1", "udp", "1", "0"],
        false
    ));
    for bad in [
        ["siem-kalla", "/etc", "r", "10.0.0.1", "udp", "1", "0"],
        ["siem-kalla", kalla, "annan", "10.0.0.1", "udp", "1", "0"],
        ["siem-kalla", kalla, "r", "0.0.0.0", "udp", "1", "0"],
        ["siem-kalla", kalla, "r", "x;y", "udp", "1", "0"],
        ["siem-kalla", kalla, "r", "10.0.0.1", "raw", "1", "0"],
        ["siem-kalla", kalla, "r", "10.0.0.1", "udp", "2", "0"],
    ] {
        assert!(!ok(&bad, true), "{bad:?}");
    }
    let sw = "/run/natlabb/svc/sw/siem";
    assert!(ok(&["siem-switch", sw, "siem", "sw", "v-a"], false));
    assert!(!ok(&["siem-switch", sw, "siem", "sw", "v-a"], true));
    assert!(!ok(&["siem-switch", sw, "../x", "sw", "v-a"], false));
    assert!(!ok(&["siem-switch", sw, "siem", "sw"], false));
}

#[test]
fn portkrockar_och_onabart_siem() {
    let mut t = template();
    let siem = id(&t, "siem");
    t.node_mut(siem).unwrap().ns.services.push(Service {
        kind: ServiceKind::Syslog,
        engine: ServiceEngine::Rsyslog,
        ..Service::default()
    });
    assert!(problems(&t).iter().any(|p| p.1 == Severity::Error));
    let mut t = template();
    let fw = id(&t, "brandvagg");
    // Utan regeln för UDP 514 når kontoret inte SIEM:et.
    t.node_mut(fw).unwrap().ns.firewall_rules.remove(1);
    let p = problems(&t);
    assert!(
        p.iter().any(|p| p.0 == id(&t, "pc1") && p.2.contains("når inte")),
        "{p:?}"
    );
}

#[test]
fn ipv6_listornas_nekade_paket_loggas() {
    use crate::acl::v6::{Acl6, parse_entry};
    let mut t = template();
    let id = id(&t, "brandvagg");
    let iface = "eth0".to_string();
    let n = t.node_mut(id).unwrap();
    n.ns.disable_ipv6 = false;
    let mut acl = Acl6 {
        name: "in6".into(),
        ..Acl6::default()
    };
    acl.insert(parse_entry("deny tcp any any eq 23").unwrap())
        .unwrap();
    acl.insert(parse_entry("permit ipv6 any any").unwrap()).unwrap();
    n.ns.acls6 = vec![acl];
    n.ns.acl6_bind = vec![crate::acl::AclBind {
        iface,
        out: false,
        acl: "in6".into(),
    }];
    let script = crate::acl::v6::script(&t, t.node(id).unwrap());
    // Raden som nekar och den dolda sista raden, men inte den som släpper fram.
    assert_eq!(script.matches("prefix \"siem neka acl \"").count(), 2, "{script}");
}
