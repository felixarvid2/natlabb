use super::*;
use crate::control::Edit;
use crate::model::NodeKind;
use crate::plan::{PlanOptions, build_plan, teardown_plan};

fn template() -> Topology {
    let tpl = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "isis")
        .unwrap();
    (tpl.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn isis_mut<'a>(t: &'a mut Topology, name: &str) -> &'a mut Isis {
    let id = id(t, name);
    t.node_mut(id).unwrap().ns.routing.isis.as_mut().unwrap()
}

fn learned(t: &Topology, name: &str) -> Vec<String> {
    crate::pathtrace::model_routes(t, id(t, name))
        .into_iter()
        .filter(|r| format!("{r:?}").contains("isis"))
        .map(|r| format!("{} {}", r.dst, r.via))
        .collect()
}

#[test]
fn konfigurationen_har_net_niva_metrik_och_losenord() {
    let mut t = template();
    {
        let i = isis_mut(&mut t, "r3");
        i.password = "hemligt".into();
        i.ifaces[0].metric = 40;
        i.redistribute_connected = true;
    }
    let n = t.node(id(&t, "r3")).unwrap();
    let c = conf(&t, n).unwrap();
    for s in [
        "interface eth1\n ip router isis natlabb\n",
        " isis metric 40\n",
        " isis password md5 hemligt\n",
        " isis hello-multiplier 4\n",
        " is-type level-1\n",
        " area-password md5 hemligt\n",
        " redistribute ipv4 connected level-1\n",
    ] {
        assert!(c.contains(s), "saknar {s:?}:\n{c}");
    }
    assert!(!c.contains("domain-password") && !c.contains("ipv6"), "{c}");
    let id = system_id(n, isis_mut(&mut template(), "r3")).unwrap();
    assert!(c.contains(&format!(" net 49.0001.{id}.00\n")), "{c}");
    // Lösenordet syns inte i förhandsgranskningen.
    let plan = build_plan(&t, &PlanOptions::default());
    assert!(
        plan.cmds()
            .any(|c| c.argv.contains(&crate::frr::SECRET_SETUP_NAME.to_string()))
    );
}

#[test]
fn planen_startar_isisd_och_godkanns() {
    let mut t = template();
    let n = id(&t, "r1");
    t.node_mut(n).unwrap().ns.disable_ipv6 = false;
    t.links[2].a.iface.addrs.push("fd00:12::1/64".into());
    t.links[2].b.iface.addrs.push("fd00:12::2/64".into());
    let c = conf(&t, t.node(n).unwrap()).unwrap();
    assert!(
        c.contains("ipv6 router isis natlabb") && c.contains(" topology ipv6-unicast\n"),
        "{c}"
    );
    let plan = build_plan(&t, &PlanOptions::default());
    assert!(
        plan.cmds()
            .any(|c| c.argv.iter().any(|a| a == "isisd") && c.argv.iter().any(|a| a == "zebra"))
    );
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    assert!(crate::allow::check(&neighbors_argv("r1")).is_ok());
}

#[test]
fn texter_som_inte_gar_att_tolka_skrivs_inte() {
    assert_eq!(area_of("").as_deref(), Some("49.0001"));
    assert!(area_of("49.0001.00ab").is_some());
    for bad in ["1", "49.1", "49.0001\n net", "4900", "49.zz00"] {
        assert!(area_of(bad).is_none(), "{bad}");
    }
    assert!(!password_ok("a b") && !password_ok("a\nb") && password_ok("a!#$b"));
    let mut t = template();
    isis_mut(&mut t, "r1").system_id = "1.2.3".into();
    assert!(conf(&t, t.node(id(&t, "r1")).unwrap()).is_none());
    assert!(problems(&t).iter().any(|p| p.1.contains("System-id")));
}

#[test]
fn modellen_ger_rutter_per_niva() {
    let t = template();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let r1 = learned(&t, "r1");
    assert!(r1.contains(&"10.2.0.0/24 10.0.12.2".to_string()), "{r1:?}");
    // Bara nivå 1: inga nät utifrån, men en standardrutt.
    let r3 = learned(&t, "r3");
    assert!(r3.contains(&"default 10.0.13.1".to_string()), "{r3:?}");
    assert!(!r3.iter().any(|r| r.starts_with("10.2.0.0")), "{r3:?}");
    // Olika lösenord: inga grannar.
    let mut t = t;
    isis_mut(&mut t, "r2").password = "x".into();
    assert!(!learned(&t, "r1").iter().any(|r| r.starts_with("10.2.0.0")));
}

#[test]
fn niva1_nat_nar_inte_andra_areor_och_det_sags() {
    let mut t = template();
    // Ett nät bara hos r3.
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let l = t.add_link(id(&t, "r3"), pc);
    let link = t.link_mut(l).unwrap();
    link.a.iface.addrs = vec!["10.3.0.1/24".into()];
    link.b.iface.addrs = vec!["10.3.0.10/24".into()];
    let ifname = crate::frr::interfaces(&t, t.node(id(&t, "r3")).unwrap())
        .last()
        .unwrap()
        .0
        .clone();
    isis_mut(&mut t, "r3").ifaces.push(IsisIface {
        iface: ifname,
        passive: true,
        ..IsisIface::default()
    });
    assert!(learned(&t, "r1").iter().any(|r| r.starts_with("10.3.0.0")));
    assert!(!learned(&t, "r2").iter().any(|r| r.starts_with("10.3.0.0")));
    let p = problems(&t);
    assert!(p.iter().any(|p| p.1.contains("10.3.0.0/24")), "{p:?}");
}

#[test]
fn grannarna_tolkas() {
    let out = "varning\n{\"areas\":[{\"area\":\"natlabb\",\"circuits\":[\
        {\"circuit\":3,\"adj\":\"r1\",\"interface\":\"e1\",\"level\":1,\"state\":\"Up\"},\
        {\"circuit\":0}]}]}";
    assert_eq!(
        parse_neighbors(out),
        vec![Neighbor {
            system: "r1".into(),
            iface: "e1".into(),
            level: 1,
            state: "Up".into()
        }]
    );
    assert!(parse_neighbors("inget").is_empty());
}

#[test]
fn styrningen_slar_pa_staller_in_och_slar_av() {
    let mut t = template();
    let apply = |t: &mut Topology, v: serde_json::Value| {
        let e: Edit = serde_json::from_value(v).unwrap();
        crate::control::apply_edit(t, &e)
    };
    let set = |v: serde_json::Value| serde_json::json!({"op": "set_device", "name": "r1", "isis": v});
    apply(&mut t, set(false.into())).unwrap();
    assert!(t.node(id(&t, "r1")).unwrap().ns.routing.isis.is_none());
    apply(&mut t, set(true.into())).unwrap();
    assert!(!isis_mut(&mut t, "r1").ifaces.is_empty());
    apply(&mut t, set(serde_json::json!({"area": "49.0009", "level": "2"}))).unwrap();
    let i = isis_mut(&mut t, "r1");
    assert_eq!(
        (i.area.as_str(), i.level.as_str(), i.ifaces.len()),
        ("49.0009", "2", 3)
    );
    for bad in [
        serde_json::json!({"area": "x"}),
        serde_json::json!({"level": "3"}),
        serde_json::json!({"password": "a b"}),
        serde_json::json!({"system_id": "1"}),
    ] {
        assert!(apply(&mut t, set(bad.clone())).is_err(), "{bad}");
    }
}
