use super::*;
use crate::control::Edit;
use crate::plan::{PlanOptions, build_plan, teardown_plan};

fn template() -> Topology {
    crate::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .map(|x| (x.build)())
        .unwrap()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

#[test]
fn mallen_ar_felfri_och_startar_pimd() {
    let t = template();
    let bad: Vec<_> = crate::validate::validate(&t)
        .into_iter()
        .filter(|p| p.severity == Severity::Error)
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    assert!(crate::allow::check(&show_argv("r1")).is_ok());
    let r3 = t.node(id(&t, "r3")).unwrap();
    let c = conf(&t, r3).unwrap();
    assert!(c.contains("ip pim rp 10.0.12.2 224.0.0.0/4\n"), "{c}");
    assert!(
        c.contains("interface eth1\n ip pim\n ip pim hello 5\n ip igmp\n"),
        "{c}"
    );
    assert!(crate::frr::runs(&t, r3, "pimd"));
    assert!(crate::frr::start_script().contains("pimd saknas"));
}

#[test]
fn fel_i_pim_sags() {
    let mut t = template();
    let r1 = id(&t, "r1");
    {
        let p = t.node_mut(r1).unwrap().ns.routing.pim.as_mut().unwrap();
        p.rp = String::new();
        p.range = "10.0.0.0/8".into();
    }
    let text: Vec<String> = problems(&t).into_iter().map(|p| p.2).collect();
    assert!(text.iter().any(|m| m.contains("saknar en RP")), "{text:?}");
    assert!(text.iter().any(|m| m.contains("239.0.0.0/8")), "{text:?}");
    let mut t = template();
    let r1 = id(&t, "r1");
    let n = t.node_mut(r1).unwrap();
    n.ns.routing.ospf = None;
    assert!(problems(&t).iter().any(|p| p.2.contains("unicastrutter")));
}

#[test]
fn pimd_svar_tolkas() {
    let out = r#"{ "eth1":{ "10.0.12.2":{ "upTime":"00:01" } } }
{ "10.0.12.2":[ { "rpAddress":"10.0.12.2", "group":"224.0.0.0/4", "iAmRP":true } ] }
{ "totalGroups":1, "eth1":{ "name":"eth1", "groups":[ { "group":"239.1.1.1" } ] } }
{ "239.1.1.1":{ "10.1.0.10":{ "iif":"eth0", "oil":{ "eth1":{} } } } }"#;
    let x = parse_show(out);
    assert_eq!(x.neighbors, ["eth1 10.0.12.2"]);
    assert_eq!(x.rp, ["10.0.12.2 för 224.0.0.0/4 (den här routern)"]);
    assert_eq!(x.groups, ["239.1.1.1 på eth1"]);
    assert_eq!(x.mroutes, ["(10.1.0.10, 239.1.1.1) in eth0 ut eth1"]);
}

#[test]
fn styrningen_staller_in_pim_och_snooping() {
    let mut t = template();
    let apply = |t: &mut Topology, v: serde_json::Value| {
        let e: Edit = serde_json::from_value(v).unwrap();
        crate::control::apply_edit(t, &e)
    };
    let set = |name: &str, key: &str, v: serde_json::Value| {
        let mut o = serde_json::json!({"op": "set_device", "name": name});
        o[key] = v;
        o
    };
    apply(&mut t, set("r1", "pim", serde_json::json!(false))).unwrap();
    assert!(t.node(id(&t, "r1")).unwrap().ns.routing.pim.is_none());
    apply(&mut t, set("r1", "pim", serde_json::json!({"rp": "10.0.12.2"}))).unwrap();
    assert!(apply(&mut t, set("r1", "pim", serde_json::json!({"rp": "x"}))).is_err());
    apply(
        &mut t,
        set("sw1", "multicast", serde_json::json!({"querier": true})),
    )
    .unwrap();
    let m = t.node(id(&t, "sw1")).unwrap().switch.multicast.clone().unwrap();
    assert!(m.snooping && m.querier);
    assert!(apply(&mut t, set("r1", "multicast", serde_json::json!(true))).is_err());
}
