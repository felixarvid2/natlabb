use super::*;
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn lab(kind: NodeKind, m: McastSwitch) -> Topology {
    let mut t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .map(|x| (x.build)())
        .unwrap();
    let sw = t.nodes.iter_mut().find(|n| n.name == "sw1").unwrap();
    sw.kind = kind;
    sw.switch.multicast = Some(m);
    t
}

fn lines(p: &crate::plan::Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn all() -> McastSwitch {
    McastSwitch {
        snooping: true,
        querier: true,
        fast_leave: true,
        groups: vec![StaticGroup {
            group: "239.5.5.5".into(),
            port: "p3".into(),
        }],
    }
}

#[test]
fn linuxbryggan_far_querier_fast_leave_och_fast_grupp() {
    let t = lab(NodeKind::Switch, all());
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let cmds = lines(&plan);
    for want in [
        "ip link set sw1 type bridge mcast_snooping 1 mcast_querier 1",
        "bridge link set dev p2 fastleave on",
        "bridge mdb add dev sw1 port p3 grp 239.5.5.5 permanent",
    ] {
        assert!(cmds.iter().any(|c| c.contains(want)), "saknar {want}: {cmds:#?}");
    }
    let off = lab(
        NodeKind::Switch,
        McastSwitch {
            snooping: false,
            ..all()
        },
    );
    let cmds = lines(&build_plan(&off, &PlanOptions::default()));
    assert!(cmds.iter().any(|c| c.ends_with("mcast_snooping 0")));
    assert!(!cmds.iter().any(|c| c.contains("fastleave")));
    // Utan egna inställningar rörs ingenting.
    let mut plain = off;
    plain.nodes.iter_mut().for_each(|n| n.switch.multicast = None);
    assert!(
        !lines(&build_plan(&plain, &PlanOptions::default()))
            .iter()
            .any(|c| c.contains("mcast_"))
    );
    let diff = lines(&diff_plan(&plain, &t, &PlanOptions::default()));
    assert!(diff.iter().any(|c| c.contains("mcast_querier 1")), "{diff:#?}");
}

#[test]
fn open_vswitch_far_snooping_men_inte_querier() {
    let t = lab(NodeKind::OvsSwitch, McastSwitch::default());
    let cmds = lines(&build_plan(&t, &PlanOptions::default()));
    let want = "ovs-vsctl set bridge sw1 mcast_snooping_enable=true";
    assert!(cmds.iter().any(|c| c.contains(want)), "{cmds:#?}");
    for c in build_plan(&t, &PlanOptions::default()).cmds() {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let bad = lab(NodeKind::OvsSwitch, all());
    assert!(problems(&bad).iter().any(|p| p.0 == Severity::Error));
}

#[test]
fn varning_utan_querier_och_fel_grupp() {
    let mut t = lab(NodeKind::Switch, McastSwitch::default());
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    t.nodes.iter_mut().for_each(|n| n.ns.routing.pim = None);
    assert!(problems(&t).iter().any(|p| p.2.contains("querier")));
    let mut m = all();
    m.groups[0].group = "224.0.0.5".into();
    let t = lab(NodeKind::Switch, m);
    assert!(problems(&t).iter().any(|p| p.2.contains("224.0.0.5")));
}

#[test]
fn bryggans_svar_tolkas() {
    let link = r#"[{"linkinfo":{"info_data":{"mcast_snooping":1,"mcast_querier":1,"mcast_igmp_version":2,"mcast_mld_version":1}}}]"#;
    let mdb = r#"[{"mdb":[{"dev":"sw1","port":"p2","grp":"239.1.1.1","state":"temp"},{"dev":"sw1","port":"sw1","grp":"ff02::6a","state":"temp"}],"router":{"sw1":[{"port":"p1"}]}}]"#;
    let x = parse_linux(link, mdb);
    assert!(x.snooping && x.querier);
    assert_eq!(x.versions, "IGMPv2, MLDv1");
    assert_eq!(x.groups.len(), 1);
    assert_eq!(x.routers, ["p1"]);
    let ports = ofports(" 1(p1): addr:aa\n 2(p2): addr:bb\n");
    let x = parse_ovs(
        "true\n",
        " port  VLAN  GROUP                Age\n    2     0  239.1.1.1         5\n    1     0  querier           3\n",
        &ports,
    );
    assert_eq!(x.groups[0].port, "p2");
    assert_eq!(x.routers, ["p1"]);
}

#[test]
fn bridge_mdb_bara_i_planens_form() {
    let v = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
    for bad in [
        "bridge mdb add dev sw1 port p1 grp 224.0.0.1 permanent",
        "bridge mdb add dev sw1 port p1 grp 239.1.1.1 temp",
        "bridge mdb del dev sw1 port p1 grp 239.1.1.1",
        "bridge mdb flush dev sw1",
    ] {
        assert!(crate::allow::check(&v(bad)).is_err(), "{bad}");
    }
}
