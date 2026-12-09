//! Tester som körs alltid (de bygger inget): regressioner i planen och CLI:ts kontroll före bygget.

use natlabb::model::{NodeKind, Topology};
use natlabb::plan::{self, PlanOptions};
use natlabb::templates;

mod common;

fn lines(p: &plan::Plan) -> Vec<String> {
    p.cmds().map(|c| plan::cmd_line(&c.argv)).collect()
}

/// Veth skapas alltid med `ip link add name X ...`, även när namnet är ett ip-nyckelord.
#[test]
fn veth_names_that_are_ip_keywords_use_explicit_name() {
    let mut t = Topology::default();
    let a = common::node(&mut t, NodeKind::Pc, "a");
    let b = common::node(&mut t, NodeKind::Pc, "netns");
    common::cable(
        &mut t,
        (a, "type", Some("10.0.0.1/24")),
        (b, "link", Some("10.0.0.2/24")),
    );
    let l = lines(&plan::build_plan(&t, &PlanOptions::default()));
    assert!(
        l.contains(&"ip link add name type netns a type veth peer name link netns netns".to_string()),
        "{l:#?}"
    );
    // Varje `ip link add` för en veth har `name` direkt efter `add`.
    for c in l.iter().filter(|c| c.contains("type veth")) {
        assert!(c.starts_with("ip link add name "), "{c}");
    }
}

#[test]
fn vxlan_always_gets_explicit_dstport_4789() {
    for id in ["02a", "nordvik"] {
        let tpl = templates::all().into_iter().find(|t| t.id == id).unwrap();
        let t = (tpl.build)();
        let l = lines(&plan::build_plan(&t, &PlanOptions::default()));
        let vx: Vec<_> = l.iter().filter(|c| c.contains("type vxlan")).collect();
        assert!(!vx.is_empty(), "{id}: ingen VXLAN i planen");
        for c in vx {
            assert!(c.contains(" dstport 4789"), "{id}: {c}");
        }
    }
}

/// Saknas kärnmodulen openvswitch används datapath i användarläge.
#[test]
fn ovs_userspace_fallback_uses_netdev_datapath() {
    let t = (templates::all()
        .into_iter()
        .find(|t| t.id == "01b")
        .unwrap()
        .build)();
    let userspace = PlanOptions {
        ovs_userspace: true,
        ..Default::default()
    };
    let l = lines(&plan::build_plan(&t, &userspace));
    assert!(l.iter().any(|c| c.contains("datapath_type=netdev")), "{l:#?}");
    let kernel = lines(&plan::build_plan(&t, &PlanOptions::default()));
    assert!(!kernel.iter().any(|c| c.contains("datapath_type")), "{kernel:#?}");

    // detect() väljer användarläge exakt när /sys/module/openvswitch saknas.
    let missing = !std::path::Path::new("/sys/module/openvswitch").exists();
    assert_eq!(PlanOptions::detect(None).ovs_userspace, missing);
    assert_eq!(plan::ovs_needs_userspace(), missing);
}

/// Ett fel i topologin gör att `apply` vägrar och inget skapas.
#[test]
fn validate_errors_prevent_apply() {
    let mut t = Topology::default();
    let a = common::node(&mut t, NodeKind::Pc, "itbad-a");
    let b = common::node(&mut t, NodeKind::Pc, "itbad-b");
    common::cable(
        &mut t,
        (a, "eth0", Some("10.0.0.1/33")),
        (b, "eth0", Some("10.0.0.2/24")),
    );
    let dir = std::env::temp_dir().join(format!("natlabb-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bad.json");
    t.save(&file).unwrap();
    let bin = env!("CARGO_BIN_EXE_natlabb");
    let f = file.to_str().unwrap();

    let check = common::run(&[bin, "check", f]);
    assert!(!check.ok, "check ska ge felkod");
    assert!(check.text().contains("FEL"), "{}", check.text());

    let apply = common::run(&[bin, "apply", f]);
    assert!(!apply.ok, "apply ska ge felkod");
    assert!(apply.text().contains("inget byggdes"), "{}", apply.text());
    assert!(!common::netns_exists("itbad-a") && !common::netns_exists("itbad-b"));
    let _ = std::fs::remove_dir_all(&dir);
}
