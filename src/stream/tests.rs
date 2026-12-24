use super::*;

fn v(s: &str) -> Vec<String> {
    s.split(' ').map(String::from).collect()
}

#[test]
fn bara_tillatna_grupper_och_argument() {
    for g in ["239.0.0.1", "232.1.1.1", "224.0.1.5"] {
        assert!(group_ok(g).is_some(), "{g}");
    }
    for g in [
        "224.0.0.1",
        "224.0.0.251",
        "10.0.0.1",
        "240.0.0.1",
        "225.0.0.1",
        "x",
    ] {
        assert!(group_ok(g).is_none(), "{g}");
    }
    assert!(args_ok(&v("recv 239.1.1.1 10.0.0.1 16")));
    assert!(args_ok(&v("send 239.1.1.1 10.0.0.1 50 10")));
    for bad in [
        "send 224.0.0.1 10.0.0.1 50 10",
        "send 239.1.1.1 10.0.0.1 1001 10",
        "send 239.1.1.1 10.0.0.1 50 61",
        "recv 239.1.1.1 239.1.1.1 10",
        "recv 239.1.1.1 10.0.0.1 9999",
        "send 239.1.1.1 10.0.0.1 +5 10",
    ] {
        assert!(!args_ok(&v(bad)), "{bad}");
    }
}

#[test]
fn argv_godkanns_bara_i_en_namnrymd() {
    let o = Options::default();
    let at = "10.0.0.1".parse().unwrap();
    for a in [recv_argv("pc1", &o, at), send_argv("pc1", &o, at)] {
        assert!(crate::allow::check(&a).is_ok(), "{a:?}");
        // Utan namnrymd (på datorn själv) nekas det.
        assert!(crate::allow::check(&a[4..]).is_err(), "{a:?}");
    }
}

#[test]
fn vagen_ut_ur_labbet_vagras() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .map(|x| (x.build)())
        .unwrap();
    let id = |t: &Topology, n: &str| t.nodes.iter().find(|x| x.name == n).unwrap().id;
    assert_eq!(leaves_lab(&t, id(&t, "sandare")), None);
    let mut out = t.clone();
    let sw = id(&out, "sw1");
    let pc3 = id(&out, "pc3");
    out.node_mut(pc3).unwrap().kind = NodeKind::External;
    assert!(leaves_lab(&out, id(&out, "sandare")).is_some());
    let mut tunnel = t;
    tunnel
        .node_mut(sw)
        .unwrap()
        .switch
        .vxlans
        .push(crate::model::Vxlan::default());
    assert!(leaves_lab(&tunnel, id(&tunnel, "sandare")).is_some());
}

#[test]
fn testet_raknar_forlorade_paket() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .map(|x| (x.build)())
        .unwrap();
    let run = |argv: &[String], _: Duration, _: &AtomicBool| {
        let text = argv.join(" ");
        let stdout = if text.contains("addr show") {
            r#"[{"ifname":"eth0","addr_info":[{"local":"10.1.0.10"}]}]"#
        } else if text.contains(" send ") {
            r#"{"sent":100}"#
        } else {
            r#"{"received":90}"#
        };
        crate::exec::Output {
            code: Some(0),
            stdout: stdout.into(),
            ..Default::default()
        }
    };
    let o = Options {
        seconds: 1,
        ..Options::default()
    };
    let never = AtomicBool::new(false);
    let r = test(&run, &t, "sandare", &["pc1".into()], &o, &never, &|_| {}).unwrap();
    assert_eq!(
        (r.sent, r.receivers[0].received, r.receivers[0].lost),
        (100, 90, 10)
    );
    assert!(test(&run, &t, "sandare", &[], &o, &never, &|_| {}).is_err());
}

#[test]
fn multicast_spars_inte() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "multicast")
        .map(|x| (x.build)())
        .unwrap();
    let from = t.nodes[0].id;
    let e = crate::pathtrace::trace(&t, from, "239.1.1.1", None).unwrap_err();
    assert!(e.to_string().contains("Multicast spåras inte"));
}
