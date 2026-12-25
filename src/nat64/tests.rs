use super::*;
use crate::control::Edit;
use crate::pathtrace::{Outcome, trace};
use crate::plan::{PlanOptions, build_plan, diff_plan, teardown_plan};

fn template() -> Topology {
    let tpl = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "nat64")
        .unwrap();
    (tpl.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn lines(p: &crate::plan::Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn errors(t: &Topology) -> Vec<String> {
    crate::validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == crate::validate::Severity::Error)
        .map(|p| p.message)
        .collect()
}

#[test]
fn prefix_pool_och_inbaddning() {
    let p = parse_prefix("").unwrap();
    assert_eq!(prefix_text(p), DEFAULT_PREFIX);
    assert_eq!(parse_prefix("64:ff9b::/96"), Some(WELL_KNOWN));
    for bad in [
        "fd00::/64",
        "fd00::1/96",
        "fe80::/96",
        "ff00::/96",
        "::/96",
        "64:ff9b:1::/96",
        "x",
    ] {
        assert!(parse_prefix(bad).is_none(), "{bad}");
    }
    let v4: Ipv4Addr = "10.0.2.10".parse().unwrap();
    let a = embed(p, v4);
    assert_eq!(a.to_string(), "fd64:ff9b::a00:20a");
    assert_eq!(extract(p, a), Some(v4));
    assert_eq!(extract(p, "fd00::1".parse().unwrap()), None);
    assert!(parse_pool("").is_some());
    for bad in ["10.0.0.1/24", "10.0.0.0/8", "10.0.0.0/30", "224.0.0.0/24", "x"] {
        assert!(parse_pool(bad).is_none(), "{bad}");
    }
}

#[test]
fn mallen_ar_ren_och_planen_startar_och_stoppar_tayga() {
    let t = template();
    assert!(errors(&t).is_empty(), "{:?}", errors(&t));
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let plan = build_plan(&t, &PlanOptions::default());
    for c in plan.cmds().chain(teardown_plan(&t).cmds()) {
        assert!(crate::allow::check(&c.argv).is_ok(), "nekas: {:?}", c.argv);
    }
    let cmds = lines(&plan);
    assert!(cmds.iter().any(|c| c.contains(START_NAME)), "{cmds:#?}");
    assert!(
        cmds.iter()
            .any(|c| c.contains("ip saddr 192.168.255.0/24 oifname != \"nat64\" masquerade")),
        "{cmds:#?}"
    );
    let down = lines(&teardown_plan(&t));
    let at = |s: &str| {
        down.iter()
            .position(|c| c.contains(s))
            .unwrap_or_else(|| panic!("saknar {s}: {down:#?}"))
    };
    assert!(at(STOP_NAME) < at("ip netns del r1"));
    assert!(crate::allow::check(&show_argv("r1")).is_ok());

    let mut off = t.clone();
    off.node_mut(id(&t, "r1")).unwrap().ns.nat64 = None;
    let change = lines(&diff_plan(&t, &off, &PlanOptions::default()));
    assert!(change.iter().any(|c| c.contains(STOP_NAME)), "{change:#?}");
}

#[test]
fn allow_nekar_annat_an_natlabbs_konfiguration() {
    let t = template();
    let mut argv: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
    argv.extend(start_argv(t.node(id(&t, "r1")).unwrap()).unwrap());
    assert!(crate::allow::check(&argv).is_ok());
    let deny = |f: &dyn Fn(&mut Vec<String>)| {
        let mut a = argv.clone();
        f(&mut a);
        assert!(crate::allow::check(&a).is_err(), "släpps: {a:?}");
    };
    let last = argv.len() - 1;
    deny(&|a| a[last - 3] = "/etc".into());
    deny(&|a| a[last - 2] = crate::services::base64("data-dir /etc\n"));
    deny(&|a| a[last - 1] = "0.0.0.0/0".into());
    deny(&|a| a[last] = "::/0".into());
    deny(&|a| {
        a.drain(0..4);
    });
    deny(&|a| a.push("x".into()));
    for bad in ["/run/natlabb/nat64/..", "/run/natlabb/nat64/a/b", "/tmp/x"] {
        let argv = ["sh", "-c", stop_script(), STOP_NAME, bad].map(String::from);
        assert!(crate::allow::check(&argv).is_err(), "{bad}");
    }
}

#[test]
fn dns64_skrivs_i_named_conf() {
    let t = template();
    let dns = t.node(id(&t, "dns")).unwrap();
    let conf = crate::dns::config(dns, 0);
    assert!(
        conf.contains("dns64 fd64:ff9b::/96 { clients { any; }; };"),
        "{conf}"
    );
    let mut off = dns.clone();
    off.ns.services[0].dns64.clear();
    assert!(!crate::dns::config(&off, 0).contains("dns64"));
}

#[test]
fn vagen_foljer_oversattningen_bada_hallen() {
    let t = template();
    let (pc, r, srv) = (id(&t, "pc1"), id(&t, "r1"), id(&t, "server"));
    let tr = trace(&t, pc, "server", None).unwrap();
    assert_eq!(tr.to_ip, "fd64:ff9b::a00:20a");
    assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    assert_eq!(tr.hops.last().map(|h| h.node), Some(srv));
    let nat = tr.hops.iter().find(|h| h.node == r).unwrap().nat.clone().unwrap();
    assert_eq!(nat.src, Some("10.0.2.1".parse().unwrap()));
    assert_eq!(nat.dst, Some("10.0.2.10".parse().unwrap()));
    // En adress i prefixet går lika bra.
    let by_addr = trace(&t, pc, "fd64:ff9b::a00:20a", None).unwrap();
    assert_eq!(by_addr.outcome, Outcome::Reached);
    let flow = crate::packetflow::simulate_ping(&t, pc, "server", None).unwrap();
    assert!(flow.delivered, "{}", flow.summary);
    let nat: Vec<&str> = flow
        .steps
        .iter()
        .filter(|s| s.kind == crate::packetflow::StepKind::Nat)
        .map(|s| s.text.as_str())
        .collect();
    assert!(nat.iter().any(|s| s.contains("översätter (NAT64)")), "{nat:?}");
    assert!(
        nat.iter().any(|s| s.contains("översätter tillbaka (NAT64)")),
        "{nat:?}"
    );
    let last = flow.steps.last().unwrap().headers.ip.clone().unwrap();
    assert_eq!(last.dst.to_string(), "fd00:10::10");
    assert_eq!(last.src.to_string(), "fd64:ff9b::a00:20a");
    // Utan NAT64 når den inte fram.
    let mut off = t.clone();
    off.node_mut(r).unwrap().ns.nat64 = None;
    let gone = trace(&off, pc, "fd64:ff9b::a00:20a", None).unwrap();
    assert_ne!(gone.outcome, Outcome::Reached);
}

#[test]
fn fel_i_nat64_sags() {
    let mut t = template();
    let r = id(&t, "r1");
    t.node_mut(r).unwrap().ns.nat64 = Some(Nat64 {
        prefix: "64:ff9b::/96".into(),
        pool: String::new(),
    });
    let p = problems(&t);
    assert!(p.iter().any(|p| !p.0 && p.2.contains("RFC 6052")), "{p:?}");
    t.node_mut(r).unwrap().ns.nat64 = Some(Nat64 {
        prefix: "fd00::/64".into(),
        pool: "10.0.2.0/24".into(),
    });
    let e = errors(&t).join("\n");
    assert!(e.contains("längden 96") && e.contains("krockar"), "{e}");
    let mut t = template();
    let n = t.node_mut(r).unwrap();
    n.ns.forwarding = false;
    n.ns.disable_ipv6 = true;
    let e = errors(&t).join("\n");
    assert!(e.contains("vidarebefordrar inte") && e.contains("IPv6"), "{e}");
    let mut t = template();
    let pc = id(&t, "pc1");
    t.node_mut(pc).unwrap().ns.services = vec![crate::model::Service {
        kind: ServiceKind::Dns,
        engine: ServiceEngine::Dnsmasq,
        dns64: DEFAULT_PREFIX.into(),
        ..Default::default()
    }];
    assert!(errors(&t).iter().any(|m| m.contains("Bind9")));
}

#[test]
fn zustanden_tolkas() {
    let out = "kör\n5: nat64: <UP> mtu 1500 qdisc x state UP mode DEFAULT\\    link/none \\    \
               RX: bytes packets errors dropped missed mcast\\        940      10      0       0       0       0 \
               \\    TX: bytes packets errors dropped carrier collsns\\      1244      14      0       0       0       0 \n\
               192.168.255.15\tfd00:1::10\t1798189056\n";
    let l = parse_show(out);
    assert!(l.running);
    assert_eq!(l.packets, (10, 14));
    let want = ("fd00:1::10".parse().unwrap(), "192.168.255.15".parse().unwrap());
    assert_eq!(l.mappings, [want]);
    assert_eq!(parse_show("stoppad\n"), Live::default());
}

#[test]
fn styrningen_staller_in_och_slar_av_nat64() {
    let mut t = template();
    let apply = |t: &mut Topology, v: serde_json::Value| {
        let e: Edit = serde_json::from_value(v).unwrap();
        crate::control::apply_edit(t, &e)
    };
    let set = |v: serde_json::Value| serde_json::json!({"op": "set_device", "name": "r1", "nat64": v});
    apply(&mut t, set(serde_json::json!(false))).unwrap();
    assert!(t.node(id(&t, "r1")).unwrap().ns.nat64.is_none());
    apply(&mut t, set(serde_json::json!({"pool": "172.30.0.0/24"}))).unwrap();
    let pool = t
        .node(id(&t, "r1"))
        .unwrap()
        .ns
        .nat64
        .as_ref()
        .unwrap()
        .pool
        .clone();
    assert_eq!(pool, "172.30.0.0/24");
    assert!(apply(&mut t, set(serde_json::json!({"prefix": "fd00::/64"}))).is_err());
    let old = serde_json::to_string(&Topology::default()).unwrap();
    assert!(!old.contains("nat64"));
}
