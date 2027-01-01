use super::*;
use crate::model::{Appliance, NodeKind, ServiceEngine};

/// Klient, webbrandvägg och webbserver på en switch.
fn lab() -> (Topology, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let pc = t.add_node(NodeKind::Pc, [10.0, 0.0]);
    let waf = t.add_appliance(Appliance::Webbrandvagg, [20.0, 0.0]);
    let web = t.add_appliance(Appliance::Webbserver, [30.0, 0.0]);
    for (id, name, addr) in [
        (pc, "pc1", "10.0.0.10/24"),
        (waf, "waf1", "10.0.0.2/24"),
        (web, "web1", "10.0.0.3/24"),
    ] {
        t.node_mut(id).unwrap().name = name.into();
        let l = t.add_link(sw, id);
        let l = t.link_mut(l).unwrap();
        let ep = if l.a.node == id { &mut l.a } else { &mut l.b };
        ep.iface.addrs = vec![addr.into()];
    }
    t.node_mut(waf).unwrap().ns.services[0].backends = vec![Backend {
        address: "10.0.0.3".into(),
        port: 0,
    }];
    (t, pc, waf, web)
}

fn set(t: &mut Topology, waf: NodeId, f: impl FnOnce(&mut WafConfig)) {
    let s = &mut t.node_mut(waf).unwrap().ns.services[0];
    f(s.waf.get_or_insert_default());
}

#[test]
fn reglerna_ur_inställningarna() {
    let (mut t, _, waf, _) = lab();
    let n = t.node(waf).unwrap();
    let r = rules_conf(n, 0);
    assert!(r.contains("SecRuleEngine On\n"));
    assert!(r.contains("tx.paranoia_level=1"));
    assert!(r.contains("inbound_anomaly_score_threshold=5"));
    assert!(r.contains(&format!("Include {RULES_DIR}/*.conf")));
    assert!(!r.contains("id:1002") && !r.contains("id:1003") && !r.contains("RemoveById 942"));
    set(&mut t, waf, |c| {
        c.mode = WafMode::Detect;
        c.paranoia = 9;
        c.threshold = 20;
        c.methods = vec!["GET".into(), "put".into(), "x\" \"id:1".into()];
        c.blocked_paths = vec!["/Backup".into(), "/a\" \"nolog".into(), "utan".into()];
        c.admin_nets = vec!["10.0.0.0/24".into(), "inte ett nät".into()];
        c.disabled = vec![942100, 949110, 901001, 1001, 5];
    });
    let r = rules_conf(t.node(waf).unwrap(), 0);
    assert!(r.contains("SecRuleEngine DetectionOnly\n"));
    assert!(r.contains("tx.paranoia_level=4"));
    assert!(r.contains("threshold=20"));
    assert!(r.contains("tx.allowed_methods=GET PUT'"));
    assert!(r.contains("!@rx ^(?:GET|PUT)$"));
    assert!(r.contains("@beginsWith /backup\""));
    assert!(r.contains("@ipMatch 10.0.0.0/24\""));
    assert!(!r.contains("nolog\" \"") && !r.contains("inte ett") && !r.contains("x\" "));
    assert!(r.contains("SecRuleRemoveById 942100\n"));
    assert!(r.contains("SecRuleRemoveByTag \"nl-1001\""));
    assert!(!r.contains("RemoveById 949110") && !r.contains("RemoveById 901001"));
    // I upptäcktsläget loggar en regel för stora begäranden.
    assert!(r.contains("id:1004"));
}

#[test]
fn admin_utan_giltigt_nat_slapper_ingen() {
    let (mut t, _, waf, _) = lab();
    set(&mut t, waf, |c| c.admin_nets = vec!["fel".into()]);
    assert!(rules_conf(t.node(waf).unwrap(), 0).contains("@ipMatch 255.255.255.255/32"));
}

#[test]
fn nginx_konfigurationen() {
    let (mut t, _, waf, _) = lab();
    let c = nginx_conf(&t, t.node(waf).unwrap(), 0);
    assert!(c.contains(&format!("load_module {MODULE};")));
    assert!(c.contains("user nobody nogroup;"));
    assert!(c.contains("server 10.0.0.3:80;"));
    assert!(c.contains("listen 80;") && !c.contains("ssl_certificate"));
    assert!(c.contains("client_max_body_size 1024k;") && !c.contains("limit_req zone"));
    assert!(c.contains("modsecurity on;"));
    t.node_mut(waf).unwrap().ns.services[0].https = true;
    set(&mut t, waf, |c| {
        c.rate = 5;
        c.mode = WafMode::Detect;
    });
    let c = nginx_conf(&t, t.node(waf).unwrap(), 0);
    assert!(c.contains("listen 443 ssl;") && c.contains("ssl_certificate "));
    assert!(c.contains("rate=5r/s") && c.contains("limit_req_dry_run on;"));
}

#[test]
fn planen_tillats_river_och_byggs_om() {
    let (mut t, _, waf, web) = lab();
    set(&mut t, waf, |c| c.protect = true);
    t.node_mut(waf).unwrap().ns.services[0].https = true;
    let n = t.node(waf).unwrap();
    assert!(setup_args_ok(&setup_argv(&t, n, 0)[4..]));
    assert!(log_args_ok(&log_argv(n, 0)[2..]));
    assert!(!log_args_ok(&["/etc/logg".into()]));
    assert!(!log_args_ok(&["/run/natlabb/svc/waf1/s0".into()]));
    let plan = crate::plan::build_plan(&t, &Default::default());
    let text: Vec<String> = plan.cmds().map(|c| c.argv.join(" ")).collect();
    assert!(text.iter().any(|x| x.contains(START_NAME)), "{text:#?}");
    assert!(text.iter().any(|x| x.contains(" waf-logg ")));
    assert!(
        text.iter()
            .any(|x| x.contains("natlabb_zt") && x.contains("10.0.0.2"))
    );
    for c in plan.cmds() {
        let line = c.argv.join(" ");
        if line.contains(START_NAME) || line.contains(" waf-logg ") {
            assert!(c.undo.is_some(), "{line}");
        }
        if line.contains("natlabb-waf") || line.contains(" waf-logg ") {
            crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{e}: {line}"));
        }
    }
    // Annat skript, annat namn och annan katalog nekas.
    let good: Vec<String> = plan
        .cmds()
        .map(|c| c.argv.clone())
        .find(|a| a.iter().any(|x| x == START_NAME))
        .unwrap();
    let last = good.len() - 1;
    for (i, bad) in [
        (last, "/etc"),
        (last, "/run/natlabb/svc/../x"),
        (last - 1, "annat"),
        (last - 2, "rm -rf /"),
    ] {
        let mut a = good.clone();
        a[i] = bad.into();
        assert!(crate::allow::check(&a).is_err(), "{a:?}");
    }
    assert_eq!(protection(&t, web), vec![(80, vec!["10.0.0.2".parse().unwrap()])]);
    // En ändrad inställning byggs om.
    let mut new = t.clone();
    set(&mut new, waf, |c| c.disabled = vec![942100]);
    let d = crate::plan::diff_plan(&t, &new, &Default::default());
    assert!(d.cmds().any(|c| c.argv.iter().any(|a| a == SETUP_NAME)));
}

#[test]
fn varningar() {
    let (mut t, _, waf, _) = lab();
    let own = |t: &Topology| -> Vec<String> {
        problems(t)
            .into_iter()
            .map(|(_, m)| m)
            .filter(|m| !m.contains("är inte installerat"))
            .collect()
    };
    let p = own(&t);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("förbi webbrandväggen"));
    set(&mut t, waf, |c| c.protect = true);
    assert!(own(&t).is_empty(), "{:?}", own(&t));
    t.node_mut(waf).unwrap().ns.services[0].backends[0].port = 81;
    assert!(own(&t)[0].contains("ingen webbserver på port 81"));
    t.node_mut(waf).unwrap().ns.services[0].backends.clear();
    assert!(own(&t)[0].contains("ingen server bakom"));
}

#[test]
fn provlistan_gar_bara_mot_labbet() {
    let (mut t, pc, waf, _) = lab();
    assert_eq!(
        clients(&t, waf).iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![pc]
    );
    t.node_mut(waf).unwrap().ns.services[0].https = true;
    for c in &CHECKS {
        let a = probe_argv("pc1", "10.0.0.2".parse().unwrap(), 443, true, c);
        crate::allow::check(&a).unwrap_or_else(|e| panic!("{e}: {a:?}"));
        assert!(a.last().unwrap().starts_with("https://10.0.0.2:443/"));
    }
}

#[test]
fn handelserna_ur_audit_loggen() {
    let line = r#"{"transaction":{"client_ip":"10.0.0.10","unique_id":"abc","request":{"method":"GET","uri":"/sok?q=hemligt"},"response":{"http_code":403},"producer":{"secrules_engine":"Enabled"},"messages":[{"message":"SQL Injection","details":{"ruleId":"942100","severity":"2"}},{"message":"Inbound Anomaly Score Exceeded (Total Score: 5)","details":{"ruleId":"949110","severity":"2"}}]}}"#;
    let e = from_audit(line, "2027-01-01T10:00:00").unwrap();
    assert_eq!((e.regel, e.regler.as_slice()), (942100, &[942100][..]));
    assert_eq!((e.poang, e.blockerad, e.allvar.as_str()), (5, true, "kritisk"));
    assert_eq!(e.sokvag, "/sok");
    let detect = line.replace("Enabled", "DetectionOnly").replace("403", "200");
    assert!(!from_audit(&detect, "t").unwrap().blockerad);
    let own = line.replace("942100", "100103");
    assert_eq!(from_audit(&own, "t").unwrap().regel, 1001);
    assert!(from_audit(r#"{"transaction":{"messages":[]}}"#, "t").is_none());
    assert!(from_audit("skräp", "t").is_none());
    let events = parse_events(&serde_json::to_string(&e).unwrap());
    assert_eq!(events, vec![e]);
    assert_eq!(stats(&events), vec![(942100, "SQL Injection".into(), 1, 1)]);
    let row = r#"{"id":"x","kalla":"10.0.0.10","metod":"GET","sokvag":"/","status":429,"takt":"REJECTED"}"#;
    assert!(from_access(row, "t").unwrap().blockerad);
    assert!(from_access(&row.replace("REJECTED", "PASSED"), "t").is_none());
}

#[test]
fn bara_begaranreglerna_gar_att_stanga_av() {
    let (mut t, _, waf, _) = lab();
    assert!(!set_rule(&mut t, 949110, true));
    assert!(set_rule(&mut t, 942100, true));
    assert!(!set_rule(&mut t, 942100, true));
    assert_eq!(
        config_of(&t.node(waf).unwrap().ns.services[0]).disabled,
        vec![942100]
    );
    assert!(set_rule(&mut t, 942100, false));
}

#[test]
fn gamla_labbfiler_ar_ofortandrade() {
    let s = Service::default();
    assert!(!serde_json::to_string(&s).unwrap().contains("waf"));
    let w = Service {
        kind: ServiceKind::Waf,
        engine: ServiceEngine::Nginx,
        waf: Some(Default::default()),
        ..Service::default()
    };
    let json = serde_json::to_string(&w).unwrap();
    assert!(json.contains("\"waf\":{}"), "{json}");
}
