use super::*;
use crate::model::Topology;

fn lab() -> Topology {
    crate::templates::all()
        .into_iter()
        .find(|t| t.id == "matvarden")
        .map(|t| (t.build)())
        .unwrap()
}

fn id(t: &Topology, name: &str) -> crate::model::NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

#[test]
fn gamla_filer_och_nya_falt() {
    // Ett labb utan mätvärden får inga nya fält i filen.
    let mut t = Topology::default();
    t.add_node(crate::model::NodeKind::Pc, [0.0, 0.0]);
    let json = t.to_json().unwrap();
    for field in ["\"metrics\"", "\"prometheus\"", "\"grafana\""] {
        assert!(!json.contains(field), "{field} i {json}");
    }
    let t = lab();
    assert_eq!(Topology::from_json(&t.to_json().unwrap()).unwrap(), t);
}

#[test]
fn malen_foljer_ritningen() {
    let t = lab();
    let names: Vec<_> = measured(&t).map(|n| n.name.clone()).collect();
    assert_eq!(names, ["dator1", "prometheus", "r1", "r2", "dator2", "server"]);
    assert_eq!(servers(&t).len(), 1);
    let (node, index) = servers(&t)[0];
    let _ = index;
    let json = targets_json(&t, node);
    for name in &names {
        assert!(json.contains(&format!("\"{name}\"")), "{json}");
    }
    assert!(json.contains(":9100"), "{json}");
    // En avstängd mätning försvinner ur listan.
    let mut off = t.clone();
    off.node_mut(id(&off, "dator2")).unwrap().metrics = None;
    let after = targets_json(&off, node);
    assert!(!after.contains("dator2\""), "{after}");
    assert!(
        problems(&t).iter().all(|p| p.2.contains("installerat")),
        "{:?}",
        problems(&t)
    );
}

#[test]
fn larmregler_av_och_pa() {
    let t = lab();
    let (node, index) = servers(&t)[0];
    let service = |t: &Topology| t.node(node).unwrap().ns.services[index].clone();
    let rules = rules_json(&service(&t).prometheus.alerts);
    for name in [
        "EnhetNere",
        "LankNere",
        "GrannNere",
        "Paketforlust",
        "HogFordrojning",
    ] {
        assert!(rules.contains(name), "{rules}");
    }
    let mut off = service(&t).prometheus.alerts;
    off.link_down = false;
    off.loss_percent = 0;
    let rules = rules_json(&off);
    assert!(
        !rules.contains("LankNere") && !rules.contains("Paketforlust"),
        "{rules}"
    );
}

#[test]
fn varnar_for_mal_som_inte_nas() {
    let mut t = lab();
    let r2 = id(&t, "r2");
    let far = id(&t, "dator2");
    t.links
        .retain(|l| !([l.a.node, l.b.node].contains(&r2) && [l.a.node, l.b.node].contains(&far)));
    let messages: Vec<_> = problems(&t).into_iter().map(|p| p.2).collect();
    assert!(messages.iter().any(|m| m.contains("dator2")), "{messages:?}");
}

#[test]
fn varnar_utan_matta_enheter() {
    let mut t = lab();
    for n in &mut t.nodes {
        n.metrics = None;
    }
    assert!(!problems(&t).is_empty());
}

#[test]
fn fragor_far_enheten_insatt() {
    for q in QUESTIONS {
        let all = fill(q.query, "");
        assert!(!all.contains('$'), "{all}");
        let one = fill(q.query, "r1");
        assert!(!one.contains('$'), "{one}");
    }
    assert!(fill("natlabb_interface_up{enhet=~\"$enhet\"}", "r1").contains("r1"));
}

#[test]
fn api_och_svar() {
    let ok = |s: &str| api::path_ok(s);
    assert!(ok(&api::query_path("up == 0")));
    assert!(ok(&api::range_path("rate(x[1m])", 1_000_000, 5)));
    assert!(ok("/api/v1/alerts"));
    assert!(!ok("/api/v1/admin/tsdb/delete_series?match[]=up"));
    assert!(!ok("/api/v1/query?query=up HTTP/1.1\r\n"));
    let series = api::parse_series(
        r#"{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"up","enhet":"r1"},"values":[[1,"0"],[2,"1"]]}]}}"#,
    )
    .unwrap();
    assert_eq!(series[0].points, [(1.0, 0.0), (2.0, 1.0)]);
    assert!(api::parse_series(r#"{"status":"error","error":"parse error"}"#).is_err());
    let alerts = api::parse_alerts(
        r#"{"status":"success","data":{"alerts":[{"labels":{"alertname":"LankNere","enhet":"r1"},"annotations":{"summary":"kabel nere"},"state":"firing"},{"labels":{"alertname":"EnhetNere","enhet":"r2"},"annotations":{"summary":"tyst"},"state":"pending"}]}}"#,
    )
    .unwrap();
    let t = lab();
    let firing = api::firing(&t, &alerts);
    assert_eq!(firing.len(), 1);
    assert_eq!(firing[0].0, Some(id(&t, "r1")));
    let answer = view::Answer {
        alerts,
        ..view::Answer::default()
    };
    assert!(view::lines(&answer).iter().any(|l| l.contains("LankNere")));
}

#[test]
fn grafana_argument() {
    let t = lab();
    let (node, addr) = grafana::endpoint(&t).unwrap();
    assert_eq!(node, "grafana");
    assert!(grafana::forward_args_ok(&grafana::forward_argv(&node, addr)[2..]));
    assert!(!grafana::forward_args_ok(&["grafana".into(), "0.0.0.0:1".into()]));
    let url = grafana::data_source(&t, t.node(id(&t, "grafana")).unwrap()).unwrap();
    assert!(grafana::url_ok(&url), "{url}");
    for (name, text) in grafana::dashboards() {
        assert!(text["panels"].as_array().is_some_and(|p| !p.is_empty()), "{name}");
    }
    let env = grafana::environment().join(" ");
    assert!(env.contains("GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer"), "{env}");
    assert!(env.contains("GF_USERS_ALLOW_SIGN_UP=false"), "{env}");
    assert!(env.contains("GF_ANALYTICS_REPORTING_ENABLED=false"), "{env}");
    assert!(!grafana::random_password().unwrap().is_empty());
}

#[test]
fn planen_och_andringar() {
    let t = lab();
    let plan = crate::plan::build_plan(&t, &Default::default());
    let text = format!("{plan:?}");
    for needle in [
        "matvarden",
        "targets.json",
        "prometheus.yml",
        "natlabb-prometheus",
    ] {
        assert!(text.contains(needle), "{needle} saknas");
    }
    // En ny mätt enhet ändrar bara mållistan och exportörerna.
    let mut new = t.clone();
    new.node_mut(id(&new, "dator2")).unwrap().metrics = None;
    let diff = format!("{:?}", crate::plan::diff_plan(&t, &new, &Default::default()));
    assert!(diff.contains("targets.json"), "{diff}");
    assert!(!diff.contains("ip netns del"), "{diff}");
}
