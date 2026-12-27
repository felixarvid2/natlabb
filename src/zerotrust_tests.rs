use super::*;
use crate::model::{NodeKind, ServiceEngine};

/// Mallen `zerotrust`.
pub(crate) fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "zerotrust")
        .unwrap()
        .build)()
}

fn gw(t: &Topology) -> (&Node, usize) {
    gateways(t)[0]
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn cfg(t: &mut Topology) -> &mut ZtConfig {
    let g = id(t, "gateway");
    t.node_mut(g).unwrap().ns.services[0].zt.as_mut().unwrap()
}

#[test]
fn matrisen_i_mallen() {
    let t = lab();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let (n, i) = gw(&t);
    let rows = matrix(&t, &n.ns.services[i], Some(12));
    let got: Vec<(&str, Vec<(bool, &str)>)> = rows
        .iter()
        .map(|r| {
            (
                r.user.as_str(),
                r.cells.iter().map(|c| (c.allowed, c.reason.as_str())).collect(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "anna",
                vec![
                    (true, "tillåten: medlem i Personal"),
                    (false, "gruppen Personal får inte öppna Lön")
                ]
            ),
            (
                "gustav",
                vec![
                    (false, "gruppen Gäst får inte öppna Intranät"),
                    (false, "enheten är inte hanterad")
                ]
            ),
            (
                "alma",
                vec![
                    (true, "tillåten: medlem i Admin"),
                    (true, "tillåten: medlem i Admin")
                ]
            ),
        ]
    );
}

#[test]
fn villkor_och_certifikat() {
    let mut t = lab();
    let staff = id(&t, "anstalld-pc");
    let check = |t: &Topology, hour| {
        let (n, i) = gw(t);
        let c = config_of(&n.ns.services[i]);
        decide(t, &c, &c.users[0], staff, &c.apps[0], hour).reason
    };
    cfg(&mut t).apps[0].sources = vec!["10.99.0.0/24".into()];
    assert_eq!(check(&t, Some(12)), "utanför tillåtet nät");
    cfg(&mut t).apps[0].sources = vec!["10.60.0.0/24".into()];
    cfg(&mut t).apps[0].from_hour = 8;
    cfg(&mut t).apps[0].to_hour = 17;
    assert_eq!(check(&t, Some(12)), "tillåten: medlem i Personal");
    assert_eq!(check(&t, Some(17)), "utanför tillåtna tider");
    // Över midnatt.
    cfg(&mut t).apps[0].from_hour = 22;
    cfg(&mut t).apps[0].to_hour = 6;
    assert_eq!(check(&t, Some(23)), "tillåten: medlem i Personal");
    assert_eq!(check(&t, Some(12)), "utanför tillåtna tider");
    for (cert, why) in [
        (ZtCert::None, "inget certifikat"),
        (ZtCert::Expired, "certifikatet har gått ut"),
        (ZtCert::Revoked, "certifikatet är spärrat"),
    ] {
        cfg(&mut t).users[0].cert = cert;
        assert_eq!(check(&t, None), why);
    }
}

#[test]
fn konfigurationen() {
    let mut t = lab();
    let (n, i) = gw(&t);
    let c = nginx_conf(&t, n, i);
    for want in [
        "user nobody nogroup;",
        "ssl_verify_client on;",
        "ssl_crl /run/natlabb/svc/gateway/s0/zt/crl.pem;",
        "server_name lon.foretag.test;",
        "proxy_set_header X-Forwarded-User $nl_user;",
        "proxy_pass http://10.60.0.4:80;",
        "\"gruppen Personal får inte öppna Lön\";",
        "access_log /run/natlabb/svc/gateway/s0/beslut.log nl;",
    ] {
        assert!(c.contains(want), "{want}\n{c}");
    }
    assert!(!c.contains("/etc/nginx") && !c.contains("geo "), "{c}");
    // Namn med tecken som skulle bryta ut ur en sträng kommer aldrig med.
    cfg(&mut t).users[0].groups = vec!["x\"; return 200;".into()];
    cfg(&mut t).users[1].name = "a$b".into();
    cfg(&mut t).apps[0].name = "p\"q".into();
    cfg(&mut t).apps[1].sources = vec!["1.2.3.0/24; deny".into()];
    let (n, i) = gw(&t);
    let c = nginx_conf(&t, n, i);
    assert!(!c.contains("return 200") && !c.contains("a$b") && !c.contains("p\"q") && !c.contains("deny"));
}

#[test]
fn argumenten_till_skripten() {
    let t = lab();
    let (n, i) = gw(&t);
    let a = setup_argv(&t, n, i);
    assert_eq!(a[3], SETUP_NAME);
    assert!(setup_args_ok(&a[4..]), "{a:?}");
    let (dir, one, conf) = (a[4].clone(), "1".to_string(), "aGVq".to_string());
    let base = |rest: &[&str]| {
        let mut v = vec![dir.clone(), one.clone(), conf.clone()];
        v.extend(rest.iter().map(|x| x.to_string()));
        v
    };
    assert!(setup_args_ok(&base(&[
        "/run/natlabb/zt/pc/anna",
        "anna",
        "valid"
    ])));
    for bad in [
        vec!["/etc".to_string(), one.clone(), conf.clone()],
        vec![dir.clone(), one.clone(), "a b".into()],
        vec![dir.clone(), "9".into(), conf.clone()],
        base(&["/run/natlabb/zt/pc/anna", "bo", "valid"]),
        base(&["/run/natlabb/zt/../anna", "anna", "valid"]),
        base(&["/run/natlabb/zt/pc/anna", "anna", "x"]),
    ] {
        assert!(!setup_args_ok(&bad), "{bad:?}");
    }
    let lon = id(&t, "lon");
    let p = protect_argv(&t, lon);
    assert_eq!(&p[3..], [PROTECT_NAME, "80", "10.60.0.2"]);
    assert!(protect_args_ok(&p[4..]) && protect_args_ok(&[]));
    for bad in [["0", "10.0.0.1"], ["80", "a;b"], ["80", "10.0.0.1, x"]] {
        assert!(!protect_args_ok(&bad.map(String::from)), "{bad:?}");
    }
    assert!(ident_ok("anna@n3") && !ident_ok("anna@x3") && !ident_ok("a/b@n1"));
    assert!(store_ok("/run/natlabb/zt/pc1/anna") && !store_ok("/run/natlabb/zt/pc1"));
}

#[test]
fn allow_godtar_planens_kommandon_och_nekar_andra() {
    let t = lab();
    let plan = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default());
    let mine: Vec<Vec<String>> = plan
        .cmds()
        .map(|c| c.argv.clone())
        .filter(|a| {
            a.iter()
                .any(|x| [SETUP_NAME, START_NAME, PROTECT_NAME].contains(&x.as_str()))
                || a.iter().any(|x| x == crate::webcert::PKI_NAME)
        })
        .collect();
    let has = |n: &str| mine.iter().any(|a| a.iter().any(|x| x == n));
    assert!(has(SETUP_NAME) && has(START_NAME) && has(PROTECT_NAME) && has(crate::webcert::PKI_NAME));
    for a in &mine {
        assert_eq!(crate::allow::check(a), Ok(()), "{a:?}");
    }
    // Ett annat skript, andra kataloger eller andra argument nekas.
    for a in &mine {
        let mut b = a.clone();
        let script = b.iter().position(|x| x == "-c").unwrap() + 1;
        b[script].push_str("\nrm -rf /");
        assert!(crate::allow::check(&b).is_err(), "{a:?}");
        let mut b = a.clone();
        b.push("/etc/passwd".into());
        assert!(crate::allow::check(&b).is_err(), "{a:?}");
    }
    let (n, i) = gw(&t);
    let reload = reload_argv(n, i);
    assert_eq!(crate::allow::check(&reload), Ok(()));
    let mut bad = reload.clone();
    bad[3] = "/var/run/sshd.pid".into();
    assert!(crate::allow::check(&bad).is_err());
    assert_eq!(
        crate::allow::check(&probe_argv("anstalld-pc", "anna", "lon.foretag.test", true)),
        Ok(())
    );
    let rm: Vec<String> = ["rm", "-rf", CLIENT_DIR].map(String::from).to_vec();
    assert_eq!(crate::allow::check(&rm), Ok(()));
}

#[test]
fn andrad_policy_laser_bara_om() {
    let t = lab();
    let opts = crate::plan::PlanOptions::default();
    let text = |old: &Topology, new: &Topology| {
        crate::plan::diff_plan(old, new, &opts)
            .cmds()
            .map(|c| c.argv.join(" "))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(text(&t, &t).is_empty(), "{}", text(&t, &t));
    let mut revoked = t.clone();
    cfg(&mut revoked).users[0].cert = ZtCert::Revoked;
    let d = text(&t, &revoked);
    assert!(d.contains("pkill -HUP -F") && d.contains(SETUP_NAME), "{d}");
    assert!(
        !d.contains(crate::webcert::PKI_NAME) && !d.contains("rm -rf") && !d.contains("netns"),
        "{d}"
    );
    // Utan skydd tas regeln på backenden bort, utan att något startas om.
    let mut open = t.clone();
    cfg(&mut open).apps[1].protect = false;
    let d = text(&t, &open);
    assert!(
        d.contains("ip netns exec lon sh -c") && !d.contains(START_NAME),
        "{d}"
    );
    // En ny användare utfärdar om certifikaten och startar om gatewayen.
    let mut more = t.clone();
    let admin = id(&t, "admin-pc");
    cfg(&mut more).users.push(ZtUser {
        name: "eva".into(),
        devices: vec![admin],
        ..ZtUser::default()
    });
    let d = text(&t, &more);
    assert!(
        d.contains(crate::webcert::PKI_NAME) && d.contains(START_NAME),
        "{d}"
    );
}

#[test]
fn nycklar_syns_inte() {
    let t = lab();
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("PRIVATE KEY"));
    let plan = crate::plan::build_plan(&t, &crate::plan::PlanOptions::default());
    for c in plan.cmds() {
        assert!(!c.argv.iter().any(|a| a.contains("PRIVATE KEY")));
    }
}

#[test]
fn loggen_och_provet() {
    let line = r#"{"tid":"2026-12-27T10:00:00+00:00","kalla":"10.60.0.12","anvandare":"gustav","enhet":"gast-pc","app":"Lön","resultat":"nekad","skal":"gruppen Gäst får inte öppna Lön","status":403,"metod":"GET","sokvag":"/","cert":"SUCCESS"}"#;
    let log = parse_log(&format!("{line}\ntrasig\n{line}\n"));
    assert_eq!(log.len(), 2);
    assert_eq!(stats(&log), [("Lön".to_string(), 0, 2)]);
    assert_eq!(
        parse_probe(true, "nekad: inget certifikat\nNATLABB-STATUS=403", ""),
        (false, "inget certifikat".into(), 403)
    );
    assert_eq!(
        parse_probe(true, "<h1>Hej</h1>\nNATLABB-STATUS=200", ""),
        (true, "tillåten".into(), 200)
    );
    let (ok, why, status) = parse_probe(false, "NATLABB-STATUS=000", "curl: (6) Could not resolve host\n");
    assert!(!ok && status == 0 && why.contains("resolve"));
}

#[test]
fn varningar() {
    let mut t = lab();
    cfg(&mut t).apps[0].groups.clear();
    cfg(&mut t).apps[0].dns = "finns-inte.foretag.test".into();
    cfg(&mut t).apps[1].protect = false;
    cfg(&mut t).users[0].devices.clear();
    let all: String = problems(&t)
        .into_iter()
        .map(|p| p.1)
        .collect::<Vec<_>>()
        .join("\n");
    for want in ["ingen grupp", "pekar inte", "kan nås direkt", "ingen dator"] {
        assert!(all.contains(want), "{want}: {all}");
    }
}

#[test]
fn namnen_i_specifikationen() {
    let t = lab();
    let spec: ZtSpec = serde_json::from_value(serde_json::json!({
        "users": [{"name": "anna", "groups": ["Personal"], "devices": ["anstalld-pc"]}],
        "apps": [{"name": "Lön", "dns": "lon.foretag.test", "backend": "lon", "groups": ["Admin"]}]
    }))
    .unwrap();
    let c = from_spec(&t, &spec).unwrap();
    assert!(c.apps[0].protect && c.users[0].devices == [id(&t, "anstalld-pc")]);
    let bad = ZtSpec {
        users: vec![SpecUser {
            name: "A B".into(),
            ..SpecUser::default()
        }],
        ..ZtSpec::default()
    };
    assert!(from_spec(&t, &bad).is_err());
}

#[test]
fn gamla_filer_andras_inte() {
    let json = serde_json::to_string(&Service::default()).unwrap();
    assert!(!json.contains("zt"), "{json}");
    let mut t = Topology::default();
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    t.node_mut(pc).unwrap().ns.services = vec![Service {
        engine: ServiceEngine::Nginx,
        ..Service::default()
    }];
    assert!(gateways(&t).is_empty() && problems(&t).is_empty());
}

#[test]
fn vagen_genom_gatewayen() {
    let t = lab();
    let run = |from: &str, to: &str| crate::pathtrace::trace(&t, id(&t, from), to, None).unwrap();
    let ok = run("anstalld-pc", "intranat.foretag.test");
    assert_eq!(ok.outcome, crate::pathtrace::Outcome::Reached, "{ok:?}");
    assert_eq!(
        ok.hops.iter().map(|h| h.node).collect::<Vec<_>>(),
        [id(&t, "anstalld-pc"), id(&t, "gateway"), id(&t, "intranat")]
    );
    let no = run("gast-pc", "Lön");
    assert_eq!(
        no.outcome,
        crate::pathtrace::Outcome::Stopped {
            at: id(&t, "gateway")
        }
    );
    assert!(
        no.findings[0].message.contains("enheten är inte hanterad"),
        "{:?}",
        no.findings
    );
}

/// Arbetsprocessen kör som nobody: root får inte skriva i kataloger den äger.
#[test]
fn roten_skriver_inte_i_arbetarens_kataloger() {
    let s = setup_script();
    assert!(!s.contains("\"$d/tmp/conf") && !s.contains("> \"$d/tmp"), "{s}");
    for l in s.lines().map(str::trim) {
        // Bara underkatalogerna ges bort, och aldrig genom en länk.
        if l.contains("nobody") && l.starts_with("chown") {
            assert_eq!(l, "chown -h nobody \"$d/tmp/$x\"");
        }
        if !l.starts_with('#') && l.contains("$d/tmp") {
            assert!(
                ["mkdir ", "chown ", "chmod "].iter().any(|c| l.starts_with(c)),
                "{l}"
            );
        }
    }
    assert!(!start_script().contains("tmp"));
}

#[test]
fn provets_svar_upprepar_inte_sig() {
    let mut p = Probe {
        user: "anna".into(),
        device: "pc".into(),
        app: "Lön".into(),
        allowed: true,
        reason: "tillåten".into(),
        status: 200,
        expected: true,
        expected_reason: "medlem i Personal".into(),
    };
    assert_eq!(
        p.line(),
        "anna på pc till Lön: tillåten. Ritningen säger tillåten (medlem i Personal)."
    );
    p.reason = "certifikatet är spärrat".into();
    assert!(p.line().contains("tillåten (certifikatet är spärrat)."));
}
