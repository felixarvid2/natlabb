use super::*;

fn example() -> Exercise {
    Exercise::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/exempel/tva-datorer.natuppdrag"))
        .unwrap()
}

#[test]
fn exempelfilen_laddas_och_rattas() {
    let e = example();
    let task = &e.tasks[0];
    let start = task.start_topology();
    let g = grade(task, &start, &BTreeMap::new());
    assert!(!passed(&g), "{g:?}");
    assert!(g.iter().any(|x| x.ok), "{g:?}");
    // Rätt adress på pc2 löser uppgiften, hur den än rättas.
    let mut solved = start.clone();
    for l in &mut solved.links {
        for ep in [&mut l.a, &mut l.b] {
            for a in &mut ep.iface.addrs {
                if a == "10.0.1.2/24" {
                    *a = "10.0.0.2/24".into();
                }
            }
        }
    }
    let g = grade(task, &solved, &BTreeMap::new());
    assert!(passed(&g), "{g:?}");
    // Det byggda nätet kan säga emot ritningen.
    let live = BTreeMap::from([(0, false)]);
    assert!(!passed(&grade(task, &solved, &live)));
    assert_eq!(Exercise::parse(&e.to_json().unwrap()).unwrap(), e);
    assert!(!contents(&e).is_empty());
}

fn minimal() -> Exercise {
    let mut e = example();
    e.tasks[0].hints.clear();
    e
}

/// Ändringen gör att filen nekas, med ett meddelande som innehåller `why`.
fn rejected(why: &str, f: impl FnOnce(&mut Exercise)) {
    let mut e = minimal();
    f(&mut e);
    let text = serde_json::to_string(&e).unwrap();
    let err = format!("{:#}", Exercise::parse(&text).unwrap_err());
    assert!(err.contains(why), "{why}: {err}");
}

#[test]
fn opalitliga_filer_nekas() {
    rejected("version", |e| e.version = 2);
    rejected("titel", |e| e.title = " ".into());
    rejected("för lång", |e| e.title = "x".repeat(200));
    rejected("styrtecken", |e| e.description = "a\u{1b}[31m".into());
    rejected("Tidsgränsen", |e| e.minutes = Some(0));
    rejected("uppgifter", |e| e.tasks = Vec::new());
    rejected("uppgifter", |e| e.tasks = vec![e.tasks[0].clone(); 21]);
    rejected("mål", |e| e.tasks[0].goals.clear());
    rejected("Ogiltigt namn", |e| {
        e.tasks[0].goals = vec![Check::reach("pc1", "-c 9")]
    });
    rejected("Ogiltigt namn", |e| {
        e.tasks[0].goals = vec![Check::reach("pc1", "$(reboot)")];
    });
    rejected("enhetsnamn", |e| e.tasks[0].start.nodes[0].name = "../x".into());
    rejected("inte finns", |e| e.tasks[0].start.links[0].a.node = 999);
    rejected("gränssnitt", |e| {
        e.tasks[0].start.nodes[0].kind = NodeKind::External
    });
    rejected("Azure", |e| e.tasks[0].start.nodes[0].kind = NodeKind::Azure);
    rejected("datorn själv", |e| e.tasks[0].start.nodes[0].ns.in_root = true);
    rejected("diskfil", |e| {
        e.tasks[0].start.nodes[0].kind = NodeKind::Vm;
        e.tasks[0].start.nodes[0].vm.disk = "/dev/sda".into();
    });
    rejected("QEMU", |e| {
        e.tasks[0].start.nodes[0].kind = NodeKind::Vm;
        e.tasks[0].start.nodes[0].vm.extra_args = "-drive file=/dev/sda".into();
    });
    rejected("befintlig container", |e| {
        e.tasks[0].start.nodes[0].kind = NodeKind::Container;
        e.tasks[0].start.nodes[0].container.existing = true;
    });
    let big = " ".repeat(MAX_BYTES + 1);
    assert!(
        Exercise::parse(&big)
            .unwrap_err()
            .to_string()
            .contains("för stor")
    );
    assert!(Exercise::parse("{}").is_err());
    let extra = minimal()
        .to_json()
        .unwrap()
        .replacen('{', "{\"kommando\": \"rm\",", 1);
    assert!(Exercise::parse(&extra).is_err(), "okänt fält");
}

#[test]
fn portar_prov_och_mtu() {
    let t = (crate::templates::all()
        .into_iter()
        .find(|t| t.id == "webbserver")
        .unwrap()
        .build)();
    let pc = t
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Pc && n.ns.services.is_empty());
    let srv = t.nodes.iter().find(|n| !n.ns.services.is_empty()).unwrap();
    let (pc, srv) = (pc.unwrap().name.clone(), srv.name.clone());
    let port = |p: u16, ska: bool| Check::Nar {
        fran: pc.clone(),
        till: srv.clone(),
        port: Some(p),
        proto: Proto::Tcp,
        byte: None,
        ska,
    };
    assert!(check_drawing(&t, &port(80, true)).is_ok());
    assert!(check_drawing(&t, &port(81, true)).is_err());
    assert!(check_drawing(&t, &port(81, false)).is_ok());
    let service = Check::Tjanst {
        enhet: srv.clone(),
        tjanst: ServiceKind::Web,
    };
    assert!(check_drawing(&t, &service).is_ok());
    // En nft-regel stoppar porten men inte pinget.
    let mut blocked = t.clone();
    let n = blocked.nodes.iter_mut().find(|n| n.name == srv).unwrap();
    n.ns.nft = "table inet f {\n chain input {\n type filter hook input priority 0;\n tcp dport { 22, 80 } drop\n }\n}".into();
    assert!(check_drawing(&blocked, &port(80, true)).is_err());
    assert!(check_drawing(&blocked, &Check::reach(&pc, &srv)).is_ok());
    // Stora paket stoppas av en liten MTU.
    let big = Check::Nar {
        fran: pc.clone(),
        till: srv.clone(),
        port: None,
        proto: Proto::Tcp,
        byte: Some(1400),
        ska: true,
    };
    assert!(check_drawing(&t, &big).is_ok());
    let mut small = t.clone();
    small.links[0].a.iface.mtu = Some(1000);
    small.links[0].b.iface.mtu = Some(1000);
    let other: Vec<_> = small.links.iter().skip(1).cloned().collect();
    assert!(!other.is_empty());
    for l in &mut small.links {
        l.a.iface.mtu = Some(1000);
    }
    assert!(check_drawing(&small, &big).is_err());
    assert!(check_drawing(&small, &Check::reach(&pc, &srv)).is_ok());

    // Kommandona som prövar det byggda nätet är tillåtna av säkerhetsreglerna.
    for c in [port(80, true), big, Check::reach(&pc, &srv), service.clone()] {
        let p = probe(&t, &c).unwrap();
        crate::allow::check(&p.argv).unwrap();
    }
    let dns = Check::Namn {
        fran: pc.clone(),
        namn: "www.foretag.se".into(),
        ip: "10.0.0.1".into(),
    };
    let p = probe(&t, &dns).unwrap();
    crate::allow::check(&p.argv).unwrap();
    assert!(p.passed(Some("10.0.0.1\n")) && !p.passed(Some("10.0.0.2\n")) && !p.passed(None));
    let p = probe(&t, &service).unwrap();
    assert!(p.passed(Some("tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:*\n")));
    assert!(!p.passed(Some("tcp LISTEN 0 511 0.0.0.0:8080 0.0.0.0:*\n")));
    let not = probe(&t, &port(81, false)).unwrap();
    assert!(not.passed(None) && !not.passed(Some("")));
    let udp = Check::Nar {
        fran: pc.clone(),
        till: srv,
        port: Some(53),
        proto: Proto::Udp,
        byte: None,
        ska: true,
    };
    assert!(probe(&t, &udp).is_none());
}

#[test]
fn sparade_filer_har_inga_datamappar() {
    let mut e = minimal();
    e.tasks[0].start.nodes[0].ns.services.push(crate::model::Service {
        kind: ServiceKind::Mail,
        data_id: "abc123".into(),
        ..Default::default()
    });
    assert!(!e.to_json().unwrap().contains("abc123"));
}

#[test]
fn klassrumsfalten_begransas() {
    let q = |answer: &str, options: &[&str]| Question {
        text: "Vad?".into(),
        options: options.iter().map(|o| o.to_string()).collect(),
        answer: Some(answer.into()),
        points: 1,
    };
    rejected("poängen per mål", |e| e.tasks[0].goal_points = vec![1]);
    rejected("kostnader", |e| e.tasks[0].hint_costs = vec![1]);
    rejected("frågor", |e| e.tasks[0].questions = vec![q("a", &[]); 21]);
    rejected("alternativ", |e| e.tasks[0].questions = vec![q("a", &["a"; 9])]);
    rejected("bland alternativen", |e| {
        e.tasks[0].questions = vec![q("c", &["a", "b"])];
    });
    rejected("rätt svar", |e| e.tasks[0].questions = vec![q(" ", &[])]);
    rejected("försök", |e| e.attempts = Some(0));
    rejected("id", |e| e.id = "../x".into());
    rejected("prov kan", |e| e.closed = true);
    rejected("DHCP", |e| {
        e.tasks[0].goals = vec![Check::Lan {
            enhet: "pc1".into(),
            granssnitt: "eth0".into(),
            forsta: "10.0.0.9".into(),
            sista: "10.0.0.1".into(),
        }];
    });
    rejected("Ogiltigt namn", |e| {
        e.tasks[0].goals = vec![Check::Https {
            fran: "pc1".into(),
            namn: "-k".into(),
        }];
    });
    rejected("datorn själv", |e| {
        let mut f = e.tasks[0].start.clone();
        f.nodes[0].ns.in_root = true;
        e.tasks[0].facit = Some(f);
    });
    // Gamla filer läses och får samma hjälpmedel och poäng som förut.
    let old = example();
    assert_eq!(old.allowed(), Aids::ALL);
    assert_eq!(old.max_points(), old.tasks.iter().map(|t| t.points).sum::<u32>());
    let text = old.to_json().unwrap();
    for new in [
        "goal_points",
        "hide_result",
        "aids",
        "closed",
        "questions",
        "facit",
    ] {
        assert!(!text.contains(new), "{new}");
    }
}
