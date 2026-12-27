use super::*;
use crate::uppdrag::Aids;

fn example(id: &str) -> Exercise {
    exempel::all().into_iter().find(|e| e.0 == id).unwrap().1
}

fn answer(e: &Exercise, drawing: &Topology) -> TaskAnswer {
    TaskAnswer {
        drawing: drawing.clone(),
        answers: e.tasks[0]
            .questions
            .iter()
            .filter_map(|q| q.answer.clone())
            .collect(),
        ..TaskAnswer::default()
    }
}

fn submission(e: &Exercise, name: &str, task: TaskAnswer) -> Submission {
    Submission {
        version: VERSION,
        assignment: Assignment {
            id: e.id.clone(),
            sha256: assignment_hash(e),
            title: e.title.clone(),
        },
        student: name.into(),
        started: 1000,
        finished: 1300,
        attempt: 1,
        tasks: vec![task],
        sha256: String::new(),
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("natlabb-klass-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&p).ok();
        std::fs::create_dir(&p).unwrap();
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn exemplen_loses_av_facit_men_inte_av_startnatet() {
    for (id, e) in exempel::all() {
        e.verify().unwrap();
        let task = &e.tasks[0];
        let facit = task.facit.as_ref().unwrap();
        let good = grade_task(task, &answer(&e, facit));
        assert!(uppdrag::passed(&good.graded), "{id}: {:?}", good.graded);
        assert_eq!(good.score, task.max_points(), "{id}");
        let bad = grade_task(task, &answer(&e, &task.start));
        assert!(!uppdrag::passed(&bad.graded), "{id}");
        assert!(bad.score < good.score, "{id}");
        assert_eq!(
            Exercise::parse(&e.to_json().unwrap()).unwrap().tasks.len(),
            1,
            "{id}"
        );
    }
}

#[test]
fn elevfilen_till_ett_prov_saknar_mal_och_svar() {
    let e = example("exempelvlan");
    let student = e.student_version();
    assert!(student.closed);
    let text = student.to_json().unwrap();
    assert!(!text.contains("\"goals\": [\n        {"), "{text}");
    assert!(!text.contains("\"answer\""), "{text}");
    assert!(!text.contains("\"facit\""), "{text}");
    let back = Exercise::parse(&text).unwrap();
    assert_eq!(back.max_points(), e.max_points());
    assert_eq!(assignment_hash(&back), assignment_hash(&e));
    assert!(overview(&back, Path::new("/")).is_err());
    // En övningsfil har målen kvar, men inte facit.
    let o = example("exempeladresser").student_version();
    assert!(!o.closed && !o.tasks[0].goals.is_empty() && o.tasks[0].facit.is_none());
    // Ett prov får inte ha mål i elevfilen eller AI som hjälpmedel.
    let mut bad = student.clone();
    bad.tasks[0].goals.push(Check::UtanFel);
    assert!(bad.verify().is_err());
    let mut ai = e.clone();
    ai.aids = Some(Aids::ALL);
    assert!(ai.verify().is_err());
    assert!(!ai.allowed().ai);
}

#[test]
fn poang_med_ledtradar_och_delmal() {
    let e = example("exempeladresser");
    let task = &e.tasks[0];
    let mut a = answer(&e, task.facit.as_ref().unwrap());
    a.hints = 2;
    assert_eq!(grade_task(task, &a).score, task.max_points() - 3);
    a.hints = 99;
    assert_eq!(grade_task(task, &a).hints, 2);
    a.answers = vec!["255".into()];
    a.hints = 0;
    assert_eq!(grade_task(task, &a).score, 10);
    assert!(task.questions[0].correct(" 254,0 "));
    // Utan poäng per mål gäller allt eller inget, som förut.
    let mut all = task.clone();
    all.goal_points.clear();
    all.questions.clear();
    assert_eq!(
        grade_task(&all, &answer(&e, task.facit.as_ref().unwrap())).score,
        10
    );
    assert_eq!(grade_task(&all, &answer(&e, &task.start)).score, 0);
}

#[test]
fn facit_ger_forslag_pa_mal() {
    let e = example("exempeladresser");
    let task = &e.tasks[0];
    let facit = task.facit.as_ref().unwrap();
    let s = forslag::suggest(&task.start, facit);
    assert!(s.contains(&Check::reach("pc1", "pc2")), "{s:?}");
    assert!(
        s.iter()
            .any(|c| matches!(c, Check::Adress { enhet, nat, .. } if enhet == "pc1" && nat == "10.0.1.0/24"))
    );
    assert!(
        s.iter()
            .any(|c| matches!(c, Check::Vag { genom, .. } if genom == "r1"))
    );
    for c in &s {
        assert!(uppdrag::check_drawing(facit, c).is_ok(), "{c:?}");
        assert!(uppdrag::check_drawing(&task.start, c).is_err(), "{c:?}");
    }
    let v = example("exempelvlan");
    let s = forslag::suggest(&v.tasks[0].start, v.tasks[0].facit.as_ref().unwrap());
    assert!(
        s.iter().any(|c| matches!(c, Check::Nar { ska: false, .. })),
        "{s:?}"
    );
    assert!(
        s.iter().any(|c| matches!(c, Check::Vlan { vlan: 20, .. })),
        "{s:?}"
    );
    assert!(forslag::suggest(&v.tasks[0].start, &v.tasks[0].start).is_empty());
}

fn template(id: &str) -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|t| t.id == id)
        .unwrap()
        .build)()
}

#[test]
fn nya_mal_rattas_mot_ritningen() {
    let e = example("exempeladresser");
    let facit = e.tasks[0].facit.clone().unwrap();
    let through = Check::Vag {
        fran: "pc1".into(),
        till: "pc2".into(),
        genom: "r1".into(),
    };
    assert_eq!(uppdrag::check_drawing(&facit, &through), Ok(()));
    let wrong = Check::Vag {
        fran: "pc1".into(),
        till: "r1".into(),
        genom: "pc2".into(),
    };
    assert!(uppdrag::check_drawing(&facit, &wrong).is_err());

    let ospf = template("ospf");
    let routers: Vec<String> = ospf
        .nodes
        .iter()
        .filter(|n| n.ns.routing.ospf.is_some())
        .map(|n| n.name.clone())
        .collect();
    let pairs = routers
        .iter()
        .flat_map(|a| routers.iter().filter(move |b| *b != a).map(move |b| (a, b)))
        .filter(|(a, b)| {
            let c = Check::Granne {
                enhet: a.to_string(),
                protokoll: Protokoll::Ospf,
                granne: b.to_string(),
            };
            uppdrag::check_drawing(&ospf, &c).is_ok()
        })
        .count();
    assert!(pairs >= 2, "{routers:?}");
    let mut off = ospf.clone();
    off.nodes.iter_mut().for_each(|n| n.ns.routing.ospf = None);
    let c = Check::Granne {
        enhet: routers[0].clone(),
        protokoll: Protokoll::Ospf,
        granne: routers[1].clone(),
    };
    assert!(uppdrag::check_drawing(&off, &c).is_err());

    let dhcp = template("dhcp");
    let (client, iface) = dhcp
        .nodes
        .iter()
        .find_map(|n| {
            dhcp.links_of(n.id)
                .filter_map(|l| l.ends_for(n.id))
                .find(|(me, _)| me.iface.dhcp)
                .map(|(me, _)| (n.name.clone(), me.iface.name.clone()))
        })
        .unwrap();
    let lease = |first: &str, last: &str| Check::Lan {
        enhet: client.clone(),
        granssnitt: iface.clone(),
        forsta: first.into(),
        sista: last.into(),
    };
    assert!(
        dhcp.nodes
            .iter()
            .flat_map(|n| &n.ns.dhcp_servers)
            .any(|p| uppdrag::check_drawing(&dhcp, &lease(&p.pool_start, &p.pool_end)).is_ok())
    );
    assert!(uppdrag::check_drawing(&dhcp, &lease("172.31.0.1", "172.31.0.2")).is_err());
    let mut fixed = dhcp.clone();
    for l in &mut fixed.links {
        l.a.iface.dhcp = false;
        l.b.iface.dhcp = false;
    }
    assert!(uppdrag::check_drawing(&fixed, &lease("0.0.0.0", "255.255.255.255")).is_err());
}

#[test]
fn https_malet_kraver_giltigt_certifikat() {
    let mut t = example("exempeladresser").tasks[0].facit.clone().unwrap();
    let pc2 = t.nodes.iter_mut().find(|n| n.name == "pc2").unwrap();
    pc2.ns.services.push(crate::model::Service {
        kind: ServiceKind::Web,
        https: true,
        ..Default::default()
    });
    let c = Check::Https {
        fran: "pc1".into(),
        namn: "10.0.2.10".into(),
    };
    assert_eq!(uppdrag::check_drawing(&t, &c), Ok(()));
    let p = uppdrag::probe(&t, &c).unwrap();
    crate::allow::check(&p.argv).unwrap();
    assert!(p.passed(Some("")) && !p.passed(None));
    let pc2 = t.nodes.iter_mut().find(|n| n.name == "pc2").unwrap();
    pc2.ns.services[0].web_cert = crate::model::WebCert::Expired;
    assert!(uppdrag::check_drawing(&t, &c).is_err());
}

#[test]
fn proven_i_det_byggda_natet_ar_tillatna_och_tolkas() {
    let e = example("exempeladresser");
    let facit = e.tasks[0].facit.clone().unwrap();
    let set = probe_set(&facit);
    let keys: BTreeSet<String> = set.iter().map(probe_key).collect();
    for p in &set {
        crate::allow::check(&p.argv).unwrap_or_else(|x| panic!("{x}: {:?}", p.argv));
    }
    // Lärarens mål hittas i den allmänna uppsättningen.
    let mut goals = vec![
        Check::reach("pc1", "pc2"),
        Check::Vag {
            fran: "pc1".into(),
            till: "pc2".into(),
            genom: "r1".into(),
        },
    ];
    for c in &goals {
        assert!(
            keys.contains(&probe_key(&uppdrag::probe(&facit, c).unwrap())),
            "{c:?}"
        );
    }
    let ospf = template("ospf");
    for p in probe_set(&ospf) {
        crate::allow::check(&p.argv).unwrap_or_else(|x| panic!("{x}: {:?}", p.argv));
    }
    // Utdata tolkas.
    let path = uppdrag::probe(&facit, &goals.remove(1)).unwrap();
    assert!(path.passed(Some(" 1  10.0.1.1  0.1 ms\n 2  10.0.2.10  0.2 ms\n")));
    assert!(!path.passed(Some(" 1  10.0.2.10  0.2 ms\n")));
    assert!(!path.passed(Some(" 1  10.0.1.1  0.1 ms\n 2  *\n")));
    let lease = uppdrag::probe(
        &facit,
        &Check::Lan {
            enhet: "pc1".into(),
            granssnitt: "eth0".into(),
            forsta: "10.0.1.100".into(),
            sista: "10.0.1.200".into(),
        },
    )
    .unwrap();
    crate::allow::check(&lease.argv).unwrap();
    assert!(lease.passed(Some(
        "2: eth0    inet 10.0.1.150/24 brd 10.0.1.255 scope global eth0\n"
    )));
    assert!(!lease.passed(Some("2: eth0    inet 10.0.1.10/24 scope global eth0\n")));
    assert!(!lease.passed(Some("")) && !lease.passed(None));

    // Insamling och rättning: resultaten avgör, ritningen måste också stämma.
    let evidence = collect(&set, &|argv| (argv.iter().any(|a| a == "ping")).then(String::new));
    assert_eq!(evidence.len(), set.len());
    let task = &e.tasks[0];
    let (live, unchecked) = live_results(task, &facit, &evidence);
    assert_eq!((live.get(&2), unchecked), (Some(&true), 0));
    let failed = collect(&set, &|_| None);
    let mut a = answer(&e, &facit);
    a.evidence = failed;
    assert!(!grade_task(task, &a).graded[2].ok);
    a.evidence = Evidence::new();
    let g = grade_task(task, &a);
    assert!(g.graded[2].ok && g.unchecked == 1);
}

#[test]
fn inlamningen_upptacker_andringar_och_begransas() {
    let e = example("exempeladresser");
    let s = submission(&e, "Kim", answer(&e, e.tasks[0].facit.as_ref().unwrap()));
    let text = s.to_json().unwrap();
    let l = Submission::parse(&text).unwrap();
    assert!(l.intact);
    assert_eq!(l.submission.student, "Kim");
    assert!(
        !Submission::parse(&text.replace("\"Kim\"", "\"Kalle\""))
            .unwrap()
            .intact
    );
    assert!(
        !Submission::parse(&text.replace("10.0.1.10/24", "10.0.1.11/24"))
            .unwrap()
            .intact
    );
    assert!(Submission::parse(&text.replace("\"version\": 1", "\"version\": 2")).is_err());
    assert!(Submission::parse(&text.replacen('{', "{\"extra\": 1,", 1)).is_err());
    assert!(Submission::parse(&" ".repeat(MAX_BYTES + 1)).is_err());
    assert!(Submission::parse("{}").is_err());

    let rejected = |f: &dyn Fn(&mut Submission)| {
        let mut s = s.clone();
        f(&mut s);
        let v = serde_json::to_string(&s).unwrap();
        assert!(Submission::parse(&v).is_err(), "{:?}", s.student);
    };
    rejected(&|s| s.student = "a\nb".into());
    rejected(&|s| s.student = "x".repeat(101));
    rejected(&|s| s.tasks.clear());
    rejected(&|s| s.tasks = vec![s.tasks[0].clone(); 21]);
    rejected(&|s| s.tasks[0].answers = vec![String::new(); 21]);
    rejected(&|s| s.tasks[0].answers = vec!["x".repeat(201)]);
    rejected(&|s| {
        s.tasks[0]
            .evidence
            .insert("k".into(), Some("x".repeat(MAX_OUTPUT + 1)));
    });
    rejected(&|s| {
        s.tasks[0].evidence = (0..=MAX_PROBES).map(|i| (i.to_string(), None)).collect();
    });
    rejected(&|s| s.tasks[0].drawing.nodes[0].kind = NodeKind::External);
    rejected(&|s| s.tasks[0].drawing.nodes[0].ns.in_root = true);
    rejected(&|s| s.tasks[0].drawing.nodes[0].name = "../x".into());
}

#[test]
fn oversikten_rattar_om_och_listar_fel() {
    let e = example("exempeladresser");
    let task = &e.tasks[0];
    let dir = Dir::new("oversikt");
    let good = submission(&e, "Ada", answer(&e, task.facit.as_ref().unwrap()));
    good.save(&dir.0.join("ada.natsvar")).unwrap();
    assert!(
        good.save(&dir.0.join("ada.natsvar")).is_err(),
        "skriver inte över"
    );
    let mut bad = submission(&e, "=HYPERLINK(\"http://x\")", answer(&e, &task.start));
    bad.finished = 1000 + 3600;
    bad.save(&dir.0.join("bo.natsvar")).unwrap();
    // Ändrad efter inlämningen.
    let text = good.to_json().unwrap().replace("\"Ada\"", "\"Eve\"");
    std::fs::write(dir.0.join("eve.natsvar"), text).unwrap();
    std::fs::write(dir.0.join("skrap.natsvar"), "inte json").unwrap();
    std::fs::write(dir.0.join("annan.txt"), "läses inte").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", dir.0.join("lank.natsvar")).unwrap();
    let mut e2 = e.clone();
    e2.minutes = Some(30);
    let o = overview(&e2, &dir.0).unwrap();
    assert_eq!(o.students.len(), 3);
    assert_eq!(o.errors.len(), 2, "{:?}", o.errors);
    let row = |f: &str| o.students.iter().find(|s| s.file == f).unwrap();
    let ada = row("ada.natsvar");
    assert_eq!((ada.points, ada.max), (12, 12));
    assert!(ada.passed.iter().all(|x| *x));
    let bo = row("bo.natsvar");
    assert!(bo.points < 12 && bo.warnings.iter().any(|w| w.contains("Tidsgränsen")));
    assert!(row("eve.natsvar").warnings.iter().any(|w| w.contains("ändrats")));
    assert_eq!(o.mistakes.first().map(|m| m.failed), Some(1));
    assert!(o.mistakes[0].goal.starts_with("1.1 "), "{:?}", o.mistakes);

    let mut a = Assessments::default();
    a.students.insert(
        "bo.natsvar".into(),
        Assessment {
            adjust: 2,
            comment: "+cmd|' /C calc'!A0".into(),
        },
    );
    a.save(&dir.0).unwrap();
    a.save(&dir.0).unwrap();
    let o = overview(&e2, &dir.0).unwrap();
    let bo = o.students.iter().find(|s| s.file == "bo.natsvar").unwrap();
    assert_eq!(bo.total, bo.points + 2);
    let c = csv(&o);
    assert!(c.contains("\"'=HYPERLINK(\"\"http://x\"\")\""), "{c}");
    assert!(c.contains("\"'+cmd|' /C calc'!A0\""), "{c}");
    let h = html(&o, "nu");
    assert!(
        h.contains("=HYPERLINK(&quot;") && !h.contains("\"http://x\")</td>"),
        "{h}"
    );
    let json = serde_json::to_value(&o).unwrap();
    assert!(json["students"][0].get("submission").is_none());
}

#[test]
fn formler_i_csv_ofarliggors() {
    for bad in ["=1+1", "+1", "-1", "@x", "\tx", "\rx", "  =x", "＝x"] {
        assert!(csv_field(bad).starts_with("\"'"), "{bad:?}");
    }
    assert_eq!(csv_field("Kim \"K\""), "\"Kim \"\"K\"\"\"");
    let empty = Overview {
        title: String::new(),
        goals: vec!["1.1 =x".into()],
        students: Vec::new(),
        errors: Vec::new(),
        mistakes: Vec::new(),
    };
    assert!(csv(&empty).contains("\"1.1 =x\""));
}
