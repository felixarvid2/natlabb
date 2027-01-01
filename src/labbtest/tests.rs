use super::*;
use crate::journal;
use std::sync::Mutex;

fn template(id: &str) -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|t| t.id == id)
        .unwrap()
        .build)()
}

fn reach(fran: &str, till: &str, port: Option<u16>, ska: bool) -> Check {
    Check::Nar {
        fran: fran.into(),
        till: till.into(),
        port,
        proto: Proto::Tcp,
        byte: None,
        ska,
    }
}

fn out(code: Option<i32>, stdout: &str, stderr: &str) -> Output {
    Output {
        code,
        stdout: stdout.into(),
        stderr: stderr.into(),
    }
}

fn quick() -> Options {
    Options {
        retry: Duration::ZERO,
    }
}

/// Ett byggt nät där alla namnrymder finns med sina adresser uppe, och där `answer` svarar på
/// själva provet.
fn fake<'a>(t: &'a Topology, answer: impl Fn(&[String]) -> Output + Sync + 'a) -> Box<Runner<'a>> {
    Box::new(move |argv: &[String], _| {
        crate::allow::check(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        if argv.get(4).is_some_and(|a| a == "ip") && argv.get(5).is_some_and(|a| a == "-o") {
            let ns = &argv[3];
            let n = t
                .nodes
                .iter()
                .find(|n| t.node_ns(n.id).as_ref() == Some(ns))
                .unwrap();
            let ends: Vec<_> = t.links_of(n.id).filter_map(|l| l.ends_for(n.id)).collect();
            let text: String = if argv[6] == "link" {
                ends.iter()
                    .map(|(e, _)| format!("2: {}@if3: <BROADCAST,UP,LOWER_UP> mtu 1500\n", e.iface.name))
                    .collect()
            } else {
                ends.iter()
                    .flat_map(|(e, _)| e.iface.addrs.iter().map(|a| (e.iface.name.clone(), a)))
                    .map(|(d, a)| format!("2: {d}    inet {a} scope global {d}\n"))
                    .collect()
            };
            return out(Some(0), &text, "");
        }
        answer(argv)
    })
}

#[test]
fn gamla_labbfiler_laddas_likadant_och_tester_bygger_inget() {
    let t = template("01a");
    let json = t.to_json().unwrap();
    assert!(!json.contains("\"tests\""), "tom lista skrivs inte");
    assert_eq!(Topology::from_json(&json).unwrap(), t);

    let mut with = t.clone();
    add(&mut with, "webben", reach("pc1", "pc2", None, true)).unwrap();
    let back = Topology::from_json(&with.to_json().unwrap()).unwrap();
    assert_eq!(back, with);
    let opts = crate::plan::PlanOptions::default();
    assert!(crate::plan::diff_plan(&t, &with, &opts).steps.is_empty());
    assert!(crate::plan::diff_plan(&with, &t, &opts).steps.is_empty());
    assert_eq!(
        journal::plan_hash(&crate::plan::diff_plan(&Topology::default(), &t, &opts)),
        journal::plan_hash(&crate::plan::diff_plan(&Topology::default(), &with, &opts))
    );
}

#[test]
fn namnbyte_foljer_med_och_borttagen_enhet_kan_inte_provas() {
    let mut t = template("ospf");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "pc2", None, true)).unwrap();
    add(
        &mut t,
        "",
        Check::Granne {
            enhet: "r1".into(),
            protokoll: crate::uppdrag::Protokoll::Ospf,
            granne: "r2".into(),
        },
    )
    .unwrap();
    rename(&mut t, "pc1", "dator");
    rename(&mut t, "r2", "mitten");
    assert_eq!(t.tests[0].check, reach("dator", "pc2", None, true));
    assert!(matches!(&t.tests[1].check, Check::Granne { granne, .. } if granne == "mitten"));
    // "dator" finns inte i ritningen: det går inte att prova, och "når inte" blir inte godkänt.
    t.tests[0].check = reach("pc1", "borta", None, false);
    let r = run(&t, None, &Net::Off, quick());
    assert_eq!(r[0].status, Status::Oprovat, "{:?}", r[0]);
}

#[test]
fn skrapiga_tester_provas_aldrig() {
    let mut t = template("01a");
    t.tests = vec![LabTest {
        id: 1,
        name: String::new(),
        check: reach("pc1", "-c1000", None, true),
        enabled: true,
    }];
    let run_it = |_: &[String], _| -> Output { panic!("inget får köras") };
    let net = Net::Built {
        applied: &t,
        run: &run_it,
    };
    assert_eq!(run(&t, None, &net, quick())[0].status, Status::Oprovat);
    assert!(add(&mut t, "rad\nbryt", reach("pc1", "pc2", None, true)).is_err());
    for _ in t.tests.len()..MAX_TESTS {
        add(&mut t, "", reach("pc1", "pc2", None, true)).unwrap();
    }
    assert!(add(&mut t, "", reach("pc1", "pc2", None, true)).is_err());
}

#[test]
fn nar_inte_blir_aldrig_godkant_nar_provet_inte_gick_att_kora() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "web1", None, false)).unwrap();
    let cases = [
        // Programmet saknas, tidsgränsen, namnrymden borta, fel vid start.
        out(Some(1), "", "exec of \"ping\" failed: No such file or directory"),
        out(None, "", ""),
        out(
            Some(1),
            "",
            "Cannot open network namespace \"pc1\": No such file or directory",
        ),
        out(Some(2), "", "ping: socket: Operation not permitted"),
        out(Some(127), "", ""),
    ];
    for c in cases {
        let run_it = fake(&t, |_| c.clone());
        let net = Net::Built {
            applied: &t,
            run: &*run_it,
        };
        let r = run(&t, None, &net, quick());
        assert_eq!(r[0].status, Status::Oprovat, "{c:?} {:?}", r[0]);
    }
    // Inget svar är det som väntas, svar är underkänt.
    for (o, want) in [
        (out(Some(1), "", ""), Status::Godkant),
        (
            out(Some(2), "", "connect: Network is unreachable"),
            Status::Godkant,
        ),
        (out(Some(0), "", ""), Status::Underkant),
    ] {
        let run_it = fake(&t, |_| o.clone());
        let net = Net::Built {
            applied: &t,
            run: &*run_it,
        };
        assert_eq!(run(&t, None, &net, quick())[0].status, want, "{o:?}");
    }
    // Finns inte namnrymderna bevisar tystnaden ingenting.
    let dead = |argv: &[String], _| {
        if argv.iter().any(|a| a == "ping") {
            out(Some(1), "", "")
        } else {
            out(Some(1), "", "Cannot open network namespace")
        }
    };
    let net = Net::Built {
        applied: &t,
        run: &dead,
    };
    assert_eq!(run(&t, None, &net, quick())[0].status, Status::Oprovat);
}

#[test]
fn nar_inte_kraver_att_mottagaren_har_adressen_uppe() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "web1", None, false)).unwrap();
    let web_ns = t
        .node_ns(t.nodes.iter().find(|n| n.name == "web1").unwrap().id)
        .unwrap();
    let ok = fake(&t, |_| out(Some(1), "", ""));
    let down = |argv: &[String], d| {
        if argv[3] == web_ns && argv.get(6).is_some_and(|a| a == "link") {
            out(Some(0), "2: eth0: <BROADCAST> mtu 1500\n", "")
        } else {
            ok(argv, d)
        }
    };
    let net = Net::Built {
        applied: &t,
        run: &down,
    };
    let r = run(&t, None, &net, quick());
    assert_eq!(r[0].status, Status::Oprovat, "{:?}", r[0]);
}

#[test]
fn nar_inte_porten_skiljer_blockerad_fran_att_tjansten_inte_kor() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "web1", Some(80), false)).unwrap();
    for (listening, status, text) in [
        ("LISTEN 0 5 0.0.0.0:80 0.0.0.0:*", Status::Godkant, "blockerad"),
        (
            "LISTEN 0 5 *:8080 *:*",
            Status::Oprovat,
            "Inget lyssnar på port 80",
        ),
        // Bara på loopback går den inte att nå utifrån ändå.
        (
            "LISTEN 0 5 127.0.0.1:80 0.0.0.0:*",
            Status::Oprovat,
            "Inget lyssnar på port 80",
        ),
    ] {
        let run_it = fake(&t, |argv| match argv.iter().any(|a| a == "ss") {
            true => out(Some(0), listening, ""),
            false => out(Some(1), "", ""),
        });
        let net = Net::Built {
            applied: &t,
            run: &*run_it,
        };
        let r = run(&t, None, &net, quick());
        let part = r[0].net.as_ref().unwrap();
        assert_eq!(part.status, status, "{part:?}");
        assert!(part.why.contains(text), "{part:?}");
    }
}

#[test]
fn underkant_provas_en_gang_till() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "web1", Some(80), true)).unwrap();
    let calls = Mutex::new(0);
    let run_it = fake(&t, |_| {
        let mut n = calls.lock().unwrap();
        *n += 1;
        out(Some(if *n == 1 { 1 } else { 0 }), "", "")
    });
    let net = Net::Built {
        applied: &t,
        run: &*run_it,
    };
    assert_eq!(run(&t, None, &net, quick())[0].status, Status::Godkant);
    assert_eq!(*calls.lock().unwrap(), 2);
}

#[test]
fn ritningen_och_natet_redovisas_var_for_sig() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "", reach("pc1", "web1", Some(80), true)).unwrap();
    add(
        &mut t,
        "",
        Check::Enhet {
            slag: NodeKind::Pc,
            antal: 1,
        },
    )
    .unwrap();
    let run_it = fake(&t, |_| out(Some(1), "", ""));
    let net = Net::Built {
        applied: &t,
        run: &*run_it,
    };
    let r = run(&t, None, &net, quick());
    assert_eq!(r[0].drawing.status, Status::Godkant);
    assert_eq!(r[0].net.as_ref().unwrap().status, Status::Underkant);
    assert_eq!(r[0].status, Status::Underkant);
    // Antalet enheter finns bara i ritningen.
    assert_eq!(r[1].net, None);
    let text = output::lines(&r, &Default::default()).join("\n");
    assert!(
        text.contains("Ritningen: godkänt") && text.contains("Nätet: underkänt"),
        "{text}"
    );
    assert_eq!(output::exit_code(&r), 1);
    // Går nätet inte att nå blir det "gick inte att prova", inte godkänt.
    let r = run(
        &t,
        Some(&[1]),
        &Net::Unavailable("Nätet är inte byggt.".into()),
        quick(),
    );
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].status, Status::Oprovat);
    assert_eq!(output::exit_code(&r), 2);
    assert_eq!(output::exit_code(&run(&t, Some(&[1]), &Net::Off, quick())), 0);
    assert_eq!(output::exit_code(&[]), 2);
}

#[test]
fn manga_tester_provas_samtidigt_men_hogst_atta() {
    let mut t = template("brandvagg");
    t.tests.clear();
    for _ in 0..30 {
        add(&mut t, "", reach("pc1", "web1", Some(80), true)).unwrap();
    }
    let now = AtomicUsize::new(0);
    let most = AtomicUsize::new(0);
    let run_it = fake(&t, |_| {
        most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(20));
        now.fetch_sub(1, Ordering::SeqCst);
        out(Some(0), "", "")
    });
    let net = Net::Built {
        applied: &t,
        run: &*run_it,
    };
    let r = run(&t, None, &net, quick());
    assert_eq!(
        r.iter().map(|r| r.id).collect::<Vec<_>>(),
        (1..=30).collect::<Vec<_>>()
    );
    let most = most.load(Ordering::SeqCst);
    assert!(most > 1 && most <= PARALLEL, "{most}");
}

#[test]
fn sedan_sist_gar_sonder_och_fungerar_igen() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "webben", reach("pc1", "web1", Some(80), true)).unwrap();
    let dir = std::env::temp_dir().join(format!("natlabb-labbtest-{}", std::process::id()));
    let file = dir.join("lab.tester.json");
    let mut saved = state::load(&file);
    let mut r = run(&t, None, &Net::Off, quick());
    assert_eq!(saved.record(&r, false, 1), Default::default());
    state::save(&file, &saved).unwrap();
    let mut saved = state::load(&file);
    r[0].status = Status::Underkant;
    assert_eq!(saved.record(&r, false, 2).broke, ["webben"]);
    // Ett oprovat mellan ändrar inte det kända utfallet.
    r[0].status = Status::Oprovat;
    assert_eq!(saved.record(&r, false, 3), Default::default());
    r[0].status = Status::Godkant;
    assert_eq!(saved.record(&r, false, 4).fixed, ["webben"]);
    // Nätet jämförs för sig, och ett ändrat test börjar om.
    r[0].status = Status::Underkant;
    assert_eq!(saved.record(&r, true, 5), Default::default());
    r[0].text = "Något annat.".into();
    assert_eq!(saved.record(&r, false, 6), Default::default());
    std::fs::write(&file, "skräp").unwrap();
    assert_eq!(state::load(&file), state::Saved::default());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn junit_ar_giltig_och_kodar_text() {
    let mut t = template("brandvagg");
    t.tests.clear();
    add(&mut t, "a <b> & \"c\"", reach("pc1", "web1", None, true)).unwrap();
    let r = run(&t, None, &Net::Off, quick());
    let x = output::junit("labb <1>", &r);
    assert!(x.contains("name=\"a &lt;b&gt; &amp; &quot;c&quot;\""), "{x}");
    assert!(
        x.contains("<failure message=") && x.contains("failures=\"1\""),
        "{x}"
    );
}

#[test]
fn forslagen_galler_nu_och_ar_fa() {
    for tpl in crate::templates::all() {
        let t = (tpl.build)();
        let s = suggest(&t);
        assert!(s.len() <= 20, "{}", tpl.id);
        for c in s {
            assert!(uppdrag::check_ok(&c).is_ok(), "{}: {c:?}", tpl.id);
            assert_eq!(uppdrag::check_drawing(&t, &c), Ok(()), "{}: {c:?}", tpl.id);
        }
    }
    let mut t = template("brandvagg");
    t.tests.clear();
    let s = suggest(&t);
    assert!(
        s.iter().any(|c| matches!(c, Check::Nar { ska: false, .. })),
        "{s:?}"
    );
    assert!(s.contains(&reach("pc1", "web1", Some(80), true)), "{s:?}");
    // Det som redan finns föreslås inte igen.
    add(&mut t, "", reach("pc1", "web1", Some(80), true)).unwrap();
    assert!(!suggest(&t).contains(&reach("pc1", "web1", Some(80), true)));
}

#[test]
fn mallarnas_tester_stammer_med_ritningen() {
    let mut n = 0;
    for tpl in crate::templates::all() {
        let t = (tpl.build)();
        for r in run(&t, None, &Net::Off, quick()) {
            assert_eq!(r.status, Status::Godkant, "{}: {r:?}", tpl.id);
            n += 1;
        }
    }
    assert!(n >= 8, "{n}");
}
