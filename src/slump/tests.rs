use super::*;

/// Antalet frön per svårighet. `NATLABB_FRON=2000` provar fler.
fn seeds() -> u64 {
    std::env::var("NATLABB_FRON")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(120)
}

fn run(level: Level) {
    let mut kinds = BTreeMap::<&str, usize>::new();
    let mut bases = BTreeMap::<String, usize>::new();
    for seed in 0..seeds() {
        let g = generate(level, seed).unwrap_or_else(|e| panic!("{level:?} {seed}: {e}"));
        let task = &g.exercise.tasks[0];
        let at = format!("{level:?} frö {seed} ({}: {:?})", g.template, g.faults);
        // Alla mål var uppfyllda före felet, alltså går felet att rätta genom att ångra det.
        assert!(failing(&g.base, &task.goals).is_empty(), "{at}: facit");
        // Symtomet syns.
        assert!(
            !failing(&task.start, &task.goals).is_empty(),
            "{at}: inget symtom"
        );
        if level == Level::Svar {
            assert!(g.faults.len() >= 2, "{at}");
            // Att rätta ett enda fel räcker aldrig.
            for (i, t) in g.without.iter().enumerate() {
                assert!(!failing(t, &task.goals).is_empty(), "{at}: fel {i} räckte");
            }
        } else {
            assert_eq!(g.faults.len(), 1, "{at}");
            assert_eq!(g.without[0], g.base, "{at}: ångrat fel ska ge facit");
        }
        if seed % 8 == 0 {
            assert_eq!(generate(level, seed).unwrap(), g, "{at}: inte samma igen");
            let text = g.exercise.to_json().unwrap();
            assert_eq!(Exercise::parse(&text).unwrap().tasks[0].goals, task.goals);
        }
        for (f, _) in &g.faults {
            *kinds.entry(f.label()).or_default() += 1;
        }
        *bases.entry(g.template.clone()).or_default() += 1;
    }
    eprintln!("{level:?}: {kinds:?}\n{bases:?}");
    let min = if level == Level::Latt { 4 } else { 8 };
    assert!(kinds.len() >= min, "för få sorters fel: {kinds:?}");
}

#[test]
fn latta_uppdrag_har_symtom_och_gar_att_losa() {
    run(Level::Latt);
}

#[test]
fn medelsvara_uppdrag_har_symtom_och_gar_att_losa() {
    run(Level::Medel);
}

#[test]
fn svara_uppdrag_har_flera_fel_som_doljer_varandra() {
    run(Level::Svar);
}

/// Utskriften av fröna ett till tre ska vara densamma mellan datorer: inget slumpat namn i nätet.
#[test]
fn samma_fro_ger_samma_nat() {
    for level in Level::ALL {
        for seed in [1, 2, 3] {
            let (a, b) = (generate(level, seed).unwrap(), generate(level, seed).unwrap());
            assert_eq!(a.exercise.to_json().unwrap(), b.exercise.to_json().unwrap());
        }
    }
}

#[test]
fn eget_nat_och_fel_nat() {
    let own = template("01a").unwrap();
    let g = generate_on(Level::Latt, 7, "", Some(&own)).unwrap();
    assert_eq!(g.template, "egen");
    assert!(generate_on(Level::Latt, 7, "", Some(&Topology::default())).is_err());
    assert!(generate_on(Level::Latt, 7, "finns-inte", None).is_err());
}

#[test]
fn skillnader_laggs_ihop_och_krockar_marks() {
    let base = template("01a").unwrap();
    let json = serde_json::to_value(&base).unwrap();
    let patch = |f: &dyn Fn(&mut Topology)| {
        let mut t = base.clone();
        f(&mut t);
        let mut p = Patch::new();
        diff(&json, &serde_json::to_value(&t).unwrap(), &mut Vec::new(), &mut p);
        p
    };
    let a = patch(&|t| t.links[0].a.iface.up = false);
    let b = patch(&|t| t.links[0].a.iface.mtu = Some(1000));
    let c = patch(&|t| t.links[0].a.iface.up = false);
    assert!(!overlap(&a, &b) && overlap(&a, &c));
    let both = apply(&json, &[&a, &b]).unwrap();
    assert!(!both.links[0].a.iface.up && both.links[0].a.iface.mtu == Some(1000));
    assert_eq!(apply(&json, &[]).unwrap(), base);
}
