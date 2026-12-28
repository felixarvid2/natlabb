//! Riktiga tester av tjänster i labben: en webbserver med Nginx och Apache.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara för
//! de motorer som finns installerade på datorn.

mod common;

use common::*;
use natlabb::balance;
use natlabb::deps;
use natlabb::model::{
    Backend, BalanceAlgorithm, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology,
};

/// Två datorer på en switch, där `p`w kör webbservern och `p`c hämtar sidan.
fn web_lab(p: &str, engine: ServiceEngine) -> (Topology, natlabb::model::NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let web = node(&mut t, NodeKind::Pc, &format!("{p}w"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-w"), None),
        (web, "eth0", Some("10.71.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.71.1.2/24")),
    );
    t.node_mut(web).unwrap().ns.services = vec![Service {
        engine,
        ..Service::default()
    }];
    (t, web)
}

/// Hämtar sidan från klienten, med några försök medan servern startar.
fn fetch(cli: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..12 {
        last = ns(cli, &["curl", "-fsS", "--max-time", "2", url]);
        if last.ok {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[test]
fn web_server_answers_for_both_engines() {
    if !real("web_server_answers_for_both_engines") {
        return;
    }
    if deps::find_in_path("curl").is_none() {
        eprintln!("SKIPPAR web_server_answers_for_both_engines: `curl` saknas");
        return;
    }
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Web).into_iter().enumerate() {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR webbservern med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        // Egna prefix ("web0", "web1"): andra testfiler använder "itN", och kärnan tar bort
        // veth-par asynkront efter `ip netns del`, så återanvända namn kan krocka.
        let p = format!("web{i}");
        // Eget Lab per motor, så att nedrivningen bara gäller den här labben
        // (tjänstekatalogen delas av alla labb på datorn).
        let mut lab = Lab::new();
        let (t, web) = web_lab(&p, engine);
        lab.apply(&t);

        // Servern svarar på nodens adress på port 80.
        let r = fetch(&format!("{p}c"), "http://10.71.1.1/");
        assert!(r.ok, "{} svarade inte: {}", engine.label(), r.text());
        // Startsidan visar nodens namn och IP.
        assert!(
            r.stdout.contains(&format!("{p}w")) && r.stdout.contains("10.71.1.1"),
            "{}: {}",
            engine.label(),
            r.stdout
        );

        // Egen HTML skrivs till startsidan, och tjänsten startas om när
        // inställningarna ändras (porten byts).
        let mut t2 = t.clone();
        let n = t2.node_mut(web).unwrap();
        n.ns.services[0].page = "<h1>egen sida</h1>".into();
        n.ns.services[0].port = 8080;
        lab.apply_diff(&t, &t2);
        let r = fetch(&format!("{p}c"), "http://10.71.1.1:8080/");
        assert!(r.ok, "{} på port 8080 svarade inte: {}", engine.label(), r.text());
        assert!(r.stdout.contains("egen sida"), "{}: {}", engine.label(), r.stdout);

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}w"))).exists(),
            "{}: tjänstens katalog finns kvar efter nedrivningen",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}w")),
            "{}: namnrymden finns kvar efter nedrivningen",
            engine.label()
        );
        // Processen är stoppad (pgrep hittar ingen med tjänstens katalog i kommandoraden).
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}w/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR webbservern: varken nginx eller apache2 finns");
    }
}

/// Två webbservrar, en lastbalanserare och en klient på en switch. Klienten
/// hämtar sidan genom lastbalanseraren, som delar trafiken mellan servrarna.
fn balance_lab(p: &str, engine: ServiceEngine) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let w1 = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let w2 = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    let lb = node(&mut t, NodeKind::Pc, &format!("{p}lb"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    for (i, (n, addr)) in [
        (w1, "10.72.1.1/24"),
        (w2, "10.72.1.2/24"),
        (lb, "10.72.1.3/24"),
        (cli, "10.72.1.4/24"),
    ]
    .into_iter()
    .enumerate()
    {
        cable(&mut t, (sw, &format!("{p}-{i}"), None), (n, "eth0", Some(addr)));
    }
    // Webbservrarna svarar på port 80 med varsin startsida.
    t.node_mut(w1).unwrap().ns.services = vec![Service::default()];
    t.node_mut(w2).unwrap().ns.services = vec![Service::default()];
    t.node_mut(lb).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Balancer,
        engine,
        backends: vec![
            Backend {
                address: "10.72.1.1".into(),
                port: 0,
            },
            Backend {
                address: "10.72.1.2".into(),
                port: 0,
            },
        ],
        algorithm: BalanceAlgorithm::Roundrobin,
        ..Service::default()
    }];
    (t, lb)
}

/// En databasserver och en klient på en switch, nät 10.74.1.0/24.
fn database_lab(p: &str) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, &format!("{p}sw"));
    let srv = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    let cli = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut t,
        (sw, &format!("{p}-s"), None),
        (srv, "eth0", Some("10.74.1.1/24")),
    );
    cable(
        &mut t,
        (sw, &format!("{p}-c"), None),
        (cli, "eth0", Some("10.74.1.2/24")),
    );
    t.node_mut(srv).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Database,
        engine: ServiceEngine::Postgres,
        database: "skolan".into(),
        db_user: "lisa".into(),
        db_password: "hemlig".into(),
        allowed_networks: vec!["10.74.1.0/24".into()],
        sql: "CREATE TABLE IF NOT EXISTS t (id int); INSERT INTO t VALUES (1);".into(),
        ..Service::default()
    }];
    (t, srv)
}

/// `psql` från klienten, med några försök medan databasservern startar.
fn psql(cli: &str, uri: &str, sql: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..40 {
        last = ns(cli, &["psql", uri, "-tAc", sql]);
        if last.ok {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[test]
fn database_answers_queries() {
    if !real("database_answers_queries") {
        return;
    }
    if natlabb::postgres::bin_dir().is_none() {
        eprintln!("SKIPPAR database_answers_queries: PostgreSQL saknas");
        return;
    }
    if deps::find_in_path("psql").is_none() {
        eprintln!("SKIPPAR database_answers_queries: `psql` saknas");
        return;
    }
    // Eget prefix ("db0"), se den andra testfilen om namn som återanvänds.
    let p = "db0";
    let mut lab = Lab::new();
    let (t, _srv) = database_lab(p);
    lab.apply(&t);

    let uri = "postgresql://lisa:hemlig@10.74.1.1:5432/skolan";
    // En fråga från en annan dator i labbet får svar.
    let r = psql(&format!("{p}c"), uri, "SELECT 1");
    assert!(r.ok, "databasservern svarade inte: {}", r.text());
    assert_eq!(r.stdout.trim(), "1", "{}", r.text());
    // SQL:en från starten har körts som användaren.
    let r = psql(&format!("{p}c"), uri, "SELECT count(*) FROM t");
    assert!(r.ok, "{}", r.text());
    assert_eq!(r.stdout.trim(), "1", "{}", r.text());
    // Ett fel lösenord nekas av pg_hba.conf.
    let bad = "postgresql://lisa:fel@10.74.1.1:5432/skolan";
    let r = ns(&format!("{p}c"), &["psql", bad, "-tAc", "SELECT 1"]);
    assert!(!r.ok, "fel lösenord godtogs: {}", r.text());

    // Nedrivningen stoppar processen och tar bort filerna.
    lab.teardown();
    assert!(
        !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}s"))).exists(),
        "databasserverns katalog finns kvar efter nedrivningen"
    );
    assert!(
        !netns_exists(&format!("{p}s")),
        "namnrymden finns kvar efter nedrivningen"
    );
    let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}s/")]);
    assert!(!ps.ok, "processen körs kvar: {}", ps.text());
}

/// Bygger databasservern med `password` och `sql`. Ger svaret på en inloggning med lösenordet.
fn database_with(p: &str, password: &str, sql: &str) -> Out {
    let mut lab = Lab::new();
    let (mut t, srv) = database_lab(p);
    {
        let s = &mut t.node_mut(srv).unwrap().ns.services[0];
        s.db_password = password.into();
        s.sql = sql.into();
    }
    // Startsteget får misslyckas på SQL:en; servern ska ändå vara uppe.
    lab.topos_register(&t);
    let _ = run_plan(&natlabb::plan::build_plan(&t, &lab.opts));
    let env = format!("PGPASSWORD={password}");
    let args = [
        "env",
        &env,
        "psql",
        "-h",
        "10.74.1.1",
        "-U",
        "lisa",
        "-d",
        "skolan",
        "-tAc",
        "SELECT 1",
    ];
    let mut r = Out::default();
    for _ in 0..20 {
        r = ns(&format!("{p}c"), &args);
        if r.ok {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    lab.teardown();
    r
}

fn has_postgres(test: &str) -> bool {
    let ok = natlabb::postgres::bin_dir().is_some() && deps::find_in_path("psql").is_some();
    if !ok {
        eprintln!("SKIPPAR {test}: PostgreSQL saknas");
    }
    ok
}

/// En labbfil kan komma från någon annan: SQL-texten får inte köra program på datorn.
#[test]
fn database_sql_never_runs_programs() {
    let test = "database_sql_never_runs_programs";
    if !real(test) || !has_postgres(test) {
        return;
    }
    let mark = std::path::PathBuf::from(format!("/tmp/natlabb-dbk-{}", std::process::id()));
    let sql = format!("SELECT 1;\n\\! touch {}\nSELECT 2;", mark.display());
    let r = database_with("dbk", "hemlig", &sql);
    let ran = mark.exists();
    let _ = std::fs::remove_file(&mark);
    assert!(!ran, "SQL-texten körde ett program");
    assert!(r.ok, "servern svarar inte: {}", r.text());
}

/// Lösenordet gäller precis som det är skrivet, även med tecken som betyder något i SQL.
#[test]
fn database_password_is_only_a_password() {
    let test = "database_password_is_only_a_password";
    if !real(test) || !has_postgres(test) {
        return;
    }
    let r = database_with("dbl", "a'b$$ c\\d:e", "SELECT 1;");
    assert!(r.ok, "lösenordet gäller inte som det är skrivet: {}", r.text());
}

#[test]
fn load_balancer_answers_for_both_engines() {
    if !real("load_balancer_answers_for_both_engines") {
        return;
    }
    for prog in ["curl", "nginx"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR load_balancer_answers_for_both_engines: `{prog}` saknas");
            return;
        }
    }
    let mut tried = 0;
    for (i, engine) in ServiceEngine::for_kind(ServiceKind::Balancer)
        .into_iter()
        .enumerate()
    {
        if deps::find_in_path(engine.program()).is_none() {
            eprintln!(
                "SKIPPAR lastbalanseraren med {}: {} saknas",
                engine.label(),
                engine.program()
            );
            continue;
        }
        tried += 1;
        // Eget prefix per motor ("lb0", "lb1"), se den andra testfilen.
        let p = format!("lb{i}");
        let mut lab = Lab::new();
        let (t, lb) = balance_lab(&p, engine);
        lab.apply(&t);

        // Lastbalanseraren svarar, och varvturen skickar trafiken till båda
        // webbservrarna.
        let mut seen: Vec<String> = Vec::new();
        for _ in 0..6 {
            let r = fetch(&format!("{p}c"), "http://10.72.1.3/");
            assert!(r.ok, "{} svarade inte: {}", engine.label(), r.text());
            seen.push(r.stdout);
        }
        let a = seen.iter().filter(|s| s.contains(&format!("{p}a"))).count();
        let b = seen.iter().filter(|s| s.contains(&format!("{p}b"))).count();
        assert!(
            a > 0 && b > 0,
            "{}: bara {a} sidor från a och {b} från b: {seen:?}",
            engine.label()
        );

        // En ändrad port startar om lastbalanseraren med den nya porten.
        let mut t2 = t.clone();
        t2.node_mut(lb).unwrap().ns.services[0].port = 8080;
        lab.apply_diff(&t, &t2);
        let r = fetch(&format!("{p}c"), "http://10.72.1.3:8080/");
        assert!(
            r.ok && (r.stdout.contains(&format!("{p}a")) || r.stdout.contains(&format!("{p}b"))),
            "{} på port 8080: {}",
            engine.label(),
            r.text()
        );

        // Liveinfon frågar varje backend om den svarar i lastbalanserarens
        // namnrymd. En adress utan server svarar inte.
        let check = |address: &str| {
            let b = Backend {
                address: address.into(),
                port: 0,
            };
            let argv = balance::check_argv(Some(&format!("{p}lb")), &b).unwrap();
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            run(&argv)
        };
        let r = check("10.72.1.1");
        assert!(
            r.ok,
            "{}: kontrollen av en backend misslyckades: {}",
            engine.label(),
            r.text()
        );
        assert_eq!(r.stdout.trim(), "200", "{}: {}", engine.label(), r.text());
        assert!(
            !check("10.72.1.9").ok,
            "{}: en adress utan server svarade",
            engine.label()
        );

        // Nedrivningen stoppar processen och tar bort filerna.
        lab.teardown();
        assert!(
            !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}lb"))).exists(),
            "{}: lastbalanserarens katalog finns kvar",
            engine.label()
        );
        assert!(
            !netns_exists(&format!("{p}lb")),
            "{}: namnrymden finns kvar",
            engine.label()
        );
        let ps = run(&["pgrep", "-f", &format!("/run/natlabb/svc/{p}lb/")]);
        assert!(!ps.ok, "{}: processen körs kvar: {}", engine.label(), ps.text());
    }
    if tried == 0 {
        eprintln!("SKIPPAR lastbalanseraren: varken haproxy eller nginx finns");
    }
}
