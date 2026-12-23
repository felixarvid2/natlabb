//! Riktigt test av Academy-projektet "Bygg företagsnätet": facit byggs steg för
//! steg på samma nät, och trafiken ska gå (och stoppas) som uppgifterna säger.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::time::Duration;

use common::*;
use natlabb::academy::{self, Start};
use natlabb::company;
use natlabb::model::Topology;

/// `curl` från en nod, med några försök medan tjänsterna startar.
fn http_ok(from: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..15 {
        last = ns(from, &["curl", "-sS", "-m", "4", "--noproxy", "*", url]);
        if last.ok {
            return last;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    last
}

fn http_fails(from: &str, url: &str) -> bool {
    !ns(from, &["curl", "-sS", "-m", "3", "--noproxy", "*", url]).ok
}

#[test]
fn foretagsnatet_byggs_steg_for_steg_och_fungerar() {
    if !real("foretagsnatet_byggs_steg_for_steg_och_fungerar") {
        return;
    }
    for (cmd, arg) in [
        ("nginx", "-v"),
        ("haproxy", "-v"),
        ("named", "-v"),
        ("wg", "--version"),
        ("curl", "--version"),
    ] {
        if !run(&[cmd, arg]).ok {
            eprintln!("SKIPPAR foretagsnatet: {cmd} saknas");
            return;
        }
    }

    // Som en elev gör: varje steg byggs som en uppdatering av nätet från förra steget.
    let course = company::course();
    let Start::Build(start) = &course.lessons[0].start else {
        panic!("första steget saknar startritning");
    };
    let mut lab = Lab::new();
    let mut built: Topology = start();
    lab.apply(&built);
    for lesson in &course.lessons {
        let mut next = built.clone();
        assert!(academy::apply_solution(&mut next, &lesson.tasks[0]));
        lab.apply_diff(&built, &next);
        built = next;
        // Det tidigare stegens nät ska fortfarande fungera.
        let p = ping_ok("pc1", "10.80.1.101");
        assert!(p.ok, "{}: pc1 når inte pc2:\n{}", lesson.id, p.text());
        if lesson.id != "bygg-1" {
            let p = ping_ok("pc1", "192.0.2.100");
            assert!(p.ok, "{}: pc1 når inte internet:\n{}", lesson.id, p.text());
        }
    }

    // Innernätet når webben genom namnet och lastbalanseraren.
    let o = http_ok("pc1", "http://www.foretag.se/");
    assert!(o.ok, "pc1 når inte www.foretag.se:\n{}", o.text());
    // Internet når den genom portvidarebefordran på routerns utsida.
    let o = http_ok("inet1", "http://192.0.2.10/");
    assert!(o.ok, "inet1 når inte webben utifrån:\n{}", o.text());
    // DMZ är stängd för annat, och når inte innernätet.
    assert!(
        ping_fails("web1", "10.80.1.100"),
        "web1 når pc1 trots brandväggen"
    );
    assert!(ping_fails("pc1", "10.80.2.11"), "ping in i DMZ ska nekas");
    assert!(
        http_fails("inet1", "http://192.0.2.10:8080/"),
        "bara port 80 ska släppas in"
    );
    // Filialen nås genom tunneln.
    let p = ping_ok("pc1", "10.90.0.10");
    assert!(p.ok, "pc1 når inte filialen genom VPN:\n{}", p.text());
    let p = ping_ok("pc3", "10.80.1.100");
    assert!(p.ok, "filialen når inte pc1:\n{}", p.text());
}
