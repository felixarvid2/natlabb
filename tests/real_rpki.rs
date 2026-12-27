//! Riktigt test av RPKI-kontrollen mot `stayrtr` och FRR. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`), när `bgpd`, `stayrtr` och
//! FRR:s modul för RPKI finns. Mallen `rpki` med namnen prefixade `rk`.

mod common;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{Service, Topology};
use natlabb::rpki::{self, Mode, Roa, State};
use natlabb::{frr, inspect, pathtrace, services, templates};

const VICTIM: &str = "203.0.113.0/24";
const WRONG: &str = "203.0.113.0/25";
const ROUTERS: [&str; 4] = ["rkkund", "rktransit", "rkoffer", "rkfel"];

/// Mallen med prefixade namn.
fn lab_topology() -> Topology {
    let mut t = (templates::all()
        .into_iter()
        .find(|x| x.id == "rpki")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("rk{}", n.name);
        if let Some(b) = &mut n.ns.routing.bgp {
            for s in &mut b.rpki.servers {
                *s = format!("rk{s}");
            }
        }
    }
    t
}

fn missing() -> bool {
    if !frr::installed(&["bgpd"]) {
        eprintln!("SKIPPAR rpki: FRR (zebra och bgpd) saknas");
    } else if !services::installed(natlabb::model::ServiceEngine::Stayrtr) {
        eprintln!("SKIPPAR rpki: stayrtr saknas");
    } else if !rpki::module_installed() {
        eprintln!("SKIPPAR rpki: FRR:s modul bgpd_rpki.so (frr-rpki-rtrlib) saknas");
    } else {
        return false;
    }
    true
}

fn status(node: &str) -> rpki::Status {
    let argv = rpki::show_argv(node);
    natlabb::allow::check(&argv).expect("allow");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    rpki::parse_status(&run(&argv).stdout)
}

fn vtysh(node: &str, command: &str) -> String {
    let dir = frr::node_dir(node);
    run(&["vtysh", "--vty_socket", &dir, "-c", command]).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for r in ROUTERS {
        out.push_str(&format!("--- {r} ---\n{}", ns(r, &["ip", "route"]).stdout));
        let dir = frr::node_dir(r);
        for f in ["error.log", "bgpd.log", "bgpd.conf"] {
            let body = std::fs::read_to_string(format!("{dir}/{f}")).unwrap_or_default();
            let tail: Vec<&str> = body.lines().rev().take(40).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            out.push_str(&format!("-- {f} --\n{}\n", tail.join("\n")));
        }
        for c in [
            "show bgp summary",
            "show bgp ipv4 unicast",
            "show rpki cache-connection",
            "show rpki prefix-table",
        ] {
            out.push_str(&vtysh(r, c));
        }
    }
    let log = std::fs::read_to_string(services::paths("rkrpki", 0).error).unwrap_or_default();
    out.push_str(&format!("-- stayrtr --\n{log}"));
    out
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(240), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_secs(1));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Näten `node` har lärt sig med BGP.
fn learned(node: &str) -> BTreeSet<String> {
    let o = ns(node, &["ip", "-j", "route", "show"]);
    inspect::parse_routes(&o.stdout)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.proto == "bgp")
        .map(|r| r.dst)
        .collect()
}

fn model(t: &Topology, node: &str) -> BTreeSet<String> {
    let id = t.nodes.iter().find(|n| n.name == node).unwrap().id;
    pathtrace::model_routes(t, id)
        .into_iter()
        .filter(|r| r.proto == "bgp")
        .map(|r| r.dst)
        .collect()
}

fn set(t: &Topology, f: impl FnOnce(&mut Mode, &mut Service)) -> Topology {
    let mut new = t.clone();
    let mut server = new.nodes.iter().find(|n| n.name == "rkrpki").unwrap().ns.services[0].clone();
    let transit = new.nodes.iter_mut().find(|n| n.name == "rktransit").unwrap();
    f(
        &mut transit.ns.routing.bgp.as_mut().unwrap().rpki.mode,
        &mut server,
    );
    new.nodes
        .iter_mut()
        .find(|n| n.name == "rkrpki")
        .unwrap()
        .ns
        .services[0] = server;
    new
}

/// Kunden har exakt de här näten, ritningen säger samma sak, och `server` nås
/// bara när trafiken går till rätt AS.
fn check(t: &Topology, wrong: bool) {
    let mut want: BTreeSet<String> = [VICTIM.to_string()].into();
    if wrong {
        want.insert(WRONG.into());
    }
    wait(
        if wrong {
            "kunden får den felaktiga rutten"
        } else {
            "kunden har bara offrets rutt"
        },
        || learned("rkkund") == want,
    );
    assert_eq!(model(t, "rkkund"), want, "ritningen för kunden");
    if wrong {
        wait("trafiken går till fel AS", || {
            ping_ok("rkpc1", "203.0.113.20").ok
        });
        assert!(ping_fails("rkpc1", "203.0.113.10"), "{}", diag());
    } else {
        wait("server nås", || ping_ok("rkpc1", "203.0.113.10").ok);
        assert!(ping_fails("rkpc1", "203.0.113.20"), "{}", diag());
    }
}

fn pid(path: &str) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn synced(roas: usize) {
    wait("transit har ROA:erna", || {
        let s = status("rktransit");
        s.connected && s.roas == roas
    });
}

#[test]
fn rpki_nekar_markerar_och_foredrar() {
    if !real("rpki_nekar_markerar_och_foredrar") || missing() {
        return;
    }
    let t = lab_topology();
    let mut lab = Lab::new();
    lab.apply(&t);

    // Neka ogiltiga: fels längre prefix når aldrig kunden.
    synced(2);
    check(&t, false);
    wait("transit ser offrets rutt som giltig", || {
        status("rktransit")
            .routes
            .contains(&(State::Valid, VICTIM.to_string()))
    });
    assert!(
        !status("rktransit").routes.iter().any(|r| r.1 == WRONG),
        "{}",
        diag()
    );

    // Utan kontroll går trafiken fel.
    let off = set(&t, |m, _| *m = Mode::Off);
    lab.apply_diff(&t, &off);
    check(&off, true);

    // Bara markera: rutten tas emot men syns som ogiltig.
    let mark = set(&t, |m, _| *m = Mode::Mark);
    lab.apply_diff(&off, &mark);
    check(&mark, true);
    wait("transit märker fels rutt som ogiltig", || {
        status("rktransit")
            .routes
            .contains(&(State::Invalid, WRONG.to_string()))
    });

    // Föredra giltiga: local preference 200 och 50, men längre prefix går före.
    let prefer = set(&t, |m, _| *m = Mode::Prefer);
    lab.apply_diff(&mark, &prefer);
    check(&prefer, true);
    for (net, pref) in [(VICTIM, 200), (WRONG, 50)] {
        wait(&format!("{net} har local preference {pref}"), || {
            vtysh("rktransit", &format!("show bgp ipv4 unicast {net} json"))
                .replace(' ', "")
                .contains(&format!("\"locPrf\":{pref},"))
        });
    }

    lab.teardown();
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
    assert!(!std::path::Path::new(services::RUN_DIR).exists());
}

#[test]
fn andrade_roa_slar_igenom_utan_omstart() {
    if !real("andrade_roa_slar_igenom_utan_omstart") || missing() {
        return;
    }
    let t = lab_topology();
    let mut lab = Lab::new();
    lab.apply(&t);
    synced(2);
    check(&t, false);

    let bgpd = format!("{}/bgpd.pid", frr::node_dir("rktransit"));
    let stayrtr = services::paths("rkrpki", 0).pid;
    let pids = (pid(&bgpd), pid(&stayrtr));
    assert!(!pids.0.is_empty() && !pids.1.is_empty(), "{pids:?}");
    // stayrtr kör utan rättigheter (nobody).
    let proc_status = std::fs::read_to_string(format!("/proc/{}/status", pids.1)).unwrap();
    let uid = proc_status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    assert!(uid.split_whitespace().skip(1).all(|u| u == "65534"), "{uid}");

    // En ROA ger AS 65002 rätt till sitt nät: rutten ska komma fram.
    let allowed = set(&t, |_, server| {
        server.roas.push(Roa {
            prefix: WRONG.into(),
            max_length: 0,
            asn: 65002,
        });
    });
    lab.apply_diff(&t, &allowed);
    synced(3);
    check(&allowed, true);

    // Och tillbaka: nu nekas den igen.
    lab.apply_diff(&allowed, &t);
    synced(2);
    check(&t, false);
    assert_eq!((pid(&bgpd), pid(&stayrtr)), pids, "inget skulle startas om");

    // Servern försvinner: FRR behåller tabellen och nekar fortfarande.
    assert!(run(&["pkill", "-F", &stayrtr, "stayrtr"]).ok);
    wait("kontakten är borta", || !status("rktransit").connected);
    assert_eq!(learned("rkkund"), [VICTIM.to_string()].into());

    lab.teardown();
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
    assert!(!std::path::Path::new(services::RUN_DIR).exists());
}
