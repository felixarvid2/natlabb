//! Riktigt test av feltestet: VRRP-mallen (redundans), samma nät utan redundans, och att felet
//! återställs när programmet eller hjälpprocessen dödas. Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `flt`.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use common::*;
use natlabb::faulttest::{self, Fault, Request, Run};
use natlabb::frr;
use natlabb::model::{NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::{services, stp, vrrp};

/// En mall med egna namn på allt som hamnar i kärnan.
fn template(id: &str) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == id)
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("flt{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-flt{rest}");
            }
        }
    }
    t
}

/// Två datorer bakom en switch och en router till en server: ingen annan väg.
fn plain() -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "fltpc");
    let sw = node(&mut t, NodeKind::Switch, "fltsw");
    let r = node(&mut t, NodeKind::Router, "fltr");
    let srv = node(&mut t, NodeKind::Pc, "fltsrv");
    cable(&mut t, (sw, "v-fltpc", None), (pc, "eth0", Some("10.61.1.10/24")));
    cable(&mut t, (sw, "v-fltr", None), (r, "eth0", Some("10.61.1.1/24")));
    cable(
        &mut t,
        (r, "eth1", Some("10.61.2.1/24")),
        (srv, "eth0", Some("10.61.2.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.61.1.1".into();
    t.node_mut(srv).unwrap().ns.gateway = "10.61.2.1".into();
    t
}

fn run_test(t: &Topology, fault: &str, pair: &str, seconds: u32) -> Run {
    let req = Request {
        faults: vec![faulttest::parse_fault(t, fault).unwrap()],
        pairs: vec![faulttest::parse_pair(pair).unwrap()],
        seconds,
        services: Vec::new(),
    };
    run_request(t, fault, &req)
}

fn run_request(t: &Topology, fault: &str, req: &Request) -> Run {
    let opts = natlabb::plan::PlanOptions::detect(None);
    let cancel = AtomicBool::new(false);
    let r = faulttest::run(t, &opts, req, faulttest::local_exec(), &cancel, &mut |l| {
        println!("{l}")
    })
    .unwrap_or_else(|e| panic!("{fault}: {e:#}"));
    println!("{}", r.text());
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    r
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn reach(ns_name: &str, ip: &str) -> bool {
    ns(ns_name, &["ping", "-c", "1", "-W", "1", ip]).ok
}

fn link_up(ns_name: Option<&str>, dev: &str) -> bool {
    let o = match ns_name {
        Some(n) => ns(n, &["ip", "-o", "link", "show", "dev", dev]),
        None => run(&["ip", "-o", "link", "show", "dev", dev]),
    };
    o.stdout
        .split(['<', '>'])
        .nth(1)
        .is_some_and(|f| f.split(',').any(|x| x == "UP"))
}

fn guard_alive() -> bool {
    std::path::Path::new(faulttest::RUN_DIR).join("events").exists()
        && !std::fs::read_to_string(format!("{}/events", faulttest::RUN_DIR))
            .unwrap_or_default()
            .contains("\nklar ")
}

#[test]
fn vrrp_tar_over_nar_den_aktiva_routern_stangs_av() {
    if !real("vrrp_tar_over_nar_den_aktiva_routern_stangs_av") {
        return;
    }
    if !vrrp::installed() {
        eprintln!("SKIPPAR feltest VRRP: keepalived saknas");
        return;
    }
    let t = template("vrrp");
    let mut lab = Lab::new();
    lab.apply(&t);
    let settled = |t: &Topology| {
        let state = |r: &str| {
            let n = t.nodes.iter().find(|n| n.name == r).unwrap();
            let argv = vrrp::show_argv(r);
            let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
            vrrp::parse_status(&run(&argv).stdout, n).states[0]
        };
        state("fltr1") == vrrp::State::Master
            && state("fltr2") == vrrp::State::Backup
            && reach("fltpc1", "203.0.113.10")
    };
    wait_for("VRRP kom inte igång", || settled(&t));

    let r = run_test(&t, "router fltr1", "fltpc1,fltsrv", 15);
    // Routrarna NAT:ar: servern kan inte pinga datorn, så bara ett håll mäts.
    assert_eq!(r.directions.len(), 1, "{r:?}");
    assert!(r.notes[0].contains("mättes inte"), "{:?}", r.notes);
    let to_srv = &r.directions[0];
    assert_eq!((to_srv.from.as_str(), to_srv.to.as_str()), ("fltpc1", "fltsrv"));
    for d in &r.directions {
        // VRRP väntar tre annonser (cirka 3 s).
        assert!(d.returned, "{d:?}");
        assert!(d.outage > 0.5 && d.outage < 12.0, "{d:?}");
        assert!(d.first_loss.unwrap() < 3.0, "{d:?}");
    }
    assert!(r.verdict[0].contains("VRRP"), "{:?}", r.verdict);
    // Allt är återställt: länkar, standardrutten på r1 och rollerna.
    assert!(link_up(Some("fltr1"), "eth0") && link_up(Some("fltr1"), "eth1"));
    assert!(
        ns("fltr1", &["ip", "route"])
            .stdout
            .contains("default via 100.64.1.1")
    );
    wait_for("r1 tog inte tillbaka rollen", || settled(&t));
    assert!(!std::path::Path::new(faulttest::RUN_DIR).exists());

    // Snällt stopp: keepalived lämnar över direkt och vakten startar den igen.
    let r = run_test(&t, "stoppa fltr1:vrrp", "fltpc1,fltsrv", 8);
    assert!(
        r.directions.iter().all(|d| d.returned && d.outage < 8.0),
        "{:?}",
        r.directions
    );
    wait_for("keepalived kom inte tillbaka", || settled(&t));

    // Krasch (förvalet): adressen ligger kvar på r1 medan r2 tar över, och städas sedan bort.
    let vip = || {
        ns("fltr1", &["ip", "-4", "-o", "addr", "show", "dev", "eth0"])
            .stdout
            .contains("10.50.0.254/")
    };
    let pid = || std::fs::read_to_string(format!("{}/keepalived.pid", vrrp::node_dir("fltr1"))).ok();
    let before = pid().expect("keepalived kör");
    let r = run_test(&t, "tjanst fltr1:vrrp", "fltpc1,fltsrv", 10);
    assert!(r.faults[0].starts_with("Krascha"), "{:?}", r.faults);
    assert!(r.directions.iter().all(|d| !d.still_down()), "{r:?}");
    assert!(
        r.verdict.iter().any(|v| v.contains("utan att lämna över")),
        "{:?}",
        r.verdict
    );
    wait_for("keepalived kom inte tillbaka efter kraschen", || {
        settled(&t) && pid().is_some_and(|p| p != before) && vip()
    });
    assert!(
        !ns("fltr2", &["ip", "-4", "-o", "addr", "show", "dev", "eth0"])
            .stdout
            .contains("10.50.0.254/")
    );
}

#[test]
fn utan_redundans_kommer_trafiken_forst_efter_aterstallningen() {
    if !real("utan_redundans_kommer_trafiken_forst_efter_aterstallningen") {
        return;
    }
    let t = plain();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait_for("nätet kom inte igång", || reach("fltpc", "10.61.2.10"));

    for fault in [
        "kabel fltsw:v-fltr",
        "switch fltsw",
        "router fltr",
        "kabel fltr-fltsrv",
    ] {
        let r = run_test(&t, fault, "fltpc,fltsrv", 6);
        for d in &r.directions {
            assert!(!d.returned, "{fault}: {d:?}");
            assert!(d.outage > 5.0 && d.outage < 20.0, "{fault}: {d:?}");
            assert!(
                d.gaps.iter().all(|g| !g.open),
                "{fault}: kom aldrig tillbaka: {d:?}"
            );
        }
        assert!(
            r.verdict[0].contains("ingen annan väg"),
            "{fault}: {:?}",
            r.verdict
        );
        assert!(reach("fltpc", "10.61.2.10"), "{fault}");
        assert!(
            ns("fltsrv", &["ip", "route"])
                .stdout
                .contains("default via 10.61.2.1"),
            "{fault}"
        );
    }

    // Ett annat feltest får inte starta medan ett pågår, och ett avbrutet återställer direkt.
    let file = std::env::temp_dir().join(format!("natlabb-flt-{}.json", std::process::id()));
    t.save(&file).unwrap();
    let fault: Fault = faulttest::parse_fault(&t, "kabel fltsw:v-fltr").unwrap();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let worker = {
        let (t, cancel) = (t.clone(), cancel.clone());
        std::thread::spawn(move || {
            let req = Request {
                faults: vec![fault],
                pairs: vec![("fltpc".into(), "fltsrv".into())],
                seconds: 300,
                services: Vec::new(),
            };
            let opts = natlabb::plan::PlanOptions::detect(None);
            faulttest::run(&t, &opts, &req, faulttest::local_exec(), &cancel, &mut |_| {})
        })
    };
    wait_for("felet infördes inte", || !link_up(None, "v-fltr"));
    let second = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .args(["faulttest", file.to_str().unwrap()])
        .args(["--fel", "kabel fltsw:v-fltpc", "--mellan", "fltsrv,10.61.2.1"])
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("pågår redan"),
        "{second:?}"
    );
    assert!(
        !link_up(None, "v-fltr"),
        "det andra testet återställde det första"
    );
    cancel.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = worker.join().unwrap().unwrap_err();
    assert!(err.to_string().contains("avbröts"), "{err}");
    assert!(link_up(None, "v-fltr"));
    let _ = std::fs::remove_file(&file);
}

#[test]
fn felet_aterstalls_nar_programmet_eller_hjalpen_dodas() {
    if !real("felet_aterstalls_nar_programmet_eller_hjalpen_dodas") {
        return;
    }
    let t = plain();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait_for("nätet kom inte igång", || reach("fltpc", "10.61.2.10"));
    let file = std::env::temp_dir().join(format!("natlabb-fltk-{}.json", std::process::id()));
    t.save(&file).unwrap();

    // Ctrl+C: kommandot återställer direkt, långt före feltiden.
    // SIGKILL: vakten återställer när feltiden gått ut.
    for (signal, seconds) in [(libc::SIGINT, 300), (libc::SIGKILL, 20)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_natlabb"))
            .args(["faulttest", file.to_str().unwrap()])
            .args(["--fel", "switch fltsw", "--mellan", "fltpc,fltsrv"])
            .args(["--sekunder", &seconds.to_string()])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        wait_for("felet infördes inte", || !link_up(None, "fltsw"));
        // SAFETY: pid är testets egen barnprocess.
        unsafe {
            libc::kill(child.id() as i32, signal);
        }
        let status = child.wait().unwrap();
        assert!(!status.success());
        if signal == libc::SIGKILL {
            assert!(!link_up(None, "fltsw") && guard_alive(), "vakten är borta");
        }
        wait_for("länkarna kom inte tillbaka", || {
            link_up(None, "fltsw") && link_up(None, "v-fltpc") && link_up(None, "v-fltr")
        });
        wait_for("nätet kom inte tillbaka", || reach("fltpc", "10.61.2.10"));
        wait_for("vakten blev inte klar", || !guard_alive());
    }

    // Hjälpprocessen dödas mitt i ett fel: vakten lever i en egen session.
    let fault = faulttest::parse_fault(&t, "kabel fltr-fltsrv").unwrap();
    let cmds = faulttest::Commands {
        fault: vec![
            ["ip", "-n", "fltr", "link", "set", "eth1", "down"]
                .map(String::from)
                .to_vec(),
        ],
        restore: vec![
            ["ip", "-n", "fltr", "link", "set", "eth1", "up"]
                .map(String::from)
                .to_vec(),
        ],
    };
    assert!(matches!(fault, Fault::Cable(_)));
    let mut helper = Command::new(env!("CARGO_BIN_EXE_natlabb"))
        .arg("helper")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let req = natlabb::helper::Request::Run {
        id: 1,
        argv: faulttest::guard_argv(8, &cmds),
    };
    let mut stdin = helper.stdin.take().unwrap();
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    let mut lines = BufReader::new(helper.stdout.take().unwrap()).lines();
    assert!(
        lines.any(|l| l.unwrap().contains("\"Exit\"")),
        "vakten startade inte"
    );
    assert!(!link_up(Some("fltr"), "eth1"));
    helper.kill().unwrap();
    helper.wait().unwrap();
    assert!(!link_up(Some("fltr"), "eth1") && guard_alive());
    wait_for("länken kom inte tillbaka", || link_up(Some("fltr"), "eth1"));
    wait_for("vakten blev inte klar", || !guard_alive());
    let _ = std::fs::remove_file(&file);
}

#[test]
fn stoppad_routingdemon_startas_igen() {
    if !real("stoppad_routingdemon_startas_igen") {
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR feltest OSPF: FRR (zebra och ospfd) saknas");
        return;
    }
    let t = template("ospf");
    let mut lab = Lab::new();
    lab.apply(&t);
    let pidfile = format!("{}/ospfd.pid", frr::node_dir("fltr1"));
    let daemon = || {
        let pid = std::fs::read_to_string(&pidfile).ok()?.trim().to_string();
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        (comm.trim() == "ospfd").then_some(pid)
    };
    let learned = || {
        ns("fltr1", &["ip", "route", "show", "10.2.0.0/24"])
            .stdout
            .contains("via 10.0.12.2")
            && reach("fltpc1", "10.2.0.10")
    };
    wait_for("OSPF kom inte igång", learned);
    let before = daemon().expect("ospfd kör");

    let r = run_test(&t, "tjanst fltr1:ospfd", "fltpc1,fltpc2", 8);
    // Stoppet tar bort OSPF-rutterna; med den längre efterkörningen hinner trafiken tillbaka.
    assert!(
        r.directions.iter().all(|d| d.outage > 5.0 && !d.still_down()),
        "{r:?}"
    );
    wait_for("ospfd startades inte igen", || {
        daemon().is_some_and(|p| p != before)
    });
    wait_for("OSPF-rutterna kom inte tillbaka", learned);

    // Krasch: pid-fil och sockets blir kvar och demonen startar ändå.
    let before = daemon().expect("ospfd kör");
    let r = run_test(&t, "krascha fltr1:ospfd", "fltpc1,fltpc2", 8);
    assert!(r.directions.iter().all(|d| !d.still_down()), "{r:?}");
    wait_for("ospfd startades inte efter kraschen", || {
        daemon().is_some_and(|p| p != before)
    });
    wait_for("OSPF-rutterna kom inte tillbaka efter kraschen", learned);

    // Med en annan väg tar OSPF över medan kabeln är ur. På en snabb dator
    // försvinner inte ett enda paket, och då säger omdömet vad som kan ta över.
    let r = run_test(&t, "kabel fltr1-fltr2", "fltpc1,fltpc2", 15);
    for d in &r.directions {
        assert!(d.returned, "{d:?}");
    }
    assert!(r.verdict[0].contains("OSPF"), "{:?}", r.verdict);
    wait_for("vägen direkt till r2 kom inte tillbaka", learned);
}

#[test]
fn stoppad_tjanst_syns_pa_egen_rad() {
    if !real("stoppad_tjanst_syns_pa_egen_rad") {
        return;
    }
    if !services::installed(ServiceEngine::Nginx) || !services::installed(ServiceEngine::Dnsmasq) {
        eprintln!("SKIPPAR feltest tjänster: nginx och dnsmasq behövs");
        return;
    }
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, "fltpc");
    let sw = node(&mut t, NodeKind::Switch, "fltsw");
    let srv = node(&mut t, NodeKind::Pc, "fltsrv");
    cable(&mut t, (sw, "v-fltpc", None), (pc, "eth0", Some("10.62.0.1/24")));
    cable(
        &mut t,
        (sw, "v-fltsrv", None),
        (srv, "eth0", Some("10.62.0.10/24")),
    );
    t.node_mut(srv).unwrap().ns.services = vec![
        Service::default(),
        Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Dnsmasq,
            ..Service::default()
        },
    ];
    let mut lab = Lab::new();
    lab.apply(&t);
    let web = || ns("fltpc", &["curl", "-s", "-m", "1", "http://10.62.0.10/"]).ok;
    wait_for("webbservern kom inte igång", web);

    let req = Request {
        faults: ["tjanst fltsrv:nginx", "tjanst fltsrv:dnsmasq"]
            .map(|f| faulttest::parse_fault(&t, f).unwrap())
            .to_vec(),
        pairs: vec![faulttest::parse_pair("fltpc,fltsrv").unwrap()],
        seconds: 6,
        services: Vec::new(),
    };
    let r = run_request(&t, "tjänsterna", &req);
    let (ping, svc): (Vec<_>, Vec<_>) = r.directions.iter().partition(|d| d.service.is_empty());
    assert_eq!((ping.len(), svc.len()), (2, 2), "{r:?}");
    assert!(ping.iter().all(|d| d.outage == 0.0), "{r:?}");
    for d in svc {
        assert!(!d.returned && !d.still_down(), "{d:?}");
        assert!(d.outage > 5.0 && d.outage < 15.0, "{d:?}");
    }
    assert!(
        r.verdict.iter().any(|v| v.contains("Ping märkte inget")),
        "{:?}",
        r.verdict
    );
    wait_for("webbservern kom inte tillbaka", web);

    // En vald tjänst mäts också när felet är i nätet.
    let req = Request {
        faults: vec![faulttest::parse_fault(&t, "kabel fltsw:v-fltsrv").unwrap()],
        services: vec![faulttest::parse_service(&t, "fltsrv:nginx").unwrap()],
        ..req
    };
    let r = run_request(&t, "kabel med tjänst", &req);
    let svc = r.directions.iter().find(|d| !d.service.is_empty()).unwrap();
    assert!(svc.service.contains("TCP 80") && svc.outage > 5.0, "{svc:?}");
}

/// Mallen **Spanning tree** med Open vSwitch och RSTP.
#[test]
fn rstp_tar_over_nar_den_anvanda_kabeln_dras_ur() {
    if !real("rstp_tar_over_nar_den_anvanda_kabeln_dras_ur") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR feltest RSTP: Open vSwitch saknas");
        return;
    }
    let mut t = template("stp");
    for n in t.nodes.iter_mut().filter(|n| n.kind.is_switch()) {
        n.kind = NodeKind::OvsSwitch;
        n.switch.rstp = true;
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if ep.iface.name.starts_with('s') {
                ep.iface.name = format!("f{}", ep.iface.name);
            }
        }
    }
    let mut lab = Lab::new();
    lab.apply(&t);
    // Precis en port i ringen ska vara spärrad och datorerna nå varandra.
    let blocked = || {
        t.nodes
            .iter()
            .filter(|n| n.kind.is_switch())
            .flat_map(|n| {
                let o = run(&["ovs-appctl", "rstp/show", &n.name]).stdout;
                stp::parse_ovs(&o).ports
            })
            .filter(|p| stp::is_blocked(&p.state))
            .count()
    };
    wait_for("RSTP kom inte igång", || {
        blocked() == 1 && reach("fltpc1", "10.0.0.2")
    });

    let r = run_test(&t, "kabel fltsw1-fltsw2", "fltpc1,fltpc2", 15);
    for d in &r.directions {
        assert!(d.returned && d.outage < 8.0, "{d:?}");
    }
    assert_eq!(r.takeover.len(), 1, "{r:?}");
    let took = &r.takeover[0];
    assert!(
        took == "porten fs2-s3 på fltsw2" || took == "porten fs3-s2 på fltsw3",
        "{took}"
    );
    assert!(
        r.verdict[0].contains("RSTP") && r.verdict[0].contains(took),
        "{:?}",
        r.verdict
    );
    wait_for("ringen kom inte tillbaka", || {
        blocked() == 1 && reach("fltpc1", "10.0.0.2")
    });
}
