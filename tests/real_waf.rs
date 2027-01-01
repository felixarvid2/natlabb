//! Riktigt test av webbrandväggen: klient, webbrandvägg (nginx med
//! ModSecurity och CRS) och webbserver. Vanlig sida går igenom, provbegäran
//! stoppas med 403 och egen sida, släpps men loggas i upptäcktsläget, en
//! avstängd regel släpper igenom, arbetarna kör inte som root, servern går
//! inte att nå förbi brandväggen och nedrivningen lämnar inget. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `wf`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{Appliance, Backend, NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::waf::{self, Event, Probe, WafMode};
use natlabb::{services, speedtest, syslog};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

fn lab() -> (Topology, NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "wfsw");
    let pc = node(&mut t, NodeKind::Pc, "wfpc");
    let gw = t.add_appliance(Appliance::Webbrandvagg, [200.0, 0.0]);
    let web = t.add_appliance(Appliance::Webbserver, [300.0, 0.0]);
    let log = node(&mut t, NodeKind::Pc, "wflogg");
    t.node_mut(gw).unwrap().name = "wfbr".into();
    t.node_mut(web).unwrap().name = "wfweb".into();
    for (n, name, addr) in [
        (pc, "wfpc", "10.77.0.10/24"),
        (gw, "wfbr", "10.77.0.2/24"),
        (web, "wfweb", "10.77.0.3/24"),
        (log, "wflogg", "10.77.0.5/24"),
    ] {
        let l = t.add_link(n, sw);
        set(&mut t, l, n, "eth0", Some(addr));
        set(&mut t, l, sw, &format!("v-{name}"), None);
    }
    t.node_mut(log).unwrap().ns.services.push(Service {
        kind: ServiceKind::Syslog,
        engine: ServiceEngine::Rsyslog,
        ..Service::default()
    });
    let n = t.node_mut(gw).unwrap();
    n.ns.syslog_server = "10.77.0.5".into();
    let s = &mut n.ns.services[0];
    s.https = true;
    s.backends = vec![Backend {
        address: "10.77.0.3".into(),
        port: 80,
    }];
    s.waf.get_or_insert_default().protect = true;
    (t, gw)
}

fn with(t: &Topology, gw: NodeId, f: impl FnOnce(&mut waf::WafConfig)) -> Topology {
    let mut new = t.clone();
    f(new.node_mut(gw).unwrap().ns.services[0]
        .waf
        .get_or_insert_default());
    new
}

fn dir() -> String {
    format!("{}/wfbr/s0", services::RUN_DIR)
}

fn logs() -> String {
    ["error.log", "waf.log", "audit.log"]
        .iter()
        .filter_map(|f| {
            let s = std::fs::read_to_string(format!("{}/{f}", dir())).ok()?;
            let s: String = s.chars().take(4000).collect();
            Some(format!("--- {f} ---\n{s}"))
        })
        .collect()
}

/// Kör provlistan tills vilka som stoppas är `want`.
fn wait_probe(t: &Topology, want: [bool; 4]) -> Vec<Probe> {
    let start = Instant::now();
    loop {
        let p = waf::probe(t, None, Some("wfpc"), &speedtest::run_local).unwrap();
        let got: Vec<bool> = p.iter().map(|p| p.blocked).collect();
        if got == want && p.iter().all(|p| p.status != 0 && p.status < 500) {
            return p;
        }
        assert!(start.elapsed() < Duration::from_secs(120), "{p:#?}\n{}", logs());
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn events(t: &Topology) -> Vec<Event> {
    waf::read_events(t, 500, &speedtest::run_local).unwrap()
}

fn wait_event(t: &Topology, ok: impl Fn(&Event) -> bool) -> Event {
    let start = Instant::now();
    loop {
        if let Some(e) = events(t).into_iter().find(|e| ok(e)) {
            return e;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "ingen sådan händelse: {:#?}\n{}",
            events(t),
            logs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn curl(url: &str) -> Out {
    ns(
        "wfpc",
        &["curl", "-sS", "--noproxy", "*", "--max-time", "20", "-i", url],
    )
}

#[test]
fn webbrandvaggen_stoppar_loggar_och_rivs() {
    if !real("webbrandvaggen_stoppar_loggar_och_rivs") {
        return;
    }
    if !waf::installed() {
        eprintln!("SKIPPAR waf: nginx, ModSecurity-modulen eller CRS saknas");
        return;
    }
    natlabb::rstpd::set_exe(std::path::Path::new(BIN));
    let before = pids("nginx");
    let (t, gw) = lab();
    let mut built = Lab::new();
    built.apply(&t);

    // Blockera: den vanliga sidan går igenom, de tre andra stoppas (HTTPS).
    wait_probe(&t, [false, true, true, true]);
    let page = curl("https://10.77.0.2/?q=%27%20OR%20%271%27%3D%271");
    assert!(page.stdout.contains(" 403 "), "{}", page.text());
    assert!(
        page.stdout.contains("Spärrad av webbrandväggen"),
        "{}",
        page.text()
    );
    // HTTP går också, och sidan kommer från servern bakom.
    let page = curl("http://10.77.0.2/");
    assert!(page.stdout.contains("wfweb"), "{}", page.text());

    let e = wait_event(&t, |e| e.regel == 942100);
    assert!(e.blockerad, "{e:?}");
    assert_eq!((e.klient.as_str(), e.sokvag.as_str()), ("10.77.0.10", "/sok"));

    // Arbetarna kör inte som root, och logg-programmet inte heller.
    let master = std::fs::read_to_string(format!("{}/service.pid", dir())).unwrap();
    let users = run(&["ps", "-o", "user=", "--ppid", master.trim()]).stdout;
    assert!(
        !users.trim().is_empty() && users.lines().all(|u| u.trim() == "nobody"),
        "{users}"
    );
    let logg = std::fs::read_to_string(format!("{}/logg/service.pid", dir())).unwrap();
    let user = run(&["ps", "-o", "user=", "-p", logg.trim()]).stdout;
    assert_eq!(user.trim(), "nobody");

    // Servern går inte att nå förbi brandväggen.
    let direct = ns(
        "wfpc",
        &[
            "curl",
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "4",
            "http://10.77.0.3/",
        ],
    );
    assert!(!direct.ok, "{}", direct.text());

    // Händelserna når loggservern.
    let file = syslog::log_file("wflogg", 0);
    let start = Instant::now();
    while !std::fs::read_to_string(&file)
        .unwrap_or_default()
        .contains("nginx-waf:")
    {
        assert!(start.elapsed() < Duration::from_secs(60), "inget i {file}");
        std::thread::sleep(Duration::from_millis(500));
    }

    // Upptäck: allt släpps men loggas.
    let detect = with(&t, gw, |c| c.mode = WafMode::Detect);
    built.apply_diff(&t, &detect);
    wait_probe(&detect, [false, false, false, false]);
    let e = wait_event(&detect, |e| e.regel == 942100 && !e.blockerad);
    assert_eq!(e.status, 404, "{e:?}");

    // Avstängd regel släpper igenom det den stoppade, resten stoppas.
    let off = with(&t, gw, |c| c.disabled = vec![942100]);
    built.apply_diff(&detect, &off);
    wait_probe(&off, [false, false, true, true]);

    // Nedrivningen lämnar inget.
    let logg = std::fs::read_to_string(format!("{}/logg/service.pid", dir())).unwrap();
    built.teardown();
    for n in ["wfsw", "wfpc", "wfbr", "wfweb", "wflogg"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    let start = Instant::now();
    while run(&["ps", "-p", logg.trim()]).ok || pids("nginx").difference(&before).count() > 0 {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "processer kvar: {:?}",
            pids("nginx")
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}
