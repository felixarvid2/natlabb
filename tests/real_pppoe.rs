//! Riktigt test av PPPoE (rp-pppoe och pppd). Körs bara med `NATLABB_REAL=1`
//! som root (se `common::real`), och bara när programmen finns. Namnen har
//! prefixet `ppe`.

mod common;

#[path = "common/procs.rs"]
#[allow(dead_code)]
mod procs;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::pathtrace::Outcome;
use natlabb::pppoe::{self, PppoeAccount, State, Status};

const PASSWORD: &str = "Kund-losen-4711";

/// Mallen "PPPoE" (pc - kundrouter = leverantör - server) med testets namn,
/// adresser och lösenord.
fn lab(password: &str) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "pppoe")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = match n.name.as_str() {
            "pc1" => "ppepc",
            "kund" => "ppekund",
            "isp" => "ppeisp",
            _ => "ppesrv",
        }
        .into();
        if let Some(c) = &mut n.ns.pppoe {
            c.password = password.into();
        }
        if let Some(server) = &mut n.ns.pppoe_server {
            server.accounts = vec![PppoeAccount {
                name: "anna".into(),
                password: PASSWORD.into(),
                address: "10.64.0.5".into(),
            }];
        }
    }
    t
}

/// Vägen från `ppepc` till servern enligt det byggda nätet.
fn trace(t: &Topology) -> natlabb::pathtrace::Trace {
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(t, &runner);
    let pc = t.nodes.iter().find(|n| n.name == "ppepc").unwrap().id;
    natlabb::pathtrace::trace(t, pc, "203.0.113.10", Some(&live)).unwrap()
}

/// Läget, läst som liveinfon gör, med hjälpprocessens kontroll.
fn status(node: &str, side: &str) -> Status {
    let argv = pppoe::show_argv(node, side);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    pppoe::parse_status(&o.stdout)
}

fn diag() -> String {
    let mut out = String::new();
    for (n, side, files) in [
        ("ppekund", "client", ["client.log", "options"]),
        ("ppeisp", "server", ["session.log", "server.log"]),
    ] {
        out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-br", "addr"]).stdout));
        out.push_str(&ns(n, &["ip", "route"]).stdout);
        for f in files {
            let body = std::fs::read_to_string(format!("{}/{f}", pppoe::side_dir(n, side)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(150), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

fn connected() {
    wait_for("ansluten och pc når servern", || {
        status("ppekund", "client").state == State::Connected && ping_ok("ppepc", "203.0.113.10").ok
    });
}

/// TCP från `ppepc` till `ppesrv` (eller tillbaka), och MSS i den SYN som servern tog emot.
fn transfer(reverse: bool) {
    let mut server = Command::new("ip")
        .args(["netns", "exec", "ppesrv", "iperf3", "-s", "-1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for("iperf3 lyssnar", || {
        ns("ppesrv", &["ss", "-tln"]).stdout.contains(":5201")
    });
    let dump = listening(
        Command::new("ip")
            .args([
                "netns", "exec", "ppesrv", "timeout", "60", "tcpdump", "-l", "-n", "-v", "-c", "1",
            ])
            .args(["-i", "eth0", "tcp[tcpflags] == tcp-syn"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut args = vec!["timeout", "90", "iperf3", "-c", "203.0.113.10", "-n", "4M"];
    if reverse {
        args.push("-R");
    }
    let o = ns("ppepc", &args);
    let syn = dump.text();
    let _ = server.kill();
    let _ = server.wait();
    assert!(o.ok, "överföringen (omvänd: {reverse}): {}\n{}", o.text(), diag());
    assert!(syn.contains("mss 1452"), "MSS klämdes inte: {syn}");
}

#[test]
fn kunden_far_natet_med_ratt_losenord_men_inte_med_fel() {
    if !real("kunden_far_natet_med_ratt_losenord_men_inte_med_fel") {
        return;
    }
    if !pppoe::installed_client() || !pppoe::installed_server() {
        eprintln!("SKIPPAR PPPoE: pppd eller pppoe-server saknas");
        return;
    }
    let _ = run(&["modprobe", "pppoe"]);
    if !std::path::Path::new("/sys/module/pppoe").exists() {
        eprintln!("SKIPPAR PPPoE: kärnan saknar modulen pppoe");
        return;
    }
    let host_ppp = std::fs::read("/etc/ppp/chap-secrets").ok();
    let good = lab(PASSWORD);
    let mut lab_ = Lab::new();
    let start = Instant::now();
    lab_.apply(&good);
    println!("bygget: {:.1} s", start.elapsed().as_secs_f32());
    connected();

    let s = status("ppekund", "client");
    assert_eq!(s.sessions[0].local, "10.64.0.5", "{}", diag());
    assert_eq!(s.sessions[0].peer, "10.64.0.1");
    assert!(s.uptime.is_some(), "{:?}", s.log);
    assert_eq!(status("ppeisp", "server").sessions.len(), 1);
    let link = ns("ppekund", &["ip", "link", "show", "ppp0"]).stdout;
    assert!(link.contains("mtu 1492"), "{link}");
    let route = ns("ppekund", &["ip", "route", "show", "default"]).stdout;
    assert!(route.contains("ppp0"), "{route}");
    // Servern ser leverantörens adress, inte LAN:ets.
    let neigh = ns("ppesrv", &["ip", "route", "get", "10.64.0.5"]).stdout;
    assert!(neigh.contains("203.0.113.1"), "{neigh}");

    // Lösenordet står bara i filerna, som bara root får läsa.
    let secrets = format!("{}/etc/chap-secrets", pppoe::side_dir("ppekund", "client"));
    assert!(std::fs::read_to_string(&secrets).unwrap().contains(PASSWORD));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&secrets).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for log in ["client/client.log", "client/options"] {
        let body = std::fs::read_to_string(format!("{}/{log}", pppoe::node_dir("ppekund"))).unwrap();
        assert!(!body.contains(PASSWORD), "{log}: {body}");
    }
    for p in std::fs::read_dir("/proc").unwrap().flatten() {
        let c = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&c).contains(PASSWORD),
            "lösenordet syns i en kommandorad"
        );
    }
    // Inget av datorns egna filer har rörts.
    assert_eq!(std::fs::read("/etc/ppp/chap-secrets").ok(), host_ppp);
    assert!(!std::path::Path::new("/run/ppp0.pid").exists());

    // Spårningen mot det byggda nätet säger att vägen fungerar.
    let tr = trace(&good);
    assert_eq!(tr.outcome, Outcome::Reached, "{:?}", tr.findings);
    assert!(tr.findings.is_empty(), "{:?}", tr.findings);

    let start = Instant::now();
    transfer(false);
    transfer(true);
    println!("överföringarna: {:.1} s", start.elapsed().as_secs_f32());

    // Kabeln dras ur och sätts i igen.
    assert!(ns("ppekund", &["ip", "link", "set", "eth0", "down"]).ok);
    wait_for("sessionen föll", || {
        status("ppekund", "client").sessions.is_empty()
    });
    assert!(ns("ppekund", &["ip", "link", "set", "eth0", "up"]).ok);
    connected();

    // Fel lösenord: bara PPPoE byggs om, och ingenting kommer fram.
    let bad = lab("fel-losenord-1234");
    let start = Instant::now();
    lab_.apply_diff(&good, &bad);
    println!("diffen: {:.1} s", start.elapsed().as_secs_f32());
    wait_for("inloggningen nekas", || {
        status("ppekund", "client").state == State::Refused
    });
    assert!(status("ppekund", "client").sessions.is_empty());
    assert!(ping_fails("ppepc", "203.0.113.10"), "{}", diag());
    let tr = trace(&bad);
    assert!(matches!(tr.outcome, Outcome::Stopped { .. }), "{tr:?}");
    assert!(tr.findings[0].message.contains("lösenordet"), "{:?}", tr.findings);

    lab_.apply_diff(&bad, &good);
    connected();

    let start = Instant::now();
    lab_.teardown();
    println!("nedrivningen: {:.1} s", start.elapsed().as_secs_f32());
    for side in ["client", "server"] {
        let n = if side == "client" { "ppekund" } else { "ppeisp" };
        let options = format!("{}/options", pppoe::side_dir(n, side));
        let left = procs::with_arg(&options);
        assert!(left.is_empty(), "processer kvar efter {side}: {left:?}");
    }
    assert!(!std::path::Path::new(pppoe::RUN_DIR).exists());
    assert!(!netns_exists("ppekund"));
}
