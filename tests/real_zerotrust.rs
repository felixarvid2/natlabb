//! Riktigt test av zero trust: tre användare i samma nät, en åtkomstgateway
//! (nginx med klientcertifikat) och två program bakom den. Rätt person kommer
//! in, fel grupp och saknat certifikat nekas, spärrning slår igenom utan att
//! datorn byggs om, backenden går inte att nå direkt och rubriker från klienten
//! ignoreras. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).
//! Namnen har prefixet `zt`.

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use natlabb::model::{NodeId, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::zerotrust::{self, Entry, Probe, ZtApp, ZtCert, ZtConfig};
use natlabb::{deps, services, speedtest, syslog};

/// Mallens enheter med testets prefix.
const NAMES: [(&str, &str); 8] = [
    ("kontor", "ztsw"),
    ("anstalld-pc", "ztanna"),
    ("gast-pc", "ztgast"),
    ("admin-pc", "ztadmin"),
    ("gateway", "ztgw"),
    ("intranat", "ztintra"),
    ("lon", "ztlon"),
    ("dns", "ztdns"),
];
const ECHO_PORT: u16 = 8088;

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn cfg(t: &mut Topology) -> &mut ZtConfig {
    let g = id(t, "ztgw");
    t.node_mut(g).unwrap().ns.services[0].zt.as_mut().unwrap()
}

/// Mallen, med ett tredje program som visar vilka rubriker backenden får och
/// en loggserver.
fn lab() -> Topology {
    let template = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "zerotrust")
        .unwrap();
    let mut t = (template.build)();
    for (old, new) in NAMES {
        let node = id(&t, old);
        t.node_mut(node).unwrap().name = new.into();
    }
    let intra = id(&t, "ztintra");
    cfg(&mut t).apps.push(ZtApp {
        name: "Eko".into(),
        dns: "eko.foretag.test".into(),
        backend: intra,
        port: ECHO_PORT,
        groups: vec!["Personal".into()],
        protect: true,
        ..ZtApp::default()
    });
    let dns = id(&t, "ztdns");
    let n = t.node_mut(dns).unwrap();
    n.ns.services[0].zones[0].records.push(natlabb::model::DnsRecord {
        kind: natlabb::model::DnsRecordKind::A,
        name: "eko".into(),
        value: "10.60.0.2".into(),
        priority: 0,
    });
    n.ns.services.push(Service {
        kind: ServiceKind::Syslog,
        engine: ServiceEngine::Rsyslog,
        ..Service::default()
    });
    let gw = id(&t, "ztgw");
    t.node_mut(gw).unwrap().ns.syslog_server = "10.60.0.5".into();
    t
}

/// En liten webbserver som svarar med rubrikerna den fick.
struct Echo(Child);

impl Echo {
    fn start() -> Echo {
        let code = format!(
            "import http.server as h\n\
             class H(h.BaseHTTPRequestHandler):\n\
             \x20   def do_GET(s):\n\
             \x20       s.send_response(200)\n\
             \x20       s.end_headers()\n\
             \x20       s.wfile.write(str(s.headers).encode())\n\
             h.ThreadingHTTPServer(('0.0.0.0', {ECHO_PORT}), H).serve_forever()\n"
        );
        Echo(
            Command::new("ip")
                .args(["netns", "exec", "ztintra", "python3", "-I", "-c", &code])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("python3"),
        )
    }
}

impl Drop for Echo {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn gw_dir() -> String {
    format!("{}/ztgw/s0", services::RUN_DIR)
}

fn logs() -> String {
    ["error.log", "beslut.log"]
        .iter()
        .filter_map(|f| {
            let s = std::fs::read_to_string(format!("{}/{f}", gw_dir())).ok()?;
            Some(format!("--- {f} ---\n{s}"))
        })
        .collect()
}

fn probe(t: &Topology, user: &str, app: &str) -> Probe {
    zerotrust::probe(
        t,
        user,
        None,
        app,
        Some(zerotrust::hour_now()),
        &speedtest::run_local,
    )
    .unwrap()
}

/// Väntar tills provet ger `allowed` med `reason` (tom = vad som helst).
fn wait_probe(t: &Topology, user: &str, app: &str, allowed: bool, reason: &str) -> Probe {
    let mut last = probe(t, user, app);
    for _ in 0..60 {
        if last.allowed == allowed && last.reason.contains(reason) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
        last = probe(t, user, app);
    }
    panic!("{user} till {app}: {last:?}\n{}", logs());
}

/// curl från `pc` med användarens certifikat och extra argument.
fn curl(pc: &str, user: Option<&str>, url: &str, extra: &[&str]) -> Out {
    let mut v = vec!["curl", "-sS", "--noproxy", "*", "--max-time", "5"];
    let files = user.map(|u| zerotrust::client_files(pc, u));
    if let Some((pem, key)) = &files {
        v.extend(["--cert", pem, "--key", key]);
    }
    v.extend_from_slice(extra);
    v.push(url);
    ns(pc, &v)
}

fn decisions(t: &Topology) -> Vec<Entry> {
    zerotrust::read_log(t, 2000, &speedtest::run_local).unwrap()
}

fn mode(path: &str) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .permissions()
        .mode()
        & 0o777
}

fn stamp(path: &str) -> (u64, i64, i64) {
    let m = std::fs::metadata(path).unwrap();
    (m.ino(), m.mtime(), m.mtime_nsec())
}

fn gw_pid() -> String {
    std::fs::read_to_string(format!("{}/service.pid", gw_dir())).unwrap()
}

fn have_tools(test: &str) -> bool {
    for prog in ["openssl", "curl", "nginx", "nft", "python3", "rsyslogd"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    if !std::path::Path::new("/usr/sbin/named").exists() {
        eprintln!("SKIPPAR {test}: bind9 saknas");
        return false;
    }
    true
}

#[test]
fn zero_trust_behind_the_gateway() {
    let name = "zero_trust_behind_the_gateway";
    if !real(name) || !have_tools(name) {
        return;
    }
    let nginx_before = pids("nginx");
    let rsyslog_before = pids("rsyslogd");
    let t = lab();
    let start = std::time::Instant::now();
    let step = |what: &str| eprintln!("[{:?}] {what}", start.elapsed());
    let mut lab_ = Lab::new();
    lab_.apply(&t);
    let _echo = Echo::start();
    step("byggt");

    // Rätt person kommer in, och svaret stämmer med ritningen för alla.
    wait_probe(&t, "anna", "Intranät", true, "");
    wait_probe(&t, "alma", "Lön", true, "");
    for user in ["anna", "gustav", "alma"] {
        for app in ["Intranät", "Lön"] {
            let p = probe(&t, user, app);
            assert_eq!(p.allowed, p.expected, "{p:?}\n{}", logs());
        }
    }
    let p = probe(&t, "gustav", "Intranät");
    assert_eq!(
        (p.status, p.reason.as_str()),
        (403, "gruppen Gäst får inte öppna Intranät")
    );
    assert_eq!(probe(&t, "gustav", "Lön").reason, "enheten är inte hanterad");
    assert_eq!(
        probe(&t, "anna", "Lön").reason,
        "gruppen Personal får inte öppna Lön"
    );
    let page = curl("ztanna", Some("anna"), "https://intranat.foretag.test/", &[]);
    assert!(page.stdout.contains("Intranätet"), "{}", page.text());
    step("rätt och fel grupp");

    // Utan certifikat.
    let o = curl(
        "ztanna",
        None,
        "https://lon.foretag.test/",
        &["-w", "%{http_code}"],
    );
    assert!(
        o.stdout.contains("nekad: inget certifikat") && o.stdout.ends_with("403"),
        "{}",
        o.text()
    );
    // En adress gatewayen inte publicerar.
    let o = curl("ztanna", Some("anna"), "https://10.60.0.2/", &["-k"]);
    assert!(o.stdout.contains("nekad: okänd adress"), "{}", o.text());

    // Rubrikerna klienten skickar ignoreras; gatewayen säger vem det är.
    wait_probe(&t, "anna", "Eko", true, "");
    let o = curl(
        "ztanna",
        Some("anna"),
        "https://eko.foretag.test/",
        &[
            "-H",
            "X-Forwarded-User: chef",
            "-H",
            "x-forwarded-user: chef",
            "-H",
            "X_Forwarded_User: chef",
            "-H",
            "X-Forwarded-Groups: Admin",
        ],
    );
    let headers = o.stdout.to_ascii_lowercase();
    assert!(
        headers.contains("x-forwarded-user: anna") && !headers.contains("chef") && !headers.contains("admin"),
        "{}",
        o.text()
    );
    step("rubriker");

    // Backenden går inte att nå utan gatewayen, men gatewayen når den.
    for url in [
        "http://10.60.0.3/".to_string(),
        "http://10.60.0.4/".to_string(),
        format!("http://10.60.0.3:{ECHO_PORT}/"),
    ] {
        for pc in ["ztanna", "ztadmin"] {
            let o = ns(pc, &["curl", "-sS", "--noproxy", "*", "--max-time", "3", &url]);
            assert!(!o.ok, "{pc} nådde {url} direkt: {}", o.text());
        }
        let o = ns(
            "ztgw",
            &["curl", "-sS", "--noproxy", "*", "--max-time", "5", &url],
        );
        assert!(o.ok, "{url} från gatewayen: {}", o.text());
    }
    step("skyddet");

    // Nycklarna är bara roots och syns varken i loggar eller labbfil.
    for (pc, user) in [("ztanna", "anna"), ("ztadmin", "alma")] {
        let (pem, key) = zerotrust::client_files(pc, user);
        assert_eq!((mode(&pem), mode(&key)), (0o600, 0o600));
        assert_eq!(mode(&zerotrust::client_store(pc, user)), 0o700);
    }
    assert_eq!(mode(&format!("{}/tls/web.key", gw_dir())), 0o600);
    assert!(!logs().contains("PRIVATE KEY"));
    // nginx arbetsprocess kör inte som root.
    let workers = run(&["ps", "-C", "nginx", "-o", "user=,cmd="]).stdout;
    assert!(
        workers
            .lines()
            .any(|l| l.starts_with("nobody") && l.contains("worker")),
        "{workers}"
    );

    // Arbetsprocessen äger bara underkatalogerna, inte det root skriver i.
    let owner = |sub: &str| std::fs::metadata(format!("{}/{sub}", gw_dir())).unwrap().uid();
    assert_eq!((owner(""), owner("tmp"), owner("zt")), (0, 0, 0));
    assert_ne!(owner("tmp/body"), 0);

    // Kommandoraden.
    let file = std::env::temp_dir().join("zt-labb.json");
    std::fs::write(&file, serde_json::to_string(&t).unwrap()).unwrap();
    let cli = run(&[
        env!("CARGO_BIN_EXE_natlabb"),
        "zerotrust",
        file.to_str().unwrap(),
        "--prova",
        "anna",
        "Lön",
    ]);
    assert!(
        cli.ok && cli.stdout.contains("nekad (gruppen Personal får inte öppna Lön)"),
        "{}",
        cli.text()
    );
    let cli = run(&[env!("CARGO_BIN_EXE_natlabb"), "zerotrust", file.to_str().unwrap()]);
    assert!(
        cli.ok && cli.stdout.contains("alma på ztadmin till Lön: tillåten"),
        "{}",
        cli.text()
    );
    let _ = std::fs::remove_file(&file);
    step("kommandoraden");

    // Spärrning: bara gatewayen läser om. Datorns filer och nginx pid står kvar.
    let (pem, _) = zerotrust::client_files("ztanna", "anna");
    let before = (stamp(&pem), gw_pid());
    let mut revoked = t.clone();
    cfg(&mut revoked).users[0].cert = ZtCert::Revoked;
    lab_.apply_diff(&t, &revoked);
    wait_probe(&revoked, "anna", "Intranät", false, "certifikatet är spärrat");
    wait_probe(&revoked, "alma", "Intranät", true, "");
    assert_eq!((stamp(&pem), gw_pid()), before, "något byggdes om");
    step("spärrat");

    // Utgånget, och sedan giltigt igen med en ny grupp för gästen.
    let mut expired = revoked.clone();
    cfg(&mut expired).users[0].cert = ZtCert::Expired;
    lab_.apply_diff(&revoked, &expired);
    wait_probe(&expired, "anna", "Intranät", false, "certifikatet har gått ut");
    let mut regrouped = expired.clone();
    cfg(&mut regrouped).users[0].cert = ZtCert::Valid;
    cfg(&mut regrouped).users[1].groups = vec!["Personal".into()];
    lab_.apply_diff(&expired, &regrouped);
    wait_probe(&regrouped, "anna", "Intranät", true, "");
    wait_probe(&regrouped, "gustav", "Intranät", true, "");
    assert_eq!(gw_pid(), before.1);
    step("utgånget och ny grupp");

    // Beslutsloggen.
    let log = decisions(&regrouped);
    let has = |user: &str, app: &str, result: &str, reason: &str| {
        log.iter().any(|e| {
            e.anvandare == user
                && e.app == app
                && e.resultat == result
                && e.skal == reason
                && !e.tid.is_empty()
        })
    };
    assert!(
        has("anna", "Intranät", "tillåten", "tillåten: medlem i Personal"),
        "{log:?}"
    );
    assert!(
        has(
            "gustav",
            "Intranät",
            "nekad",
            "gruppen Gäst får inte öppna Intranät"
        ),
        "{log:?}"
    );
    assert!(has("", "Lön", "nekad", "inget certifikat"), "{log:?}");
    assert!(
        log.iter()
            .any(|e| e.skal == "certifikatet är spärrat" && e.status == 403)
    );
    assert!(
        log.iter()
            .any(|e| e.enhet == "ztanna" && e.kalla == "10.60.0.11" && e.status == 200)
    );
    let raw = std::fs::read_to_string(format!("{}/beslut.log", gw_dir())).unwrap();
    assert_eq!(raw.lines().count(), zerotrust::parse_log(&raw).len(), "{raw}");
    // Loggservern får samma rader.
    let server = syslog::log_file("ztdns", 1);
    let mut seen = String::new();
    for _ in 0..60 {
        seen = std::fs::read_to_string(&server).unwrap_or_default();
        if seen.contains("nginx-beslut") && seen.contains("gruppen Gäst får inte öppna") {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(seen.contains("nginx-beslut"), "{seen}");
    // Loggen roteras när den blir stor, och nginx skriver vidare.
    let file = format!("{}/beslut.log", gw_dir());
    let mut big = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
    std::io::Write::write_all(&mut big, "x\n".repeat(300_000).as_bytes()).unwrap();
    for _ in 0..40 {
        if std::path::Path::new(&format!("{file}.1")).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(std::path::Path::new(&format!("{file}.1")).exists());
    probe(&regrouped, "alma", "Lön");
    let mut size = 0;
    for _ in 0..20 {
        size = std::fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        if size > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(size > 0 && size < 100_000, "{size}");
    step("loggen");

    drop(_echo);
    lab_.teardown();
    for (_, n) in NAMES.iter().skip(1) {
        assert!(!netns_exists(n), "{n}");
    }
    assert!(!std::path::Path::new(zerotrust::CLIENT_DIR).exists());
    assert!(!std::path::Path::new(&gw_dir()).exists());
    let mut left = String::new();
    for _ in 0..20 {
        left = run(&["pgrep", "-af", zerotrust::START_NAME]).stdout;
        if left.is_empty() && pids("nginx") == nginx_before && pids("rsyslogd") == rsyslog_before {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(left.is_empty(), "{left}");
    assert_eq!(pids("nginx"), nginx_before);
    assert_eq!(pids("rsyslogd"), rsyslog_before);
}
