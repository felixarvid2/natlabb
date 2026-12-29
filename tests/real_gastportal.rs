//! Riktigt test av gästportalen: en router med kontorsnät, gästnät och en
//! server "på internet". Före inloggningen är gästen stängd (HTTP styrs till
//! portalen, allt annat nekas), efter rätt kod kommer den ut men aldrig till
//! kontoret eller routerns egna tjänster, spärren håller för en annan MAC, för
//! IPv6, när tiden gått ut och när portalens process har dött. Webbprocessen
//! kör inte som root. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`). Namnen har prefixet `gp`.

mod common;

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::gastportal::{self, Method};
use natlabb::model::{NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};
use natlabb::{deps, rstpd, services, syslog};

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");
const NAMES: [(&str, &str); 5] = [
    ("internet", "gpweb"),
    ("r1", "gpr1"),
    ("kontor-pc", "gpoffice"),
    ("gast-switch", "gpsw"),
    ("gast-pc", "gpg1"),
];
const WEB: &str = "203.0.113.10";
const OFFICE: &str = "192.168.10.10";
const ROUTER: &str = "192.168.20.1";
const PORTAL: &str = "http://192.168.20.1:8880/";
const G2: &str = "192.168.20.60";

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn portal(t: &mut Topology) -> &mut gastportal::Portal {
    let r = id(t, "gpr1");
    &mut t.node_mut(r).unwrap().ns.portals[0]
}

/// Mallen med testets namn, en andra gäst med fast adress och en loggserver
/// på kontorsdatorn.
fn lab() -> Topology {
    let template = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "gastnat")
        .unwrap();
    let mut t = (template.build)();
    for (old, new) in NAMES {
        let node = id(&t, old);
        t.node_mut(node).unwrap().name = new.into();
    }
    let (sw, r, office) = (id(&t, "gpsw"), id(&t, "gpr1"), id(&t, "gpoffice"));
    let g2 = t.add_node(NodeKind::Pc, [160.0, 440.0]);
    t.node_mut(g2).unwrap().name = "gpg2".into();
    let l = t.add_link(g2, sw);
    {
        let link = t.link_mut(l).unwrap();
        for end in [&mut link.a, &mut link.b] {
            if end.node == g2 {
                end.iface.name = "eth0".into();
                end.iface.addrs = vec![format!("{G2}/24")];
            } else {
                end.iface.name = "v-gast2".into();
            }
        }
    }
    t.node_mut(g2).unwrap().ns.gateway = ROUTER.into();
    t.node_mut(office).unwrap().ns.services = vec![Service {
        kind: ServiceKind::Syslog,
        engine: ServiceEngine::Rsyslog,
        ..Service::default()
    }];
    t.node_mut(r).unwrap().ns.syslog_server = OFFICE.into();
    t
}

/// En liten webbserver som svarar "hej PORT".
struct Http(Child);

impl Http {
    fn start(ns_: &str, port: u16) -> Http {
        let code = format!(
            "import http.server as h\n\
             class H(h.BaseHTTPRequestHandler):\n\
             \x20   def do_GET(s):\n\
             \x20       s.send_response(200)\n\
             \x20       s.end_headers()\n\
             \x20       s.wfile.write(b'hej {port}')\n\
             h.ThreadingHTTPServer(('0.0.0.0', {port}), H).serve_forever()\n"
        );
        Http(
            Command::new("ip")
                .args(["netns", "exec", ns_, "python3", "-I", "-c", &code])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("python3"),
        )
    }
}

impl Drop for Http {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn curl(from: &str, url: &str, extra: &[&str]) -> Out {
    // Väl tilltaget: det som är stängt nekas direkt, och en långsam dator ska hinna svara.
    let mut v = vec!["curl", "-sS", "--noproxy", "*", "--max-time", "40"];
    v.extend_from_slice(extra);
    v.push(url);
    ns(from, &v)
}

fn logs() -> String {
    let mut s = String::new();
    for f in ["portal.log", "config.json", "state"] {
        let text = std::fs::read_to_string(format!("{}/{f}", gastportal::dir("gpr1")));
        s.push_str(&format!("--- {f} ---\n{}\n", text.unwrap_or_default()));
    }
    s.push_str(&ns("gpr1", &["nft", "list", "ruleset"]).text());
    s
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(Instant::now() < end, "väntade på: {what}\n{}", logs());
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Når `from` sidan på `url`?
fn reaches(from: &str, url: &str) -> bool {
    let o = curl(from, url, &[]);
    o.ok && (o.stdout.starts_with("hej ") || o.stdout.contains("Webbservern på internet"))
}

/// Stängd för gästen: HTTP på port 80 styrs till portalen, port 443 nekas
/// direkt och kontoret och routerns tjänster nås inte.
fn assert_closed(from: &str) {
    let o = curl(
        from,
        &format!("http://{WEB}/sida"),
        &["-o", "/dev/null", "-w", "%{http_code} %{redirect_url}"],
    );
    assert!(
        o.stdout
            .starts_with(&format!("302 {PORTAL}?url=http%3A%2F%2F203.0.113.10%2Fsida")),
        "{from}: {}\n{}",
        o.text(),
        logs()
    );
    let start = Instant::now();
    let o = curl(from, &format!("http://{WEB}:443/"), &[]);
    assert!(!o.ok, "{from} nådde port 443: {}", o.text());
    // Nekad, inte bortkastad: curl får svar direkt.
    assert!(start.elapsed() < Duration::from_secs(6), "{:?}", start.elapsed());
    assert!(
        !reaches(from, &format!("http://{OFFICE}:8000/")),
        "{from} nådde kontoret"
    );
    assert!(
        !reaches(from, &format!("http://{ROUTER}:8000/")),
        "{from} nådde routern"
    );
}

/// Kommer ett UDP-paket fram till `port` på `to`? Mottagaren lyssnar tills
/// avsändaren är klar, så svaret beror inte på hur snabb datorn är.
fn udp_reaches(from: &str, to_ns: &str, to: &str, port: u16) -> bool {
    let receiver = format!(
        "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('0.0.0.0',{port}))\n\
         s.settimeout(120)\nwhile True:\n  b=s.recv(9).decode(); print(b)\n  if b=='slut': break"
    );
    let sender = |to: &str, text: &str| {
        format!(
            "import socket,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
             for i in range(5):\n  s.sendto(b'{text}',('{to}',{port})); time.sleep(0.3)\nprint('skickat')"
        )
    };
    std::thread::scope(|s| {
        let got = s.spawn(|| ns(to_ns, &["python3", "-I", "-c", &receiver]));
        let end = Instant::now() + Duration::from_secs(60);
        while !ns(to_ns, &["ss", "-lun"]).stdout.contains(&format!(":{port} ")) {
            assert!(Instant::now() < end, "mottagaren på {to} startade inte");
        }
        // Gick det inte ens att skicka bevisar tystnad ingenting.
        let sent = ns(from, &["python3", "-I", "-c", &sender(to, "hej")]);
        assert!(sent.stdout.contains("skickat"), "{}", sent.text());
        ns(to_ns, &["python3", "-I", "-c", &sender("127.0.0.1", "slut")]);
        let got = got.join().unwrap();
        assert!(got.stdout.contains("slut"), "{}", got.text());
        got.stdout.contains("hej")
    })
}

/// Ute: webben nås, men aldrig kontoret eller routerns egna tjänster.
fn assert_open(from: &str) {
    for port in [80, 443] {
        assert!(
            reaches(from, &format!("http://{WEB}:{port}/")),
            "{from} når inte port {port}\n{}",
            logs()
        );
    }
    assert!(
        !reaches(from, &format!("http://{OFFICE}:8000/")),
        "{from} nådde kontoret"
    );
    assert!(
        !reaches(from, &format!("http://{ROUTER}:8000/")),
        "{from} nådde routern"
    );
}

fn page(from: &str) -> String {
    curl(from, PORTAL, &[]).stdout
}

fn token(html: &str) -> String {
    html.split("name=\"token\" value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("ingen token i:\n{html}"))
        .to_string()
}

/// Skickar formuläret. Ger statuskoden och sidan.
fn post(from: &str, path: &str, fields: &str) -> (String, String) {
    let data = format!("token={}&{fields}", token(&page(from)));
    let url = format!("{}{path}", PORTAL.trim_end_matches('/'));
    let o = curl(from, &url, &["-d", &data, "-w", "\n%{http_code}"]);
    let (body, code) = o.stdout.rsplit_once('\n').unwrap_or_default();
    (code.to_string(), body.to_string())
}

fn login(from: &str, code: &str) -> (String, String) {
    post(from, "/login", &format!("code={code}"))
}

/// Pid:erna för portalens två processer: root-föräldern och webbprocessen.
fn processes() -> (String, String) {
    let parent = std::fs::read_to_string(gastportal::pid_path("gpr1")).unwrap();
    let parent = parent.trim().to_string();
    let child = run(&["pgrep", "-P", &parent])
        .stdout
        .lines()
        .find(|p| {
            std::fs::read_to_string(format!("/proc/{p}/cmdline")).is_ok_and(|c| c.contains("gastportal"))
        })
        .map(String::from)
        .unwrap_or_else(|| panic!("ingen webbprocess\n{}", logs()));
    (parent, child)
}

fn status(pid: &str, field: &str) -> String {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    s.lines()
        .find_map(|l| l.strip_prefix(field))
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn alive(pid: &str) -> bool {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    !s.is_empty() && !s.contains(") Z ")
}

fn have_tools(test: &str) -> bool {
    for prog in ["curl", "nft", "dnsmasq", "python3", "rsyslogd", "nginx"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    true
}

#[test]
fn the_guest_portal_lets_in_only_who_logged_in() {
    let name = "the_guest_portal_lets_in_only_who_logged_in";
    if !real(name) || !have_tools(name) {
        return;
    }
    rstpd::set_exe(Path::new(BIN));
    let dnsmasq_before = pids("dnsmasq");
    let t = lab();
    let start = Instant::now();
    let step = |what: &str| eprintln!("[{:?}] {what}", start.elapsed());
    let mut lab_ = Lab::new();
    lab_.apply(&t);
    let _servers = [
        Http::start("gpweb", 443),
        Http::start("gpoffice", 8000),
        Http::start("gpr1", 8000),
    ];
    wait("gästen får adress", || {
        ns("gpg1", &["ip", "-4", "addr", "show", "eth0"])
            .stdout
            .contains("192.168.20.1")
            && ns("gpg1", &["ip", "route"]).stdout.contains("default")
    });
    wait("servrarna", || {
        reaches("gpoffice", &format!("http://{WEB}:443/"))
            && ns(
                "gpr1",
                &["curl", "-s", "--max-time", "3", "http://127.0.0.1:8000/"],
            )
            .ok
            && ns(
                "gpoffice",
                &["curl", "-s", "--max-time", "3", "http://127.0.0.1:8000/"],
            )
            .ok
    });
    step("byggt");

    // Stängt före inloggningen, men DNS och portalen fungerar.
    assert_closed("gpg1");
    assert_closed("gpg2");
    for (to_ns, to) in [("gpweb", WEB), ("gpoffice", OFFICE)] {
        for port in [67, 123] {
            assert!(
                !udp_reaches("gpg1", to_ns, to, port),
                "utan inloggning kom udp/{port} fram till {to}\n{}",
                logs()
            );
        }
        assert!(!ns("gpg1", &["ping", "-c1", "-W2", to]).ok, "ping till {to}");
    }
    let dns = format!(
        "import socket\n\
         q=b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x03www\\x07exempel\\x04test\\x00\\x00\\x01\\x00\\x01'\n\
         s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
         s.settimeout(5)\n\
         s.sendto(q,('{WEB}',53))\n\
         print(socket.inet_ntoa(s.recv(512)[-4:]))\n"
    );
    wait("DNS", || {
        ns("gpg1", &["python3", "-I", "-c", &dns]).stdout.trim() == WEB
    });
    let login_page = page("gpg1");
    assert!(
        login_page.contains("name=\"code\"") && login_page.contains("Gästnätet"),
        "{login_page}"
    );
    let english = curl("gpg1", PORTAL, &["-H", "Accept-Language: en"]);
    assert!(
        english.stdout.contains("Visitor code"),
        "{}\n{}",
        english.text(),
        logs()
    );
    step("stängt");

    // Processerna: föräldern root, webben nobody utan capabilities.
    let (parent, child) = processes();
    assert_eq!(status(&parent, "Uid:"), "0 0 0 0");
    assert_eq!(status(&child, "Uid:"), "65534 65534 65534 65534");
    assert_eq!(status(&child, "Gid:"), "65534 65534 65534 65534");
    for caps in ["CapEff:", "CapPrm:", "CapBnd:", "CapAmb:"] {
        assert_eq!(status(&child, caps), "0000000000000000", "{caps}");
    }
    assert_eq!(status(&child, "NoNewPrivs:"), "1");

    // Fel token och fel kod.
    let o = curl(
        "gpg1",
        &format!("{PORTAL}login"),
        &["-d", "token=0&code=KAFFE2345", "-w", "%{http_code}"],
    );
    assert!(o.stdout.ends_with("403"), "{}", o.text());
    let (code, body) = login("gpg1", "FELKOD99");
    assert_eq!(code, "403", "{body}");
    assert_closed("gpg1");

    // Rätt kod: ute, men inte till kontoret. Den andra gästen är kvar utanför.
    let (code, body) = post(
        "gpg1",
        "/login",
        "code=kaffe-2345&url=http%3A%2F%2Fwww.exempel.test%2F",
    );
    assert_eq!(code, "200", "{body}\n{}", logs());
    assert!(body.contains("Du är ansluten till klockan"), "{body}");
    assert!(body.contains("href=\"http://www.exempel.test/\""), "{body}");
    assert_open("gpg1");
    assert!(udp_reaches("gpg1", "gpweb", WEB, 123), "udp ut\n{}", logs());
    assert!(!udp_reaches("gpg1", "gpoffice", OFFICE, 123), "udp till kontoret");
    assert_closed("gpg2");
    assert!(page("gpg1").contains("Logga ut"));
    step("inloggad");

    // Samma adress med en annan MAC-adress släpps inte.
    let mac = ns("gpg1", &["cat", "/sys/class/net/eth0/address"]).stdout;
    let mac = mac.trim();
    let set_mac = |m: &str| {
        assert!(ns("gpg1", &["ip", "link", "set", "eth0", "address", m]).ok);
        ns("gpr1", &["ip", "neigh", "flush", "dev", "eth2"]);
        // Länken gick inte ned, men rutten kan ha försvunnit.
        ns("gpg1", &["ip", "route", "replace", "default", "via", ROUTER]);
    };
    set_mac("02:00:00:00:00:99");
    assert_closed("gpg1");
    set_mac(mac);
    assert_open("gpg1");
    step("annan MAC");

    // IPv6 är ingen väg förbi, inte heller för en inloggad gäst.
    let v6 = |n: &str, dev: &str, addr: &str| {
        ns(n, &["sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0"]);
        ns(
            n,
            &["sysctl", "-qw", &format!("net.ipv6.conf.{dev}.disable_ipv6=0")],
        );
        let o = ns(n, &["ip", "-6", "addr", "add", addr, "dev", dev, "nodad"]);
        assert!(o.ok, "{n}: {}", o.text());
    };
    v6("gpr1", "eth2", "fd00:20::1/64");
    v6("gpr1", "eth0", "fd00:30::2/64");
    v6("gpr1", "eth1", "fd00:10::1/64");
    v6("gpweb", "eth0", "fd00:30::10/64");
    v6("gpg1", "eth0", "fd00:20::100/64");
    v6("gpoffice", "eth0", "fd00:10::10/64");
    ns("gpr1", &["sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"]);
    ns(
        "gpg1",
        &["ip", "-6", "route", "add", "default", "via", "fd00:20::1"],
    );
    ns(
        "gpoffice",
        &["ip", "-6", "route", "add", "default", "via", "fd00:10::1"],
    );
    ns(
        "gpweb",
        &["ip", "-6", "route", "add", "default", "via", "fd00:30::2"],
    );
    // Kontrollen: från kontorsnätet går IPv6 genom routern.
    wait("IPv6 från kontoret", || {
        ns("gpoffice", &["ping", "-c", "1", "-W", "1", "fd00:30::10"]).ok
    });
    assert!(
        ping_fails("gpg1", "fd00:30::10"),
        "IPv6 genom routern\n{}",
        logs()
    );
    assert!(ping_fails("gpg1", "fd00:20::1"), "IPv6 till routern");
    step("IPv6");

    // Listan och loggen.
    let file = std::env::temp_dir().join("gp-labb.json");
    std::fs::write(&file, serde_json::to_string(&t).unwrap()).unwrap();
    let file = file.to_str().unwrap();
    let list = run(&[BIN, "gastportal", "lista", file, "--json"]);
    assert!(
        list.ok && list.stdout.contains("\"method\": \"kod\"") && list.stdout.contains(mac),
        "{}",
        list.text()
    );
    let log = std::fs::read_to_string(gastportal::log_path("gpr1")).unwrap();
    assert!(log.contains("inloggad ip=") && log.contains("sätt=kod"), "{log}");
    assert!(log.contains("nekad fel kod"), "{log}");
    assert!(
        !log.to_uppercase().contains("KAFFE") && !log.contains("FELKOD"),
        "koden i loggen: {log}"
    );
    // Portalens rader når loggservern.
    wait("loggservern", || {
        std::fs::read_to_string(syslog::log_file("gpoffice", 0))
            .is_ok_and(|s| s.contains("gastportal") && s.contains("inloggad ip="))
    });
    step("lista och logg");

    // Utloggningen stänger.
    let (code, _) = post("gpg1", "/logout", "");
    assert_eq!(code, "200");
    assert_closed("gpg1");

    // En engångskod går en gång; administratören kan koppla från.
    assert_eq!(login("gpg2", "ENGANG77").0, "200", "{}", logs());
    assert_open("gpg2");
    let off = run(&[BIN, "gastportal", "koppla-fran", file, "gpr1", G2]);
    assert!(off.ok, "{}", off.text());
    assert_closed("gpg2");
    assert_eq!(login("gpg1", "ENGANG77").0, "403");
    step("engångskod och frånkoppling");

    // En ändrad text kopplar inte från någon; portalen visar den nya.
    assert_eq!(login("gpg1", "KAFFE2345").0, "200");
    let mut changed = t.clone();
    portal(&mut changed).title = "Välkommen hit".into();
    lab_.apply_diff(&t, &changed);
    assert_open("gpg1");
    wait("ny rubrik", || page("gpg1").contains("Välkommen hit"));
    // Den förbrukade koden är kvar förbrukad efter omstarten.
    assert_eq!(login("gpg2", "ENGANG77").0, "403");
    // En ändrad regel slår igenom: ett undantag öppnar en adress för alla.
    let mut open = changed.clone();
    portal(&mut open).open = vec![WEB.into()];
    lab_.apply_diff(&changed, &open);
    assert!(reaches("gpg2", &format!("http://{WEB}:443/")), "{}", logs());
    assert!(!reaches("gpg2", &format!("http://{OFFICE}:8000/")));
    // Kort livstid för det sista, och undantaget bort.
    let mut short = changed.clone();
    portal(&mut short).minutes = 1;
    lab_.apply_diff(&open, &short);
    assert_closed("gpg2");
    assert_open("gpg1");
    step("ändringar");

    // Portalen dör: inga nya släpps in, och den som var inne kastas ut när
    // tiden går ut.
    assert_eq!(login("gpg2", "KAFFE2345").0, "200", "{}", logs());
    assert_open("gpg2");
    let since = Instant::now();
    let (parent, child) = processes();
    assert!(run(&["kill", "-9", &parent]).ok);
    wait("webbprocessen dör med föräldern", || !alive(&child));
    assert!(!curl("gpg2", PORTAL, &[]).ok, "portalen svarar fortfarande");
    assert!(
        since.elapsed() < Duration::from_secs(55),
        "för sent att prova livstiden"
    );
    assert_open("gpg2");
    std::thread::sleep(Duration::from_secs(62).saturating_sub(since.elapsed()));
    let o = curl("gpg2", &format!("http://{WEB}:443/"), &[]);
    assert!(!o.ok, "öppet efter att tiden gått ut: {}", o.text());
    assert!(!reaches("gpg2", &format!("http://{WEB}/")));
    step("död portal och utgången tid");

    // Ett nytt sätt att logga in kastar ut alla och startar portalen igen.
    assert!(
        reaches("gpg1", &format!("http://{WEB}:443/")),
        "gpg1 har en timmes tid kvar"
    );
    let mut terms = short.clone();
    portal(&mut terms).method = Method::Terms;
    lab_.apply_diff(&short, &terms);
    assert_closed("gpg1");
    let (code, body) = post("gpg1", "/login", "accept=ja");
    assert_eq!(code, "200", "{body}\n{}", logs());
    assert_open("gpg1");
    step("villkor");

    let (parent, child) = processes();
    lab_.teardown();
    assert!(!alive(&parent) && !alive(&child), "portalen lever");
    for n in ["gpweb", "gpr1", "gpoffice", "gpsw", "gpg1", "gpg2"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!Path::new(&gastportal::dir("gpr1")).exists());
    assert!(!Path::new(&services::node_dir("gpr1")).exists());
    // Slingan som håller loggen liten har samma ord på kommandoraden. Den
    // tittar varannan sekund och slutar strax efter portalen.
    wait("loggslingan slutar", || {
        !run(&["pgrep", "-f", "gastportal server"]).ok
    });
    wait("dnsmasq stoppad", || pids("dnsmasq") == dnsmasq_before);
    step("rivet");
}
