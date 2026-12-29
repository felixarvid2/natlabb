use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::web::{self, App, Gate, Limiter, Request, State};
use super::*;

fn lab() -> Topology {
    let tpl = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "gastnat")
        .unwrap();
    (tpl.build)()
}

fn r1(t: &Topology) -> &Node {
    t.nodes.iter().find(|n| n.name == "r1").unwrap()
}

fn portal(t: &mut Topology) -> &mut Portal {
    let n = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    &mut n.ns.portals[0]
}

#[test]
fn old_labs_load_unchanged_and_fields_round_trip() {
    let t = lab();
    let json = serde_json::to_string(&t).unwrap();
    let back: Topology = serde_json::from_str(&json).unwrap();
    assert_eq!(r1(&back).ns.portals, r1(&t).ns.portals);
    let mut n = r1(&t).clone();
    n.ns.portals.clear();
    assert!(!serde_json::to_string(&n).unwrap().contains("portals"));
}

#[test]
fn script_closes_the_guest_interface() {
    let t = lab();
    let s = script(r1(&t), None);
    for line in [
        "add set inet natlabb_portal g.eth2 { type ipv4_addr . ether_addr; flags timeout; }",
        "flush chain inet natlabb_portal forward",
        "priority -105",
        "iifname \"eth2\" meta nfproto ipv4 ip saddr . ether saddr != @g.eth2 tcp dport 80 redirect to :8880",
        "iifname \"eth2\" meta nfproto ipv6 drop",
        "iifname \"eth2\" tcp dport { 53, 8880 } accept",
        "iifname \"eth2\" ip daddr 203.0.113.10 udp dport 53 accept",
        "iifname \"eth2\" ip saddr . ether saddr @g.eth2 ip daddr != { 10.0.0.0/8",
        "iifname \"eth2\" reject with icmpx admin-prohibited",
    ] {
        assert!(s.contains(line), "saknar {line} i:\n{s}");
    }
    // Sist i varje kedja: allt annat nekas.
    assert!(!s.contains("flush ruleset"));
    assert!(!s.contains("flush set"), "mängden får inte tömmas: {s}");
}

#[test]
fn walled_garden_and_local_access() {
    let mut t = lab();
    let p = portal(&mut t);
    p.open = vec![
        "198.51.100.7".into(),
        "198.51.100.77/24".into(),
        "inte-en-adress".into(),
    ];
    p.local = true;
    let s = script(r1(&t), None);
    assert!(s.contains("iifname \"eth2\" ip daddr 198.51.100.7 return"));
    assert!(s.contains("iifname \"eth2\" ip daddr 198.51.100.0/24 accept"));
    assert!(!s.contains("inte-en-adress"));
    assert!(s.contains("ip saddr . ether saddr @g.eth2 accept"));
}

#[test]
fn only_routers_and_clean_names() {
    let mut t = lab();
    portal(&mut t).iface = "eth2\"; flush ruleset".into();
    assert!(script(r1(&t), None).is_empty());
    assert!(
        problems(&t, r1(&t))
            .iter()
            .any(|p| p.error && p.text.contains("inte är ett av routerns"))
    );
}

#[test]
fn problems_are_found() {
    let mut t = lab();
    assert!(
        problems(&t, r1(&t)).iter().all(|p| !p.error),
        "{:?}",
        problems(&t, r1(&t))
    );
    portal(&mut t).codes.clear();
    assert!(
        problems(&t, r1(&t))
            .iter()
            .any(|p| p.error && p.text.contains("inga koder"))
    );
    portal(&mut t).method = Method::Account;
    assert!(
        problems(&t, r1(&t))
            .iter()
            .any(|p| p.error && p.text.contains("inga konton"))
    );
    portal(&mut t).iface = "eth0".into();
    assert!(problems(&t, r1(&t)).iter().any(|p| p.text.contains("WAN")));
    let n = t.nodes.iter_mut().find(|n| n.name == "r1").unwrap();
    n.ns.portals[0].iface = "eth1".into();
    n.ns.portals[0].method = Method::Terms;
    n.ns.services.push(crate::model::Service::default());
    let p = problems(&t, r1(&t));
    assert!(p.iter().any(|p| !p.error && p.text.contains("inget DHCP")));
    assert!(p.iter().any(|p| p.text.contains("port 80")));
    let pc = t.nodes.iter_mut().find(|n| n.name == "kontor-pc").unwrap();
    pc.ns.portals = vec![Portal::default()];
    let pc = t.nodes.iter().find(|n| n.name == "kontor-pc").unwrap();
    assert!(
        problems(&t, pc)
            .iter()
            .any(|p| p.error && p.text.contains("router"))
    );
}

#[test]
fn codes_dates_and_open_entries() {
    assert_eq!(normalize_code(" abcd-2345 "), "ABCD2345");
    assert!(code_ok("abcd-2345"));
    assert!(!code_ok("abc"));
    assert!(!code_ok("abcd;rm"));
    assert!(date_ok("2026-12-31") && date_ok(""));
    assert!(!date_ok("31/12") && !date_ok("2026-13-01"));
    assert_eq!(open_entry("10.1.2.3/24").as_deref(), Some("10.1.2.0/24"));
    assert_eq!(open_entry("fd00::1"), None);
    assert_eq!(open_entry("10.0.0.0/0"), None);
    let c = new_code();
    assert!(code_ok(&c) && c.len() == 8);
    assert_ne!(c, new_code());
}

#[test]
fn argument_checks() {
    let ok = |a: &[&str]| args_ok(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(ok(&["server", "/run/natlabb/svc/r1/portal"]));
    assert!(ok(&["visa", "/run/natlabb/svc/r1/portal"]));
    assert!(ok(&[
        "koppla",
        "/run/natlabb/svc/r1/portal",
        "eth2.10",
        "10.0.0.5"
    ]));
    assert!(!ok(&["server", "/etc"]));
    assert!(!ok(&["server", "/run/natlabb/svc/../portal"]));
    assert!(!ok(&["koppla", "/run/natlabb/svc/r1/portal", "-x", "10.0.0.5"]));
    assert!(!ok(&[
        "koppla",
        "/run/natlabb/svc/r1/portal",
        "eth2",
        "10.0.0.5;id"
    ]));
}

#[test]
fn the_helper_only_takes_its_three_requests() {
    let cfg = config(r1(&lab()));
    let ip: Ipv4Addr = "10.0.0.2".parse().unwrap();
    assert_eq!(server::parse_request(&cfg, "in 0 10.0.0.2"), Some(("in", 0, ip)));
    for bad in [
        "in 1 10.0.0.2",
        "add 0 10.0.0.2",
        "in 0 10.0.0.2 aa:bb:cc:dd:ee:ff",
        "in 0 10.0.0.2 3600",
        "in 0 x",
        "",
    ] {
        assert_eq!(server::parse_request(&cfg, bad), None, "{bad}");
    }
    let script = server::add_script("eth2", ip, "02:00:00:00:00:01", 60);
    assert!(
        script.ends_with(
            "add element inet natlabb_portal g.eth2 { 10.0.0.2 . 02:00:00:00:00:01 timeout 60s }\n"
        )
    );
}

#[test]
fn arp_table_and_set_listing() {
    let arp = "IP address       HW type     Flags       HW address            Mask     Device\n\
               10.0.0.2         0x1         0x2         AA:BB:CC:00:00:01     *        eth2\n\
               10.0.0.3         0x1         0x0         00:00:00:00:00:00     *        eth2\n\
               10.0.0.4         0x1         0x2         aa:bb:cc:00:00:04     *        eth1\n";
    let mac = |ip: &str| server::mac_of(arp, "eth2", ip.parse().unwrap());
    assert_eq!(mac("10.0.0.2").as_deref(), Some("aa:bb:cc:00:00:01"));
    assert_eq!(mac("10.0.0.3"), None, "inte komplett");
    assert_eq!(mac("10.0.0.4"), None, "annat kort");
    // Verklig utdata från `nft -j list set`.
    let json = r#"{"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": {"family": "inet", "name": "g.r0", "table": "natlabb_portal", "type": ["ipv4_addr", "ether_addr"], "handle": 1, "flags": ["timeout"], "elem": [{"elem": {"val": {"concat": ["10.0.0.2", "c2:34:92:63:12:63"]}, "timeout": 60, "expires": 59}}]}}]}"#;
    let e = server::parse_set(json);
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].mac.as_str(), e[0].left), ("c2:34:92:63:12:63", 59));
    assert!(server::parse_set("skräp").is_empty());
    let s = server::sessions("k\tABCD\ns\teth2\t10.0.0.2\taa\tkonto\tanna\ntrasig rad\n");
    assert_eq!(
        s.get(&("eth2".into(), "10.0.0.2".into(), "aa".into())),
        Some(&("konto".to_string(), "anna".to_string()))
    );
}

/// Kommandona, de inloggade och om det är fullt.
type FakeState = (Vec<String>, HashMap<Ipv4Addr, u64>, bool);

/// En låtsad förälder: minns vad den blev tillsagd.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<FakeState>>);

impl Gate for Fake {
    fn ask(&self, line: &str) -> String {
        let mut f = self.0.lock().unwrap();
        f.0.push(line.to_string());
        let w: Vec<&str> = line.split(' ').collect();
        let ip: Ipv4Addr = w[2].parse().unwrap();
        match w[0] {
            "in" if f.2 => "fullt".into(),
            "in" => {
                f.1.insert(ip, 3600);
                "ok 3600 02:00:00:00:00:01".into()
            }
            "ut" => {
                f.1.remove(&ip);
                "ok 02:00:00:00:00:01".into()
            }
            _ => {
                f.1.get(&ip)
                    .map_or("nej".into(), |s| format!("ja {s} 02:00:00:00:00:01"))
            }
        }
    }
}

const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 1);
const GUEST: Ipv4Addr = Ipv4Addr::new(192, 168, 20, 100);

fn app(f: impl FnOnce(&mut Portal)) -> (App, Fake) {
    let mut t = lab();
    f(portal(&mut t));
    let fake = Fake::default();
    let a = App::new(
        config(r1(&t)),
        Box::new(fake.clone()),
        State::new("", None),
        Duration::ZERO,
    );
    (a, fake)
}

fn request(method: &str, path: &str, host: &str, body: &str) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        host: host.into(),
        body: body.into(),
        ..Request::default()
    }
}

fn send(a: &App, ip: Ipv4Addr, method: &str, path: &str, body: &str) -> web::Response {
    web::handle(a, 0, ip, ME, &request(method, path, "192.168.20.1:8880", body))
}

fn login(a: &App, ip: Ipv4Addr, fields: &str) -> web::Response {
    send(
        a,
        ip,
        "POST",
        "/login",
        &format!("token={}&{fields}", a.token(0, ip)),
    )
}

#[test]
fn other_hosts_are_sent_to_the_portal() {
    let (a, _) = app(|_| {});
    let mut r = request("GET", "/sida", "www.exempel.test", "");
    r.query = "a=1".into();
    let x = web::handle(&a, 0, GUEST, ME, &r);
    assert_eq!(x.status, 302);
    assert_eq!(
        x.location.as_deref(),
        Some("http://192.168.20.1:8880/?url=http%3A%2F%2Fwww.exempel.test%2Fsida%3Fa%3D1")
    );
    // En POST till en annan adress får aldrig något annat än omstyrning.
    let r = request("POST", "/login", "evil.example", "code=KAFFE2345");
    let x = web::handle(&a, 0, GUEST, ME, &r);
    assert_eq!(x.location.as_deref(), Some("http://192.168.20.1:8880/"));
}

#[test]
fn login_needs_token_and_right_code() {
    let (a, fake) = app(|_| {});
    let page = send(&a, GUEST, "GET", "/", "");
    assert!(page.body.contains("name=\"code\""));
    assert!(page.body.contains(&a.token(0, GUEST)));
    let x = send(&a, GUEST, "POST", "/login", "token=fel&code=KAFFE2345");
    assert_eq!(x.status, 403);
    assert!(fake.0.lock().unwrap().0.iter().all(|l| !l.starts_with("in ")));
    assert_eq!(login(&a, GUEST, "code=FEL99999").status, 403);
    let x = login(&a, GUEST, "code=kaffe-2345&url=http%3A%2F%2Fwww.exempel.test%2F");
    assert_eq!(x.status, 200);
    assert!(x.body.contains("Du är ansluten till klockan"));
    assert!(x.body.contains("href=\"http://www.exempel.test/\""));
    assert!(send(&a, GUEST, "GET", "/", "").body.contains("Logga ut"));
    let x = send(
        &a,
        GUEST,
        "POST",
        "/logout",
        &format!("token={}", a.token(0, GUEST)),
    );
    assert_eq!(x.status, 200);
    assert!(send(&a, GUEST, "GET", "/", "").body.contains("name=\"code\""));
}

#[test]
fn single_use_codes_work_once() {
    let (a, _) = app(|_| {});
    assert_eq!(login(&a, GUEST, "code=ENGANG77").status, 200);
    let other = Ipv4Addr::new(192, 168, 20, 101);
    assert_eq!(login(&a, other, "code=ENGANG77").status, 403);
    // Ur filen efter en omstart.
    let s = State::new("k\tENGANG77\n", None);
    assert!(s.used.contains("ENGANG77"));
}

#[test]
fn a_code_past_its_date_is_refused() {
    let (a, _) = app(|p| p.codes[0].until = "2000-01-01".into());
    assert_eq!(login(&a, GUEST, "code=KAFFE2345").status, 403);
}

#[test]
fn full_network_does_not_use_up_the_code() {
    let (a, fake) = app(|_| {});
    fake.0.lock().unwrap().2 = true;
    assert_eq!(login(&a, GUEST, "code=ENGANG77").status, 503);
    fake.0.lock().unwrap().2 = false;
    assert_eq!(login(&a, GUEST, "code=ENGANG77").status, 200);
}

#[test]
fn guessing_is_capped() {
    let (a, _) = app(|_| {});
    for _ in 0..web::TRIES {
        assert_eq!(login(&a, GUEST, "code=FEL99999").status, 403);
    }
    assert_eq!(login(&a, GUEST, "code=KAFFE2345").status, 429);
    // En annan dator drabbas inte.
    assert_eq!(
        login(&a, Ipv4Addr::new(192, 168, 20, 101), "code=KAFFE2345").status,
        200
    );
    let mut l = Limiter::default();
    let start = Instant::now();
    for _ in 0..web::TRIES {
        l.fail("x", start);
    }
    assert!(!l.allowed("x", start));
    assert!(l.allowed("x", start + web::WINDOW));
}

#[test]
fn accounts_and_terms() {
    let (a, _) = app(|p| {
        p.method = Method::Account;
        p.accounts = vec![Account {
            user: "anna".into(),
            password: "hemligt ord".into(),
        }];
    });
    assert_eq!(login(&a, GUEST, "user=anna&password=fel").status, 403);
    assert_eq!(login(&a, GUEST, "user=anna&password=hemligt+ord").status, 200);
    let (a, _) = app(|p| p.method = Method::Terms);
    assert_eq!(login(&a, GUEST, "").status, 403);
    assert_eq!(login(&a, GUEST, "accept=ja").status, 200);
}

#[test]
fn text_is_escaped_and_english_follows_the_browser() {
    let (a, _) = app(|p| {
        p.title = "<script>alert(1)</script>".into();
        p.terms = "a & \"b\"".into();
    });
    let x = send(&a, GUEST, "GET", "/", "");
    assert!(!x.body.contains("<script>alert"));
    assert!(x.body.contains("&lt;script&gt;") && x.body.contains("a &amp; &quot;b&quot;"));
    let mut r = request("GET", "/", "192.168.20.1:8880", "");
    r.language = "en-GB,en;q=0.9,sv;q=0.8".into();
    r.query = "url=javascript:alert(1)".into();
    let x = web::handle(&a, 0, GUEST, ME, &r);
    assert!(
        x.body.contains("lang=\"en\"") && x.body.contains("Visitor code"),
        "{}",
        x.body
    );
    assert!(!x.body.contains("javascript:"));
    assert!(!web::english("sv-SE,en;q=0.5"));
    assert!(!web::english(""));
}

#[test]
fn http_heads_have_limits() {
    let head = "POST /login HTTP/1.1\r\nHost: a:8880\r\nContent-Length: 5";
    let (r, n) = web::parse_head(head).unwrap();
    assert_eq!((r.method.as_str(), r.path.as_str(), n), ("POST", "/login", 5));
    assert!(web::parse_head("GET / HTTP/1.1\r\nContent-Length: 999999").is_none());
    assert!(web::parse_head("GET / HTTP/1.1\r\nTransfer-Encoding: chunked").is_none());
    assert!(web::parse_head("skräp").is_none());
    assert!(web::parse_head(&format!("GET /{} HTTP/1.1", "a".repeat(3000))).is_none());
    assert_eq!(web::form("a=%2")["a"], "%2");
    assert_eq!(web::form("a=%zz+b")["a"], "%zz b");
    assert_eq!(web::onward("http://a.se/x"), Some("http://a.se/x"));
    for bad in [
        "https://a.se/",
        "javascript:x",
        "http://",
        "http://a\"b",
        "http:///x",
    ] {
        assert_eq!(web::onward(bad), None, "{bad}");
    }
    let x = web::render(
        &web::Response {
            status: 200,
            location: None,
            body: "hej".into(),
        },
        true,
    );
    assert!(!String::from_utf8_lossy(&x).ends_with("hej"));
}

#[test]
fn plan_closes_before_forwarding_and_diff_keeps_guests() {
    use crate::plan::{self, PlanOptions};
    let t = lab();
    let plan = plan::build_plan(&t, &PlanOptions::default());
    let lines: Vec<String> = plan.cmds().map(|c| c.argv.join(" ")).collect();
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("saknar {needle}"))
    };
    assert!(at("add table inet natlabb_portal") < at("net.ipv4.ip_forward=1"));
    assert!(at("natlabb-portal-start") > at("natlabb-portal "));
    for c in plan.cmds() {
        assert!(
            !c.argv.iter().any(|a| a == start_script()) || c.undo.is_some(),
            "portalen måste gå att stoppa"
        );
        assert!(!plan::cmd_line(&c.argv).contains("KAFFE2345"));
    }

    // Ändrad text: portalen startas om, men mängden rörs inte.
    let mut new = t.clone();
    portal(&mut new).title = "Välkommen".into();
    let d = plan::diff_plan(&t, &new, &PlanOptions::default());
    let lines: Vec<String> = d.cmds().map(|c| c.argv.join(" ")).collect();
    assert!(
        lines.iter().any(|l| l.contains("natlabb-portal-start")),
        "{lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("flush set") || l.contains("delete table inet natlabb_portal"))
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("ip netns del") || l.starts_with("ip netns add"))
    );
    // Nytt sätt att logga in: de inloggade kastas ut.
    portal(&mut new).method = Method::Terms;
    let d = plan::diff_plan(&t, &new, &PlanOptions::default());
    assert!(d.cmds().any(|c| {
        c.argv
            .iter()
            .any(|a| a.contains("flush set inet natlabb_portal g.eth2"))
    }));
    // Portalen borttagen: tabellen tas bort.
    let mut gone = t.clone();
    gone.nodes.iter_mut().for_each(|n| n.ns.portals.clear());
    let d = plan::diff_plan(&t, &gone, &PlanOptions::default());
    assert!(d.cmds().any(|c| {
        c.argv
            .iter()
            .any(|a| a.contains("delete table inet natlabb_portal"))
    }));
    // Och inget ändrat: inget görs.
    assert!(
        plan::diff_plan(&t, &t, &PlanOptions::default())
            .cmds()
            .next()
            .is_none()
    );
}

#[test]
fn the_drawing_shows_the_guest_stopped_at_the_portal() {
    let mut t = lab();
    let id = |t: &Topology, name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    // Ritningen behöver en adress på gästen för att kunna följa vägen.
    let guest = id(&t, "gast-pc");
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if e.node == guest {
                e.iface.dhcp = false;
                e.iface.addrs = vec!["192.168.20.100/24".into()];
            }
        }
    }
    t.node_mut(guest).unwrap().ns.gateway = "192.168.20.1".into();
    let web = id(&t, "internet");
    let trace = crate::pathtrace::trace(&t, guest, "203.0.113.10", None).unwrap();
    assert!(
        trace.findings.iter().any(|f| f.message.contains("gästportalen")),
        "{trace:?}"
    );
    portal(&mut t).open = vec!["203.0.113.10".into()];
    let trace = crate::pathtrace::trace(&t, guest, "203.0.113.10", None).unwrap();
    assert!(
        !trace
            .findings
            .iter()
            .any(|f| f.message.contains("gästportalen på eth2 stoppar")),
        "{trace:?}"
    );
    assert_eq!(trace.to_node, Some(web));
}

/// Allt som släpps vidare för en gäst som inte har loggat in har ett bestämt mål.
#[test]
fn inget_slapps_vidare_utan_mal_eller_inloggning() {
    let mut t = (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "gastnat")
        .unwrap()
        .build)();
    let r = t.nodes.iter_mut().find(|n| !n.ns.portals.is_empty()).unwrap();
    let forward = |n: &Node| -> Vec<String> {
        script(n, Some("203.0.113.10"))
            .lines()
            .filter(|l| l.contains(" forward iifname") && l.ends_with("accept"))
            .map(String::from)
            .collect()
    };
    for l in forward(r) {
        assert!(l.contains(" ip daddr ") || l.contains(" @g."), "{l}");
        assert!(!l.contains("dport 67"), "{l}");
    }
    let iface = r.ns.portals[0].iface.clone();
    r.ns.dhcp_relay = Some(crate::model::DhcpRelay {
        ifaces: vec![iface],
        server: "192.168.10.5".into(),
    });
    let relay: Vec<String> = forward(r)
        .into_iter()
        .filter(|l| l.contains("dport 67"))
        .collect();
    assert_eq!(relay.len(), 1, "{relay:?}");
    assert!(
        relay[0].contains("ip daddr 192.168.10.5 udp dport 67"),
        "{relay:?}"
    );
}

#[test]
fn used_codes_are_saved_even_when_the_file_is_full() {
    let path = std::env::temp_dir().join(format!("natlabb-portal-{}", std::process::id()));
    std::fs::write(&path, format!("{}\n", "s\tx".repeat(400_000))).unwrap();
    let file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
    let (mut a, _) = app(|_| {});
    a.state = std::sync::Mutex::new(State::new("", Some(file)));
    let before = std::fs::metadata(&path).unwrap().len();
    assert_eq!(login(&a, GUEST, "code=ENGANG77").status, 200);
    let text = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(State::new(&text, None).used.contains("ENGANG77"));
    // Sessionsraden skrivs inte när filen är full.
    assert_eq!(text.len() as u64, before + "k\tENGANG77\n".len() as u64);
}
