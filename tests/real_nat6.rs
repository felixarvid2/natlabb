//! Riktiga tester av IPv6 i Linux-routern: maskering (NAT66),
//! portvidarebefordran till en IPv6-adress och standardbrandväggen.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use natlabb::deps;
use natlabb::model::{Appliance, ForwardPort, ForwardProto, NodeId, NodeKind, Topology};
use natlabb::nat;

/// En liten webbserver som svarar med avsändarens adress.
const ECHO: &str = "\
import http.server, socket, socketserver, sys
class S(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET
    allow_reuse_address = True
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = ('du är ' + self.client_address[0]).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
S((sys.argv[1], int(sys.argv[2])), H).serve_forever()
";

/// Servrar som testet har startat. De stoppas i `Drop`, även vid panik.
#[derive(Default)]
struct Servers(Vec<Child>);

impl Servers {
    fn start(&mut self, nsp: &str, addr: &str, port: &str) {
        let c = Command::new("ip")
            .args(["netns", "exec", nsp, "python3", "-I", "-c", ECHO, addr, port])
            .stdin(Stdio::null())
            .spawn()
            .expect("kunde inte starta python3");
        self.0.push(c);
    }
}

impl Drop for Servers {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Går testet att köra? Saknas något skrivs en `SKIPPAR`-rad.
fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !std::path::Path::new("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists() {
        eprintln!("SKIPPAR {test}: kärnan saknar IPv6");
        return false;
    }
    for prog in ["nft", "tcpdump", "curl", "python3", "conntrack"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR {test}: `{prog}` saknas");
            return false;
        }
    }
    true
}

/// En dator bakom en Linux-router med NAT66 och en server utanför, utan
/// gateway: den når bara det egna nätet. `v4` ger även IPv4. `p` är testets
/// prefix.
fn lab(p: &str, v4: bool) -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    let out = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    let r = t.add_appliance(Appliance::Linuxrouter, [400.0, 0.0]);
    t.node_mut(r).unwrap().name = format!("{p}r");

    let inner = cable(&mut t, (pc, "eth0", None), (r, "eth0", None));
    let outer = cable(&mut t, (r, "eth1", None), (out, "eth0", None));
    for (l, n, a4, a6) in [
        (inner, pc, "10.92.1.10/24", "fd00:92:1::10/64"),
        (inner, r, "10.92.1.1/24", "fd00:92:1::1/64"),
        (outer, r, "203.0.113.1/24", "fd00:92:2::1/64"),
        (outer, out, "203.0.113.10/24", "fd00:92:2::10/64"),
    ] {
        let a = &mut end(&mut t, l, n).addrs;
        if v4 {
            a.push(a4.into());
        }
        a.push(a6.into());
    }
    for id in [pc, out, r] {
        t.node_mut(id).unwrap().ns.disable_ipv6 = false;
    }
    t.node_mut(pc).unwrap().ns.gateway6 = "fd00:92:1::1".into();
    if v4 {
        t.node_mut(pc).unwrap().ns.gateway = "10.92.1.1".into();
    }
    let rn = &mut t.node_mut(r).unwrap().ns;
    rn.nat66 = true;
    let forward = |to: &str| ForwardPort {
        proto: ForwardProto::Tcp,
        external: 8080,
        to: to.into(),
        internal: 80,
    };
    rn.forwards = vec![forward("fd00:92:1::10")];
    if v4 {
        rn.forwards.push(forward("10.92.1.10"));
    }
    (t, pc, r)
}

/// Hämtar en sida med några försök medan servern startar.
fn fetch(nsp: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..40 {
        // `-g`: hakparenteserna i en IPv6-adress är inget mönster.
        last = ns(nsp, &["curl", "-gfsS", "--max-time", "5", url]);
        if last.ok {
            return last;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    last
}

fn run_argv(argv: &[String]) -> Out {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    run(&a)
}

/// Fångar den första ICMPv6-ekoförfrågan på serverns gränssnitt medan `ping`
/// körs.
fn echo_seen_by_server(p: &str) -> String {
    let mut dump = Command::new("timeout")
        .args(["90", "ip", "netns", "exec", &format!("{p}s")])
        .args(["tcpdump", "-n", "-l", "-c", "1", "-i", "eth0"])
        .arg("icmp6 and ip6[40] == 128")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kunde inte starta tcpdump");
    // Vänta tills tcpdump lyssnar; det tar olika lång tid på olika maskiner.
    let mut err = BufReader::new(dump.stderr.take().unwrap());
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert!(err.read_line(&mut line).unwrap() > 0, "tcpdump startade inte");
    }
    let ping = ping_ok(&format!("{p}c"), "fd00:92:2::10");
    assert!(ping.ok, "datorn bakom NAT66 nådde inte servern: {}", ping.text());
    let o = dump.wait_with_output().unwrap();
    drop(err);
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn nat66_dual_stack_hides_the_lan_and_forwards_a_port() {
    if !ready("nat66_dual_stack_hides_the_lan_and_forwards_a_port") {
        return;
    }
    let p = "n60";
    let (pc, router, server) = (format!("{p}c"), format!("{p}r"), format!("{p}s"));
    let mut servers = Servers::default();
    let mut lab_ = Lab::new();
    let (t, ..) = lab(p, true);
    lab_.apply(&t);
    servers.start(&pc, "fd00:92:1::10", "80");
    servers.start(&pc, "10.92.1.10", "80");
    servers.start(&server, "fd00:92:2::10", "8000");
    servers.start(&server, "203.0.113.10", "8000");

    // Servern har ingen rutt tillbaka, men svaren går till routerns adress.
    let routes = ns(&server, &["ip", "-6", "route", "show"]);
    assert!(!routes.stdout.contains("fd00:92:1:"), "{}", routes.stdout);
    let seen = echo_seen_by_server(p);
    assert!(
        seen.contains("fd00:92:2::1 > fd00:92:2::10"),
        "servern såg inte routerns adress: {seen}"
    );
    let page = fetch(&pc, "http://[fd00:92:2::10]:8000/");
    assert_eq!(page.stdout, "du är fd00:92:2::1", "{}", page.text());
    // IPv4 samtidigt.
    let page = fetch(&pc, "http://203.0.113.10:8000/");
    assert_eq!(page.stdout, "du är 203.0.113.1", "{}", page.text());

    // Portvidarebefordran utifrån: avsändarens adress behålls.
    let page = fetch(&server, "http://[fd00:92:2::1]:8080/");
    assert_eq!(page.stdout, "du är fd00:92:2::10", "{}", page.text());
    let page = fetch(&server, "http://203.0.113.1:8080/");
    assert_eq!(page.stdout, "du är 203.0.113.10", "{}", page.text());

    // Liveinfons avläsning: tabellen per kedja och förbindelserna.
    let o = run_argv(&nat::rules6_argv(&router));
    assert!(o.ok, "{}", o.text());
    let chains = nat::parse_table(&o.stdout);
    let rules = |name: &str| {
        chains
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.rules.join("\n"))
            .unwrap_or_default()
    };
    assert!(
        rules("postrouting").contains("oifname \"eth1\" masquerade"),
        "{}",
        o.stdout
    );
    assert!(
        rules("prerouting").contains("dnat to [fd00:92:1::10]:80"),
        "{}",
        o.stdout
    );
    assert!(rules("forward").contains("ct status dnat accept"), "{}", o.stdout);
    let o = run_argv(&nat::conntrack6_argv(&router));
    assert!(o.ok, "{}", o.text());
    let conns = nat::parse_conntrack(&o.stdout);
    assert!(
        conns
            .iter()
            .any(|c| c.private.starts_with("[fd00:92:1::10]:") && c.masked.starts_with("[fd00:92:2::1]:")),
        "källNAT visas inte: {conns:?}"
    );
    assert!(
        conns
            .iter()
            .any(|c| c.private == "[fd00:92:1::10]:80" && c.masked == "[fd00:92:2::1]:8080"),
        "den vidarebefordrade förbindelsen visas inte: {conns:?}"
    );
    // `conntrack -L` visar även IPv6, så liveinfons IPv4-lista sorterar bort
    // det med samma kontroll.
    let o = run_argv(&nat::conntrack_argv(&router));
    assert!(o.ok, "{}", o.text());
    let v4: Vec<_> = nat::parse_conntrack(&o.stdout)
        .into_iter()
        .filter(|c| !c.is_v6())
        .collect();
    assert!(
        v4.iter().any(|c| c.masked == "203.0.113.1:8080") && v4.iter().all(|c| !c.original.contains("fd00:")),
        "IPv4-listan är fel: {v4:?}"
    );

    // Brandväggen: även med en rutt till det inre nätet släpps inget annat in.
    let o = ns(
        &server,
        &[
            "ip",
            "-6",
            "route",
            "add",
            "fd00:92:1::/64",
            "via",
            "fd00:92:2::1",
        ],
    );
    assert!(o.ok, "{}", o.text());
    assert!(
        ping_fails(&server, "fd00:92:1::10"),
        "brandväggen släppte in en ping från WAN"
    );
    let direct = ns(
        &server,
        &["curl", "-gfsS", "--max-time", "3", "http://[fd00:92:1::10]:80/"],
    );
    assert!(
        !direct.ok,
        "brandväggen släppte in en direkt anslutning: {}",
        direct.stdout
    );

    drop(servers);
    lab_.teardown();
    for n in [&pc, &router, &server] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
    }
}

/// Bara IPv6: först NAT66, sedan utan maskering (bara portvidarebefordran),
/// byggt som en ändring av det första nätet.
#[test]
fn nat66_on_ipv6_only_and_forward_without_masquerade() {
    if !ready("nat66_on_ipv6_only_and_forward_without_masquerade") {
        return;
    }
    let p = "n61";
    let (pc, router, server) = (format!("{p}c"), format!("{p}r"), format!("{p}s"));
    let mut servers = Servers::default();
    let mut lab_ = Lab::new();
    let (t, _, r) = lab(p, false);
    lab_.apply(&t);
    let a4 = ns(&pc, &["ip", "-4", "addr", "show", "dev", "eth0"]);
    assert!(a4.stdout.trim().is_empty(), "datorn har IPv4: {}", a4.stdout);
    servers.start(&server, "fd00:92:2::10", "8000");
    let page = fetch(&pc, "http://[fd00:92:2::10]:8000/");
    assert_eq!(page.stdout, "du är fd00:92:2::1", "{}", page.text());
    drop(servers);

    let mut plain = t.clone();
    plain.node_mut(r).unwrap().ns.nat66 = false;
    lab_.apply_diff(&t, &plain);
    let mut servers = Servers::default();
    servers.start(&pc, "fd00:92:1::10", "80");
    servers.start(&server, "fd00:92:2::10", "8000");
    let o = run_argv(&nat::rules6_argv(&router));
    assert!(o.ok && !o.stdout.contains("masquerade"), "{}", o.text());
    let page = fetch(&server, "http://[fd00:92:2::1]:8080/");
    assert_eq!(page.stdout, "du är fd00:92:2::10", "{}", page.text());
    // Utan NAT66 behöver servern en rutt tillbaka, och ser datorns adress.
    let o = ns(
        &server,
        &[
            "ip",
            "-6",
            "route",
            "add",
            "fd00:92:1::/64",
            "via",
            "fd00:92:2::1",
        ],
    );
    assert!(o.ok, "{}", o.text());
    let page = fetch(&pc, "http://[fd00:92:2::10]:8000/");
    assert_eq!(page.stdout, "du är fd00:92:1::10", "{}", page.text());

    drop(servers);
    lab_.teardown();
    for n in [&pc, &router, &server] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
    }
}
