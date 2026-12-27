//! Riktiga tester av access-listorna (tabellen `natlabb_acl`): in och ut,
//! wildcard-masker, established, ICMP-svaret, räknarna, NAT-listan och en
//! ändring som läggs på som skillnad. Körs bara med `NATLABB_REAL=1` som root.

mod common;

use std::process::{Child, Command, Stdio};

use common::*;
use natlabb::acl::v6::{self, Acl6};
use natlabb::acl::{self, Acl, AclBind};
use natlabb::deps;
use natlabb::model::{NodeKind, Topology};

const WEB: &str = "10.94.2.10";

/// En router mellan datorn `c` (jämn adress, .10), datorn `g` (udda, .11) och
/// servern `s`.
fn acl_lab(p: &str) -> Topology {
    let mut t = Topology::default();
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    let c = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    let g = node(&mut t, NodeKind::Pc, &format!("{p}g"));
    let s = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    t.node_mut(r).unwrap().ns.forwarding = true;
    cable(
        &mut t,
        (c, "eth0", Some("10.94.1.10/24")),
        (r, "eth0", Some("10.94.1.1/24")),
    );
    cable(
        &mut t,
        (g, "eth0", Some("10.94.3.11/24")),
        (r, "eth2", Some("10.94.3.1/24")),
    );
    cable(
        &mut t,
        (r, "eth1", Some("10.94.2.1/24")),
        (s, "eth0", Some("10.94.2.10/24")),
    );
    t.node_mut(c).unwrap().ns.gateway = "10.94.1.1".into();
    t.node_mut(g).unwrap().ns.gateway = "10.94.3.1".into();
    t.node_mut(s).unwrap().ns.gateway = "10.94.2.1".into();
    t
}

fn list(t: &mut Topology, router: &str, name: &str, lines: &[&str], binds: &[(&str, bool)]) {
    let mut a = Acl {
        name: name.into(),
        extended: true,
        entries: Vec::new(),
    };
    for l in lines {
        a.insert(acl::parse_entry(l, true).unwrap()).unwrap();
    }
    let n = t.nodes.iter_mut().find(|n| n.name == router).unwrap();
    n.ns.acls.push(a);
    for &(iface, out) in binds {
        n.ns.acl_bind.push(AclBind {
            iface: iface.into(),
            out,
            acl: name.into(),
        });
    }
}

/// Paketen som listans rad har träffat; `None` = det dolda deny any.
fn hits(router: &str, name: &str, seq: Option<u32>) -> u64 {
    let argv = acl::counters_argv(router);
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.ok, "kunde inte läsa tabellen: {}", o.text());
    acl::parse_counters(&o.stdout)
        .iter()
        .find(|c| c.acl == name && c.seq == seq)
        .map_or_else(
            || panic!("ingen räknare för {name} {seq:?}:\n{}", o.stdout),
            |c| c.packets,
        )
}

/// Pingen ska få svaret "administratively prohibited" (iputils: "Packet filtered").
fn refused(from: &str, to: &str) {
    let o = ns(from, &["ping", "-c", "2", "-W", "1", to]);
    let text = o.text().to_lowercase();
    assert!(
        !o.ok && (text.contains("filtered") || text.contains("prohibited")),
        "{from} -> {to} skulle nekas med ICMP:\n{text}"
    );
}

fn passes(from: &str, to: &str) {
    let o = ping_ok(from, to);
    assert!(o.ok, "{from} -> {to} skulle gå fram:\n{}", o.text());
}

/// En TCP-server i namnrymden som stängs i `Drop`.
struct Server(Child);

impl Server {
    fn start(name: &str, port: u16) -> Server {
        const LISTEN: &str = "import socket,sys\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('0.0.0.0',int(sys.argv[1])));s.listen()\nwhile True:\n c,_=s.accept();c.sendall(b'hej');c.close()\n";
        let child = Command::new("ip")
            .args([
                "netns",
                "exec",
                name,
                "python3",
                "-I",
                "-c",
                LISTEN,
                &port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("kunde inte starta python3");
        for _ in 0..40 {
            if ns(name, &["ss", "-ltn"]).stdout.contains(&format!(":{port} ")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Server(child)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn connects(from: &str, to: &str, port: u16) -> bool {
    const CONNECT: &str = "import socket,sys\ns=socket.create_connection((sys.argv[1],int(sys.argv[2])),2)\nsys.exit(0 if s.recv(3)==b'hej' else 1)\n";
    ns(from, &["python3", "-I", "-c", CONNECT, to, &port.to_string()]).ok
}

#[test]
fn listorna_filtrerar_in_och_ut_och_andras_som_skillnad() {
    if !real("listorna_filtrerar_in_och_ut_och_andras_som_skillnad") {
        return;
    }
    for prog in ["nft", "ping", "python3", "ss"] {
        if deps::find_in_path(prog).is_none() {
            println!("SKIPPAR: {prog} saknas");
            return;
        }
    }
    let p = "al0";
    let (r, c, g, s) = (format!("{p}r"), format!("{p}c"), format!("{p}g"), format!("{p}s"));
    let mut lab = Lab::new();

    // 1. In, med en wildcard som inte är sammanhängande: alla udda adresser i
    // 10.94.0.0/16 (tredje oktetten 1 eller 3) nekas att pinga.
    let mut first = acl_lab(p);
    for iface in ["eth0", "eth2"] {
        list(
            &mut first,
            &r,
            &format!("UDDA-{iface}"),
            &["deny icmp 10.94.1.1 0.0.2.254 any", "permit ip any any"],
            &[(iface, false)],
        );
    }
    lab.apply(&first);
    passes(&c, WEB); // .10 är jämn
    refused(&g, WEB); // .11 är udda
    refused(&g, "10.94.3.1"); // även till routern själv
    assert!(hits(&r, "UDDA-eth2", Some(10)) >= 4);
    assert_eq!(hits(&r, "UDDA-eth0", Some(10)), 0);
    assert!(hits(&r, "UDDA-eth0", Some(20)) >= 1);

    // 2. Skillnad: established in från servern. Klienten når webben, servern
    // kan inte börja själv, och ping stoppas av det dolda deny any.
    let mut second = acl_lab(p);
    list(
        &mut second,
        &r,
        "SVAR",
        &["permit tcp any any established"],
        &[("eth1", false)],
    );
    lab.apply_diff(&first, &second);
    let _web = Server::start(&s, 80);
    let _client = Server::start(&c, 8080);
    assert!(connects(&c, WEB, 80), "svaren ska släppas av established");
    assert!(
        !connects(&s, "10.94.1.10", 8080),
        "servern får inte börja en anslutning"
    );
    refused(&s, "10.94.1.10");
    assert!(hits(&r, "SVAR", Some(10)) >= 2);
    assert!(hits(&r, "SVAR", None) >= 2);

    // 3. Ut mot servern: bara port 80 från vidarebefordrad trafik. Routerns egna
    // paket berörs inte.
    let mut third = acl_lab(p);
    list(
        &mut third,
        &r,
        "WEBB",
        &["permit tcp any host 10.94.2.10 eq 80"],
        &[("eth1", true)],
    );
    lab.apply_diff(&second, &third);
    assert!(connects(&g, WEB, 80));
    assert!(!connects(&c, WEB, 81));
    refused(&c, WEB);
    passes(&r, WEB);
    assert!(hits(&r, "WEBB", Some(10)) >= 1);
    assert!(hits(&r, "WEBB", None) >= 2);

    // Nollställningen.
    let argv = acl::reset_argv(&r);
    assert!(run(&argv.iter().map(String::as_str).collect::<Vec<_>>()).ok);
    assert_eq!(hits(&r, "WEBB", None), 0);

    // 4. NAT-listan: bara c översätts. Listan ut ser adressen efter NAT.
    let mut fourth = acl_lab(p);
    list(&mut fourth, &r, "NAT", &["permit ip host 10.94.1.10 any"], &[]);
    list(
        &mut fourth,
        &r,
        "UT",
        &["permit icmp host 10.94.2.1 any"],
        &[("eth1", true)],
    );
    {
        let n = fourth.nodes.iter_mut().find(|n| n.name == r).unwrap();
        n.ns.nat_iface = "eth1".into();
        n.ns.nat_list = "NAT".into();
    }
    lab.apply_diff(&third, &fourth);
    passes(&c, WEB);
    // g översätts inte och stoppas därför av listan ut.
    assert!(ping_fails(&g, WEB));
    assert!(hits(&r, "UT", Some(10)) >= 1);
    assert!(hits(&r, "UT", None) >= 1);

    // 5. Utan listor finns ingen tabell kvar.
    let last = acl_lab(p);
    lab.apply_diff(&fourth, &last);
    passes(&g, WEB);
    assert!(!ns(&r, &["nft", "list", "table", "ip", "natlabb_acl"]).ok);

    drop((_web, _client));
    lab.teardown();
    assert!(!netns_exists(&r), "namnrymden {r} finns kvar");
}

/// IPv6-adresser på samma labb: `c` är 2001:db8:1::10, `g` 2001:db8:3::11 och
/// servern 2001:db8:2::10.
fn acl6_lab(p: &str) -> Topology {
    let mut t = acl_lab(p);
    let v6 = |ip: &str| -> String {
        let net: u8 = ip.split('.').nth(2).unwrap().parse().unwrap();
        let host = ip.rsplit('.').next().unwrap().split('/').next().unwrap();
        format!("2001:db8:{net}::{host}/64")
    };
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            let more = v6(&e.iface.addrs[0]);
            e.iface.addrs.push(more);
        }
    }
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = false;
        if !n.ns.gateway.is_empty() {
            let net: u8 = n.ns.gateway.split('.').nth(2).unwrap().parse().unwrap();
            n.ns.gateway6 = format!("2001:db8:{net}::1");
        }
    }
    t
}

fn list6(t: &mut Topology, router: &str, name: &str, lines: &[&str], binds: &[(&str, bool)]) {
    let mut a = Acl6 {
        name: name.into(),
        entries: Vec::new(),
    };
    for l in lines {
        a.insert(v6::parse_entry(l).unwrap()).unwrap();
    }
    let n = t.nodes.iter_mut().find(|n| n.name == router).unwrap();
    n.ns.acls6.push(a);
    for &(iface, out) in binds {
        n.ns.acl6_bind.push(AclBind {
            iface: iface.into(),
            out,
            acl: name.into(),
        });
    }
}

fn hits6(router: &str, name: &str, seq: Option<u32>) -> u64 {
    let argv = v6::counters_argv(router);
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.ok, "kunde inte läsa tabellen: {}", o.text());
    acl::parse_counters(&o.stdout)
        .iter()
        .find(|c| c.acl == name && c.seq == seq)
        .map_or_else(
            || panic!("ingen räknare för {name} {seq:?}:\n{}", o.stdout),
            |c| c.packets,
        )
}

/// En TCP-server på IPv6, eller en klient som skickar ett destinationsval
/// (utökningshuvud) före TCP.
const LISTEN6: &str = "import socket,sys\ns=socket.socket(socket.AF_INET6)\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('::',int(sys.argv[1])));s.listen()\nwhile True:\n c,_=s.accept();c.sendall(b'hej');c.close()\n";
const CONNECT6: &str = "import socket,sys\ns=socket.socket(socket.AF_INET6)\nif len(sys.argv)>3: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_DSTOPTS,bytes([0,0,1,4,0,0,0,0]))\ns.settimeout(2)\ns.connect((sys.argv[1],int(sys.argv[2])))\nsys.exit(0 if s.recv(3)==b'hej' else 1)\n";

fn connects6(from: &str, to: &str, port: u16, extension: bool) -> bool {
    let port = port.to_string();
    let mut a = vec!["python3", "-I", "-c", CONNECT6, to, &port];
    if extension {
        a.push("x");
    }
    ns(from, &a).ok
}

#[test]
fn ipv6_listorna_filtrerar_slapper_grannfragor_och_andras() {
    if !real("ipv6_listorna_filtrerar_slapper_grannfragor_och_andras") {
        return;
    }
    for prog in ["nft", "ping", "python3", "ss"] {
        if deps::find_in_path(prog).is_none() {
            println!("SKIPPAR: {prog} saknas");
            return;
        }
    }
    if !std::path::Path::new("/proc/net/if_inet6").exists() {
        println!("SKIPPAR: kärnan saknar IPv6");
        return;
    }
    let p = "al6";
    let (r, c, g, s) = (format!("{p}r"), format!("{p}c"), format!("{p}g"), format!("{p}s"));
    let web = "2001:db8:2::10";
    let mut lab = Lab::new();
    let server = |name: &str| {
        let child = Command::new("ip")
            .args(["netns", "exec", name, "python3", "-I", "-c", LISTEN6, "80"])
            .stdin(Stdio::null())
            .spawn()
            .expect("kunde inte starta python3");
        let server = Server(child);
        for _ in 0..50 {
            if ns(name, &["ss", "-ltn"]).stdout.contains(":80 ") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        server
    };

    // 1. In från c: bara webben. Grannfrågorna släpps av de dolda reglerna.
    let mut first = acl6_lab(p);
    list6(
        &mut first,
        &r,
        "WEBB6",
        &["permit tcp any host 2001:db8:2::10 eq 80"],
        &[("eth0", false)],
    );
    lab.apply(&first);
    passes(&g, web);
    refused(&c, web);
    let _web = server(&s);
    wait_until("webben nås från c", || connects6(&c, web, 80, false));
    assert!(
        connects6(&c, web, 80, true),
        "utökningshuvudet ska inte hindra att TCP känns igen"
    );
    assert!(hits6(&r, "WEBB6", Some(10)) >= 2);
    assert!(hits6(&r, "WEBB6", None) >= 2);
    // IPv4 berörs inte.
    passes(&c, WEB);

    // 2. Skillnad: ut mot servern, med en ekorad och en deny före.
    let mut second = acl6_lab(p);
    list6(
        &mut second,
        &r,
        "UT6",
        &[
            "deny icmp host 2001:db8:3::11 any echo-request",
            "permit icmp any any echo-request",
        ],
        &[("eth1", true)],
    );
    lab.apply_diff(&first, &second);
    passes(&c, web);
    refused(&g, web);
    assert!(!connects6(&c, web, 80, false), "TCP står inte i listan ut");
    passes(&r, web); // routerns egna paket prövas inte ut
    assert!(hits6(&r, "UT6", Some(10)) >= 2);
    assert!(hits6(&r, "UT6", Some(20)) >= 1);
    assert!(hits6(&r, "UT6", None) >= 1);
    assert!(!ns(&r, &["nft", "list", "table", "ip", "natlabb_acl"]).ok);

    let argv = v6::reset_argv(&r);
    assert!(run(&argv.iter().map(String::as_str).collect::<Vec<_>>()).ok);
    assert_eq!(hits6(&r, "UT6", None), 0);

    // 3. Utan listor finns ingen tabell kvar.
    let last = acl6_lab(p);
    lab.apply_diff(&second, &last);
    passes(&g, web);
    assert!(!ns(&r, &["nft", "list", "table", "ip6", "natlabb_acl"]).ok);

    drop(_web);
    lab.teardown();
    assert!(!netns_exists(&r), "namnrymden {r} finns kvar");
}

fn wait_until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..60 {
        if ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    panic!("väntade förgäves på {what}");
}
