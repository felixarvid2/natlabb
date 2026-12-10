//! Riktiga tester av Linux-routern: källNAT, portvidarebefordran och
//! standardbrandvägg, byggda med nftables i routerns namnrymd.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::process::{Child, Command, Stdio};

use common::*;
use natlabb::deps;
use natlabb::model::{Appliance, ForwardPort, ForwardProto, NodeId, NodeKind, Service, Topology};
use natlabb::nat;

/// En dator bakom NAT, en Linux-router och en server utanför. `p` är testets
/// eget prefix på alla namn.
fn nat_lab(p: &str) -> (Topology, NodeId) {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    let out = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    // Förinställningen ger vidarebefordran, WAN på eth1 och standardbrandväggen.
    let r = t.add_appliance(Appliance::Linuxrouter, [400.0, 0.0]);
    t.node_mut(r).unwrap().name = format!("{p}r");

    // LAN på eth0 och WAN på eth1, i den ordning kablarna dras.
    cable(
        &mut t,
        (pc, "eth0", Some("10.91.1.10/24")),
        (r, "eth0", Some("10.91.1.1/24")),
    );
    cable(
        &mut t,
        (r, "eth1", Some("203.0.113.1/24")),
        (out, "eth0", Some("203.0.113.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.91.1.1".into();
    t.node_mut(out).unwrap().ns.gateway = "203.0.113.1".into();

    // En webbserver på datorn bakom NAT, som portvidarebefordran når.
    t.node_mut(pc).unwrap().ns.services = vec![Service::default()];

    t.node_mut(r).unwrap().ns.forwards = vec![ForwardPort {
        proto: ForwardProto::Tcp,
        external: 8080,
        to: "10.91.1.10".into(),
        internal: 80,
    }];
    (t, pc)
}

/// Fångar första ICMP-paketet på gränssnittet. `timeout` ser till att
/// tcpdump inte väntar för evigt om inget paket kommer.
fn capture_icmp(nsp: &str, iface: &str) -> Child {
    Command::new("timeout")
        .args([
            "8", "ip", "netns", "exec", nsp, "tcpdump", "-n", "-c", "1", "-i", iface, "icmp",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kunde inte starta tcpdump")
}

/// Kör ett argv som liveinfon bygger (med `ip netns exec` i sig).
fn run_argv(argv: &[String]) -> Out {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    run(&a)
}

/// Hämtar en sida med några försök medan servern startar.
fn fetch(nsp: &str, url: &str) -> Out {
    let mut last = Out::default();
    for _ in 0..12 {
        last = ns(nsp, &["curl", "-fsS", "--max-time", "2", url]);
        if last.ok {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    last
}

#[test]
fn nat_hides_the_lan_and_forwards_a_port() {
    if !real("nat_hides_the_lan_and_forwards_a_port") {
        return;
    }
    for prog in ["nft", "tcpdump", "curl"] {
        if deps::find_in_path(prog).is_none() {
            panic!("{prog} saknas, men testet behöver det");
        }
    }
    if deps::find_in_path("nginx").is_none() {
        eprintln!("SKIPPAR nat_hides_the_lan_and_forwards_a_port: `nginx` saknas");
        return;
    }

    // Eget prefix ("nat0"): andra testfiler använder "itN", och kärnan tar bort
    // veth-par asynkront efter `ip netns del`, så återanvända namn kan krocka.
    let p = "nat0";
    let mut lab = Lab::new();
    let (t, _pc) = nat_lab(p);
    lab.apply(&t);

    // 1. Datorn bakom NAT når servern utanför.
    let ping = ping_ok(&format!("{p}c"), "203.0.113.10");
    assert!(ping.ok, "datorn bakom NAT nådde inte servern: {}", ping.text());

    // 2. Servern ser routerns WAN-adress, inte den privata adressen.
    let dump = capture_icmp(&format!("{p}s"), "eth0");
    std::thread::sleep(std::time::Duration::from_millis(400));
    let ping = ping_ok(&format!("{p}c"), "203.0.113.10");
    assert!(ping.ok, "datorn bakom NAT nådde inte servern: {}", ping.text());
    let o = dump.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        text.contains("203.0.113.1 > 203.0.113.10"),
        "servern såg inte routerns WAN-adress: {text}"
    );
    assert!(
        !text.contains("10.91.1.10 >"),
        "den privata adressen gick ut utan NAT: {text}"
    );

    // 3. Portvidarebefordran: WAN-porten 8080 når webbservern bakom routern.
    let page = fetch(&format!("{p}s"), "http://203.0.113.1:8080/");
    assert!(page.ok, "portvidarebefordran svarade inte: {}", page.text());
    assert!(
        page.stdout.contains(&format!("{p}c")) && page.stdout.contains("10.91.1.10"),
        "fel sida genom portvidarebefordran: {}",
        page.stdout
    );

    // 4. Brandväggen nekar annan trafik in från WAN: servern når inte
    //    datorn direkt, fast routern har en rutt dit.
    assert!(
        ping_fails(&format!("{p}s"), "10.91.1.10"),
        "brandväggen släppte in trafik från WAN som inte var vidarebefordrad"
    );

    // 5. Nedrivningen tar bort namnrymderna och därmed nft-reglerna.
    lab.teardown();
    for n in [&format!("{p}c"), &format!("{p}r"), &format!("{p}s")] {
        assert!(!netns_exists(n), "namnrymden {n} finns kvar");
    }
    // Webbserverns katalog är borta också.
    assert!(
        !std::path::Path::new(&natlabb::services::node_dir(&format!("{p}c"))).exists(),
        "webbserverns katalog finns kvar"
    );
}

/// Liveinfons avläsning av NAT-tabellen: samma argv och tolkning som panelen
/// använder, så att raderna per kedja blir rätt.
#[test]
fn live_info_reads_the_nat_table() {
    if !real("live_info_reads_the_nat_table") {
        return;
    }
    if deps::find_in_path("nft").is_none() {
        panic!("nft saknas, men testet behöver det");
    }
    let p = "nat1";
    let mut lab = Lab::new();
    let (t, _pc) = nat_lab(p);
    lab.apply(&t);

    let router = format!("{p}r");
    let o = run_argv(&nat::rules_argv(&router));
    assert!(o.ok, "kunde inte läsa NAT-tabellen: {}", o.text());
    let chains = nat::parse_table(&o.stdout);
    let chain = |name: &str| chains.iter().find(|c| c.name == name);

    let post = chain("postrouting").expect("postrouting-kedjan saknas");
    assert!(
        post.rules
            .iter()
            .any(|r| r.contains("oifname \"eth1\" masquerade")),
        "maskerade regeln saknas: {:?}",
        post.rules
    );
    let pre = chain("prerouting").expect("prerouting-kedjan saknas");
    assert!(
        pre.rules
            .iter()
            .any(|r| r.contains("tcp dport 8080") && r.contains("dnat to 10.91.1.10:80")),
        "vidarebefordran saknas: {:?}",
        pre.rules
    );
    let fwd = chain("forward").expect("forward-kedjan saknas");
    assert!(
        fwd.kind.contains("policy drop"),
        "standardbrandväggen saknas: {:?}",
        fwd.kind
    );
    assert!(
        fwd.rules.iter().any(|r| r.contains("ct status dnat accept")),
        "regeln för DNAT:ad trafik saknas: {:?}",
        fwd.rules
    );
}

/// Liveinfons avläsning av förbindelserna: källNAT visar den privata och den
/// maskerade adressen, och portvidarebefordran visar den interna adressen.
#[test]
fn live_info_reads_active_nat_connections() {
    if !real("live_info_reads_active_nat_connections") {
        return;
    }
    for prog in ["nft", "curl"] {
        if deps::find_in_path(prog).is_none() {
            panic!("{prog} saknas, men testet behöver det");
        }
    }
    if deps::find_in_path("nginx").is_none() {
        eprintln!("SKIPPAR live_info_reads_active_nat_connections: `nginx` saknas");
        return;
    }
    if deps::find_in_path("conntrack").is_none() {
        eprintln!("SKIPPAR live_info_reads_active_nat_connections: `conntrack` saknas");
        return;
    }

    let p = "nat2";
    let mut lab = Lab::new();
    let (t, _pc) = nat_lab(p);
    lab.apply(&t);
    let router = format!("{p}r");

    // KällNAT: en ping inifrån och ut ger en förbindelse med privat källa.
    let ping = ping_ok(&format!("{p}c"), "203.0.113.10");
    assert!(ping.ok, "datorn bakom NAT nådde inte servern: {}", ping.text());

    // DNAT: en hämtning utifrån genom den vidarebefordrade porten ger en
    // förbindelse till webbserverns interna adress.
    let page = fetch(&format!("{p}s"), "http://203.0.113.1:8080/");
    assert!(page.ok, "portvidarebefordran svarade inte: {}", page.text());

    // conntrack fyller på raden strax efter att trafiken gått igenom.
    let mut conns = Vec::new();
    for _ in 0..20 {
        let o = run_argv(&nat::conntrack_argv(&router));
        assert!(o.ok, "kunde inte läsa förbindelserna: {}", o.text());
        conns = nat::parse_conntrack(&o.stdout);
        let snat = conns
            .iter()
            .any(|c| c.private.starts_with("10.91.1.10") && c.masked.starts_with("203.0.113.1"));
        let dnat = conns
            .iter()
            .any(|c| c.private == "10.91.1.10:80" && c.masked == "203.0.113.1:8080");
        if snat && dnat {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    assert!(
        conns
            .iter()
            .any(|c| c.private.starts_with("10.91.1.10") && c.masked.starts_with("203.0.113.1")),
        "källNAT-förbindelsen visas inte med privat och maskerad adress: {conns:?}"
    );
    assert!(
        conns
            .iter()
            .any(|c| c.private == "10.91.1.10:80" && c.masked == "203.0.113.1:8080"),
        "den vidarebefordrade förbindelsen visas inte: {conns:?}"
    );

    lab.teardown();
    assert!(!netns_exists(&router), "namnrymden {router} finns kvar");
}
