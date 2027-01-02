//! Riktigt test av Segment Routing med FRR: mallen `segmentrouting` byggs med
//! OSPF respektive IS-IS. Nod-SID:en ska ligga i kärnans etikettabell, L3VPN gå
//! utan LDP, kunden bla gå den längre vägen genom SR-policyn (sett med
//! tcpdump) och flyttas tillbaka när policyn ändras. Körs bara med
//! `NATLABB_REAL=1` som root. Namnen har prefixet `sr`.
//!
//! ```text
//!   roda1 --.        .-- p1 --------.        .-- roda2
//!            pe1 ---<                >--- pe2
//!   bla1  --'        `-- p2 -- p3 --'        `-- bla2
//! ```

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::*;
use natlabb::frr;
use natlabb::model::Topology;

fn lab() -> Topology {
    let mut t = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "segmentrouting")
        .map(|x| (x.build)())
        .unwrap();
    for n in &mut t.nodes {
        n.name = format!("sr{}", n.name);
        if let Some(sr) = n.ns.routing.mpls.as_mut().and_then(|m| m.sr.as_mut()) {
            for p in &mut sr.policies {
                p.endpoint = format!("sr{}", p.endpoint);
                for s in &mut p.segments {
                    *s = format!("sr{s}");
                }
            }
        }
    }
    t
}

fn set_policy(t: &mut Topology, node: &str, edit: impl Fn(&mut natlabb::sr::SrPolicy)) {
    let id = t.nodes.iter().find(|n| n.name == node).unwrap().id;
    let n = t.node_mut(id).unwrap();
    let sr = n.ns.routing.mpls.as_mut().unwrap().sr.as_mut().unwrap();
    edit(&mut sr.policies[0]);
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["srpe1", "srpe2"] {
        let dir = frr::node_dir(r);
        for c in [
            "show sr-te policy detail",
            "show bgp summary",
            "show bgp ipv4 vpn",
            "show bgp vrf bla ipv4 unicast 10.1.1.0/24",
            "show ip route vrf bla",
            "show bgp ipv6 vpn",
            "show ipv6 route vrf bla",
        ] {
            let o = run(&["vtysh", "--vty_socket", &dir, "-c", c]);
            out.push_str(&format!("=== {r}: {c}\n{}\n", o.text()));
        }
    }
    for r in ["srpe1", "srp1", "srp2", "srp3", "srpe2"] {
        let dir = frr::node_dir(r);
        for c in [
            "show ip ospf database segment-routing",
            "show ip ospf database opaque-area self-originate",
        ] {
            let o = run(&["vtysh", "--vty_socket", &dir, "-c", c]);
            out.push_str(&format!("=== {r}: {c}\n{}\n", o.text()));
        }
        out.push_str(&format!(
            "--- {r} ---\n{}{}{}",
            ns(r, &["ip", "route", "show", "table", "all"]).stdout,
            ns(r, &["ip", "-f", "mpls", "route"]).stdout,
            ns(r, &["ip", "-br", "addr"]).stdout,
        ));
        for f in [
            "ospfd.log",
            "isisd.log",
            "bgpd.log",
            "pathd.log",
            "staticd.log",
            "mgmtd.log",
            "zebra.log",
            "error.log",
        ] {
            let body = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            // En krasch i zebra skriver hela sin stack i loggen.
            let keep = if f == "zebra.log" { 60 } else { 10 };
            let from = lines.len().saturating_sub(keep);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(200),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Väntar tills etiketterna i PE-routrarna har stått stilla en stund: vakten
/// lägger om policyerna när IGP:n har lagt sig (med FRR 10 följt av en omstart
/// av BGP-sessionerna).
fn settle() {
    let tables = || {
        ["srpe1", "srpe2"]
            .map(|r| ns(r, &["ip", "-f", "mpls", "route"]).stdout)
            .join("")
    };
    let mut last = tables();
    let mut since = Instant::now();
    wait_for("att etiketterna står stilla", || {
        let now = tables();
        if now != last {
            last = now;
            since = Instant::now();
        }
        since.elapsed() > Duration::from_secs(30)
    });
}

fn ping(from: &str, ip: &str) -> bool {
    ns(from, &["ping", "-n", "-c", "1", "-W", "1", ip]).ok
}

fn route(pe: &str, args: &[&str]) -> String {
    let mut v = vec!["ip", "route", "show"];
    v.extend(args);
    ns(pe, &v).stdout
}

/// Etiketterna på den första ICMP-ramen med MPLS som kommer in på `iface` i
/// `router` medan `from` pingar, inom `seconds`. Tom när inget sågs.
fn labels_on(router: &str, iface: &str, from: &'static str, seconds: u32) -> Vec<String> {
    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let pinger = std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            ping(from, "10.1.2.10");
            std::thread::sleep(Duration::from_millis(300));
        }
    });
    let cap = ns(
        router,
        &[
            "timeout",
            &seconds.to_string(),
            "tcpdump",
            "-e",
            "-n",
            "-tt",
            "-v",
            "-l",
            "-Q",
            "in",
            "-c",
            "1",
            "-i",
            iface,
            "mpls",
            "and",
            "greater",
            "90",
        ],
    )
    .stdout;
    done.store(true, Ordering::Relaxed);
    pinger.join().unwrap();
    natlabb::packetflow::parse_capture(&cap)
        .first()
        .map(|f| f.headers.mpls.clone())
        .unwrap_or_default()
}

fn available(igp: &str) -> bool {
    if !frr::installed(&["zebra", igp, "bgpd", "pathd", "staticd"]) {
        eprintln!("SKIPPAR sr: FRR:s {igp}, bgpd, pathd eller staticd saknas");
        return false;
    }
    let _ = run(&["modprobe", "mpls_router"]);
    let _ = run(&["modprobe", "mpls_iptunnel"]);
    if !std::path::Path::new("/proc/sys/net/mpls").is_dir() {
        eprintln!("SKIPPAR sr: kärnan saknar MPLS");
        return false;
    }
    true
}

/// Båda kunderna når sin andra plats, bla den långa vägen och roda den korta.
fn verify(start: Instant) {
    for pc in ["srroda1", "srbla1"] {
        wait_for(&format!("ping från {pc}"), || ping(pc, "10.1.2.10"));
    }
    wait_for("nod-SID:en i pe1", || {
        let lfib = ns("srpe1", &["ip", "-f", "mpls", "route"]).stdout;
        ["16002", "16003", "16004", "16005"]
            .iter()
            .all(|l| lfib.lines().any(|x| x.starts_with(&format!("{l} "))))
    });
    // bla: etiketterna till p3 och pe2 (p2 är granne) och VPN-etiketten.
    wait_for("policyn i bla:s rutt", || {
        route("srpe1", &["vrf", "bla"]).contains("encap mpls  16004/16005/")
    });
    let roda = route("srpe1", &["vrf", "roda"]);
    assert!(roda.contains("encap mpls  16005/"), "{roda}\n{}", diag());
    settle();
    wait_for("trafiken tillbaka", || ping("srbla1", "10.1.2.10"));
    eprintln!("sr uppe efter {:?}", start.elapsed());

    let seen = labels_on("srp2", "eth0", "srbla1", 60);
    assert_eq!(seen.len(), 3, "{seen:?}\n{}", diag());
    assert_eq!(seen[..2], ["16004", "16005"], "{seen:?}");
    let seen = labels_on("srp3", "eth0", "srbla1", 60);
    assert_eq!(seen.len(), 2, "{seen:?}\n{}", diag());
    assert_eq!(seen[0], "16005", "{seen:?}");
    let seen = labels_on("srp1", "eth0", "srroda1", 60);
    assert_eq!(
        seen.first().map(String::as_str),
        Some("16005"),
        "{seen:?}\n{}",
        diag()
    );
    assert!(
        labels_on("srp1", "eth0", "srbla1", 10).is_empty(),
        "bla går genom p1"
    );
}

#[test]
fn segment_routing_med_ospf() {
    if !real("segment_routing_med_ospf") || !available("ospfd") {
        return;
    }
    let mut t = lab();
    set_policy(&mut t, "srpe1", |p| p.prefixes = vec!["10.9.0.0/24".into()]);
    let mut lab = Lab::new();
    let start = Instant::now();
    lab.apply(&t);
    verify(start);
    assert!(!std::path::Path::new(&format!("{}/ldpd.pid", frr::node_dir("srpe1"))).exists());

    // Det statiska nätet går genom policyn, och binding-SID:et finns i LFIB.
    wait_for("det statiska nätet genom policyn", || {
        route("srpe1", &["10.9.0.0/24"]).contains("encap mpls  16004/16005")
    });
    wait_for("binding-SID 5000", || {
        ns("srpe1", &["ip", "-f", "mpls", "route"])
            .stdout
            .contains("5000 ")
    });

    // Vakten kan just ha lagt om policyn: då är den nere tills pathd har installerat den.
    let mut live = natlabb::inspect::collect(&t, &check);
    wait_for("policyn aktiv i liveinfon", || {
        live = natlabb::inspect::collect(&t, &check);
        live.mpls.get("srpe1").is_some_and(|pe| {
            pe.policies
                .iter()
                .any(|p| p.name == "bakvagen" && p.active && p.endpoint == "10.255.0.5")
        })
    });
    let pe = &live.mpls["srpe1"];
    assert!(
        pe.sids
            .iter()
            .any(|s| s.router == "srp3" && s.label == 16004 && !s.next.is_empty()),
        "{pe:?}"
    );
    assert!(pe.routes.iter().any(|r| r.rd == "65000:2"), "{pe:?}");

    // En segmentlista med en etikett som inte finns: policyn faller och bla
    // går den vanliga vägen.
    let mut broken = t.clone();
    set_policy(&mut broken, "srpe1", |p| p.segments = vec!["17999".into()]);
    lab.apply_diff(&t, &broken);
    wait_for("bla tillbaka på kortaste vägen", || {
        route("srpe1", &["vrf", "bla"]).contains("encap mpls  16005/") && ping("srbla1", "10.1.2.10")
    });
    // Tappar pe1 båda vägarna en stund kommer rutten tillbaka när länkarna gör det.
    let links = |state: &str| {
        for i in ["eth0", "eth3"] {
            assert!(ns("srpe1", &["ip", "link", "set", i, state]).ok);
        }
    };
    links("down");
    std::thread::sleep(Duration::from_secs(8));
    links("up");
    // När vägarna är tillbaka tar vakten bort policyerna och lägger in dem igen.
    // Den som läser av just då ska ändå få se dem.
    let busy = format!("{}/srwatch.busy", frr::node_dir("srpe1"));
    let start = Instant::now();
    while !std::path::Path::new(&busy).exists() {
        assert!(
            start.elapsed() < Duration::from_secs(200),
            "vakten lade inte om\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Vakten får stå stilla en stund mitt i, så att avläsningen säkert hinner dit.
    let watch = std::fs::read_to_string(format!("{}/srwatch.pid", frr::node_dir("srpe1"))).unwrap();
    assert!(run(&["kill", "-STOP", watch.trim()]).ok);
    let start = Instant::now();
    let show = natlabb::sr::show_argv("srpe1");
    let show: Vec<&str> = show.iter().map(String::as_str).collect();
    let seen = std::thread::scope(|s| {
        let read = s.spawn(|| ns("srpe1", &show).stdout);
        std::thread::sleep(Duration::from_secs(2));
        assert!(run(&["kill", "-CONT", watch.trim()]).ok);
        read.join().unwrap()
    });
    eprintln!("avläsningen tog {:?}", start.elapsed());
    assert!(seen.contains("Name: bakvagen"), "{seen}\n{}", diag());
    wait_for("bla tillbaka efter avbrottet", || {
        route("srpe1", &["vrf", "bla"]).contains("encap mpls  16005/") && ping("srbla1", "10.1.2.10")
    });
    // Kraschar zebra startar vakten om enhetens demoner.
    let pid_file = format!("{}/zebra.pid", frr::node_dir("srpe2"));
    let old = std::fs::read_to_string(&pid_file).unwrap();
    assert!(run(&["kill", "-SEGV", old.trim()]).ok);
    wait_for("zebra igång igen i pe2", || {
        std::fs::read_to_string(&pid_file).is_ok_and(|p| p != old && !p.trim().is_empty())
    });
    wait_for("bla tillbaka efter kraschen", || {
        route("srpe2", &["vrf", "bla"]).contains("encap mpls") && ping("srbla1", "10.1.2.10")
    });
    let live = natlabb::inspect::collect(&broken, &check);
    let pe = &live.mpls["srpe1"];
    assert!(
        pe.policies.iter().any(|p| !p.active && p.why.contains("17999")),
        "{pe:?}\n{}",
        diag()
    );

    // Tillbaka till den långa vägen, fast genom p1 uttryckligen.
    let mut short = broken.clone();
    set_policy(&mut short, "srpe1", |p| {
        p.segments = vec!["srp1".into(), "srpe2".into()]
    });
    lab.apply_diff(&broken, &short);
    settle();
    wait_for("policyn genom p1", || {
        ns("srpe1", &["ip", "-f", "mpls", "route"])
            .stdout
            .lines()
            .any(|l| l.starts_with("5000 ") && l.contains("10.0.1.2"))
            && ping("srbla1", "10.1.2.10")
    });
    let seen = labels_on("srp1", "eth0", "srbla1", 60);
    assert_eq!(
        seen.first().map(String::as_str),
        Some("16005"),
        "{seen:?}\n{}",
        diag()
    );

    lab.teardown();
    assert!(!netns_exists("srpe1"));
    assert!(!std::path::Path::new(&frr::node_dir("srpe1")).exists());
}

/// Startas ospfd om medan grannarna har kvar dess gamla annonser kan den nya
/// annonsen om etiketten försvinna med dem. Vakten annonserar den på nytt.
#[test]
fn etiketten_kommer_tillbaka_efter_omstart() {
    if !real("etiketten_kommer_tillbaka_efter_omstart") || !available("ospfd") {
        return;
    }
    let t = lab();
    let p2 = t.nodes.iter().find(|n| n.name == "srp2").unwrap();
    let mut lab = Lab::new();
    lab.apply(&t);
    let seen = || {
        ["srpe1", "srp1", "srp3", "srpe2"].iter().all(|r| {
            ns(r, &["ip", "-f", "mpls", "route"])
                .stdout
                .lines()
                .any(|l| l.starts_with("16003 "))
        })
    };
    wait_for("etiketten till p2", seen);
    // Samma lägen som felet ger, men varje gång: etikettens annons är borta, och
    // routerns SR-uppgifter är borta så att de andra glömmer etiketten.
    let dir = frr::node_dir("srp2");
    for cmd in ["no segment-routing prefix 10.255.0.3/32", "no router-info"] {
        let gone = run(&[
            "vtysh",
            "--vty_socket",
            &dir,
            "-c",
            "configure terminal",
            "-c",
            "router ospf",
            "-c",
            cmd,
        ]);
        assert!(gone.ok, "{}", gone.text());
        wait_for("att etiketten försvinner", || !seen());
        let start = Instant::now();
        wait_for("etiketten efter den nya annonsen", seen);
        eprintln!("{cmd}: etiketten tillbaka efter {:?}", start.elapsed());
    }
    // Och riktiga omstarter, där det händer ibland.
    let (stop, start) = (frr::stop_argv("srp2"), frr::start_argv(&t, p2));
    for i in 1..=3 {
        for argv in [&stop, &start] {
            let a: Vec<&str> = argv.iter().map(String::as_str).collect();
            let o = ns("srp2", &a);
            assert!(o.ok, "{}", o.text());
        }
        // Den gamla etiketten kan stå kvar en stund, så den nya ska ha stått still.
        let start = Instant::now();
        std::thread::sleep(Duration::from_secs(8));
        let mut since = Instant::now();
        wait_for("etiketten efter omstarten", || {
            if !seen() {
                since = Instant::now();
            }
            since.elapsed() > Duration::from_secs(10)
        });
        eprintln!("omstart {i}: etiketten finns efter {:?}", start.elapsed());
    }
    let log = std::fs::read_to_string(format!("{dir}/error.log")).unwrap_or_default();
    eprintln!("{log}");
    lab.teardown();
    assert!(!netns_exists("srp2"));
}

#[test]
fn segment_routing_med_isis() {
    if !real("segment_routing_med_isis") || !available("isisd") {
        return;
    }
    let mut t = lab();
    let ids: Vec<_> = t
        .nodes
        .iter()
        .filter(|n| n.ns.routing.ospf.is_some())
        .map(|n| n.id)
        .collect();
    for id in ids {
        let n = t.node(id).unwrap();
        let core: Vec<String> = n.ns.routing.mpls.as_ref().unwrap().ifaces.clone();
        let mut isis = natlabb::isis::defaults(&t, n);
        isis.ifaces.retain(|i| core.contains(&i.iface));
        isis.hello = 1;
        let n = t.node_mut(id).unwrap();
        n.ns.routing.ospf = None;
        n.ns.routing.isis = Some(isis);
    }
    let mut lab = Lab::new();
    let start = Instant::now();
    lab.apply(&t);
    verify(start);
    lab.teardown();
    assert!(!netns_exists("srpe1"));
}

/// Mallen med IS-IS, IPv6-loopbackar i kärnan och IPv6 hos kunderna.
fn lab6() -> Topology {
    let mut t = lab();
    let ids: Vec<_> = t
        .nodes
        .iter()
        .filter(|n| n.ns.routing.ospf.is_some())
        .map(|n| n.id)
        .collect();
    for (k, id) in ids.into_iter().enumerate() {
        let n = t.node(id).unwrap();
        let core: Vec<String> = n.ns.routing.mpls.as_ref().unwrap().ifaces.clone();
        let mut isis = natlabb::isis::defaults(&t, n);
        isis.ifaces.retain(|i| core.contains(&i.iface));
        isis.hello = 1;
        let n = t.node_mut(id).unwrap();
        n.ns.routing.ospf = None;
        n.ns.routing.isis = Some(isis);
        n.ns.routing.mpls.as_mut().unwrap().loopback6 = format!("2001:db8:ff::{}", k + 1);
    }
    // Kundnätet 10.1.N.x får fd00:N::x.
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            let more = e.iface.addrs.first().and_then(|a| {
                let rest = a.strip_prefix("10.1.")?.split('/').next()?;
                let (site, host) = rest.split_once('.')?;
                Some(format!("fd00:{site}::{host}/64"))
            });
            e.iface.addrs.extend(more);
        }
    }
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = false;
        if let Some(rest) = n.ns.gateway.strip_prefix("10.1.") {
            let site = rest.split('.').next().unwrap();
            n.ns.gateway6 = format!("fd00:{site}::1");
        }
    }
    t
}

fn route6(pe: &str, vrf: &str) -> String {
    ns(pe, &["ip", "-6", "route", "show", "vrf", vrf]).stdout
}

/// IPv4 och IPv6 över samma kärna: IPv6-SID i etikettabellen, kundernas
/// IPv6-rutter över VPNv6 (6VPE) och bla:s IPv6 genom SR-policyn.
#[test]
fn segment_routing_med_ipv6() {
    if !real("segment_routing_med_ipv6") || !available("isisd") {
        return;
    }
    let t = lab6();
    let mut lab = Lab::new();
    let start = Instant::now();
    lab.apply(&t);
    verify(start);
    for pc in ["srroda1", "srbla1"] {
        wait_for(&format!("IPv6-ping från {pc}"), || ping(pc, "fd00:2::10"));
    }
    // Index 1001-1005 ger etiketterna 17001-17005.
    let lfib = ns("srpe1", &["ip", "-f", "mpls", "route"]).stdout;
    for l in ["17002", "17003", "17004", "17005"] {
        assert!(
            lfib.lines().any(|x| x.starts_with(&format!("{l} "))),
            "{lfib}\n{}",
            diag()
        );
    }
    wait_for("policyn i bla:s IPv6-rutt", || {
        route6("srpe1", "bla").contains("encap mpls  17004/17005/")
    });
    let roda = route6("srpe1", "roda");
    assert!(roda.contains("encap mpls  17005/"), "{roda}\n{}", diag());

    let live = natlabb::inspect::collect(&t, &check);
    let pe = &live.mpls["srpe1"];
    assert!(
        pe.sids.iter().any(|s| s.label == 17005 && !s.next.is_empty()),
        "{pe:?}"
    );
    assert!(
        pe.routes
            .iter()
            .any(|r| r.prefix == "fd00:2::/64" && r.next_hop == "2001:db8:ff::5"),
        "{pe:?}\n{}",
        diag()
    );
    assert!(
        pe.policies
            .iter()
            .any(|p| p.active && p.endpoint == "2001:db8:ff::5"),
        "{pe:?}\n{}",
        diag()
    );

    lab.teardown();
    assert!(!netns_exists("srpe1"));
}
