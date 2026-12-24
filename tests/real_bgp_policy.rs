//! Riktigt test av lösenord och regler för BGP-grannar mot FRR. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`), när `bgpd` finns och kärnan
//! har TCP MD5. Namnen har prefixet `bp`.
//!
//! ```text
//!            +-- bpr2 (AS 65002) --+
//!   bpr1 ----+                     +---- bpr4 (AS 65004, annonserar näten)
//! (AS 65001) +-- bpr3 (AS 65002) --+
//! ```
//!
//! Ett bygge provar allt: varje nät till `bpr1` avgörs av en egen regel. Sedan
//! får `bpr2` fel lösenord.

mod common;

use std::collections::BTreeSet;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use common::*;
use natlabb::bgppol::{Action, PrefixMatch, Rule};
use natlabb::frr::{self, Bgp, BgpNeighbor};
use natlabb::model::{NodeKind, Topology};
use natlabb::{inspect, pathtrace};

const ROUTERS: [&str; 4] = ["bpr1", "bpr2", "bpr3", "bpr4"];

/// Kan kärnan signera TCP-segment (`CONFIG_TCP_MD5SIG`)?
fn tcp_md5() -> bool {
    let Ok(l) = std::net::TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    // `struct tcp_md5sig`: sockaddr_storage, flaggor, prefix, nyckellängd,
    // gränssnitt och 80 byte nyckel.
    let mut s = [0u8; 216];
    s[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
    s[4..8].copy_from_slice(&[127, 0, 0, 1]);
    s[130..132].copy_from_slice(&1u16.to_ne_bytes());
    s[136] = b'x';
    // SAFETY: bufferten är lika stor som strukturen och lever under anropet.
    unsafe {
        libc::setsockopt(
            l.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MD5SIG,
            s.as_ptr().cast(),
            s.len() as libc::socklen_t,
        ) == 0
    }
}

fn prefix(p: &str) -> Vec<PrefixMatch> {
    vec![PrefixMatch {
        prefix: p.into(),
        ..PrefixMatch::default()
    }]
}

fn permit(p: &str) -> Rule {
    Rule {
        prefixes: prefix(p),
        ..Rule::default()
    }
}

fn deny(p: &str) -> Rule {
    Rule {
        action: Action::Deny,
        ..permit(p)
    }
}

/// Reglerna `list` följda av en som släpper resten.
fn then_all(mut list: Vec<Rule>) -> Vec<Rule> {
    list.push(Rule::default());
    list
}

fn net4(n: u8) -> String {
    format!("10.90.{n}.0/24")
}

fn diamond() -> Topology {
    let mut t = Topology::default();
    let ids: Vec<_> = ROUTERS
        .iter()
        .map(|r| node(&mut t, NodeKind::Router, r))
        .collect();
    // (a, b, gränssnitt, nätets nummer)
    for (a, b, ai, bi, n) in [
        (0, 1, "eth1", "eth1", 12u8),
        (0, 2, "eth2", "eth1", 13),
        (1, 3, "eth2", "eth1", 24),
        (2, 3, "eth2", "eth2", 34),
    ] {
        let l = cable(&mut t, (ids[a], ai, None), (ids[b], bi, None));
        for (id, host) in [(ids[a], 1), (ids[b], 2)] {
            end(&mut t, l, id).addrs =
                vec![format!("10.90.{n}.{host}/30"), format!("fd00:90:{n}::{host}/64")];
        }
    }
    // Grannen i nätet `n`, sidan `host`, med sessionens lösenord.
    let neighbor = |n: u8, host: u8, v6: bool, remote_as| BgpNeighbor {
        address: if v6 {
            format!("fd00:90:{n}::{host}")
        } else {
            format!("10.90.{n}.{host}")
        },
        remote_as,
        password: format!("hemlig-{n}!"),
        ..BgpNeighbor::default()
    };
    let both = |n: u8, host: u8, remote_as| {
        [
            neighbor(n, host, false, remote_as),
            neighbor(n, host, true, remote_as),
        ]
    };

    // r1: nät 3 tas inte emot av r2, nät 1 och fd00:90:100::/64 föredras via r3.
    let mut r1 = [both(12, 2, 65002), both(13, 2, 65002)].concat();
    r1[0].rules_in = then_all(vec![deny(&net4(3))]);
    r1[2].rules_in = then_all(vec![Rule {
        community: "65004:1".into(),
        local_pref: Some(200),
        ..permit(&net4(1))
    }]);
    r1[3].rules_in = then_all(vec![Rule {
        local_pref: Some(200),
        ..permit("fd00:90:100::/64")
    }]);

    // r2 och r3 skickar till r1 med prepend, MED och nekanden.
    let med = |m| Rule {
        med: Some(m),
        ..permit(&net4(6))
    };
    let prepend = |n, times| Rule {
        prepend: times,
        ..permit(&net4(n))
    };
    let mut r2 = [both(12, 1, 65001), both(24, 2, 65004)].concat();
    r2[0].rules_out = then_all(vec![prepend(2, 2), med(50)]);
    let mut r3 = [both(13, 1, 65001), both(34, 2, 65004)].concat();
    r3[0].rules_out = then_all(vec![deny(&net4(3)), med(10), prepend(5, 1)]);
    r3[1].rules_out = then_all(vec![deny("fd00:90:200::/64")]);

    // r4 märker nät 1 och sätter no-export på nät 4.
    let mut r4 = [both(24, 1, 65002), both(34, 1, 65002)].concat();
    for x in [0, 2] {
        r4[x].rules_out = then_all(vec![
            Rule {
                set_communities: vec!["65004:1".into()],
                ..permit(&net4(1))
            },
            Rule {
                set_communities: vec!["no-export".into()],
                ..permit(&net4(4))
            },
        ]);
    }

    let mut networks: Vec<String> = (1..=6).map(net4).collect();
    networks.extend(["fd00:90:100::/64".into(), "fd00:90:200::/64".into()]);
    for (i, (asn, neighbors)) in [(65001, r1), (65002, r2), (65002, r3), (65004, r4)]
        .into_iter()
        .enumerate()
    {
        let n = t.node_mut(ids[i]).unwrap();
        n.ns.forwarding = true;
        n.ns.disable_ipv6 = false;
        n.ns.routing.bgp = Some(Bgp {
            asn,
            router_id: format!("{0}.{0}.{0}.{0}", i + 1),
            neighbors,
            networks: if i == 3 { networks.clone() } else { Vec::new() },
            ..Bgp::default()
        });
    }
    t
}

fn diag() -> String {
    let mut out = String::new();
    for r in ROUTERS {
        out.push_str(&format!(
            "--- {r} ---\n{}{}",
            ns(r, &["ip", "route"]).stdout,
            ns(r, &["ip", "-6", "route"]).stdout
        ));
        let dir = frr::node_dir(r);
        for f in ["error.log", "bgpd.log", "bgpd.conf"] {
            let body = std::fs::read_to_string(format!("{dir}/{f}")).unwrap_or_default();
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
        for show in ["show bgp ipv4 unicast", "show bgp summary"] {
            out.push_str(&run(&["vtysh", "--vty_socket", &dir, "-c", show]).stdout);
        }
    }
    out
}

fn wait(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(240), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_secs(1));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// (mål, väg) för BGP-rutterna: för IPv4 nästa hopp, för IPv6 gränssnittet
/// (kärnan har den länklokala adressen som hopp).
fn kernel(node: &str) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for family in ["-4", "-6"] {
        let o = ns(node, &["ip", "-j", family, "route", "show"]);
        for r in inspect::parse_routes(&o.stdout).unwrap_or_default() {
            if r.proto == "bgp" {
                let via = if family == "-6" { r.dev } else { r.via };
                out.insert((r.dst, via));
            }
        }
    }
    out
}

fn model(t: &Topology, node: &str) -> BTreeSet<(String, String)> {
    let id = t.nodes.iter().find(|n| n.name == node).unwrap().id;
    pathtrace::model_routes(t, id)
        .into_iter()
        .filter(|r| r.proto == "bgp")
        .map(|r| {
            let via = if r.dst.contains(':') { r.dev } else { r.via };
            (r.dst, via)
        })
        .collect()
}

/// `bpr1` har precis de här BGP-rutterna, och alla routrar har samma som
/// ritningen.
fn check(t: &Topology, r1: &[(u8, &str)], v6: [&str; 2]) {
    let mut want: BTreeSet<(String, String)> =
        r1.iter().map(|(n, via)| (net4(*n), via.to_string())).collect();
    want.insert(("fd00:90:100::/64".into(), v6[0].into()));
    want.insert(("fd00:90:200::/64".into(), v6[1].into()));
    wait("bpr1 har reglernas rutter", || kernel("bpr1") == want);
    assert_eq!(model(t, "bpr1"), want, "ritningen för bpr1");
    for r in &ROUTERS[1..] {
        wait(&format!("{r}: som ritningen"), || kernel(r) == model(t, r));
    }
}

fn run_checked(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

/// Sessionen från `node` till `address` i det avlästa nätet.
fn peer(t: &Topology, node: &str, address: &str) -> Option<frr::BgpPeer> {
    let live = inspect::collect(t, &run_checked);
    live.bgp.get(node)?.iter().find(|p| p.address == address).cloned()
}

fn established(t: &Topology, node: &str, count: usize) -> bool {
    let live = inspect::collect(t, &run_checked);
    live.bgp
        .get(node)
        .is_some_and(|p| p.len() == count && p.iter().all(|x| x.state == "Established"))
}

#[test]
fn losenord_och_regler_styr_bgp() {
    if !real("losenord_och_regler_styr_bgp") {
        return;
    }
    if !frr::installed(&["bgpd"]) {
        eprintln!("SKIPPAR bgp-regler: FRR (zebra och bgpd) saknas");
        return;
    }
    if !tcp_md5() {
        eprintln!("SKIPPAR bgp-regler: kärnan saknar TCP MD5 (CONFIG_TCP_MD5SIG)");
        return;
    }
    let t = diamond();
    let mut lab = Lab::new();
    lab.apply(&t);

    wait("alla sessioner uppe med lösenord", || {
        ROUTERS.iter().all(|r| established(&t, r, 4))
    });
    let p = peer(&t, "bpr1", "10.90.12.2").unwrap();
    assert_eq!((p.password, p.rules_in, p.rules_out), (true, 2, 0), "{p:?}");
    let conf = format!("{}/bgpd.conf", frr::node_dir("bpr1"));
    let mode = std::fs::metadata(&conf).unwrap().permissions().mode();
    assert_eq!(mode & 0o007, 0, "{conf} får bara läsas av root och frr");

    // 1: local preference (matchar community) via r3. 2: prepend i r2.
    // 3: nekat in från r2 och ut från r3. 4: no-export. 5: prepend i r3.
    // 6: lägst MED. IPv6: local preference respektive nekat ut.
    let (r2, r3) = ("10.90.12.2", "10.90.13.2");
    check(&t, &[(1, r3), (2, r3), (5, r2), (6, r3)], ["eth2", "eth1"]);
    for r in ["bpr2", "bpr3"] {
        let have = kernel(r);
        assert!(
            [3, 4].iter().all(|n| have.iter().any(|x| x.0 == net4(*n))),
            "{r}: {have:?}"
        );
    }

    // r2 får fel lösenord mot r1 (bara IPv4): den sessionen går ner.
    let mut fel = t.clone();
    let id = fel.nodes.iter().find(|n| n.name == "bpr2").unwrap().id;
    fel.node_mut(id)
        .unwrap()
        .ns
        .routing
        .bgp
        .as_mut()
        .unwrap()
        .neighbors[0]
        .password = "annat-losen".into();
    lab.apply_diff(&t, &fel);
    wait("r2:s andra sessioner uppe igen", || {
        peer(&fel, "bpr2", "10.90.24.2").is_some_and(|p| p.state == "Established")
            && peer(&fel, "bpr1", "fd00:90:12::2").is_some_and(|p| p.state == "Established")
    });
    check(&fel, &[(1, r3), (2, r3), (5, r3), (6, r3)], ["eth2", "eth1"]);
    let p = peer(&fel, "bpr1", "10.90.12.2").unwrap();
    assert_ne!(p.state, "Established", "{p:?}");

    lab.teardown();
    assert!(!std::path::Path::new(frr::RUN_DIR).exists());
}
