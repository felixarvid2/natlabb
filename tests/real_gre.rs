//! Riktigt test av GRE-tunnlar (mallen "gre": två kontor genom en leverantör,
//! OSPF i tunneln), med och utan IPsec. Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `gre`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::pathtrace::Outcome;

const PSK: &str = "gre-test-nyckel-4711";

fn lab(ipsec: bool) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "gre")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("gre{}", n.name);
        for g in &mut n.ns.gre {
            g.ipsec = ipsec;
            g.psk = if ipsec { PSK.into() } else { String::new() };
        }
    }
    t
}

fn diag() -> String {
    let mut out = String::new();
    for n in ["grer1", "grer2"] {
        out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-d", "addr"]).stdout));
        out.push_str(&ns(n, &["ip", "route"]).stdout);
        out.push_str(&ns(n, &["nft", "list", "ruleset"]).stdout);
    }
    out
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Det leverantören ser på kabeln mot r1 medan pc1 pingar pc2.
/// Tre ping ger sex paket. Färre räcker inte: två kan vara OSPF:s hälsningar.
fn on_the_wire(filter: &str) -> String {
    let dump = listening(
        Command::new("ip")
            .args([
                "netns", "exec", "greisp", "timeout", "30", "tcpdump", "-l", "-n", "-i", "eth0", "-c", "6",
            ])
            .arg(filter)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let ping = ns("grepc1", &["ping", "-c", "3", "-W", "2", "10.2.0.10"]);
    assert!(ping.ok, "{}\n{}", ping.text(), diag());
    dump.text()
}

fn outcome(t: &Topology) -> (Outcome, Vec<String>) {
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(t, &runner);
    let pc = t.nodes.iter().find(|n| n.name == "grepc1").unwrap().id;
    let tr = natlabb::pathtrace::trace(t, pc, "10.2.0.10", Some(&live)).unwrap();
    (tr.outcome, tr.hops.iter().map(|h| format!("{h:?}")).collect())
}

#[test]
fn kontoren_nar_varandra_genom_tunneln_med_och_utan_ipsec() {
    if !real("kontoren_nar_varandra_genom_tunneln_med_och_utan_ipsec") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "ospfd"]) || !run(&["tcpdump", "--version"]).ok {
        eprintln!("SKIPPAR GRE: FRR eller tcpdump saknas");
        return;
    }
    let _ = run(&["modprobe", "ip_gre"]);
    if !std::path::Path::new("/sys/module/ip_gre").exists() {
        eprintln!("SKIPPAR GRE: kärnan saknar modulen ip_gre");
        return;
    }
    let daemons = || (pids("zebra"), pids("ospfd"), pids("charon"));
    let before = daemons();
    let plain = lab(false);
    let mut lab_ = Lab::new();
    lab_.apply(&plain);
    let link = ns("grer1", &["ip", "-d", "link", "show", "tunnel0"]).stdout;
    assert!(
        link.contains("mtu 1472") && link.contains("gre remote 203.0.113.2"),
        "{link}"
    );
    // OSPF genom tunneln lär r1 det andra kontorets nät.
    wait_for("OSPF genom tunneln", || {
        ns("grer1", &["ip", "route", "show", "10.2.0.0/24"])
            .stdout
            .contains("dev tunnel0")
    });
    wait_for("ping mellan kontoren", || ping_ok("grepc1", "10.2.0.10").ok);
    let seen = on_the_wire("ip proto 47");
    assert!(
        seen.contains("GREv0") && seen.contains("10.1.0.10 > 10.2.0.10"),
        "{seen}"
    );
    // Leverantören har ingen rutt till kontorens nät.
    assert!(!ns("greisp", &["ip", "route", "get", "10.2.0.10"]).ok);
    let (o, hops) = outcome(&plain);
    assert_eq!(o, Outcome::Reached, "{hops:#?}\n{}", diag());

    if !natlabb::ipsec::installed() {
        eprintln!("SKIPPAR GRE med IPsec: strongSwan saknas");
    } else {
        let secret = lab(true);
        lab_.apply_diff(&plain, &secret);
        wait_for("ping genom den krypterade tunneln", || {
            ping_ok("grepc1", "10.2.0.10").ok
        });
        wait_for("bara ESP på kabeln", || {
            on_the_wire("ip proto 50 or ip proto 47").contains("ESP")
        });
        let seen = on_the_wire("ip proto 50 or ip proto 47");
        assert!(seen.contains("ESP") && !seen.contains("GREv0"), "{seen}");
        let link = ns("grer1", &["ip", "link", "show", "tunnel0"]).stdout;
        assert!(link.contains("mtu 1400"), "{link}");
    }

    lab_.teardown();
    for n in ["grer1", "grer2", "greisp", "grepc1", "grepc2"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    wait_for("inga processer kvar", || {
        let now = daemons();
        now.0.is_subset(&before.0) && now.1.is_subset(&before.1) && now.2.is_subset(&before.2)
    });
}
