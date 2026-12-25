//! Riktigt test av NAT64 (tayga) och DNS64 (Bind9), byggt på mallen "NAT64
//! och DNS64": en dator med bara IPv6 når en server med bara IPv4 på namn.
//! Servern har en privat adress, DNS-servern har båda familjerna. Körs bara
//! med `NATLABB_REAL=1` som root. Namnen har prefixet `n6`.
//!
//! ```text
//!   n6pc1 ---\                      
//!             br (n6br0) --- n6r1 --- n6server (10.0.2.10)
//!   n6dns ---/                NAT64
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "nat64")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("n6{}", n.name);
    }
    // DNS-servern har också IPv4, som en vanlig dator med båda.
    let dns = t.nodes.iter().find(|n| n.name == "n6dns").unwrap().id;
    let link = t.links_of(dns).next().unwrap().id;
    end(&mut t, link, dns).addrs.push("192.168.53.53/24".into());
    t
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn state() -> natlabb::nat64::Live {
    check(&natlabb::nat64::show_argv("n6r1"))
        .map(|o| natlabb::nat64::parse_show(&o))
        .unwrap_or_default()
}

fn diag() -> String {
    let mut out = String::new();
    for n in ["n6pc1", "n6dns", "n6r1", "n6server"] {
        for c in [
            &["ip", "-br", "addr"][..],
            &["ip", "route"],
            &["ip", "-6", "route"],
        ] {
            out.push_str(&format!("--- {n} {c:?}\n{}", ns(n, c).stdout));
        }
    }
    out.push_str(&ns("n6r1", &["nft", "list", "ruleset"]).stdout);
    out.push_str(&ns("n6r1", &["ip", "-s", "link", "show", "nat64"]).text());
    out.push_str(&ns("n6pc1", &["getent", "ahosts", "server.lab.test"]).text());
    out.push_str(
        &std::fs::read_to_string(format!("{}/tayga.conf", natlabb::nat64::node_dir("n6r1")))
            .unwrap_or_default(),
    );
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn pings(from: &str, to: &str) -> bool {
    ns(from, &["ping", "-n", "-c", "1", "-W", "2", to]).ok
}

#[test]
fn nat64_och_dns64() {
    if !real("nat64_och_dns64") {
        return;
    }
    for program in ["tayga", "named"] {
        if !run(&[
            "sh",
            "-c",
            &format!("command -v {program} || command -v /usr/sbin/{program}"),
        ])
        .ok
        {
            eprintln!("SKIPPAR nat64: {program} saknas");
            return;
        }
    }
    if !std::path::Path::new("/dev/net/tun").exists() && !run(&["modprobe", "tun"]).ok {
        eprintln!("SKIPPAR nat64: kärnmodulen tun saknas");
        return;
    }
    let before = pids("tayga");
    let t = lab();
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts).cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);

    // DNS64: ett namn med bara IPv4 får en adress i prefixet.
    wait_for("AAAA från DNS64", || {
        ns("n6pc1", &["getent", "ahostsv6", "server.lab.test"])
            .stdout
            .contains("fd64:ff9b::a00:20a")
    });
    // Datorn har bara IPv6, servern bara IPv4.
    let addr = ns("n6pc1", &["ip", "-4", "-o", "addr", "show", "scope", "global"]).stdout;
    assert!(addr.trim().is_empty(), "{addr}");
    wait_for("ping på namn", || pings("n6pc1", "server.lab.test"));
    assert!(pings("n6pc1", "fd64:ff9b::a00:20a"), "{}", diag());
    assert!(ping_fails("n6pc1", "fd64:ff9b::a00:2fe"), "en adress utan server");

    // TCP genom översättaren: servern ser routerns adress, inte datorns.
    let mut server = std::process::Command::new("ip")
        .args(["netns", "exec", "n6server", "sh", "-c"])
        .arg("echo hej | timeout 60 nc -l -v -n -p 8080 2>&1")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1));
    wait_for("TCP", || {
        ns(
            "n6pc1",
            &[
                "sh",
                "-c",
                "nc -w 3 server.lab.test 8080 </dev/null | grep -q hej",
            ],
        )
        .ok
    });
    let mut said = String::new();
    std::io::Read::read_to_string(&mut server.stdout.take().unwrap(), &mut said).unwrap();
    let _ = server.wait();
    assert!(said.contains("10.0.2.1"), "{said}");

    // Liveinfon ser att tayga kör och att paket går genom den.
    let live = state();
    assert!(
        live.running && live.packets.0 > 0 && live.packets.1 > 0,
        "{live:?}"
    );
    wait_for("adresstabellen", || {
        state().mappings.iter().any(|m| m.0.to_string() == "fd00:10::10")
    });
    let all = natlabb::inspect::collect(&t, &check);
    assert!(
        all.nat64.get("n6r1").is_some_and(|l| l.running),
        "{:?}",
        all.nat64
    );

    // En ändrad pool bygger om routern, och det fungerar igen.
    let mut new = t.clone();
    let r1 = new.nodes.iter().find(|n| n.name == "n6r1").unwrap().id;
    new.node_mut(r1).unwrap().ns.nat64.as_mut().unwrap().pool = "172.30.0.0/24".into();
    lab.apply_diff(&t, &new);
    wait_for("ping efter ändringen", || pings("n6pc1", "server.lab.test"));
    assert!(
        ns("n6r1", &["ip", "route"])
            .stdout
            .contains("172.30.0.0/24 dev nat64"),
        "{}",
        diag()
    );
    assert_eq!(pids("tayga").len(), before.len() + 1, "en tayga kvar");

    lab.teardown();
    assert!(!netns_exists("n6r1"));
    assert!(!std::path::Path::new(&natlabb::nat64::node_dir("n6r1")).exists());
    wait_for("tayga borta", || pids("tayga") == before);
}
