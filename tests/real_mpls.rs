//! Riktigt test av MPLS med L3VPN med FRR: mallen `l3vpn` byggs, och två
//! kunder med samma adresser når bara sina egna datorer genom operatörens nät,
//! med två etiketter på kabeln. Körs bara med `NATLABB_REAL=1` som root.
//! Namnen har prefixet `mp`.
//!
//! ```text
//!   roda1 --.                    .-- roda2
//!            pe1 ---- p ---- pe2
//!   bla1  --'                    `-- bla2
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::frr;
use natlabb::model::{Route, Topology};

fn lab() -> Topology {
    let mut t = natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "l3vpn")
        .map(|x| (x.build)())
        .unwrap();
    for n in &mut t.nodes {
        n.name = format!("mp{}", n.name);
    }
    // En adress som bara finns hos den röda kunden, och ett nät bakom den.
    let roda2 = t.nodes.iter().find(|n| n.name == "mproda2").unwrap().id;
    for l in &mut t.links {
        for e in [&mut l.a, &mut l.b] {
            if e.node == roda2 {
                e.iface.addrs.push("10.1.2.20/24".into());
            }
        }
    }
    let pe2 = t.nodes.iter().find(|n| n.name == "mppe2").unwrap().id;
    t.node_mut(pe2).unwrap().ns.routes.push(Route {
        dest: "10.9.0.0/24".into(),
        via: "10.1.2.10".into(),
        vrf: "roda".into(),
        ..Route::default()
    });
    t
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
    for r in ["mppe1", "mpp", "mppe2"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}{}",
            ns(r, &["ip", "route", "show", "table", "all"]).stdout,
            ns(r, &["ip", "-f", "mpls", "route"]).stdout,
            ns(r, &["ip", "-br", "addr"]).stdout,
        ));
        for f in ["ldpd.log", "bgpd.log", "ospfd.log", "zebra.log", "error.log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(15);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn ping(from: &str, args: &[&str]) -> bool {
    let mut argv = vec!["ping", "-n", "-c", "1", "-W", "1"];
    argv.extend(args);
    ns(from, &argv).ok
}

fn vrf_routes(pe: &str, vrf: &str) -> String {
    ns(pe, &["ip", "route", "show", "vrf", vrf]).stdout
}

#[test]
fn mpls_haller_kunderna_isar() {
    if !real("mpls_haller_kunderna_isar") {
        return;
    }
    if !frr::installed(&["zebra", "ospfd", "bgpd", "ldpd"]) {
        eprintln!("SKIPPAR mpls: FRR:s ospfd, bgpd eller ldpd saknas");
        return;
    }
    let _ = run(&["modprobe", "mpls_router"]);
    let _ = run(&["modprobe", "mpls_iptunnel"]);
    if !std::path::Path::new("/proc/sys/net/mpls").is_dir() {
        eprintln!("SKIPPAR mpls: kärnan saknar MPLS");
        return;
    }
    let t = lab();
    let mut lab = Lab::new();
    let start = Instant::now();
    lab.apply(&t);
    for pc in ["mproda1", "mpbla1"] {
        wait_for(&format!("ping från {pc}"), || ping(pc, &["10.1.2.10"]));
    }
    wait_for("den röda kundens extra adress", || {
        ping("mproda1", &["10.1.2.20"])
    });
    eprintln!("mpls uppe efter {:?}", start.elapsed());
    assert!(
        !ping("mpbla1", &["10.1.2.20"]),
        "den blå kunden når den röda\n{}",
        diag()
    );
    // Fulla paket får plats med två etiketter.
    assert!(
        ping("mproda1", &["-M", "do", "-s", "1472", "10.1.2.10"]),
        "{}",
        diag()
    );

    // Den statiska rutten sprids, men inte VRF:ens egen oåtkomliga standardrutt.
    wait_for("nätet bakom den röda kunden", || {
        vrf_routes("mppe1", "roda").contains("10.9.0.0/24")
    });
    let roda = vrf_routes("mppe1", "roda");
    assert!(!vrf_routes("mppe1", "bla").contains("10.9.0.0"), "{}", diag());
    assert!(
        !roda
            .lines()
            .any(|l| l.starts_with("default") && l.contains("mpls")),
        "{roda}"
    );
    // P-routern vet inget om kunderna.
    let core = ns("mpp", &["ip", "route", "show", "table", "all"]).stdout;
    assert!(!core.contains("10.1."), "{core}");

    // Två etiketter på kabeln mellan pe1 och p.
    let pinger = std::thread::spawn(|| {
        for _ in 0..6 {
            std::thread::sleep(Duration::from_millis(500));
            ping("mproda1", &["10.1.2.10"]);
        }
    });
    let cap = ns(
        "mpp",
        &[
            "timeout", "15", "tcpdump", "-e", "-n", "-tt", "-v", "-l", "-c", "1", "-i", "eth0", "mpls",
            "and", "greater", "90",
        ],
    )
    .stdout;
    pinger.join().unwrap();
    let frames = natlabb::packetflow::parse_capture(&cap);
    assert!(
        frames.first().is_some_and(|f| f.headers.mpls.len() == 2),
        "{cap}\n{frames:?}"
    );

    let live = natlabb::inspect::collect(&t, &check);
    let pe = live
        .mpls
        .get("mppe1")
        .unwrap_or_else(|| panic!("ingen liveinfo: {:?}", live.mpls));
    assert!(
        pe.neighbors.iter().any(|n| n.state == "OPERATIONAL"),
        "{pe:?}\n{}",
        diag()
    );
    assert!(!pe.lfib.is_empty(), "{pe:?}");
    assert!(
        pe.routes
            .iter()
            .any(|r| r.rd == "65000:1" && r.prefix == "10.1.2.0/24")
            && pe
                .routes
                .iter()
                .any(|r| r.rd == "65000:2" && r.prefix == "10.1.2.0/24"),
        "{pe:?}"
    );

    lab.teardown();
    assert!(!netns_exists("mppe1"));
    assert!(!std::path::Path::new(&frr::node_dir("mppe1")).exists());
}
