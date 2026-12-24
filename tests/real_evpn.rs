//! Riktigt test av BGP EVPN med VXLAN, byggt på mallen "Spine och leaf med
//! EVPN": datorer på olika leafs i samma VNI når varandra, MAC-adresserna
//! lärs ut med BGP (inte genom översvämning), en spine dör utan att trafiken
//! stannar, och en dator som flyttar till en annan leaf hittas där.
//! Körs bara med `NATLABB_REAL=1` som root. Namnen har prefixet `ev`.
//!
//! ```text
//!        evspine1        evspine2
//!       /    |    \     /   |   \
//!   evleaf1     evleaf2        evleaf3
//!     evh1     evh2  evh3    evh4  evh5
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "spineleaf")
        .unwrap()
        .build)();
    // En reserv i VNI 10010 på leaf3, som tar över h1:s adresser vid flytten.
    let leaf3 = t.nodes.iter().find(|n| n.name == "leaf3").unwrap().id;
    let h5 = node(&mut t, NodeKind::Pc, "h5");
    cable(
        &mut t,
        (h5, "eth0", Some("192.168.10.5/24")),
        (leaf3, "eth3", None),
    );
    let e = t.node_mut(leaf3).unwrap().ns.routing.evpn.as_mut().unwrap();
    e.vnis.push(natlabb::evpn::Vni {
        vni: 10010,
        ifaces: vec!["eth3".into()],
    });
    for n in &mut t.nodes {
        n.name = format!("ev{}", n.name);
    }
    t
}

fn show(name: &str, args: &[&str]) -> String {
    ns(name, args).stdout
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn vni(leaf: &str, id: u32) -> natlabb::evpn::VniLive {
    check(&natlabb::evpn::show_argv(leaf))
        .map(|o| natlabb::evpn::parse_show(&o))
        .unwrap_or_default()
        .into_iter()
        .find(|x| x.vni == id)
        .unwrap_or_default()
}

/// Bakom vilken VTEP (tom = lokalt) `leaf` känner `mac` i VNI 10010.
fn behind(leaf: &str, mac: &str) -> Option<String> {
    vni(leaf, 10010)
        .macs
        .into_iter()
        .find(|m| m.mac == mac)
        .map(|m| m.vtep)
}

fn mac_of(name: &str) -> String {
    show(name, &["cat", "/sys/class/net/eth0/address"])
        .trim()
        .to_string()
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["evspine1", "evleaf1", "evleaf2", "evleaf3"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}{}\n",
            show(r, &["ip", "route"]),
            show(r, &["ip", "-br", "link"]),
            show(r, &["bridge", "fdb", "show"]),
        ));
        if let Ok(o) = check(&natlabb::evpn::show_argv(r)) {
            out.push_str(&o);
        }
        for f in ["bgpd.log", "bgpd.conf", "error.log"] {
            let body =
                std::fs::read_to_string(format!("{}/{f}", natlabb::frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(20);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    start.elapsed()
}

fn pings(from: &str, to: &str) -> bool {
    ns(from, &["ping", "-n", "-c", "1", "-W", "1", to]).ok
}

#[test]
fn evpn_spine_och_leaf() {
    if !real("evpn_spine_och_leaf") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "ospfd", "bgpd"]) {
        eprintln!("SKIPPAR evpn: FRR saknas");
        return;
    }
    if !run(&["modprobe", "-n", "vxlan"]).ok && !std::path::Path::new("/sys/module/vxlan").exists() {
        eprintln!("SKIPPAR evpn: kärnmodulen vxlan saknas");
        return;
    }
    let t = lab();
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts).cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);

    // VTEP:arna hittar varandra utan några grannlistor för VXLAN.
    wait_for("VTEP:arna", || {
        vni("evleaf1", 10010).vteps == ["10.255.0.12", "10.255.0.13"]
    });
    assert_eq!(vni("evleaf1", 10020).vni, 0, "leaf1 har inte VNI 10020");
    wait_for("ping h1 till h2", || pings("evh1", "192.168.10.2"));
    wait_for("ping h3 till h4", || pings("evh3", "192.168.20.4"));
    assert!(ping_fails("evh1", "192.168.20.3"), "olika VNI ska vara skilda");

    // MAC-adressen har kommit med BGP: zebra säger bakom vilken VTEP, och
    // kärnans post är installerad utifrån (extern_learn), inte inlärd från
    // VXLAN-porten.
    let (mac1, mac2) = (mac_of("evh1"), mac_of("evh2"));
    wait_for("h2:s MAC i leaf1", || {
        behind("evleaf1", &mac2).as_deref() == Some("10.255.0.12")
    });
    assert_eq!(behind("evleaf1", &mac1).as_deref(), Some(""));
    let fdb = show("evleaf1", &["bridge", "fdb", "show", "dev", "vx10010"]);
    let learned = fdb
        .lines()
        .find(|l| l.starts_with(&mac2) && l.contains("dst 10.255.0.12"))
        .unwrap_or_else(|| panic!("{fdb}\n{}", diag()));
    assert!(learned.contains("extern_learn"), "{learned}");
    let live = natlabb::inspect::collect(&t, &check);
    assert!(
        live.evpn.get("evleaf1").is_some_and(|v| !v.is_empty()),
        "{:?}",
        live.evpn
    );

    // En spine dör: trafiken går genom den andra.
    for port in ["eth0", "eth1", "eth2"] {
        assert!(ns("evspine1", &["ip", "link", "set", port, "down"]).ok);
    }
    let gone = wait_for("ping utan spine1", || {
        pings("evh1", "192.168.10.2") && pings("evh3", "192.168.20.4")
    });
    eprintln!("trafiken var tillbaka efter {gone:?}");
    // Även efter att BGP-sessionen mot den döda spinen har gått ner.
    std::thread::sleep(Duration::from_secs(12));
    assert!(pings("evh1", "192.168.10.2"), "{}", diag());
    assert_eq!(behind("evleaf1", &mac2).as_deref(), Some("10.255.0.12"));

    // h1 flyttar till leaf3: h5 får dess MAC och adress, och h1 tystnar.
    assert_eq!(behind("evleaf2", &mac1).as_deref(), Some("10.255.0.11"));
    assert!(ns("evh1", &["ip", "link", "set", "eth0", "down"]).ok);
    assert!(ns("evh5", &["ip", "link", "set", "eth0", "down"]).ok);
    assert!(ns("evh5", &["ip", "link", "set", "eth0", "address", &mac1]).ok);
    assert!(ns("evh5", &["ip", "addr", "flush", "dev", "eth0"]).ok);
    assert!(ns("evh5", &["ip", "addr", "add", "192.168.10.1/24", "dev", "eth0"]).ok);
    assert!(ns("evh5", &["ip", "link", "set", "eth0", "up"]).ok);
    wait_for("ping från den flyttade datorn", || pings("evh5", "192.168.10.2"));
    wait_for("h1:s MAC bakom leaf3", || {
        behind("evleaf2", &mac1).as_deref() == Some("10.255.0.13")
    });
    wait_for("ping till den flyttade datorn", || pings("evh2", "192.168.10.1"));

    lab.teardown();
    assert!(!netns_exists("evleaf1"));
    assert!(!std::path::Path::new(&natlabb::frr::node_dir("evleaf1")).exists());
}
