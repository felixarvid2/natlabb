//! Riktigt test av IS-IS med FRR, byggt på mallen "IS-IS med två areor" med
//! IPv6, lösenord och en reservväg. Grannar på nivå 1 och 2, rutter för båda
//! familjerna, standardrutten till en router bara på nivå 1 och omläggning
//! efter en urdragen kabel. Körs bara med `NATLABB_REAL=1` som root. Namnen
//! har prefixet `is`.
//!
//! ```text
//!   ispc1 -- isr1 ====== isr2 -- ispc2      isr1: nivå 1-2, area 49.0001
//!            / \         /                  isr2: nivå 1-2, area 49.0002
//!        isr3   \-- isr4                    isr3: nivå 1, area 49.0001
//!          |                                isr4: nivå 2, area 49.0003
//!        ispc3
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "isis")
        .unwrap()
        .build)();
    let id = |t: &Topology, name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let (r1, r2, r3) = (id(&t, "r1"), id(&t, "r2"), id(&t, "r3"));
    let r4 = node(&mut t, NodeKind::Router, "r4");
    let pc3 = node(&mut t, NodeKind::Pc, "pc3");
    cable(
        &mut t,
        (r4, "eth0", Some("10.0.14.2/30")),
        (r1, "eth3", Some("10.0.14.1/30")),
    );
    cable(
        &mut t,
        (r4, "eth1", Some("10.0.24.2/30")),
        (r2, "eth3", Some("10.0.24.1/30")),
    );
    cable(
        &mut t,
        (pc3, "eth0", Some("10.3.0.10/24")),
        (r3, "eth0", Some("10.3.0.1/24")),
    );
    let six = [
        ("10.1.0.10/24", "fd00:1::10/64"),
        ("10.1.0.1/24", "fd00:1::1/64"),
        ("10.2.0.10/24", "fd00:2::10/64"),
        ("10.2.0.1/24", "fd00:2::1/64"),
        ("10.3.0.10/24", "fd00:3::10/64"),
        ("10.3.0.1/24", "fd00:3::1/64"),
        ("10.0.12.1/30", "fd00:12::1/64"),
        ("10.0.12.2/30", "fd00:12::2/64"),
        ("10.0.13.1/30", "fd00:13::1/64"),
        ("10.0.13.2/30", "fd00:13::2/64"),
        ("10.0.14.1/30", "fd00:14::1/64"),
        ("10.0.14.2/30", "fd00:14::2/64"),
        ("10.0.24.1/30", "fd00:24::1/64"),
        ("10.0.24.2/30", "fd00:24::2/64"),
    ];
    for l in &mut t.links {
        for end in [&mut l.a, &mut l.b] {
            let more: Vec<String> = six
                .iter()
                .filter(|(v4, _)| end.iface.addrs.iter().any(|a| a == v4))
                .map(|(_, v6)| v6.to_string())
                .collect();
            end.iface.addrs.extend(more);
        }
    }
    for (pc, gw, gw6) in [
        ("pc1", "10.1.0.1", "fd00:1::1"),
        ("pc2", "10.2.0.1", "fd00:2::1"),
        ("pc3", "10.3.0.1", "fd00:3::1"),
    ] {
        let i = id(&t, pc);
        let n = t.node_mut(i).unwrap();
        n.ns.gateway = gw.into();
        n.ns.gateway6 = gw6.into();
    }
    // r4 och r3 får IS-IS på alla sina gränssnitt, de andra även mot r4.
    let mut fresh = natlabb::isis::defaults(&t, t.node(r4).unwrap());
    fresh.area = "49.0003".into();
    fresh.level = "2".into();
    fresh.hello = 1;
    let n = t.node_mut(r4).unwrap();
    n.ns.forwarding = true;
    n.ns.routing.isis = Some(fresh);
    for (router, new) in [(r1, "eth3"), (r2, "eth3"), (r3, "eth0")] {
        let i = t.node_mut(router).unwrap().ns.routing.isis.as_mut().unwrap();
        i.ifaces.push(natlabb::isis::IsisIface {
            iface: new.into(),
            passive: new == "eth0",
            // Reservvägen är dyrare än den direkta kabeln.
            metric: if new == "eth3" { 50 } else { 0 },
            ..Default::default()
        });
    }
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = false;
        if let Some(i) = &mut n.ns.routing.isis {
            i.password = "Hemlig-isis1".into();
        }
        n.name = format!("is{}", n.name);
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

fn neighbors(router: &str) -> Vec<natlabb::isis::Neighbor> {
    check(&natlabb::isis::neighbors_argv(router))
        .map(|o| natlabb::isis::parse_neighbors(&o))
        .unwrap_or_default()
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["isr1", "isr2", "isr3", "isr4"] {
        out.push_str(&format!(
            "--- {r} ---\n{}{}{:?}\n",
            show(r, &["ip", "route"]),
            show(r, &["ip", "-6", "route"]),
            neighbors(r)
        ));
        for f in ["isisd.log", "isisd.conf", "error.log"] {
            let body =
                std::fs::read_to_string(format!("{}/{f}", natlabb::frr::node_dir(r))).unwrap_or_default();
            let lines: Vec<&str> = body.lines().collect();
            let from = lines.len().saturating_sub(30);
            out.push_str(&format!("-- {f} --\n{}\n", lines[from..].join("\n")));
        }
    }
    out
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "väntade förgäves på {what}\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    start.elapsed()
}

/// Går rutten till `dst` i `router` genom `dev`?
fn routed(router: &str, dst: &str, dev: &str) -> bool {
    let six = if dst.contains(':') { "-6" } else { "-4" };
    let out = show(router, &["ip", six, "route", "show", dst]);
    out.contains("proto isis") && out.contains(&format!("dev {dev} "))
}

#[test]
fn isis_nivaer_familjer_och_omlaggning() {
    if !real("isis_nivaer_familjer_och_omlaggning") {
        return;
    }
    if !natlabb::frr::installed(&["zebra", "isisd"]) {
        eprintln!("SKIPPAR isis: FRR:s isisd saknas");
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

    for (dst, dev) in [
        ("10.2.0.0/24", "eth1"),
        ("fd00:2::/64", "eth1"),
        ("10.3.0.0/24", "eth2"),
    ] {
        wait_for(&format!("{dst} via {dev} i isr1"), || routed("isr1", dst, dev));
    }
    // Bara nivå 1: standardrutt till r1, inga nät från andra areor.
    wait_for("standardrutten i isr3", || routed("isr3", "default", "eth1"));
    wait_for("IPv6-standardrutten i isr3", || routed("isr3", "::/0", "eth1"));
    assert!(
        !show("isr3", &["ip", "route"]).contains("10.2.0.0/24"),
        "{}",
        diag()
    );

    let levels: Vec<(String, u8, String)> = neighbors("isr1")
        .into_iter()
        .map(|x| (x.iface, x.level, x.state))
        .collect();
    for (iface, level) in [("eth1", 2), ("eth2", 1), ("eth3", 2)] {
        assert!(
            levels.contains(&(iface.into(), level, "Up".into())),
            "{iface} nivå {level}: {levels:?}\n{}",
            diag()
        );
    }
    for target in ["10.2.0.10", "fd00:2::10"] {
        wait_for(&format!("ping {target}"), || {
            ns("ispc1", &["ping", "-n", "-c", "1", "-W", "1", target]).ok
        });
    }
    // Varningen i programmet stämmer: nivå 1-nätet hos r3 når inte area 2.
    assert!(
        !show("isr2", &["ip", "route"]).contains("10.3.0.0/24"),
        "{}",
        diag()
    );
    assert!(
        natlabb::isis::problems(&t)
            .iter()
            .any(|p| p.1.contains("10.3.0.0/24"))
    );
    let live = natlabb::inspect::collect(&t, &check);
    assert!(
        live.isis.get("isr1").is_some_and(|n| n.len() >= 3),
        "{:?}",
        live.isis
    );

    // Den direkta kabeln dras ur: vägen går om genom r4, för båda familjerna.
    assert!(ns("isr1", &["ip", "link", "set", "eth1", "down"]).ok);
    let start = Instant::now();
    wait_for("10.2.0.0/24 via r4", || routed("isr1", "10.2.0.0/24", "eth3"));
    wait_for("fd00:2::/64 via r4", || routed("isr1", "fd00:2::/64", "eth3"));
    for target in ["10.2.0.10", "fd00:2::10"] {
        wait_for(&format!("ping {target} via r4"), || {
            ns("ispc1", &["ping", "-n", "-c", "1", "-W", "1", target]).ok
        });
    }
    eprintln!("omläggningen tog {:?}", start.elapsed());

    assert!(ns("isr1", &["ip", "link", "set", "eth1", "up"]).ok);
    // IPv6-adresserna försvann med länken.
    assert!(ns("isr1", &["ip", "addr", "replace", "fd00:12::1/64", "dev", "eth1"]).ok);
    wait_for("tillbaka på den direkta kabeln", || {
        routed("isr1", "10.2.0.0/24", "eth1") && routed("isr1", "fd00:2::/64", "eth1")
    });

    lab.teardown();
    assert!(!netns_exists("isr1"));
    assert!(!std::path::Path::new(&natlabb::frr::node_dir("isr1")).exists());
}
