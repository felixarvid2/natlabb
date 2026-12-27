//! Riktigt test av importen från flera leverantörer: en Cisco-router, en
//! Junos-router och en MikroTik ur `tests/fixtures/blandat` blir en ritning
//! som byggs. OSPF blir grannar mellan dem, VLAN-trunken mellan Junos och
//! MikroTik bär båda VLAN och datorerna når varandra från ände till ände. Körs
//! bara med `NATLABB_REAL=1` som root (se `common::real`), och bara när FRR
//! finns. Prefixet är `im`.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology};
use natlabb::{frr, import, rstpd};

fn lab() -> Topology {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/blandat");
    let paths = ["imcisco.cfg", "imjunos.conf", "immikro.rsc"].map(|f| dir.join(f));
    let mut t = import::load(&paths).unwrap().topo;
    // Datorerna som importen ritade får adresser i nätet de sitter i.
    let mut hosts = Vec::new();
    for l in &t.links {
        for (mine, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            if t.node(mine.node).is_some_and(|n| n.kind == NodeKind::Pc) {
                let router = t.node(peer.node).unwrap().name.clone();
                hosts.push((mine.node, l.id, router));
            }
        }
    }
    assert_eq!(hosts.len(), 2, "en dator hos Cisco och en hos MikroTik");
    for (id, link, peer) in hosts {
        let (name, net) = if peer == "imcisco" {
            ("impcc", "10.1.0")
        } else {
            ("impcm", "10.3.0")
        };
        end(&mut t, link, id).addrs = vec![format!("{net}.10/24")];
        let n = t.node_mut(id).unwrap();
        n.name = name.into();
        n.ns.gateway = format!("{net}.1");
    }
    t
}

fn diag() -> String {
    let mut out = String::new();
    for n in ["imcisco", "imjunos", "immikro-l3", "impcc", "impcm"] {
        out.push_str(&format!(
            "--- {n} ---\n{}{}",
            ns(n, &["ip", "-br", "addr"]).stdout,
            ns(n, &["ip", "route"]).stdout
        ));
    }
    out.push_str(&run(&["bridge", "vlan", "show"]).stdout);
    out.push_str(&run(&["bridge", "link", "show"]).stdout);
    out
}

/// OSPF har lärt routern vägen till nätet.
fn learned(node: &str, net: &str) -> bool {
    ns(node, &["ip", "route", "show", net])
        .stdout
        .contains("proto ospf")
}

/// Antal fullständiga OSPF-grannar.
fn full(node: &str) -> usize {
    let dir = frr::node_dir(node);
    run(&["vtysh", "--vty_socket", &dir, "-c", "show ip ospf neighbor"])
        .stdout
        .lines()
        .filter(|l| l.contains("Full/"))
        .count()
}

#[test]
fn importerat_nat_fran_tre_leverantorer_bar_trafik() {
    if !real("importerat_nat_fran_tre_leverantorer_bar_trafik") {
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR import av konfiguration: FRR (zebra och ospfd) saknas");
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let t = lab();
    let mut lab = Lab::new();
    // Varje kommando ska gå igenom hjälpprocessens tillåtelselista.
    for c in natlabb::plan::build_plan(&t, &lab.opts).cmds() {
        natlabb::allow::check(&c.argv).unwrap_or_else(|e| panic!("{e}: {:?}", c.argv));
    }
    let start = Instant::now();
    lab.apply(&t);
    println!("byggt efter {:.1} s", start.elapsed().as_secs_f32());

    let start = Instant::now();
    loop {
        // Junos har lärt näten hos båda grannarna, och de näten bakom varandra.
        // Junos har en granne hos Cisco och två (VLAN 10 och 20) hos MikroTik.
        let neighbors = full("imjunos");
        let ospf = neighbors == 3
            && learned("imjunos", "10.1.0.0/24")
            && learned("imjunos", "10.3.0.0/24")
            && learned("imcisco", "10.3.0.0/24")
            && learned("immikro-l3", "10.1.0.0/24");
        if ospf && ping_ok("impcc", "10.3.0.10").ok {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(150),
            "ingen trafik (OSPF {ospf}, {neighbors} grannar)\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!(
        "trafik från ände till ände efter {:.1} s",
        start.elapsed().as_secs_f32()
    );
    let o = ping_ok("impcm", "10.1.0.10");
    assert!(o.ok, "{}\n{}", o.text(), diag());
    // Båda VLAN i trunken mellan Junos och MikroTik.
    for ip in ["10.0.10.2", "10.0.20.2"] {
        let o = ping_ok("imjunos", ip);
        assert!(o.ok, "{ip}: {}\n{}", o.text(), diag());
    }
    let start = Instant::now();
    println!("river");
    lab.teardown();
    println!("rivet efter {:.1} s", start.elapsed().as_secs_f32());
    assert!(!netns_exists("imjunos") && !netns_exists("impcc"));
    assert!(link_gone("immikro"));
}
