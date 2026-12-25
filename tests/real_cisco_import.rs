//! Riktigt test av importen av Cisco-inställningar: L3-switcharna med HSRP ur
//! `tests/fixtures/cisco/hsrp` byggs och datorerna når varandra över VLAN
//! genom den virtuella adressen. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`), och bara när keepalived och FRR finns. Prefixet är `ci`.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeKind, Topology, VlanMode};
use natlabb::{cisco_import, frr, rstpd, vrrp};

/// Exempelfilerna med egna värdnamn, så att inget krockar på datorn.
fn lab() -> Topology {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cisco/hsrp");
    let files: Vec<(String, String)> = ["ACC1", "DSW1", "DSW2"]
        .iter()
        .map(|name| {
            let text = std::fs::read_to_string(dir.join(format!("{name}.cfg"))).unwrap();
            let text = text
                .replace("DSW1", "cid1")
                .replace("DSW2", "cid2")
                .replace("ACC1", "ciacc");
            (name.to_string(), text)
        })
        .collect();
    let mut t = cisco_import::import(&files).unwrap().topo;
    // Datorerna som importen ritade på accessportarna får adresser.
    let mut hosts = Vec::new();
    for l in &t.links {
        for (mine, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
            if let VlanMode::Access(vid) = peer.iface.vlan
                && t.node(mine.node).is_some_and(|n| n.kind == NodeKind::Pc)
            {
                hosts.push((mine.node, l.id, vid));
            }
        }
    }
    assert_eq!(hosts.len(), 2, "en dator per VLAN");
    for (id, link, vid) in hosts {
        end(&mut t, link, id).addrs = vec![format!("10.0.{vid}.10/24")];
        let n = t.node_mut(id).unwrap();
        n.name = format!("cipc{vid}");
        n.ns.gateway = format!("10.0.{vid}.1");
    }
    t
}

fn holds(node: &str, address: &str) -> bool {
    ns(node, &["ip", "-4", "-br", "addr"]).stdout.contains(address)
}

#[test]
fn importerade_l3_switchar_ger_trafik_mellan_vlan() {
    if !real("importerade_l3_switchar_ger_trafik_mellan_vlan") {
        return;
    }
    if !vrrp::installed() {
        eprintln!("SKIPPAR import av Cisco: keepalived saknas");
        return;
    }
    if !frr::installed(&["ospfd"]) {
        eprintln!("SKIPPAR import av Cisco: FRR (zebra och ospfd) saknas");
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
        // cid1 har högst prioritet i båda grupperna och ska ha adresserna.
        let master = holds("cid1-l3", "10.0.10.1/") && holds("cid1-l3", "10.0.20.1/");
        let backup = !holds("cid2-l3", "10.0.10.1/") && !holds("cid2-l3", "10.0.20.1/");
        if master && backup && ping_ok("cipc10", "10.0.20.10").ok {
            break;
        }
        if start.elapsed() > Duration::from_secs(90) {
            let mut diag = String::new();
            for n in ["cid1-l3", "cid2-l3", "cipc10", "cipc20"] {
                diag.push_str(&format!(
                    "--- {n} ---\n{}{}",
                    ns(n, &["ip", "-br", "addr"]).stdout,
                    ns(n, &["ip", "route"]).stdout
                ));
            }
            diag.push_str(&run(&["bridge", "vlan", "show"]).stdout);
            diag.push_str(&run(&["bridge", "link", "show"]).stdout);
            panic!("ingen trafik mellan VLAN (master {master}, backup {backup})\n{diag}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("trafik mellan VLAN efter {:.1} s", start.elapsed().as_secs_f32());
    let o = ping_ok("cipc20", "10.0.10.1");
    assert!(o.ok, "{}", o.text());
    let start = Instant::now();
    println!("river");
    lab.teardown();
    println!("rivet efter {:.1} s", start.elapsed().as_secs_f32());
    assert!(!netns_exists("cid1-l3") && !netns_exists("cipc10"));
    assert!(link_gone("cid1"));
}
