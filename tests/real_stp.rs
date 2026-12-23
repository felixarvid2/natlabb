//! Riktigt test av spanning tree: en triangel av switchar med STP (och RSTP i
//! Open vSwitch) spärrar precis en port, och trafiken hittar en ny väg när en
//! kabel dras ur. En oskyddad loop byggs bara utan trafik, för att se att
//! kablarna stryps. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use common::*;
use natlabb::model::{LinkId, NodeId, NodeKind, Topology};
use natlabb::stp::{self, Bridge};

/// Tre switchar i en ring, den första med lägst prioritet, och en dator på
/// var och en av de två andra.
fn triangle(p: &str, kind: NodeKind, rstp: bool) -> (Topology, Vec<NodeId>, Vec<LinkId>) {
    let mut t = Topology::default();
    let sw: Vec<NodeId> = (1..=3).map(|i| node(&mut t, kind, &format!("{p}s{i}"))).collect();
    for (i, id) in sw.iter().enumerate() {
        let s = &mut t.node_mut(*id).unwrap().switch;
        s.stp = true;
        s.rstp = rstp;
        s.priority = Some(if i == 0 { 4096 } else { 32768 });
        s.forward_delay = Some(4);
    }
    let ring = [(0, 1), (0, 2), (1, 2)]
        .iter()
        .map(|&(a, b)| {
            let (x, y) = (format!("{p}{a}{b}"), format!("{p}{b}{a}"));
            cable(&mut t, (sw[a], &x, None), (sw[b], &y, None))
        })
        .collect();
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    cable(
        &mut t,
        (sw[1], &format!("{p}-a"), None),
        (a, "eth0", Some("10.75.1.1/24")),
    );
    cable(
        &mut t,
        (sw[2], &format!("{p}-b"), None),
        (b, "eth0", Some("10.75.1.2/24")),
    );
    (t, sw, ring)
}

/// Läser läget på alla switchar, som programmet gör.
fn read(t: &Topology) -> BTreeMap<String, Bridge> {
    let mut out = BTreeMap::new();
    let switches = || t.nodes.iter().filter(|n| n.kind.is_switch());
    for n in switches().filter(|n| n.kind == NodeKind::OvsSwitch) {
        let argv = stp::ovs_show_argv(n.switch.rstp, &n.name);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&argv);
        if o.ok {
            out.insert(n.name.clone(), stp::parse_ovs(&o.stdout));
        }
    }
    if switches().any(|n| n.kind == NodeKind::Switch) {
        let o = run(&["ip", "-d", "-j", "link", "show"]);
        assert!(o.ok, "{}", o.text());
        out.extend(stp::parse_links(&o.stdout));
    }
    out
}

/// Ringens spärrade ändar, när alla inkopplade ringportar är färdiga.
fn blocked(t: &Topology, ring: &[LinkId], down: Option<LinkId>) -> Option<Vec<(LinkId, NodeId)>> {
    let live = read(t);
    let mut out = Vec::new();
    for l in ring.iter().filter(|l| Some(**l) != down) {
        let link = t.link(*l).unwrap();
        for node in [link.a.node, link.b.node] {
            let port = stp::port_state(t, &live, *l, node)?;
            match port.state.as_str() {
                "forwarding" => {}
                s if stp::is_blocked(s) => out.push((*l, node)),
                _ => return None,
            }
        }
    }
    Some(out)
}

/// Väntar tills exakt `want` ringportar är spärrade och resten vidarebefordrar.
fn wait_blocked(t: &Topology, ring: &[LinkId], down: Option<LinkId>, want: usize) {
    wait_for(t, ring, down, &format!("{want} spärrade portar"), |b| {
        b.len() == want
    });
}

/// Väntar tills ringen har kommit till läget `done`. Direkt efter en ändring visar
/// switcharna fortfarande det gamla läget, så ett enda avläst läge säger inget.
fn wait_for(
    t: &Topology,
    ring: &[LinkId],
    down: Option<LinkId>,
    want: &str,
    done: impl Fn(&[(LinkId, NodeId)]) -> bool,
) {
    let mut last = None;
    for _ in 0..180 {
        last = blocked(t, ring, down);
        if last.as_ref().is_some_and(|b| done(b)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let kernel = run(&[
        "sh",
        "-c",
        "bridge link show; grep . /sys/class/net/*/bridge/root_id",
    ]);
    panic!("väntade på {want}: {last:?}\n{:#?}\n{}", read(t), kernel.text());
}

fn ping_soon(from: &str, ip: &str) {
    for _ in 0..90 {
        if ns(from, &["ping", "-c", "1", "-W", "1", ip]).ok {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("{from} når inte {ip}");
}

fn check(p: &str, kind: NodeKind, rstp: bool) {
    let (t, sw, ring) = triangle(p, kind, rstp);
    let mut lab = Lab::new();
    lab.apply(&t);
    let a = format!("{p}a");
    eprintln!("{p}: byggt");

    // sw1 har lägst prioritet: roten, så spärren sitter mellan sw2 och sw3.
    wait_for(&t, &ring, None, "en spärr mellan sw2 och sw3", |b| {
        b.len() == 1 && b[0].0 == ring[2]
    });
    let live = read(&t);
    let root = &live[&format!("{p}s1")];
    assert!(root.is_root, "{live:#?}");
    for i in [2, 3] {
        let other = &live[&format!("{p}s{i}")];
        assert!(!other.is_root && other.root == root.root, "{live:#?}");
    }
    ping_soon(&a, "10.75.1.2");
    eprintln!("{p}: en port spärrad, ping går");

    // Dra ur den aktiva kabeln sw1-sw3: den spärrade öppnas.
    let port = stp::port_name(&t, ring[1], sw[0]).unwrap();
    assert!(run(&["ip", "link", "set", &port, "down"]).ok);
    wait_blocked(&t, &ring, Some(ring[1]), 0);
    ping_soon(&a, "10.75.1.2");
    assert!(run(&["ip", "link", "set", &port, "up"]).ok);
    wait_blocked(&t, &ring, None, 1);
    ping_soon(&a, "10.75.1.2");

    eprintln!("{p}: ny väg och tillbaka");

    // En hög portkostnad hos sw3 mot roten flyttar spärren dit, i det byggda nätet.
    let mut dear = t.clone();
    end(&mut dear, ring[1], sw[2]).stp_cost = Some(60000);
    lab.apply_diff(&t, &dear);
    for c in natlabb::plan::diff_plan(&t, &dear, &lab.opts).cmds() {
        eprintln!("{p}: {}", c.argv.join(" "));
    }
    wait_for(&dear, &ring, None, "spärren hos sw3 mot roten", |b| {
        b == [(ring[1], sw[2])]
    });
    ping_soon(&a, "10.75.1.2");

    lab.teardown();
    for i in 1..=3 {
        assert!(link_gone(&format!("{p}s{i}")) && !ovs_bridge_exists(&format!("{p}s{i}")));
    }
    assert!(!netns_exists(&a));
}

#[test]
fn stp_i_linuxbryggor() {
    if !real("stp_i_linuxbryggor") {
        return;
    }
    check("stl", NodeKind::Switch, false);
}

#[test]
fn stp_och_rstp_i_open_vswitch() {
    if !real("stp_och_rstp_i_open_vswitch") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR stp_och_rstp_i_open_vswitch: Open vSwitch saknas");
        return;
    }
    check("sto", NodeKind::OvsSwitch, false);
    check("str", NodeKind::OvsSwitch, true);
}

/// En loop utan spanning tree byggs strypt. Ingen trafik skickas i den, och
/// den rivs direkt.
#[test]
fn oskyddad_loop_stryps() {
    if !real("oskyddad_loop_stryps") {
        return;
    }
    let mut t = Topology::default();
    let sw: Vec<NodeId> = (1..=3)
        .map(|i| node(&mut t, NodeKind::Switch, &format!("stxs{i}")))
        .collect();
    for i in 0..3 {
        let (x, y) = (format!("stx{i}a"), format!("stx{i}b"));
        cable(&mut t, (sw[i], &x, None), (sw[(i + 1) % 3], &y, None));
    }
    let mut lab = Lab::new();
    // Utan netem i kärnan går strypningen inte att sätta.
    if lab.opts.no_netem {
        eprintln!("SKIPPAR oskyddad_loop_stryps: kärnan saknar netem");
        return;
    }
    lab.apply(&t);
    let o = run(&["tc", "qdisc", "show", "dev", "stx0a"]);
    assert!(o.stdout.contains("rate 1Mbit"), "{}", o.text());
    lab.teardown();
    assert!(link_gone("stx0a"));
}
