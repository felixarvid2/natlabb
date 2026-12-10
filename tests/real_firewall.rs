//! Riktiga tester av den virtuella brandväggen: zoner och regler som planen
//! skriver i tabellen `natlabb_fw` i routerns namnrymd med nftables.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{FirewallAction, FirewallProto, FirewallRule, FirewallZone, NodeKind, Route, Topology};

/// En dator inifrån, en router med brandvägg och en server utanför. `p` är
/// testets eget prefix på alla namn.
fn firewall_lab(p: &str) -> Topology {
    let mut t = Topology::default();
    let pc = node(&mut t, NodeKind::Pc, &format!("{p}c"));
    let srv = node(&mut t, NodeKind::Pc, &format!("{p}s"));
    let r = node(&mut t, NodeKind::Router, &format!("{p}r"));
    t.node_mut(r).unwrap().ns.forwarding = true;

    // Inifrån på eth0 och utanför på eth1.
    cable(
        &mut t,
        (pc, "eth0", Some("10.93.1.10/24")),
        (r, "eth0", Some("10.93.1.1/24")),
    );
    cable(
        &mut t,
        (r, "eth1", Some("203.0.114.1/24")),
        (srv, "eth0", Some("203.0.114.10/24")),
    );
    t.node_mut(pc).unwrap().ns.gateway = "10.93.1.1".into();
    t.node_mut(srv).unwrap().ns.gateway = "203.0.114.1".into();
    // Servern har en rutt till det inre nätet, så att ett ping därifrån når
    // routern och stoppas av brandväggen i stället för att aldrig komma fram.
    t.node_mut(srv).unwrap().ns.routes = vec![Route {
        dest: "10.93.1.0/24".into(),
        via: "203.0.114.1".into(),
        ..Route::default()
    }];

    {
        let n = t.node_mut(r).unwrap();
        n.ns.firewall_zones = vec![
            FirewallZone {
                name: "inside".into(),
                ifaces: vec!["eth0".into()],
                policy: FirewallAction::Allow,
            },
            FirewallZone {
                name: "outside".into(),
                ifaces: vec!["eth1".into()],
                policy: FirewallAction::Deny,
            },
        ];
        n.ns.firewall_rules = vec![
            // Regel 1 släpper igenom en ping inifrån och ut.
            FirewallRule {
                in_zone: "inside".into(),
                out_zone: "outside".into(),
                proto: FirewallProto::Icmp,
                action: FirewallAction::Allow,
                log: true,
                ..FirewallRule::default()
            },
            // Regel 2 nekar en ping utifrån och in, så att räknaren syns.
            FirewallRule {
                in_zone: "outside".into(),
                out_zone: "inside".into(),
                proto: FirewallProto::Icmp,
                action: FirewallAction::Deny,
                log: true,
                ..FirewallRule::default()
            },
        ];
    }
    t
}

/// Räknaren för regel `nr`, alltså antalet paket den har matchat. Noll när
/// raden saknas (nftables skriver inte ut en räknare som är noll).
fn counter(router: &str, nr: usize) -> u64 {
    let o = ns(router, &["nft", "list", "table", "ip", "natlabb_fw"]);
    assert!(o.ok, "kunde inte läsa brandväggstabellen: {}", o.text());
    let Some(line) = o
        .stdout
        .lines()
        .find(|l| l.contains(&format!("comment \"regel {nr}\"")))
    else {
        return 0;
    };
    let Some(i) = line.find("counter packets ") else {
        return 0;
    };
    line[i + "counter packets ".len()..]
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

#[test]
fn allowed_traffic_passes_denied_stops_and_counters_grow() {
    if !real("allowed_traffic_passes_denied_stops_and_counters_grow") {
        return;
    }
    for prog in ["nft", "ping"] {
        if deps::find_in_path(prog).is_none() {
            panic!("{prog} saknas, men testet behöver det");
        }
    }

    // Eget prefix ("fw0"): kärnan tar bort veth-par asynkront efter
    // `ip netns del`, så namn som en annan testfil just använt kan dröja kvar.
    let p = "fw0";
    let mut lab = Lab::new();
    let t = firewall_lab(p);
    lab.apply(&t);
    let router = format!("{p}r");

    // 1. Brandväggstabellen finns i routerns namnrymd och har reglerna i ordning.
    let before1 = counter(&router, 1);
    let before2 = counter(&router, 2);

    // 2. Tillåten trafik går fram: en ping inifrån och ut.
    let ping = ping_ok(&format!("{p}c"), "203.0.114.10");
    assert!(ping.ok, "den tillåtna pingen gick inte fram: {}", ping.text());
    let after1 = counter(&router, 1);
    assert!(
        after1 > before1,
        "räknaren för regel 1 ökade inte ({before1} -> {after1})"
    );

    // 3. Nekad trafik stoppas: en ping utifrån och in får inget svar.
    assert!(
        ping_fails(&format!("{p}s"), "10.93.1.10"),
        "brandväggen släppte in trafik utifrån som regel 2 nekar"
    );
    let after2 = counter(&router, 2);
    assert!(
        after2 > before2,
        "räknaren för regel 2 ökade inte ({before2} -> {after2})"
    );

    // 4. Liveinfons tolkning av tabellen ser samma räknare som testet ovan.
    let text = ns(&router, &["nft", "list", "table", "ip", "natlabb_fw"]);
    assert!(text.ok, "kunde inte läsa brandväggstabellen: {}", text.text());
    let counters = natlabb::firewall::parse_counters(&text.stdout);
    let live1 = counters
        .iter()
        .find(|c| c.nr == 1)
        .map(|c| c.packets)
        .unwrap_or(0);
    let live2 = counters
        .iter()
        .find(|c| c.nr == 2)
        .map(|c| c.packets)
        .unwrap_or(0);
    assert_eq!(live1, after1, "liveinfon läste fel räknare för regel 1");
    assert_eq!(live2, after2, "liveinfon läste fel räknare för regel 2");

    // 5. Liveinfon läser kärnloggen i routerns namnrymd. Kärnan skriver bara
    // nft-loggar från en namnrymd när net.netfilter.nf_log_all_netns är 1, så
    // testet kräver inga loggade rader, bara att läsningen går igenom.
    let log = ns(&router, &["dmesg"]);
    assert!(log.ok, "dmesg gick inte att läsa: {}", log.text());
    let _ = natlabb::firewall::parse_log(&log.stdout);

    // 6. Nedrivningen tar bort namnrymden och därmed tabellen.
    lab.teardown();
    assert!(!netns_exists(&router), "namnrymden {router} finns kvar");
    assert!(
        !ns(&router, &["nft", "list", "table", "ip", "natlabb_fw"]).ok,
        "brandväggstabellen gick att läsa efter nedrivningen"
    );
}
