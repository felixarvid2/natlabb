//! Riktiga tester av VPN-gatewayn: en WireGuard-tunnel mellan två gateways.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`), och bara när
//! wireguard-tools finns på datorn.

mod common;

use common::*;
use natlabb::deps;
use natlabb::model::{NodeId, NodeKind, Service, ServiceEngine, ServiceKind, Topology};

/// Två gateways med en dator bakom var sin och en kabel mellan sig. Kabeln
/// mellan gatewayerna är tunneln; bara `vpn_address` och `vpn_networks`
/// skiljer sidorna. Ger topologin, den första datorn och den andra gatewayn.
fn vpn_lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "vpn0sw1");
    let sw2 = node(&mut t, NodeKind::Switch, "vpn0sw2");
    let gw1 = node(&mut t, NodeKind::Router, "vpn0gw1");
    let gw2 = node(&mut t, NodeKind::Router, "vpn0gw2");
    let pc1 = node(&mut t, NodeKind::Pc, "vpn0pc1");
    let pc2 = node(&mut t, NodeKind::Pc, "vpn0pc2");

    cable(
        &mut t,
        (sw1, "vpn0-s1a", None),
        (gw1, "eth0", Some("10.85.1.1/24")),
    );
    cable(
        &mut t,
        (sw1, "vpn0-s1b", None),
        (pc1, "eth0", Some("10.85.1.10/24")),
    );
    cable(
        &mut t,
        (sw2, "vpn0-s2a", None),
        (gw2, "eth0", Some("10.85.2.1/24")),
    );
    cable(
        &mut t,
        (sw2, "vpn0-s2b", None),
        (pc2, "eth0", Some("10.85.2.10/24")),
    );
    // Kabeln mellan gatewayerna: ändpunkterna för tunneln.
    cable(
        &mut t,
        (gw1, "eth1", Some("10.85.0.1/24")),
        (gw2, "eth1", Some("10.85.0.2/24")),
    );

    for (id, addr, net) in [
        (gw1, "10.99.0.1/24", "10.85.1.0/24"),
        (gw2, "10.99.0.2/24", "10.85.2.0/24"),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            vpn_address: addr.into(),
            vpn_networks: vec![net.into()],
            ..Service::default()
        }];
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.85.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.85.2.1".into();
    (t, pc1, gw2)
}

/// Kör `wg show` i gatewayns namnrymd.
fn wg_show(gw: &str, what: &str) -> Out {
    ns(gw, &["wg", "show", "wg0", what])
}

#[test]
fn wireguard_tunnel_between_two_gateways() {
    if !real("wireguard_tunnel_between_two_gateways") {
        return;
    }
    if deps::find_in_path("wg").is_none() || deps::find_in_path("wg-quick").is_none() {
        eprintln!("SKIPPAR wireguard_tunnel_between_two_gateways: wireguard-tools saknas");
        return;
    }
    let (t, _, _) = vpn_lab();
    let mut lab = Lab::new();
    lab.apply(&t);

    // Tunneln finns i båda namnrymderna, med den andra sidan som peer.
    for gw in ["vpn0gw1", "vpn0gw2"] {
        let show = ns(gw, &["wg", "show", "wg0"]);
        assert!(show.ok, "tunneln startade inte i {gw}: {}", show.text());
        assert!(
            show.stdout.contains("peer:"),
            "ingen peer i {gw}: {}",
            show.text()
        );
    }
    assert!(
        ns("vpn0gw1", &["ip", "addr", "show", "wg0"])
            .stdout
            .contains("10.99.0.1/24")
    );
    assert!(
        ns("vpn0gw2", &["ip", "addr", "show", "wg0"])
            .stdout
            .contains("10.99.0.2/24")
    );

    // Gatewayerna når varandra genom tunneln, utan NAT.
    let p = ping_ok("vpn0gw1", "10.99.0.2");
    assert!(p.ok, "gatewayerna når inte varandra: {}", p.text());

    // Datorerna bakom var sin gateway når varandra genom tunneln.
    let p = ping_ok("vpn0pc1", "10.85.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}", p.text());
    let p = ping_ok("vpn0pc2", "10.85.1.10");
    assert!(p.ok, "pc2 når inte pc1 genom tunneln: {}", p.text());

    // Trafiken gick genom tunneln, inte förbi den.
    let tr = wg_show("vpn0gw1", "transfer");
    let rx: u64 = tr
        .stdout
        .split_whitespace()
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    assert!(rx > 0, "ingen trafik genom tunneln: {}", tr.text());
    // Rutten för den andra sidans nät går via tunneln.
    let route = ns("vpn0gw1", &["ip", "route", "show", "10.85.2.0/24"]);
    assert!(
        route.stdout.contains("dev wg0"),
        "rutten saknas: {}",
        route.text()
    );
}

#[test]
fn a_changed_tunnel_address_is_written_on_both_sides() {
    if !real("a_changed_tunnel_address_is_written_on_both_sides") {
        return;
    }
    if deps::find_in_path("wg").is_none() || deps::find_in_path("wg-quick").is_none() {
        eprintln!("SKIPPAR a_changed_tunnel_address_is_written_on_both_sides: wireguard-tools saknas");
        return;
    }
    let (t, _, gw2) = vpn_lab();
    let mut lab = Lab::new();
    lab.apply(&t);
    let p = ping_ok("vpn0pc1", "10.85.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}", p.text());

    // En ny tunneladress skriver om båda sidorna med nya nycklar.
    let mut new = t.clone();
    new.node_mut(gw2).unwrap().ns.services[0].vpn_address = "10.99.0.3/24".into();
    lab.apply_diff(&t, &new);
    assert!(
        ns("vpn0gw1", &["ip", "addr", "show", "wg0"])
            .stdout
            .contains("10.99.0.1/24"),
        "gw1 tappade sin tunneladress"
    );
    assert!(
        ns("vpn0gw2", &["ip", "addr", "show", "wg0"])
            .stdout
            .contains("10.99.0.3/24"),
        "gw2 fick ingen ny tunneladress"
    );
    assert!(
        wg_show("vpn0gw1", "allowed-ips").stdout.contains("10.99.0.3/32"),
        "gw1 har inte den nya adressen som peer: {}",
        wg_show("vpn0gw1", "allowed-ips").text()
    );
    let p = ping_ok("vpn0pc1", "10.85.2.10");
    assert!(p.ok, "pc1 når inte pc2 efter ändringen: {}", p.text());
}
