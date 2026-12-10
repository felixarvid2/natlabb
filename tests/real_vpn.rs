//! Riktiga tester av VPN-gatewayn: en WireGuard-tunnel och en OpenVPN-tunnel
//! med delad nyckel mellan två gateways. Körs bara med `NATLABB_REAL=1` som
//! root (se `common::real`), och bara när wireguard-tools eller openvpn finns
//! på datorn.

mod common;

use std::process::{Child, Command, Stdio};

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

/// Två gateways med en dator bakom var sin och en kabel mellan sig, med
/// OpenVPN i delad nyckel-läge. Namnen har prefixet `vpn1`, så att de inte
/// krockar med WireGuard-testets `vpn0`. Ger topologin, den första datorn och
/// den andra gatewayn.
fn openvpn_lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw1 = node(&mut t, NodeKind::Switch, "vpn1sw1");
    let sw2 = node(&mut t, NodeKind::Switch, "vpn1sw2");
    let gw1 = node(&mut t, NodeKind::Router, "vpn1gw1");
    let gw2 = node(&mut t, NodeKind::Router, "vpn1gw2");
    let pc1 = node(&mut t, NodeKind::Pc, "vpn1pc1");
    let pc2 = node(&mut t, NodeKind::Pc, "vpn1pc2");

    cable(
        &mut t,
        (sw1, "vpn1-s1a", None),
        (gw1, "eth0", Some("10.86.1.1/24")),
    );
    cable(
        &mut t,
        (sw1, "vpn1-s1b", None),
        (pc1, "eth0", Some("10.86.1.10/24")),
    );
    cable(
        &mut t,
        (sw2, "vpn1-s2a", None),
        (gw2, "eth0", Some("10.86.2.1/24")),
    );
    cable(
        &mut t,
        (sw2, "vpn1-s2b", None),
        (pc2, "eth0", Some("10.86.2.10/24")),
    );
    // Kabeln mellan gatewayerna: ändpunkterna för tunneln.
    cable(
        &mut t,
        (gw1, "eth1", Some("10.86.0.1/24")),
        (gw2, "eth1", Some("10.86.0.2/24")),
    );

    for (id, addr, net) in [
        (gw1, "10.99.1.1/24", "10.86.1.0/24"),
        (gw2, "10.99.1.2/24", "10.86.2.0/24"),
    ] {
        let n = t.node_mut(id).unwrap();
        n.ns.forwarding = true;
        n.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Openvpn,
            vpn_address: addr.into(),
            vpn_networks: vec![net.into()],
            ..Service::default()
        }];
    }
    t.node_mut(pc1).unwrap().ns.gateway = "10.86.1.1".into();
    t.node_mut(pc2).unwrap().ns.gateway = "10.86.2.1".into();
    (t, pc1, gw2)
}

/// Väntar tills tunnelgränssnittet `tun0` har `addr` i namnrymden.
fn wait_tunnel(nsp: &str, addr: &str) -> Out {
    let mut last = ns(nsp, &["ip", "addr", "show", "tun0"]);
    for _ in 0..16 {
        if last.ok && last.stdout.contains(addr) {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        last = ns(nsp, &["ip", "addr", "show", "tun0"]);
    }
    last
}

/// Fångar första UDP-paketet för tunnelns port på gränssnittet. `timeout` gör
/// att tcpdump inte väntar för evigt om inget paket kommer.
fn capture_tunnel(nsp: &str, iface: &str, port: u16) -> Child {
    Command::new("timeout")
        .args([
            "10",
            "ip",
            "netns",
            "exec",
            nsp,
            "tcpdump",
            "-n",
            "-c",
            "1",
            "-i",
            iface,
            "udp",
            "port",
            &port.to_string(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("kunde inte starta tcpdump")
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
    // Liveinfon läser den senaste handskakningen med `wg show wg0
    // latest-handshakes`, och den visar en tid efter trafiken.
    let hs = wg_show("vpn0gw1", "latest-handshakes");
    assert!(hs.ok, "handskakningen gick inte att läsa: {}", hs.text());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let text = natlabb::vpn::handshake_text(&hs.stdout, now);
    assert_ne!(
        text,
        "ingen handskakning än",
        "ingen handskakning efter trafiken: {}",
        hs.text()
    );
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

#[test]
fn openvpn_tunnel_between_two_gateways() {
    if !real("openvpn_tunnel_between_two_gateways") {
        return;
    }
    for prog in ["openvpn", "tcpdump"] {
        if deps::find_in_path(prog).is_none() {
            eprintln!("SKIPPAR openvpn_tunnel_between_two_gateways: `{prog}` saknas");
            return;
        }
    }
    let (t, _, gw2) = openvpn_lab();
    let mut lab = Lab::new();
    lab.apply(&t);

    // Tunneln finns i båda namnrymderna med rätt tunneladresser. Gränssnittet
    // är punkt-till-punkt, så adressen visas som `peer`.
    let a = wait_tunnel("vpn1gw1", "10.99.1.1");
    assert!(
        a.stdout.contains("inet 10.99.1.1 peer 10.99.1.2"),
        "gw1 saknar tunneladress: {}",
        a.text()
    );
    let a = wait_tunnel("vpn1gw2", "10.99.1.2");
    assert!(
        a.stdout.contains("inet 10.99.1.2 peer 10.99.1.1"),
        "gw2 saknar tunneladress: {}",
        a.text()
    );

    // Gatewayerna når varandra genom tunneln, utan NAT.
    let p = ping_ok("vpn1gw1", "10.99.1.2");
    assert!(p.ok, "gatewayerna når inte varandra: {}", p.text());

    // Datorerna bakom var sin gateway når varandra genom tunneln.
    let p = ping_ok("vpn1pc1", "10.86.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}", p.text());
    let p = ping_ok("vpn1pc2", "10.86.1.10");
    assert!(p.ok, "pc2 når inte pc1 genom tunneln: {}", p.text());

    // Rutten för den andra sidans nät går via tunneln.
    let route = ns("vpn1gw1", &["ip", "route", "show", "10.86.2.0/24"]);
    assert!(
        route.stdout.contains("dev tun0"),
        "rutten saknas: {}",
        route.text()
    );
    // Trafiken gick genom tunneln, inte förbi den: på kabeln syns UDP mot
    // OpenVPN:s port, inte ICMP-paketet.
    let dump = capture_tunnel("vpn1gw1", "eth1", 1194);
    std::thread::sleep(std::time::Duration::from_millis(400));
    let p = ping_ok("vpn1pc1", "10.86.2.10");
    assert!(p.ok, "pc1 når inte pc2 genom tunneln: {}", p.text());
    let o = dump.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        text.to_lowercase().contains("udp") && text.contains("1194"),
        "kabeln visade ingen UDP mot port 1194: {text}"
    );
    assert!(!text.contains("ICMP"), "ICMP gick okapslat på kabeln: {text}");

    // En ny tunneladress skriver om båda sidorna med en ny delad nyckel.
    let mut new = t.clone();
    new.node_mut(gw2).unwrap().ns.services[0].vpn_address = "10.99.1.3/24".into();
    lab.apply_diff(&t, &new);
    let a = wait_tunnel("vpn1gw1", "10.99.1.1");
    assert!(
        a.stdout.contains("peer 10.99.1.3"),
        "gw1 pekar inte på den nya adressen: {}",
        a.text()
    );
    let a = wait_tunnel("vpn1gw2", "10.99.1.3");
    assert!(
        a.stdout.contains("inet 10.99.1.3 peer 10.99.1.1"),
        "gw2 fick ingen ny adress: {}",
        a.text()
    );
    let p = ping_ok("vpn1pc1", "10.86.2.10");
    assert!(p.ok, "pc1 når inte pc2 efter ändringen: {}", p.text());
}
