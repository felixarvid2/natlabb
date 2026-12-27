//! Riktigt test av att DHCP snooping fungerar ihop med andra skydd på samma gång: port
//! security, VLAN (klienten bakom en trunk) och DHCP-relä, och för sig 802.1X. En switch med snooping har en
//! trunk (betrodd) mot en router som relärar klienternas VLAN till en DHCP-server på en
//! annan router, en klient med port security på sin port och en angripare med egen
//! DHCP-server i samma VLAN. I en Linuxbrygga och i Open vSwitch. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `co`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{
    Appliance, DhcpRelay, DhcpServer, Dot1x, EapLogin, NodeKind, PortSecurity, Snooping, SubIface, Topology,
    VlanMode,
};
use natlabb::{allow, deps, plan, rstpd, snoop};

const VLAN: u16 = 20;
const CLIENT_NET: &str = "10.83.0";
const SRV_LINK: &str = "10.83.1";

struct Net {
    t: Topology,
}

/// `cosw` (switch) har en trunk (VLAN 20) mot `cor1`, som reläar DHCP till `cor2` över en
/// egen länk. `copc` är en vanlig klient i VLAN 20 med port security, `coond` en angripare
/// med egen DHCP-server i samma VLAN.
fn lab(kind: NodeKind) -> Net {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "cosw");
    let r1 = node(&mut t, NodeKind::Router, "cor1");
    let r2 = node(&mut t, NodeKind::Router, "cor2");
    let pc = node(&mut t, NodeKind::Pc, "copc");
    let bad = node(&mut t, NodeKind::Pc, "coond");

    // Trunken mellan switchen och r1: switchens sida taggar VLAN 20, routern har en
    // undergränssnitt för det.
    let up = cable(&mut t, (sw, "trunk", None), (r1, "trunk", None));
    end(&mut t, up, sw).vlan = VlanMode::Trunk(vec![VLAN]);
    end(&mut t, up, r1).vlans = vec![SubIface {
        down: false,
        vid: VLAN,
        addrs: vec![format!("{CLIENT_NET}.1/24")],
        mtu: None,
        vrf: String::new(),
    }];
    t.node_mut(r1).unwrap().ns.forwarding = true;
    t.node_mut(r1).unwrap().ns.dhcp_relay = Some(DhcpRelay {
        ifaces: vec!["trunk.20".into()],
        server: format!("{SRV_LINK}.2"),
    });

    // Länken mellan de båda routrarna: r2 kör den riktiga DHCP-servern för klienternas nät.
    cable(
        &mut t,
        (r1, "eth1", Some(&format!("{SRV_LINK}.1/30"))),
        (r2, "eth0", Some(&format!("{SRV_LINK}.2/30"))),
    );
    t.node_mut(r2).unwrap().ns.forwarding = true;
    t.node_mut(r2).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: format!("{CLIENT_NET}.100"),
        pool_end: format!("{CLIENT_NET}.150"),
        gateway: format!("{CLIENT_NET}.1"),
        ..Default::default()
    }];
    // r2 vet bara om klientnätet via r1.
    t.node_mut(r2).unwrap().ns.routes = vec![natlabb::model::Route {
        dest: format!("{CLIENT_NET}.0/24"),
        via: format!("{SRV_LINK}.1"),
        ..Default::default()
    }];

    // Klienten: accessport i VLAN 20, port security (en enda MAC, sticky).
    let l = cable(&mut t, (sw, "v-copc", None), (pc, "eth0", None));
    end(&mut t, l, sw).vlan = VlanMode::Access(VLAN);
    let pside = end(&mut t, l, pc);
    pside.dhcp = true;
    end(&mut t, l, sw).port_security = Some(PortSecurity {
        max_macs: 1,
        sticky: true,
        ..Default::default()
    });

    // Angriparen: samma VLAN, egen (falsk) DHCP-server.
    let l = cable(
        &mut t,
        (sw, "v-coond", None),
        (bad, "eth0", Some(&format!("{CLIENT_NET}.66/24"))),
    );
    end(&mut t, l, sw).vlan = VlanMode::Access(VLAN);
    t.node_mut(bad).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: format!("{CLIENT_NET}.200"),
        pool_end: format!("{CLIENT_NET}.210"),
        gateway: format!("{CLIENT_NET}.66"),
        ..Default::default()
    }];

    t.node_mut(sw).unwrap().switch.snooping = Some(Snooping {
        trusted: vec!["trunk".into()],
        rate_limit: None,
        ..Default::default()
    });
    Net { t }
}

fn address() -> String {
    ns("copc", &["ip", "-4", "-o", "addr", "show", "dev", "eth0"]).stdout
}

fn leased() -> Option<String> {
    let a = address();
    let ip = a.split_whitespace().skip_while(|w| *w != "inet").nth(1)?;
    let ip = ip.split('/').next()?;
    let last: u8 = ip.strip_prefix(&format!("{CLIENT_NET}."))?.parse().ok()?;
    (100..=150).contains(&last).then(|| ip.to_string())
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(90);
    while !f() {
        assert!(Instant::now() < end, "väntade förgäves på {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn skip(test: &str, ovs: bool) -> bool {
    if !real(test) {
        return true;
    }
    let missing = ["dnsmasq", "dhclient"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none());
    if let Some(p) = missing {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return true;
    }
    if ovs && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch kör inte");
        return true;
    }
    false
}

fn check(test: &str, kind: NodeKind) {
    if skip(test, kind == NodeKind::OvsSwitch) {
        return;
    }
    rstpd::set_exe(std::path::Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let net = lab(kind);
    let problems = natlabb::validate::validate(&net.t);
    assert!(
        !natlabb::validate::has_errors(&problems),
        "topologin har fel: {problems:?}"
    );
    let mut labb = Lab::new();
    for c in plan::build_plan(&net.t, &labb.opts).cmds() {
        if let Err(e) = allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    labb.apply(&net.t);

    // Klienten får sin adress genom reläet, trots snooping på trunken.
    wait("en adress ur den riktiga poolen via reläet", || {
        leased().is_some()
    });
    let ip = leased().unwrap();
    assert!(
        ping_ok("copc", &format!("{CLIENT_NET}.1")).ok,
        "gatewayen nås inte"
    );
    assert!(
        ping_ok(
            "cor2",
            &format!("{CLIENT_NET}.{}", &ip[ip.rfind('.').unwrap() + 1..])
        )
        .ok,
        "servern ser inte klienten"
    );

    // Angriparens eget nät (ritningens egna adress) fungerar, men den delar inte ut något
    // till klienten: adressen är kvar i den riktiga poolen.
    assert!(ping_ok("coond", &format!("{CLIENT_NET}.1")).ok);
    assert_eq!(
        leased().as_deref(),
        Some(ip.as_str()),
        "en falsk adress smög sig in"
    );

    // Port security: en annan MAC-adress på klientens port släpps inte igenom.
    let real_mac = ns("copc", &["cat", "/sys/class/net/eth0/address"])
        .stdout
        .trim()
        .to_string();
    let o = ns(
        "copc",
        &["ip", "link", "set", "eth0", "address", "02:00:00:00:00:77"],
    );
    assert!(o.ok, "{}", o.text());
    ns("copc", &["ip", "neigh", "flush", "all"]);
    assert!(
        ping_fails("copc", &format!("{CLIENT_NET}.1")),
        "en annan MAC-adress släpptes igenom"
    );
    let o = ns("copc", &["ip", "link", "set", "eth0", "address", &real_mac]);
    assert!(o.ok, "{}", o.text());
    ns("copc", &["ip", "neigh", "flush", "all"]);
    wait("att den riktiga adressen fungerar igen", || {
        ping_ok("copc", &format!("{CLIENT_NET}.1")).ok
    });

    labb.teardown();
    for n in ["cor1", "cor2", "copc", "coond"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!link_exists("cosw"));
}

#[test]
fn snooping_med_port_security_vlan_och_rela_i_linuxbryggan() {
    check(
        "snooping_med_port_security_vlan_och_rela_i_linuxbryggan",
        NodeKind::Switch,
    );
}

#[test]
fn snooping_med_port_security_vlan_och_rela_i_open_vswitch() {
    check(
        "snooping_med_port_security_vlan_och_rela_i_open_vswitch",
        NodeKind::OvsSwitch,
    );
}

/// 802.1X och port security på klientens port och snooping på samma switch: klienten loggar
/// in, får sedan sin adress av den riktiga servern, och den falska serverns svar kastas.
fn login_lab(kind: NodeKind) -> (Topology, natlabb::model::NodeId) {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "cxsw");
    let radius = t.add_appliance(Appliance::Radiusserver, [0.0, 0.0]);
    t.node_mut(radius).unwrap().name = "cxradius".into();
    let gw = node(&mut t, NodeKind::Router, "cxgw");
    let pc = node(&mut t, NodeKind::Pc, "cxpc");
    let bad = node(&mut t, NodeKind::Pc, "cxond");
    cable(
        &mut t,
        (sw, "v-cxradius", None),
        (radius, "eth0", Some("10.87.0.10/24")),
    );
    cable(&mut t, (sw, "v-cxgw", None), (gw, "eth0", Some("10.87.0.1/24")));
    cable(
        &mut t,
        (sw, "v-cxond", None),
        (bad, "eth0", Some("10.87.0.66/24")),
    );
    let l = cable(&mut t, (sw, "v-cxpc", None), (pc, "eth0", None));
    let port = end(&mut t, l, sw);
    port.dot1x = true;
    port.port_security = Some(PortSecurity {
        max_macs: 1,
        sticky: true,
        ..Default::default()
    });
    let client = end(&mut t, l, pc);
    client.dhcp = true;
    client.eap = Some(EapLogin {
        identity: "anna".into(),
        password: "annas hemliga ord".into(),
    });
    for (id, first, last, gateway) in [(gw, 100, 110, "10.87.0.1"), (bad, 200, 210, "10.87.0.66")] {
        t.node_mut(id).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: format!("10.87.0.{first}"),
            pool_end: format!("10.87.0.{last}"),
            gateway: gateway.into(),
            ..Default::default()
        }];
    }
    let r = t.node_mut(radius).unwrap();
    r.ns.services[0].accounts[0].password = "annas hemliga ord".into();
    r.ns.services[0].radius_secret = "labbhemlis".into();
    let s = &mut t.node_mut(sw).unwrap().switch;
    s.dot1x = Some(Dot1x {
        address: "10.87.0.250/24".into(),
        server: "10.87.0.10".into(),
        secret: "labbhemlis".into(),
        vlan: None,
    });
    s.snooping = Some(Snooping {
        trusted: vec!["v-cxgw".into()],
        rate_limit: None,
        ..Default::default()
    });
    (t, sw)
}

fn check_login(test: &str, kind: NodeKind) {
    if skip(test, kind == NodeKind::OvsSwitch) {
        return;
    }
    if let Some(p) = ["hostapd", "wpa_supplicant", "freeradius"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none())
    {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return;
    }
    rstpd::set_exe(std::path::Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let (t, sw) = login_lab(kind);
    let mut labb = Lab::new();
    for c in plan::build_plan(&t, &labb.opts).cmds() {
        if let Err(e) = allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    labb.apply(&t);
    let route = || ns("cxpc", &["ip", "-4", "route", "show", "default"]).stdout;
    wait("inloggning och en adress från den riktiga servern", || {
        route().contains("via 10.87.0.1 ")
    });
    assert!(ping_ok("cxpc", "10.87.0.1").ok);
    let argv = snoop::counters_argv(t.node(sw).unwrap());
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    let counts = if kind == NodeKind::OvsSwitch {
        snoop::parse_ovs_counters(&o.stdout)
    } else {
        snoop::parse_nft_counters(&o.stdout)
    };
    let dropped = counts.get(&("v-cxond".to_string(), "dhcp".to_string()));
    assert!(dropped.is_some_and(|n| *n > 0), "inget kastat: {counts:?}");
    labb.teardown();
    for n in ["cxradius", "cxgw", "cxpc", "cxond"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!link_exists("cxsw"));
}

#[test]
fn snooping_med_8021x_och_port_security_i_linuxbryggan() {
    check_login(
        "snooping_med_8021x_och_port_security_i_linuxbryggan",
        NodeKind::Switch,
    );
}

#[test]
fn snooping_med_8021x_och_port_security_i_open_vswitch() {
    check_login(
        "snooping_med_8021x_och_port_security_i_open_vswitch",
        NodeKind::OvsSwitch,
    );
}
