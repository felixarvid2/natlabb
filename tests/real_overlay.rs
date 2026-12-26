//! Riktiga tester: VLAN i Open vSwitch, VLAN-subgränssnitt och VXLAN.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use common::*;
use natlabb::model::{NodeKind, SubIface, Topology, VlanMode, Vxlan};

#[test]
fn ovs_access_ports_isolate_vlans() {
    if !real("ovs_access_ports_isolate_vlans") {
        return;
    }
    if !have_ovs() {
        eprintln!(
            "SKIPPAR ovs_access_ports_isolate_vlans: Open vSwitch saknas eller tjänsten svarar inte (openvswitch-switch)"
        );
        return;
    }
    // a och b i VLAN 110, c i VLAN 120, alla med adresser i samma nät.
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "it10sw");
    let mut lab = Lab::new();
    for (name, vlan, ip) in [
        ("a", 110, "10.63.0.1/24"),
        ("b", 110, "10.63.0.2/24"),
        ("c", 120, "10.63.0.3/24"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, &format!("it10{name}"));
        let l = cable(
            &mut t,
            (sw, &format!("it10-{name}"), None),
            (pc, "eth0", Some(ip)),
        );
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
    }
    lab.apply(&t);

    let tag = run(&["ovs-vsctl", "get", "port", "it10-c", "tag"]).stdout;
    assert_eq!(tag.trim(), "120");
    assert!(ping_ok("it10a", "10.63.0.2").ok, "samma VLAN ska fungera");
    assert!(ping_fails("it10a", "10.63.0.3"), "olika VLAN ska vara isolerade");
    assert!(
        ping_fails("it10c", "10.63.0.1"),
        "olika VLAN ska vara isolerade (andra hållet)"
    );

    lab.teardown();
    assert!(
        !run(&["ovs-vsctl", "br-exists", "it10sw"]).ok,
        "OVS-bryggan ska vara borta"
    );
}

#[test]
fn router_on_a_stick_with_vlan_subinterfaces() {
    if !real("router_on_a_stick_with_vlan_subinterfaces") {
        return;
    }
    if !have_ovs() {
        eprintln!("SKIPPAR router_on_a_stick_with_vlan_subinterfaces: Open vSwitch saknas");
        return;
    }
    if !have_8021q() {
        eprintln!(
            "SKIPPAR router_on_a_stick_with_vlan_subinterfaces: kärnan saknar 8021q (modprobe 8021q misslyckades)"
        );
        return;
    }
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "it11sw");
    let r = node(&mut t, NodeKind::Router, "it11r");
    for (name, vlan, ip, gw) in [
        ("a", 10, "10.64.10.10/24", "10.64.10.1"),
        ("b", 20, "10.64.20.10/24", "10.64.20.1"),
    ] {
        let pc = node(&mut t, NodeKind::Pc, &format!("it11{name}"));
        let l = cable(
            &mut t,
            (sw, &format!("it11-{name}"), None),
            (pc, "eth0", Some(ip)),
        );
        end(&mut t, l, sw).vlan = VlanMode::Access(vlan);
        t.node_mut(pc).unwrap().ns.gateway = gw.into();
    }
    let l = cable(&mut t, (sw, "it11-r", None), (r, "trunk", None));
    end(&mut t, l, sw).vlan = VlanMode::Trunk(vec![10, 20]);
    end(&mut t, l, r).vlans = vec![
        SubIface {
            down: false,
            vid: 10,
            addrs: vec!["10.64.10.1/24".into()],
            mtu: None,
            vrf: String::new(),
        },
        SubIface {
            down: false,
            vid: 20,
            addrs: vec!["10.64.20.1/24".into()],
            mtu: None,
            vrf: String::new(),
        },
    ];
    let mut lab = Lab::new();
    lab.apply(&t);

    assert!(link_in_ns("it11r", "trunk.10") && link_in_ns("it11r", "trunk.20"));
    let p = ping_ok("it11a", "10.64.20.10");
    assert!(p.ok, "{}", p.text());
    assert!(p.stdout.contains("ttl=63"), "{}", p.stdout);
}

fn link_in_ns(n: &str, link: &str) -> bool {
    ns(n, &["ip", "link", "show", "dev", link]).ok
}

/// Labb 02A med egna namn: två värdar, en VXLAN-tunnel och en dator på varje värd.
fn vxlan_lab(p: &str) -> Topology {
    let mut t = Topology::default();
    let (ha, hb) = (format!("{p}ha"), format!("{p}hb"));
    let va = node(&mut t, NodeKind::Host, &ha);
    let vb = node(&mut t, NodeKind::Host, &hb);
    let pa = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let pb = node(&mut t, NodeKind::Pc, &format!("{p}b"));

    let ul = cable(
        &mut t,
        (va, "ul-a", Some("10.65.0.1/24")),
        (vb, "ul-b", Some("10.65.0.2/24")),
    );
    end(&mut t, ul, va).bridged = false;
    end(&mut t, ul, vb).bridged = false;

    let la = cable(&mut t, (va, "v-pc", None), (pa, "eth0", Some("10.65.110.10/24")));
    end(&mut t, la, va).bridged = true;
    let lb = cable(&mut t, (vb, "v-pc", None), (pb, "eth0", Some("10.65.110.20/24")));
    end(&mut t, lb, vb).bridged = true;

    let vx = |local: &str, remote: &str, dev: &str| Vxlan {
        name: "vxlan0".into(),
        vni: 110,
        dstport: 4789,
        local: local.into(),
        remote: remote.into(),
        dev: dev.into(),
        bridged: true,
        vlan: VlanMode::None,
    };
    t.node_mut(va).unwrap().ns.vxlans = vec![vx("10.65.0.1", "10.65.0.2", "ul-a")];
    t.node_mut(vb).unwrap().ns.vxlans = vec![vx("10.65.0.2", "10.65.0.1", "ul-b")];
    t
}

#[test]
fn vxlan_tunnel_carries_pings_on_port_4789() {
    if !real("vxlan_tunnel_carries_pings_on_port_4789") {
        return;
    }
    let mut lab = Lab::new();
    lab.apply(&vxlan_lab("it12"));

    // Tunneln finns på båda värdarna, med port 4789 uttryckligen (Linux väljer annars 8472).
    for h in ["it12ha", "it12hb"] {
        let d = ns(h, &["ip", "-d", "link", "show", "vxlan0"]);
        assert!(d.ok, "{}", d.text());
        assert!(d.stdout.contains("dstport 4789"), "{}", d.stdout);
        assert!(d.stdout.contains("vxlan id 110"), "{}", d.stdout);
    }
    // Underlay fungerar och tunneln bär trafiken mellan datorerna.
    assert!(ping_ok("it12ha", "10.65.0.2").ok);
    let p = ping_ok("it12a", "10.65.110.20");
    assert!(p.ok, "{}", p.text());
    // Samma L2-nät: ingen router på vägen.
    assert!(p.stdout.contains("ttl=64"), "{}", p.stdout);

    lab.teardown();
    assert!(!netns_exists("it12ha") && !netns_exists("it12a"));
}
