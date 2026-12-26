use super::*;
use crate::templates;

/// Allt som ska överleva en tur till containerlab och tillbaka, som rader.
fn facts(t: &Topology) -> BTreeSet<String> {
    let mut v = BTreeSet::new();
    let name = |id| t.node(id).unwrap().name.clone();
    for n in &t.nodes {
        v.insert(format!(
            "nod {} {:?} fw={} gw={} gw6={}",
            n.name, n.kind, n.ns.forwarding, n.ns.gateway, n.ns.gateway6
        ));
        for r in &n.ns.routes {
            v.insert(format!("{} rutt {} {} {}", n.name, r.dest, r.via, r.dev));
        }
        if n.kind == NodeKind::Container {
            v.insert(format!("{} avbild {}", n.name, n.container.image));
        }
    }
    for l in &t.links {
        let mut ends = [&l.a, &l.b].map(|e| {
            let i = &e.iface;
            format!(
                "{}:{} {:?} up={} mtu={:?} {:?} {:?} {:?}",
                name(e.node),
                i.name,
                i.addrs,
                i.up,
                i.mtu,
                i.vlan,
                i.native_vlan,
                i.vlans
            )
        });
        ends.sort();
        v.insert(format!("kabel {} -- {}", ends[0], ends[1]));
    }
    v
}

fn drawing() -> Topology {
    let mut t = Topology {
        name: "Tur och retur".into(),
        ..Default::default()
    };
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let sw = t.add_node(NodeKind::Switch, [100.0, 0.0]);
    let ovs = t.add_node(NodeKind::OvsSwitch, [200.0, 0.0]);
    let a = t.add_node(NodeKind::Pc, [100.0, 100.0]);
    let b = t.add_node(NodeKind::Pc, [200.0, 100.0]);
    let c = t.add_node(NodeKind::Container, [300.0, 100.0]);
    t.node_mut(c).unwrap().container.image = "nginx:alpine".into();
    let l = t.add_link(r, sw);
    let l = t.link_mut(l).unwrap();
    l.a.iface.vlans = vec![
        SubIface {
            down: false,
            vid: 10,
            addrs: vec!["10.0.10.1/24".into()],
            mtu: Some(1300),
            vrf: String::new(),
        },
        SubIface {
            down: false,
            vid: 20,
            addrs: vec!["10.0.20.1/24".into(), "fd00:20::1/64".into()],
            mtu: None,
            vrf: String::new(),
        },
    ];
    l.b.iface.vlan = VlanMode::Trunk(vec![10, 20]);
    let l = t.add_link(sw, a);
    let l = t.link_mut(l).unwrap();
    l.a.iface.vlan = VlanMode::Access(10);
    l.b.iface.addrs = vec!["10.0.10.2/24".into()];
    l.b.iface.mtu = Some(1400);
    let l = t.add_link(ovs, b);
    let l = t.link_mut(l).unwrap();
    l.a.iface.vlan = VlanMode::Access(20);
    l.b.iface.addrs = vec!["10.0.20.2/24".into()];
    l.b.iface.up = false;
    let l = t.add_link(ovs, c);
    t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.30.2/24".into()];
    t.add_link(sw, ovs);
    for id in [a, b] {
        t.node_mut(id).unwrap().ns.gateway = "10.0.10.1".into();
    }
    t.node_mut(r).unwrap().ns.routes = vec![
        Route {
            dest: "10.9.0.0/16".into(),
            via: "10.0.10.2".into(),
            dev: String::new(),
            vrf: String::new(),
        },
        Route {
            dest: "10.8.0.0/16".into(),
            via: String::new(),
            dev: "eth0".into(),
            vrf: String::new(),
        },
    ];
    t
}

#[test]
fn tur_och_retur() {
    let t = drawing();
    let out = export(&t);
    // eth0 är hanteringsnätet i containerlab.
    assert!(
        out.text.contains("dev eth1") && !out.text.contains("dev eth0"),
        "{}",
        out.text
    );
    assert!(out.text.contains("bridge vlan add dev"), "{}", out.text);
    let back = import(&out.text).unwrap();
    assert_eq!(facts(&back.topo), facts(&t), "{}\n{:?}", out.text, back.skipped);
    assert_eq!(back.topo.nodes[3].pos, t.nodes[3].pos);
    assert!(
        back.skipped.iter().all(|s| s.starts_with("OBS ")),
        "{:?}",
        back.skipped
    );
}

#[test]
fn mallarna_gar_att_exportera_och_lasa_in() {
    for tpl in templates::all() {
        let t = (tpl.build)();
        let out = export(&t);
        if !out.text.contains("kind:") {
            continue;
        }
        let back = import(&out.text).unwrap_or_else(|e| panic!("{}: {e}\n{}", tpl.id, out.text));
        for l in &t.links {
            for e in [&l.a, &l.b] {
                let n = t.node(e.node).unwrap();
                if !matches!(n.kind, NodeKind::Pc | NodeKind::Router) {
                    continue;
                }
                let Some(m) = back.topo.nodes.iter().find(|m| m.name == n.name) else {
                    panic!("{}: {} försvann", tpl.id, n.name);
                };
                assert_eq!(m.ns.routes, n.ns.routes, "{}: {}", tpl.id, n.name);
                assert_eq!(m.ns.gateway, n.ns.gateway, "{}: {}", tpl.id, n.name);
            }
        }
    }
}

#[test]
fn inget_hemligt_exporteras() {
    let (t, planted) = crate::assistant::mask::tests::lab_with_secrets();
    let out = export(&t);
    for s in &planted {
        assert!(!out.text.contains(s.as_str()), "{s}");
        assert!(out.skipped.iter().all(|x| !x.contains(s.as_str())), "{s}");
    }
}

/// Som exemplen i containerlabs dokumentation: korta ändar, brygga och exec.
const SIMPLE: &str = r#"
name: vlan-demo
topology:
  nodes:
    router1:
      kind: linux
      image: ghcr.io/hellt/network-multitool
      exec:
        - ip link set eth1 up
        - ip addr add 192.168.1.1/24 dev eth1
        - sysctl -w net.ipv4.ip_forward=1
    client1:
      kind: linux
      image: alpine:latest
      exec:
        - ip addr add 192.168.1.10/24 dev eth1
        - ip route add default via 192.168.1.1
        - apk add --no-cache iperf3
    br-clab:
      kind: bridge
  links:
    - endpoints: ["router1:eth1", "br-clab:r1p"]
    - endpoints: ["client1:eth1", "br-clab:c1p"]
"#;

/// Utökad form, defaults och kinds, mgmt, miljö, filer och okända slag.
const EXTENDED: &str = r#"
name: lab2
mgmt:
  network: clab
  ipv4-subnet: 172.20.20.0/24
topology:
  defaults:
    kind: linux
    env:
      LOGLEVEL: debug
  kinds:
    linux:
      image: quay.io/frrouting/frr:10.0
      exec:
        - ip link set lo up
  nodes:
    leaf1:
      mgmt-ipv4: 172.20.20.11
      binds:
        - ../../../etc/passwd:/etc/frr/frr.conf
      env:
        PASSWORD: hemligt123
    leaf2:
      startup-config: /etc/shadow
      exec:
        - ip address add 10.1.1.2/30 dev eth1
        - ip route add 10.2.0.0/24 via 10.1.1.1 dev eth1
    spine:
      kind: nokia_srlinux
      image: ghcr.io/nokia/srlinux
  links:
    - type: veth
      mtu: 9000
      endpoints:
        - node: leaf1
          interface: eth1
        - node: leaf2
          interface: eth1
    - type: host
      endpoint:
        node: leaf1
        interface: eth2
      host-interface: veth-leaf1
    - endpoints: ["spine:e1-1", "leaf1:eth3"]
    - endpoints: ["leaf2:eth2", "host:ens33"]
"#;

#[test]
fn enkelt_exempel() {
    let i = import(SIMPLE).unwrap();
    let t = &i.topo;
    let n = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap();
    assert_eq!(n("router1").kind, NodeKind::Router);
    assert!(n("router1").ns.forwarding);
    assert_eq!(n("client1").ns.gateway, "192.168.1.1");
    assert_eq!(n("br-clab").kind, NodeKind::Switch);
    assert_eq!(t.links.len(), 2);
    assert_eq!(t.links[0].a.iface.name, "eth1");
    assert_eq!(t.links[0].a.iface.addrs, ["192.168.1.1/24"]);
    assert!(i.skipped.iter().any(|s| s.contains("apk add")), "{:?}", i.skipped);
    assert!(!validate::has_errors(&validate::validate(t)), "{:?}", i.skipped);
}

#[test]
fn utokat_exempel() {
    let i = import(EXTENDED).unwrap();
    let t = &i.topo;
    assert_eq!(t.nodes.len(), 2);
    assert_eq!(t.links.len(), 1);
    assert_eq!(t.links[0].a.iface.mtu, Some(9000));
    assert_eq!(t.links[0].b.iface.addrs, ["10.1.1.2/30"]);
    assert_eq!(t.nodes[0].kind, NodeKind::Router);
    assert_eq!(t.nodes[1].ns.routes[0].dest, "10.2.0.0/24");
    let all = i.skipped.join("\n");
    for want in [
        "mgmt",
        "nokia_srlinux",
        "binds",
        "startup-config",
        "PASSWORD",
        "kabel nr 2",
        "kabel nr 3",
        "kabel nr 4",
    ] {
        assert!(all.contains(want), "{want} saknas i {all}");
    }
    // Miljövariablernas värden upprepas inte.
    assert!(!all.contains("hemligt123"), "{all}");
}

#[test]
fn opalitliga_filer() {
    assert!(import("a: &x [1]\nb: *x\n").is_err());
    assert!(import(&format!("a: {}{}", "[".repeat(50), "]".repeat(50))).is_err());
    assert!(import(&"#".repeat(MAX_BYTES + 1)).is_err());
    assert!(import("name: x").is_err());
    assert!(import("topology: [").is_err());
    let many: String = (0..=MAX_NODES)
        .map(|i| format!("    n{i}: {{kind: linux}}\n"))
        .collect();
    assert!(import(&format!("topology:\n  nodes:\n{many}")).is_err());

    let evil = r#"
topology:
  nodes:
    "../../etc/cron.d/x":
      kind: linux
    "$(reboot)":
      kind: bridge
    ok:
      kind: linux
      image: "-v /:/host"
      labels: {natlabb-kind: container}
      exec:
        - "ip addr add 10.0.0.1/24 dev eth1; rm -rf /"
        - ip addr add 10.0.0.1/24 dev ../x
        - ip netns exec a sh
        - "ip link add link eth1 name $(id) type vlan id 5"
  links:
    - endpoints: ["ok:eth1", "../../etc/cron.d/x:a/b"]
    - endpoints: ["ok:eth2", "$(reboot):p1"]
"#;
    let i = import(evil).unwrap();
    for n in &i.topo.nodes {
        assert!(node_name_ok(&n.name), "{}", n.name);
        assert_ne!(n.kind, NodeKind::Container);
    }
    for l in &i.topo.links {
        for e in [&l.a, &l.b] {
            assert!(ifname_ok(&e.iface.name), "{}", e.iface.name);
            assert!(e.iface.addrs.is_empty() && e.iface.vlans.is_empty());
        }
    }
}
