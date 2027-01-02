use std::path::PathBuf;

use super::*;
use crate::model::{Link, Node, NodeKind, Topology, VlanMode};
use crate::validate;

fn fixture(dir: &str) -> Import {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cisco")
        .join(dir);
    load(&[path]).unwrap()
}

fn node<'a>(t: &'a Topology, name: &str) -> &'a Node {
    t.nodes.iter().find(|n| n.name == name).unwrap_or_else(|| {
        panic!(
            "ingen {name} i {:?}",
            t.nodes.iter().map(|n| &n.name).collect::<Vec<_>>()
        )
    })
}

fn cables<'a>(t: &'a Topology, a: &str, b: &str) -> Vec<&'a Link> {
    let (a, b) = (node(t, a).id, node(t, b).id);
    t.links
        .iter()
        .filter(|l| (l.a.node == a && l.b.node == b) || (l.a.node == b && l.b.node == a))
        .collect()
}

fn no_errors(t: &Topology) {
    let errors: Vec<String> = validate::validate(t)
        .into_iter()
        .filter(|p| p.severity == validate::Severity::Error)
        .map(|p| p.message)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

/// Inget av det hemliga får finnas i ritningen eller rapporten.
fn no_secrets(i: &Import) {
    let all = format!("{}\n{}", i.topo.to_json().unwrap(), i.report.lines().join("\n"));
    for word in ["PAHITT", "pahitt", "hemligcommunity", "hashsomaldrig", "070C285F"] {
        assert!(!all.contains(word), "{word} finns kvar:\n{all}");
    }
}

#[test]
fn router_pa_en_pinne() {
    let i = fixture("stick");
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    assert_eq!(node(t, "R1").kind, NodeKind::Router);
    assert_eq!(node(t, "SW1").kind, NodeKind::Switch);
    let trunk = cables(t, "R1", "SW1");
    assert_eq!(trunk.len(), 1);
    let r = node(t, "R1");
    let (mine, peer) = trunk[0].ends_for(r.id).unwrap();
    assert_eq!(peer.iface.vlan, VlanMode::Trunk(vec![10, 20]));
    assert_eq!(peer.iface.description, "GigabitEthernet0/1: Till R1 Gi0/0");
    let subs: Vec<(u16, &str)> = mine
        .iface
        .vlans
        .iter()
        .map(|v| (v.vid, v.addrs[0].as_str()))
        .collect();
    assert_eq!(subs, [(10, "192.168.10.1/24"), (20, "192.168.20.1/24")]);
    // NAT, rutter, portvidarebefordran och DHCP.
    let wan = &r.ns.nat_iface;
    assert!(!wan.is_empty(), "{:?}", i.report);
    assert_eq!(r.ns.forwards[0].external, 8080);
    assert_eq!(r.ns.routes.len() + usize::from(!r.ns.gateway.is_empty()), 1);
    assert_eq!(r.ns.dhcp_servers[0].pool_start, "192.168.10.100");
    assert_eq!(r.ns.dhcp_servers[0].iface, format!("{}.10", mine.iface.name));
    // Accessportarna fick varsin dator.
    let sw = node(t, "SW1");
    let access: Vec<VlanMode> = t
        .links_of(sw.id)
        .map(|l| l.ends_for(sw.id).unwrap().0.iface.vlan.clone())
        .collect();
    assert!(access.contains(&VlanMode::Access(10)) && access.contains(&VlanMode::Access(20)));
    assert_eq!(t.nodes.iter().filter(|n| n.kind == NodeKind::Pc).count(), 3);
    let secured = t
        .links_of(sw.id)
        .find_map(|l| l.ends_for(sw.id).unwrap().0.iface.port_security.clone())
        .unwrap();
    assert_eq!(secured.max_macs, 2);
    let report = i.report.lines().join("\n");
    for want in [
        "SNMP-community",
        "lösenord eller hash",
        "spanning-tree portfast",
        "interface Vlan1",
    ] {
        assert!(report.contains(want), "{want} saknas:\n{report}");
    }
    // Access-listorna och bindningen följer med i stället för att stå i rapporten.
    for gone in ["access-group", "access-list 1", "deny   ip any any"] {
        assert!(!report.contains(gone), "{gone} finns:\n{report}");
    }
    let lists: Vec<(&str, usize)> =
        r.ns.acls
            .iter()
            .map(|a| (a.name.as_str(), a.entries.len()))
            .collect();
    assert_eq!(lists, [("1", 1), ("INKOMMANDE", 2)], "{report}");
    assert_eq!(r.ns.nat_list, "1");
    assert_eq!(r.ns.acl_bind.len(), 1, "{:?}", r.ns.acl_bind);
    assert_eq!(
        (r.ns.acl_bind[0].out, r.ns.acl_bind[0].acl.as_str()),
        (false, "INKOMMANDE")
    );
    assert!(!report.contains("duplex auto"), "{report}");
}

#[test]
fn ipv6_access_listor_fran_cisco() {
    let r1 = "hostname r1\n!\nipv6 unicast-routing\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.252\n ipv6 address 2001:db8:1::1/64\n ipv6 traffic-filter WEBB6 in\n!\nipv6 access-list WEBB6\n permit tcp any host 2001:db8:2::10 eq www sequence 20\n deny ipv6 any any log\n!\nend\n";
    let r2 = "hostname r2\n!\ninterface GigabitEthernet0/0\n ip address 10.0.0.2 255.255.255.252\n!\nend\n";
    let files = [
        ("r1.cfg".to_string(), r1.to_string()),
        ("r2.cfg".to_string(), r2.to_string()),
    ];
    let i = import(&files).unwrap();
    let report = i.report.lines().join("\n");
    let r = node(&i.topo, "r1");
    let a = &r.ns.acls6[0];
    assert_eq!(
        a.entries.iter().map(|e| e.line()).collect::<Vec<_>>(),
        [
            "20 permit tcp any host 2001:db8:2::10 eq 80",
            "30 deny ipv6 any any log"
        ],
        "{report}"
    );
    assert_eq!(r.ns.acl6_bind[0].acl, "WEBB6", "{report}");
}

#[test]
fn l3_switchar_med_hsrp() {
    let i = fixture("hsrp");
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    for (sw, r, prio) in [("DSW1", "DSW1-l3", 110), ("DSW2", "DSW2-l3", 100)] {
        assert_eq!(node(t, sw).kind, NodeKind::Switch);
        assert!(node(t, sw).switch.stp && node(t, sw).switch.rstp);
        let router = node(t, r);
        assert_eq!(router.kind, NodeKind::Router);
        assert!(router.ns.vrrp.is_empty());
        let v: Vec<(&str, u16, u8, &str, bool, bool)> = router
            .ns
            .hsrp
            .iter()
            .map(|g| {
                (
                    g.iface.as_str(),
                    g.group,
                    g.priority,
                    g.address.as_str(),
                    g.preempt,
                    g.v2,
                )
            })
            .collect();
        assert_eq!(
            v,
            [
                ("eth0.10", 10, prio, "10.0.10.1/24", true, true),
                ("eth0.20", 20, prio, "10.0.20.1/24", true, true)
            ],
            "{:?}",
            i.report
        );
        let ospf = router.ns.routing.ospf.as_ref().unwrap();
        assert!(ospf.ifaces.iter().any(|o| o.iface == "eth0.10" && o.passive));
        assert_eq!(cables(t, sw, r).len(), 1);
    }
    assert_eq!(cables(t, "DSW1", "DSW2").len(), 1);
    assert_eq!(cables(t, "DSW1", "ACC1").len(), 1);
    assert_eq!(cables(t, "DSW2", "ACC1").len(), 1);
    assert_eq!(t.nodes.iter().filter(|n| n.kind == NodeKind::Pc).count(), 2);
}

#[test]
fn ospf_och_bgp_med_cdp_och_lldp() {
    let i = fixture("edge");
    let t = &i.topo;
    no_secrets(&i);
    no_errors(t);
    assert_eq!(cables(t, "EDGE", "CORE").len(), 1);
    // Grannen utan inställning finns med som en tom router.
    assert_eq!(node(t, "ISP-PE").kind, NodeKind::Router);
    assert_eq!(cables(t, "EDGE", "ISP-PE").len(), 1);
    let e = node(t, "EDGE");
    let bgp = e.ns.routing.bgp.as_ref().unwrap();
    assert_eq!((bgp.asn, bgp.router_id.as_str()), (65010, "10.255.0.1"));
    assert_eq!(bgp.neighbors[0].remote_as, 64496);
    assert!(bgp.neighbors[0].password.is_empty());
    assert_eq!(bgp.networks, ["10.0.0.0/8"]);
    let ospf = e.ns.routing.ospf.as_ref().unwrap();
    assert!(ospf.default_originate);
    assert_eq!(ospf.ifaces[0].cost, 10);
    assert_eq!(e.ns.routes[0].dest, "192.0.2.0/24");
    let core = node(t, "CORE");
    assert_eq!(core.ns.dhcp_relay.as_ref().unwrap().server, "10.20.0.5");
    let report = i.report.lines().join("\n");
    for want in [
        "Loopback0",
        "route-map UT out",
        "set as-path prepend",
        "address-family vpnv4",
        "Null0",
        "banner",
    ] {
        assert!(report.contains(want), "{want} saknas:\n{report}");
    }
    assert!(!report.contains("FALSK"));
}

#[test]
fn granser_och_skrap() {
    assert!(import(&[]).is_err());
    assert!(import(&[("x".into(), "hej\n".into())]).is_err());
    assert!(import(&[("x".into(), "a".repeat(MAX_BYTES + 1))]).is_err());
    let many: String = (0..300).map(|i| format!("hostname r{i}\nend\n")).collect();
    let i = import(&[("x".into(), many)]).unwrap();
    assert_eq!(i.topo.nodes.len(), parse::MAX_DEVICES);
    let wide = format!(
        "hostname a\n{}",
        (0..2000)
            .map(|i| format!(
                "interface Gi0/{i}\n ip address 10.{}.{}.1 255.255.255.0\n",
                i / 250,
                i % 250
            ))
            .collect::<String>()
    );
    assert!(import(&[("x".into(), wide)]).unwrap().topo.links.len() <= 500);
}

/// Avhuggen och slumpad indata får inte ge panik.
#[test]
fn avhuggen_och_slumpad_indata() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cisco");
    let mut whole = String::new();
    for sub in ["stick", "hsrp", "edge"] {
        let mut files: Vec<_> = std::fs::read_dir(dir.join(sub))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        for f in files {
            whole.push_str(&std::fs::read_to_string(f).unwrap());
        }
    }
    let run = |text: String| {
        let _ = import(&[("x".into(), text)]);
    };
    for at in (0..whole.len())
        .step_by(97)
        .filter(|&a| whole.is_char_boundary(a))
    {
        run(whole[..at].to_string());
    }
    // En enkel generator med fast frö, så att ett fel går att upprepa.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    let lines: Vec<&str> = whole.lines().collect();
    let junk = [
        "hostname",
        " ",
        "!",
        "^C",
        "?",
        "|",
        "#",
        "/",
        ".",
        "0",
        "99999999999",
        "ip",
        "address",
        "vlan",
        "1-4094",
        "interface",
        "Gi0/0.99999",
        "Vlan0",
        "standby",
        "255.255.255.255",
        "router",
        "no",
        "channel-group",
        "å",
    ];
    for _ in 0..150 {
        let mut out = String::from("hostname z\n");
        for _ in 0..next(80) + 1 {
            let mut line = lines[next(lines.len())].to_string();
            for _ in 0..next(3) {
                let cut = next(line.len() + 1);
                if line.is_char_boundary(cut) {
                    line.insert_str(cut, junk[next(junk.len())]);
                }
            }
            out.push_str(&line);
            out.push('\n');
        }
        run(out);
    }
}

/// Det som `show running-config` skriver blir samma ritning igen.
#[test]
fn nalabbs_egen_utskrift_ger_samma_ritning() {
    let start = fixture("stick").topo;
    let hsrp = fixture("hsrp").topo;
    let templates: Vec<Topology> = [
        "01b",
        "stp",
        "vrrp",
        "ospf",
        "bgp",
        "bond",
        "portsecurity",
        "dhcp",
        "span",
    ]
    .iter()
    .filter_map(|id| crate::templates::all().into_iter().find(|t| t.id == *id))
    .map(|t| (t.build)())
    .collect();
    for t in [start, hsrp].into_iter().chain(templates) {
        let config: String = t
            .nodes
            .iter()
            .filter(|n| crate::ios::has_cli(n.kind))
            .map(|n| crate::ios::running_config(&t, n.id) + "\n")
            .collect();
        let back = import(&[("nat".into(), config.clone())]).unwrap();
        assert_eq!(picture(&back.topo), picture(&t), "{config}\n{:?}", back.report);
    }
}

/// Det som `show running-config` bär, oberoende av nummer och placering.
/// Datorernas egna adresser och tjänster finns inte i utskriften.
fn picture(t: &Topology) -> Vec<String> {
    let mut out = Vec::new();
    let cli = |id| t.node(id).is_some_and(|n| crate::ios::has_cli(n.kind));
    for n in t.nodes.iter().filter(|n| cli(n.id)) {
        let mut ns = n.ns.clone();
        if let Some(o) = &mut ns.routing.ospf {
            o.ifaces.sort_by_key(|i| i.iface.clone());
        }
        let mut vrrp = ns.vrrp.clone();
        vrrp.sort_by_key(|v| (v.iface.clone(), v.vrid));
        let mut hsrp = ns.hsrp.clone();
        hsrp.sort_by_key(|g| (g.iface.clone(), g.group));
        out.push(format!(
            "{} {:?} forward={} gw={} routes={:?} nat={} fwd={:?} dhcp={:?} relay={:?} ntp={:?} routing={} vrrp={vrrp:?} hsrp={hsrp:?}",
            n.name,
            n.kind,
            ns.forwarding && !n.kind.is_switch(),
            ns.gateway,
            ns.routes,
            ns.nat_iface,
            ns.forwards,
            ns.dhcp_servers,
            ns.dhcp_relay,
            ns.ntp_servers,
            // Tom area är area 0.
            format!("{:?}", ns.routing).replace("area: \"0\"", "area: \"\""),
        ));
        out.push(format!(
            "{} stp={} rstp={} prio={:?}",
            n.name, n.switch.stp, n.switch.rstp, n.switch.priority
        ));
    }
    for l in &t.links {
        // En kabel mellan två datorer syns inte i någon utskrift.
        if !cli(l.a.node) && !cli(l.b.node) {
            continue;
        }
        let mut ends: Vec<String> = [&l.a, &l.b]
            .iter()
            .map(|e| {
                let name = t.node(e.node).map(|n| n.name.clone()).unwrap_or_default();
                if !cli(e.node) {
                    return name;
                }
                let i = &e.iface;
                let subs: Vec<(u16, &Vec<String>)> = i.vlans.iter().map(|v| (v.vid, &v.addrs)).collect();
                format!(
                    "{name} {} {:?} {subs:?} {:?} {:?} {} {:?} {}",
                    i.name, i.addrs, i.vlan, i.native_vlan, i.up, i.port_security, i.description
                )
            })
            .collect();
        ends.sort();
        out.push(format!("{ends:?} bond={:?}", l.bond));
    }
    out.sort();
    out
}

#[test]
fn utskriften_av_en_l3_switch_med_route_map_gar_att_lasa_in() {
    let mut t = crate::model::Topology::default();
    let sw = t.add_node(crate::model::NodeKind::Switch, [0.0, 200.0]);
    let pc = t.add_node(crate::model::NodeKind::Pc, [200.0, 200.0]);
    t.add_link(pc, sw);
    let mut s = crate::ios::Session::new(sw);
    for line in [
        "enable",
        "conf t",
        "vlan 10",
        "name Kontor",
        "interface vlan 10",
        "ip address 10.10.0.1 255.255.255.0",
        "route-map R permit 10",
        "set ip next-hop 10.10.0.5",
        "interface vlan 10",
        "ip policy route-map R",
    ] {
        let ctx = crate::ios::Context {
            topo: &t,
            built: None,
        };
        if let crate::ios::Reply::Edits { edits, .. } = s.execute(ctx, line).unwrap() {
            t = crate::ios::apply(&t, &edits, "").unwrap().0;
        }
    }
    let config: String = t
        .nodes
        .iter()
        .filter(|n| crate::ios::has_cli(n.kind))
        .map(|n| crate::ios::running_config(&t, n.id) + "\n")
        .collect();
    let back = import(&[("nat".into(), config.clone())]).unwrap();
    assert_eq!(picture(&back.topo), picture(&t), "{config}\n{:?}", back.report);
    let node =
        |t: &crate::model::Topology, name: &str| t.nodes.iter().find(|n| n.name == name).cloned().unwrap();
    let router = format!("{}-l3", node(&t, &t.node(sw).unwrap().name).name);
    let (a, b) = (node(&t, &router), node(&back.topo, &router));
    assert_eq!(a.ns.route_maps, b.ns.route_maps, "{config}\n{:?}", back.report);
    assert_eq!(a.ns.ip_policy, b.ns.ip_policy, "{config}\n{:?}", back.report);
    let name = &t.node(sw).unwrap().name;
    assert_eq!(node(&back.topo, name).switch.vlan_names[&10], "Kontor");
}

#[test]
fn natatkomst_pa_portar_foljer_med() {
    let dir = std::env::temp_dir().join(format!("natlabb-nac-import-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("sw1.txt");
    std::fs::write(
        &file,
        "hostname sw1\n!\ninterface GigabitEthernet0/1\n switchport mode access\n \
         authentication port-control auto\n dot1x pae authenticator\n mab\n \
         authentication event no-response action authorize vlan 99\n \
         authentication event fail action authorize vlan 98\n!\nend\n",
    )
    .unwrap();
    let got = load(std::slice::from_ref(&file));
    std::fs::remove_dir_all(&dir).unwrap();
    let got = got.unwrap();
    let sw = node(&got.topo, "sw1");
    let port = got
        .topo
        .links_of(sw.id)
        .find_map(|l| l.ends_for(sw.id).filter(|(m, _)| m.iface.dot1x))
        .map(|(m, _)| m.iface.clone())
        .unwrap_or_else(|| panic!("ingen port med 802.1X: {:?}", got.report.lines()));
    let nac = port.nac.unwrap();
    assert!(nac.mab);
    assert_eq!((nac.guest_vlan, nac.fail_vlan), (Some(99), Some(98)));
}

#[test]
fn eigrp_foljer_med_med_granssnittens_varden() {
    let dir = std::env::temp_dir().join(format!("natlabb-eigrp-import-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("r1.txt");
    std::fs::write(
        &file,
        "hostname r1\n!\ninterface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n \
         delay 100\n bandwidth 1000\n ip hello-interval eigrp 10 2\n ip hold-time eigrp 10 6\n!\n\
         interface GigabitEthernet0/1\n ip address 10.1.0.1 255.255.255.0\n!\n\
         router eigrp 10\n network 10.0.0.0\n passive-interface GigabitEthernet0/1\n \
         eigrp router-id 1.1.1.1\n no auto-summary\n redistribute static\n!\nend\n",
    )
    .unwrap();
    let got = load(std::slice::from_ref(&file));
    std::fs::remove_dir_all(&dir).unwrap();
    let got = got.unwrap();
    let e = node(&got.topo, "r1")
        .ns
        .eigrp
        .clone()
        .unwrap_or_else(|| panic!("ingen EIGRP: {:?}", got.report.lines()));
    assert_eq!((e.asn, e.router_id.as_str()), (10, "1.1.1.1"));
    assert_eq!(e.networks, ["10.0.0.0"]);
    assert_eq!((e.passive.len(), e.redistribute_static), (1, true), "{e:?}");
    let i = e
        .ifaces
        .first()
        .unwrap_or_else(|| panic!("{:?}", got.report.lines()));
    assert_eq!((i.delay, i.bandwidth, i.hello, i.hold), (100, 1000, 2, 6));
}
