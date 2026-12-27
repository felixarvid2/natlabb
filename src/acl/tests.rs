use std::net::Ipv4Addr;

use super::*;
use crate::model::{NodeKind, Topology};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn list(extended: bool, lines: &[&str]) -> Acl {
    let mut a = Acl {
        name: if extended { "101" } else { "1" }.into(),
        extended,
        entries: vec![],
    };
    for l in lines {
        a.insert(parse_entry(l, extended).unwrap()).unwrap();
    }
    a
}

#[test]
fn raderna_tolkas_och_skrivs_likadant() {
    for (line, extended) in [
        ("permit any", false),
        ("deny host 10.0.0.1 log", false),
        ("permit 10.0.0.0 0.0.0.255", false),
        ("permit ip any any", true),
        (
            "deny tcp 10.0.0.0 0.255.0.255 gt 1023 host 10.0.1.5 eq 80 443",
            true,
        ),
        ("permit udp any range 1000 2000 any neq 53", true),
        ("permit tcp any eq 80 10.0.2.0 0.0.0.255 established", true),
        ("permit icmp any any echo", true),
        ("deny icmp any any host-unreachable log", true),
        ("permit ospf any any", true),
        ("permit 132 any any", true),
        ("permit udp any any dscp ef", true),
        ("remark webben utifran", true),
    ] {
        let e = parse_entry(line, extended).unwrap_or_else(|x| panic!("{line}: {x}"));
        assert_eq!(e.body(extended), line);
    }
    // Namn på portar, standard utan wildcard och radnummer.
    let e = parse_entry("15 permit tcp any any eq www", true).unwrap();
    assert_eq!(e.line(true), "15 permit tcp any any eq 80");
    assert_eq!(
        parse_entry("permit 10.0.0.5", false).unwrap().body(false),
        "permit host 10.0.0.5"
    );
}

#[test]
fn felaktiga_rader_nekas() {
    for (line, extended) in [
        ("", true),
        ("allow any", false),
        ("permit 10.0.0.300", false),
        ("permit tcp any", true),
        ("permit tcp 10.0.0.0 any", true),
        ("permit ip any eq 80 any", true),
        ("permit tcp any eq any", true),
        ("permit tcp any any range 90 80", true),
        ("permit tcp any any gt 65535", true),
        ("permit udp any any established", true),
        ("permit tcp any any dscp 64", true),
        ("permit ip any any \"; drop", true),
        ("remark", true),
        ("0 permit any", false),
        ("permit any extra", false),
    ] {
        assert!(parse_entry(line, extended).is_err(), "{line}");
    }
}

#[test]
fn matchningen_foljer_ordningen_och_slutar_med_neka() {
    let a = list(
        true,
        &[
            "deny tcp host 10.0.1.66 any eq 80",
            "permit tcp 10.0.1.0 0.0.0.255 host 10.0.2.10 eq 80 443",
            "permit tcp host 10.0.2.10 10.0.1.0 0.0.0.255 established",
        ],
    );
    let p = |src: &str, dst: &str, dport| Packet::ports(6, ip(src), 40000, ip(dst), dport);
    assert_eq!(
        a.check(&p("10.0.1.10", "10.0.2.10", 443)),
        Hit {
            permit: true,
            seq: Some(20)
        }
    );
    assert_eq!(
        a.check(&p("10.0.1.66", "10.0.2.10", 80)),
        Hit {
            permit: false,
            seq: Some(10)
        }
    );
    assert_eq!(
        a.check(&p("10.0.1.10", "10.0.2.10", 22)),
        Hit {
            permit: false,
            seq: None
        }
    );
    let mut back = p("10.0.2.10", "10.0.1.10", 40000);
    assert!(!a.permits(&back));
    back.ack_or_rst = true;
    assert!(a.permits(&back));
    // En standardlista tittar bara på källan, och en tom lista släpper allt.
    let s = list(false, &["permit 10.0.0.0 0.0.254.255"]);
    assert!(s.permits(&Packet::icmp(ip("10.0.2.9"), ip("1.1.1.1"), 8)));
    assert!(!s.permits(&Packet::icmp(ip("10.0.3.9"), ip("1.1.1.1"), 8)));
    assert!(list(false, &["remark tom"]).permits(&Packet::icmp(ip("10.0.3.9"), ip("1.1.1.1"), 8)));
}

#[test]
fn radnummer() {
    let mut a = list(false, &["permit host 10.0.0.1", "permit host 10.0.0.2"]);
    assert_eq!(a.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [10, 20]);
    a.insert(parse_entry("15 deny any", false).unwrap()).unwrap();
    assert_eq!(a.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [10, 15, 20]);
    assert!(a.insert(parse_entry("15 permit any", false).unwrap()).is_err());
    a.resequence(100, 5).unwrap();
    assert_eq!(
        a.entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [100, 105, 110]
    );
    assert!(a.resequence(MAX_SEQ, 10).is_err());
    assert!(a.resequence(0, 10).is_err());
    assert!(number_kind("42") == Some(Ok(false)) && number_kind("2001") == Some(Ok(true)));
    assert!(number_kind("500").unwrap().is_err() && number_kind("WEB").is_none());
    assert!(name_ok("WEB-IN_2.v") && !name_ok("a b") && !name_ok("x\"y") && !name_ok(""));
}

/// r1 mellan två datorer, med listan `acl` in på eth0.
fn lab(acl: Acl, out: bool, iface: &str) -> Topology {
    let mut t = Topology::default();
    let r = t.add_node(NodeKind::Router, [0.0, 0.0]);
    for (i, net) in ["10.0.1", "10.0.2"].iter().enumerate() {
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let l = t.add_link(r, pc);
        let l = t.link_mut(l).unwrap();
        l.a.iface.name = format!("eth{i}");
        l.a.iface.addrs = vec![format!("{net}.1/24")];
        l.b.iface.addrs = vec![format!("{net}.10/24")];
    }
    let n = t.node_mut(r).unwrap();
    n.ns.acl_bind = vec![AclBind {
        iface: iface.into(),
        out,
        acl: acl.name.clone(),
    }];
    n.ns.acls = vec![acl];
    t
}

fn router(t: &Topology) -> &crate::model::Node {
    t.nodes.iter().find(|n| n.kind == NodeKind::Router).unwrap()
}

#[test]
fn nft_for_in_och_ut() {
    let a = list(
        true,
        &[
            "permit tcp 10.0.1.0 0.0.0.255 any eq 80",
            "deny ip 10.0.0.1 0.255.0.0 any log",
        ],
    );
    let t = lab(a.clone(), false, "eth0");
    let s = script(&t, router(&t));
    assert!(s.starts_with("add table ip natlabb_acl\ndelete table ip natlabb_acl\ntable ip natlabb_acl {\n"));
    for want in [
        "counter c.101.10 {",
        "counter c.101.deny {",
        "ip saddr 10.0.1.0/24 tcp dport { 80 } counter name \"c.101.10\" return",
        "ip saddr & 255.0.255.255 == 10.0.0.1 log prefix \"natlabb acl 101 20 \" counter name \"c.101.20\" reject with icmp type admin-prohibited",
        "type filter hook prerouting priority -350; policy accept;",
        "iifname \"eth0\" jump in0",
    ] {
        assert!(s.contains(want), "{want} saknas:\n{s}");
    }
    assert!(!s.contains("chain forward"), "{s}");

    let t = lab(a, true, "eth1");
    let s = script(&t, router(&t));
    for want in [
        "oifname \"eth1\" meta mark set meta mark | 0x40000000",
        "oifname \"eth1\" jump pre0",
        "oifname \"eth1\" meta mark & 0x40000000 != 0x0 jump out0",
        "oifname \"eth1\" meta mark set meta mark & 0xbfffffff",
        "counter name \"c.101.deny\" drop",
        "ip saddr 10.0.1.0/24 tcp dport { 80 } return",
    ] {
        assert!(s.contains(want), "{want} saknas:\n{s}");
    }
}

#[test]
fn ut_efter_nat_provar_den_oversatta_adressen() {
    let a = list(true, &["permit ip host 10.0.2.1 any"]);
    let mut t = lab(a, true, "eth1");
    let id = router(&t).id;
    let n = t.node_mut(id).unwrap();
    n.ns.nat_iface = "eth1".into();
    n.ns.nat_list = "1".into();
    n.ns.acls.push(list(false, &["permit 10.0.1.0 0.0.0.255"]));
    let s = script(&t, router(&t));
    // Förutsägelsen för NAT:ade paket har ingen källa kvar: raden matchar routerns adress.
    assert!(s.contains("chain nat0 {\n    return\n"), "{s}");
    assert!(s.contains("ip saddr 10.0.1.0/24 goto nat0\n    goto pre0"), "{s}");
    let nat = crate::nat::table(router(&t));
    assert!(
        nat.contains("ip saddr 10.0.1.0/24 masquerade") && nat.contains("jump natlist"),
        "{nat}"
    );
    // Utan lista, eller med en lista som saknas, som förut.
    t.node_mut(id).unwrap().ns.nat_list = "9".into();
    let nat = crate::nat::table(router(&t));
    assert!(
        nat.contains("oifname \"eth1\" masquerade") && !nat.contains("natlist"),
        "{nat}"
    );
}

#[test]
fn varningarna() {
    let has = |t: &Topology, part: &str| {
        let p = problems(t, router(t));
        assert!(p.iter().any(|m| m.contains(part)), "{part}: {p:?}");
    };
    let a = list(true, &["permit ip any any", "deny ip any any"]);
    let mut t = lab(a, false, "eth0");
    has(&t, "rad 20 träffar aldrig");
    let id = router(&t).id;
    t.node_mut(id).unwrap().ns.acls.push(list(false, &["remark tom"]));
    has(&t, "används inte");
    has(&t, "inga regler");
    let n = t.node_mut(id).unwrap();
    n.ns.acl_bind.push(AclBind {
        iface: "eth7".into(),
        out: true,
        acl: "FINNS-EJ".into(),
    });
    n.ns.nat_list = "77".into();
    has(&t, "finns ingen access-lista");
    has(&t, "inte finns på");
    has(&t, "NAT i");
    // Det dolda nekandet stoppar routing och DHCP.
    let mut t = lab(list(true, &["permit tcp any any eq 80"]), false, "eth0");
    let id = router(&t).id;
    let n = t.node_mut(id).unwrap();
    n.ns.routing.ospf = Some(crate::frr::Ospf {
        ifaces: vec![crate::frr::OspfIface {
            iface: "eth0".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    n.ns.dhcp_relay = Some(crate::model::DhcpRelay {
        ifaces: vec!["eth0".into()],
        server: "10.0.2.10".into(),
    });
    has(&t, "stoppar OSPF");
    has(&t, "stoppar DHCP");
}

#[test]
fn raknarna_tolkas() {
    let text = "table ip natlabb_acl {\n\tcounter c.WEB.v2.10 {\n\t\tpackets 3 bytes 252\n\t}\n\tcounter c.101.deny {\n\t\tpackets 7 bytes 1\n\t}\n\tchain in0 {\n\t\tcounter name \"c.101.deny\" drop\n\t}\n}\n";
    assert_eq!(
        parse_counters(text),
        [
            Counter {
                acl: "WEB.v2".into(),
                seq: Some(10),
                packets: 3
            },
            Counter {
                acl: "101".into(),
                seq: None,
                packets: 7
            },
        ]
    );
    let a = list(true, &["permit ip any any"]);
    let shown = show_text(
        &[a],
        &[Counter {
            acl: "101".into(),
            seq: Some(10),
            packets: 4,
        }],
    );
    assert_eq!(
        shown,
        [
            "Extended IP access list 101",
            "    10 permit ip any any (4 matches)"
        ]
    );
}

#[test]
fn gamla_labbfiler_far_inga_nya_falt() {
    let t = lab(list(false, &["permit any"]), false, "eth0");
    let mut plain = t.clone();
    let id = router(&t).id;
    let n = plain.node_mut(id).unwrap();
    n.ns.acls.clear();
    n.ns.acl_bind.clear();
    let json = plain.to_json().unwrap();
    assert!(!json.contains("acl") && !json.contains("nat_list"), "{json}");
    assert_eq!(script(&plain, router(&plain)), "");
    let back = Topology::from_json(&t.to_json().unwrap()).unwrap();
    assert_eq!(back.nodes, t.nodes);
}

#[test]
fn ipv6_raderna_tolkas_och_skrivs_likadant() {
    use super::v6::parse_entry;
    for line in [
        "permit tcp 2001:db8:1::/64 host 2001:db8:2::10 eq 80 443",
        "permit tcp any any established",
        "deny icmp any any nd-na",
        "permit icmp host fe80::1 any echo-request",
        "deny udp any range 1000 2000 2001:db8::/32 dscp ef log",
        "permit ipv6 any any",
        "remark bara webben",
    ] {
        assert_eq!(parse_entry(line).unwrap().body(), line);
    }
    // IOS skriver radnumret sist eller med `sequence` först.
    for line in [
        "15 permit ipv6 any any",
        "sequence 15 permit ipv6 any any",
        "permit ipv6 any any sequence 15",
    ] {
        assert_eq!(parse_entry(line).unwrap().line(), "15 permit ipv6 any any");
    }
    // Bitar utanför prefixet tas bort.
    assert_eq!(
        parse_entry("permit ipv6 2001:db8::1/64 any").unwrap().body(),
        "permit ipv6 2001:db8::/64 any"
    );
    for line in [
        "permit ip any any",
        "permit ipv6 10.0.0.0/8 any",
        "permit ipv6 2001:db8::1 any",
        "permit ipv6 2001:db8::/129 any",
        "permit udp any any established",
        "permit ipv6 any any eq 80",
    ] {
        assert!(parse_entry(line).is_err(), "{line}");
    }
}

fn list6(lines: &[&str]) -> super::v6::Acl6 {
    let mut a = super::v6::Acl6 {
        name: "SEX".into(),
        entries: Vec::new(),
    };
    for l in lines {
        a.insert(super::v6::parse_entry(l).unwrap()).unwrap();
    }
    a
}

#[test]
fn ipv6_slappar_grannfragorna_fore_det_dolda_nekandet() {
    use super::v6::Packet6;
    let (a, b) = (
        "2001:db8:1::10".parse().unwrap(),
        "2001:db8:2::10".parse().unwrap(),
    );
    let l = list6(&["permit tcp any any eq 80"]);
    assert!(l.check(&Packet6::ports(6, a, 5000, b, 80)).permit);
    let echo = l.check(&Packet6::icmp(a, b, 128));
    assert_eq!((echo.permit, echo.seq), (false, None));
    for nd in [135, 136] {
        assert!(l.check(&Packet6::icmp(a, b, nd)).permit);
    }
    // En egen deny går före det underförstådda tillståndet.
    let l = list6(&["deny icmp any any nd-ns"]);
    assert!(!l.check(&Packet6::icmp(a, b, 135)).permit);
    assert!(list6(&[]).check(&Packet6::icmp(a, b, 128)).permit);
}

#[test]
fn ipv6_nft_for_in_och_ut() {
    let mut t = lab(list(true, &["permit ip any any"]), false, "eth0");
    let n = t.nodes.iter_mut().find(|n| n.kind == NodeKind::Router).unwrap();
    n.ns.acls6 = vec![list6(&[
        "deny icmp 2001:db8:1::/64 any echo-request log",
        "permit tcp any host 2001:db8:2::10 eq 80",
    ])];
    let bind = |out: bool, iface: &str| AclBind {
        iface: iface.into(),
        out,
        acl: "SEX".into(),
    };
    n.ns.acl6_bind = vec![bind(false, "eth0"), bind(true, "eth1")];
    let s = script(&t, router(&t));
    for want in [
        "table ip natlabb_acl {",
        "table ip6 natlabb_acl {",
        "ip6 saddr 2001:db8:1::/64 meta l4proto 58 icmpv6 type 128 log prefix \"natlabb acl SEX 10 \" counter name \"c.SEX.10\" reject with icmpv6 type admin-prohibited",
        "ip6 daddr 2001:db8:2::10 tcp dport { 80 } counter name \"c.SEX.20\" return",
        "icmpv6 type { 135, 136 } return",
        "iifname \"eth0\" jump in0",
        "oifname \"eth1\" jump pre1",
        "counter name \"c.SEX.deny\" drop",
    ] {
        assert!(s.contains(want), "{want} saknas:\n{s}");
    }
    // Den tömda familjens tabell tas bort av ändringen.
    assert!(super::delete_script(true).contains("delete table ip6 natlabb_acl"));
    assert!(!super::delete_script(false).contains("ip6"));
}
