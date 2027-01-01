//! Adresser, VLAN, rutter och UDP-portar mot ett låtsat byggt nät. Varje kommando går genom
//! `allow`, som i programmet.

use std::sync::Mutex;

use super::*;
use crate::model::Service;

fn out(code: i32, stdout: &str) -> Output {
    Output {
        code: Some(code),
        stdout: stdout.into(),
        stderr: String::new(),
    }
}

/// Provar ett enda mål mot ett nät där `answer` svarar (kommandot som en rad).
fn ask(t: &Topology, check: Check, answer: impl Fn(&str) -> Output + Sync) -> Outcome {
    let mut t = t.clone();
    t.tests.clear();
    add(&mut t, "", check).unwrap();
    let run_it = |argv: &[String], _| {
        crate::allow::check(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        answer(&argv.join(" "))
    };
    let net = Net::Built {
        applied: &t,
        run: &run_it,
    };
    let opts = Options {
        retry: Duration::ZERO,
    };
    run(&t, None, &net, opts).remove(0)
}

fn net_part(o: &Outcome) -> &Part {
    o.net.as_ref().unwrap()
}

/// pc1 (DHCP) och pc2 (10.0.0.2) i en switch, pc1:s port i VLAN 10. r1 har en rutt.
fn lab(kind: NodeKind) -> Topology {
    let mut t = Topology::default();
    let pc1 = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let pc2 = t.add_node(NodeKind::Pc, [0.0, 100.0]);
    let sw = t.add_node(kind, [100.0, 0.0]);
    for (id, name) in [(pc1, "pc1"), (pc2, "pc2"), (sw, "sw1")] {
        t.node_mut(id).unwrap().name = name.into();
    }
    for (pc, addr) in [(pc1, None), (pc2, Some("10.0.0.2/24"))] {
        let l = t.add_link(pc, sw);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = "eth0".into();
        link.b.iface.name = if pc == pc1 { "p1".into() } else { "p2".into() };
        link.b.iface.vlan = crate::model::VlanMode::Access(10);
        match addr {
            Some(a) => link.a.iface.addrs = vec![a.into()],
            None => link.a.iface.dhcp = true,
        }
    }
    t.node_mut(pc2).unwrap().ns.routes = vec![crate::model::Route {
        dest: "10.9.0.0/24".into(),
        via: "10.0.0.1".into(),
        ..Default::default()
    }];
    t
}

fn address(enhet: &str, nat: &str) -> Check {
    Check::Adress {
        enhet: enhet.into(),
        granssnitt: "eth0".into(),
        nat: nat.into(),
    }
}

#[test]
fn adressen_lases_i_enheten_och_dhcp_raknas() {
    let t = lab(NodeKind::Switch);
    let json = |ip: &str| {
        format!(
            r#"[{{"ifname":"lo","addr_info":[{{"local":"10.0.0.9","prefixlen":8}}]}},
               {{"ifname":"eth0","addr_info":[{{"family":"inet","local":"{ip}","prefixlen":24,"scope":"global"}}]}}]"#
        )
    };
    // DHCP: ritningen vet inte adressen, så nätet avgör.
    let o = ask(&t, address("pc1", "10.0.0.0/24"), |c| {
        assert_eq!(c, "ip netns exec pc1 ip -j addr show");
        out(0, &json("10.0.0.120"))
    });
    assert_eq!(
        (o.drawing.status, o.status),
        (Status::Oprovat, Status::Godkant),
        "{o:?}"
    );
    assert!(net_part(&o).why.contains("eth0 har 10.0.0.120/24"), "{o:?}");
    // En ändrad adress underkänns, och det som lästes står med.
    let o = ask(&t, address("pc2", "10.0.0.0/24"), |_| out(0, &json("10.7.7.7")));
    assert_eq!(o.status, Status::Underkant);
    assert!(net_part(&o).why.contains("10.7.7.7/24"), "{o:?}");
    // Går det inte att läsa blir det inte godkänt.
    for bad in [out(1, ""), out(0, "skräp")] {
        let o = ask(&t, address("pc2", "10.0.0.0/24"), |_| bad.clone());
        assert_eq!(net_part(&o).status, Status::Oprovat, "{o:?}");
    }
    // En switch har inga adresser.
    let o = ask(&t, address("sw1", "10.0.0.0/24"), |c| panic!("{c}"));
    assert_eq!(net_part(&o).status, Status::Oprovat);
}

fn vlan(v: u16) -> Check {
    Check::Vlan {
        enhet: "sw1".into(),
        port: "p1".into(),
        vlan: v,
    }
}

#[test]
fn vlan_lases_i_linuxbryggan() {
    let t = lab(NodeKind::Switch);
    let bridge = |vid: u16, filtering: u8| {
        move |c: &str| match c {
            "ip -j -d link show dev p1" => out(0, r#"[{"ifname":"p1","master":"sw1"}]"#),
            "ip -j -d link show dev sw1" => out(
                0,
                &format!(r#"[{{"linkinfo":{{"info_data":{{"vlan_filtering":{filtering}}}}}}}]"#),
            ),
            "bridge -j vlan show dev p1" => out(
                0,
                &format!(
                    r#"[{{"ifname":"p1","vlans":[{{"vlan":{vid},"flags":["PVID","Egress Untagged"]}}]}}]"#
                ),
            ),
            c => panic!("{c}"),
        }
    };
    let o = ask(&t, vlan(10), bridge(10, 1));
    assert_eq!(o.status, Status::Godkant, "{o:?}");
    assert!(net_part(&o).why.contains("VLAN 10 otaggat"), "{o:?}");
    let o = ask(&t, vlan(10), bridge(30, 1));
    assert_eq!(o.status, Status::Underkant);
    assert!(net_part(&o).why.contains("VLAN 30"), "{o:?}");
    // Utan VLAN-filter finns inget VLAN 10, vad tabellen än säger.
    assert_eq!(ask(&t, vlan(10), bridge(10, 0)).status, Status::Underkant);
    // Kravet på datorns sida gäller switchporten i andra änden.
    let from_pc = Check::Vlan {
        enhet: "pc1".into(),
        port: "eth0".into(),
        vlan: 10,
    };
    let o = ask(&t, from_pc, bridge(10, 1));
    assert_eq!(net_part(&o).status, Status::Godkant, "{o:?}");
    let o = ask(&t, vlan(10), |_| out(1, ""));
    assert_eq!(net_part(&o).status, Status::Oprovat);
}

#[test]
fn vlan_och_trunk_lases_i_open_vswitch() {
    let t = lab(NodeKind::OvsSwitch);
    let ovs = |tag: &'static str, trunks: &'static str| {
        move |c: &str| {
            if c == "ovs-vsctl port-to-br p1" {
                return out(0, "sw1\n");
            }
            assert!(c.starts_with("ovs-vsctl --format=json -- --columns="), "{c}");
            out(
                0,
                &format!(r#"{{"data":[["p1",{tag},{trunks},["set",[]]]],"headings":[]}}"#),
            )
        }
    };
    const NONE: &str = r#"["set",[]]"#;
    assert_eq!(ask(&t, vlan(10), ovs("10", NONE)).status, Status::Godkant);
    assert_eq!(ask(&t, vlan(10), ovs("11", NONE)).status, Status::Underkant);
    let trunk = Check::Trunk {
        enhet: "sw1".into(),
        port: "p1".into(),
        vlan: vec![10, 20],
    };
    let o = ask(&t, trunk.clone(), ovs(NONE, r#"["set",[10,20,30]]"#));
    assert_eq!(net_part(&o).status, Status::Godkant, "{o:?}");
    let o = ask(&t, trunk, ovs(NONE, "10"));
    assert_eq!(net_part(&o).status, Status::Underkant, "{o:?}");
}

#[test]
fn rutten_lases_med_protokoll_och_vrf() {
    let t = lab(NodeKind::Switch);
    let route = Check::Rutt {
        enhet: "pc2".into(),
        mal: "10.9.0.0/24".into(),
        via: "10.0.0.1".into(),
    };
    let table = |json: &'static str, get: Output| {
        move |c: &str| match c {
            "ip netns exec pc2 ip -j route show table all" => out(0, json),
            "ip netns exec pc2 ip -j route get 10.9.0.1" => get.clone(),
            c => panic!("{c}"),
        }
    };
    let ospf = r#"[{"dst":"10.9.0.0/24","gateway":"10.0.0.1","dev":"eth0","protocol":"ospf"}]"#;
    let o = ask(&t, route.clone(), table(ospf, out(2, "")));
    assert_eq!(o.status, Status::Godkant, "{o:?}");
    assert!(net_part(&o).why.contains("protokoll OSPF"), "{o:?}");
    let other = r#"[{"dst":"10.9.0.0/24","gateway":"10.0.0.7","dev":"eth0","protocol":"bgp"}]"#;
    let o = ask(&t, route.clone(), table(other, out(2, "")));
    assert_eq!(o.status, Status::Underkant);
    assert!(net_part(&o).why.contains("10.0.0.7 (BGP)"), "{o:?}");
    // En sämre rutt via rätt hopp räddar inte när en bättre går någon annanstans.
    let worse = r#"[{"dst":"10.9.0.0/24","gateway":"10.0.0.7","dev":"eth0"},
        {"dst":"10.9.0.0/24","gateway":"10.0.0.1","dev":"eth0","metric":20}]"#;
    let o = ask(&t, route.clone(), table(worse, out(2, "")));
    assert_eq!(o.status, Status::Underkant, "{o:?}");
    let via_default = out(0, r#"[{"dst":"10.9.0.1","gateway":"10.0.0.1","dev":"eth0"}]"#);
    let o = ask(&t, route.clone(), table("[]", via_default));
    assert_eq!(o.status, Status::Godkant, "{o:?}");
    assert!(net_part(&o).why.contains("ingen egen rutt"), "{o:?}");
    let o = ask(&t, route.clone(), table("[]", out(2, "")));
    assert_eq!(o.status, Status::Underkant);
    assert!(net_part(&o).why.contains("har ingen väg"), "{o:?}");
    assert_eq!(ask(&t, route, |_| out(1, "")).status, Status::Oprovat);
}

fn udp(till: &str, port: u16, ska: bool) -> Check {
    Check::Nar {
        fran: "pc1".into(),
        till: till.into(),
        port: Some(port),
        proto: Proto::Udp,
        byte: None,
        ska,
    }
}

/// pc1 har fast adress och pc2 har en DNS-server och en WireGuard-liknande tjänst.
fn udp_lab() -> Topology {
    let mut t = lab(NodeKind::Switch);
    t.links[0].a.iface.dhcp = false;
    t.links[0].a.iface.addrs = vec!["10.0.0.1/24".into()];
    let pc2 = t.nodes.iter_mut().find(|n| n.name == "pc2").unwrap();
    pc2.ns.services = vec![
        Service {
            kind: ServiceKind::Dns,
            ..Default::default()
        },
        Service {
            kind: ServiceKind::Snmp,
            ..Default::default()
        },
    ];
    t
}

/// Ett nät där `ss`, räknaren och `udp-prov` svarar som sagt. Skriver upp kommandona.
fn udp_net<'a>(
    listening: bool,
    word: &'a str,
    packets: Option<u64>,
    log: &'a Mutex<Vec<String>>,
) -> impl Fn(&str) -> Output + Sync + 'a {
    move |c: &str| {
        log.lock().unwrap().push(c.to_string());
        if c.contains(" ss -Hlnu") {
            let rows = "UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\nUNCONN 0 0 *:161 *:*\n";
            out(0, if listening { rows } else { "" })
        } else if c.contains(" udp-prov ") {
            out(0, &format!("{word}\n"))
        } else if c.contains(" nft -j list table inet natlabb_prov_") {
            let n = packets.unwrap_or(0);
            out(
                0,
                &format!(r#"{{"nftables":[{{"rule":{{"expr":[{{"counter":{{"packets":{n}}}}}]}}}}]}}"#),
            )
        } else if c.contains(" nft ") {
            out(if packets.is_some() { 0 } else { 1 }, "")
        } else if c.contains(" ip -o link ") {
            out(0, "2: eth0@if3: <BROADCAST,UP,LOWER_UP> mtu 1500\n")
        } else if c.contains(" ip -o addr ") {
            let ip = if c.contains("exec pc1 ") {
                "10.0.0.1"
            } else {
                "10.0.0.2"
            };
            out(0, &format!("2: eth0    inet {ip}/24 scope global eth0\n"))
        } else {
            panic!("{c}")
        }
    }
}

#[test]
fn udp_matningen_sager_vad_som_mattes_och_blir_aldrig_gront_av_tystnad() {
    let t = udp_lab();
    use Status::{Godkant, Oprovat, Underkant};
    for (port, ska, listening, word, packets, want, text) in [
        (53, true, true, "svar", Some(1), Godkant, "fick svar"),
        (
            53,
            true,
            true,
            "tyst",
            Some(2),
            Underkant,
            "inget svar kom tillbaka",
        ),
        (53, true, true, "tyst", Some(0), Underkant, "kom aldrig fram"),
        (161, true, true, "tyst", Some(2), Godkant, "kom fram till pc2"),
        (161, true, false, "stangd", Some(2), Underkant, "inget lyssnar"),
        (161, true, true, "tyst", None, Oprovat, "går inte att se"),
        (161, false, true, "tyst", Some(0), Godkant, "blockerad"),
        (161, false, true, "stangd", Some(0), Godkant, "blockerad"),
        (161, false, true, "tyst", Some(1), Underkant, "kom fram till"),
        (53, false, true, "svar", Some(0), Underkant, "kom fram till"),
        (161, false, true, "tyst", None, Oprovat, "gick inte att se"),
        (161, false, false, "tyst", Some(0), Oprovat, "tjänsten kör inte"),
        (999, false, true, "tyst", Some(0), Oprovat, "tjänsten kör inte"),
    ] {
        let log = Mutex::new(Vec::new());
        let o = ask(&t, udp("pc2", port, ska), udp_net(listening, word, packets, &log));
        let part = net_part(&o);
        assert_eq!(part.status, want, "{port} {ska} {word} {packets:?}: {part:?}");
        assert!(
            part.why.contains(text),
            "{port} {ska} {word} {packets:?}: {part:?}"
        );
        // Räknaren tas alltid bort igen.
        let log = log.into_inner().unwrap();
        let added = log.iter().filter(|c| c.contains("nft table inet")).count();
        let removed = log.iter().filter(|c| c.contains("nft delete table inet")).count();
        if packets.is_some() {
            assert_eq!(added, removed, "{log:?}");
        }
    }
}
