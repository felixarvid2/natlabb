use super::*;
use crate::model::{FirewallRule, LinkId, VlanMode};

/// Router på en pinne: `r1` eth0 till `sw1`, två datorer på switchen och en på
/// routerns eth1.
fn lab() -> Topology {
    let mut t = Topology::default();
    let ids: Vec<NodeId> = [
        (NodeKind::Router, "r1"),
        (NodeKind::Switch, "sw1"),
        (NodeKind::Pc, "pc1"),
        (NodeKind::Pc, "pc2"),
        (NodeKind::Pc, "pc3"),
    ]
    .iter()
    .map(|(k, name)| {
        let id = t.add_node(*k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.to_string();
        id
    })
    .collect();
    let mut cable = |a: usize, ai: &str, aa: Option<&str>, b: usize, bi: &str, ba: Option<&str>| {
        let l: LinkId = t.add_link(ids[a], ids[b]);
        let link = t.link_mut(l).unwrap();
        link.a.iface.name = ai.into();
        link.b.iface.name = bi.into();
        link.a.iface.addrs.extend(aa.map(String::from));
        link.b.iface.addrs.extend(ba.map(String::from));
    };
    cable(0, "eth0", Some("10.0.0.1/24"), 1, "v-r1", None);
    cable(2, "eth0", Some("10.0.0.11/24"), 1, "v-pc1", None);
    cable(3, "eth0", Some("10.0.0.12/24"), 1, "v-pc2", None);
    cable(4, "eth0", Some("10.0.1.10/24"), 0, "eth1", Some("10.0.1.1/24"));
    t
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// En kommandorad med ritningen den ändrar.
struct Cli {
    t: Topology,
    built: Option<Topology>,
    s: Session,
    reads: Vec<Vec<String>>,
    answer: fn(&[String]) -> Output,
}

impl Cli {
    fn new(name: &str) -> Cli {
        let t = lab();
        let s = Session::new(id(&t, name));
        Cli {
            built: Some(t.clone()),
            t,
            s,
            reads: Vec::new(),
            answer: |_| Err("inget svar".into()),
        }
    }

    /// Det som skulle visas för raden.
    fn run(&mut self, line: &str) -> String {
        let ctx = Context {
            topo: &self.t,
            built: self.built.as_ref(),
        };
        match self.s.execute(ctx, line) {
            Ok(Reply::Text(s)) => s,
            Ok(Reply::Edits { edits, note }) => match apply(&self.t, &edits, &note) {
                Ok((t, out)) => {
                    self.t = t;
                    out
                }
                Err(e) => e,
            },
            Ok(Reply::Show(show)) => {
                let (reads, answer) = (&mut self.reads, self.answer);
                show.run(&mut |a| {
                    reads.push(a.to_vec());
                    answer(a)
                })
            }
            Ok(Reply::Save) => "<spara>".into(),
            Ok(Reply::Enable) => "<enable>".into(),
            Ok(Reply::Accounting) => "<accounting>".into(),
            Ok(Reply::Close) => "<stäng>".into(),
            Err(f) => f.render(self.s.prompt(&self.t).len()),
        }
    }

    /// Kör raderna och kräver att ingen ger ett fel.
    fn ok(&mut self, lines: &str) -> &mut Cli {
        for line in lines.lines() {
            let out = self.run(line.trim());
            assert!(!out.contains('%') || out.contains("%Obs"), "{line}: {out}");
        }
        self
    }

    fn iface(&self, node: &str, name: &str) -> crate::model::Iface {
        let n = id(&self.t, node);
        self.t
            .links_of(n)
            .filter_map(|l| l.ends_for(n))
            .find(|(m, _)| m.iface.name == name)
            .map(|(m, _)| m.iface.clone())
            .unwrap()
    }

    fn node(&self, name: &str) -> &Node {
        self.t.node(id(&self.t, name)).unwrap()
    }
}

#[test]
fn losenord_doljs_i_ekot() {
    assert_eq!(
        masked(" neighbor 10.0.0.1 password hemlis"),
        " neighbor 10.0.0.1 password [dold]"
    );
    assert_eq!(
        masked("neighbor 10.0.0.1 pass a b"),
        "neighbor 10.0.0.1 pass [dold]"
    );
    assert_eq!(masked("show ip route"), "show ip route");
}

#[test]
fn lagen_och_prompten() {
    let mut c = Cli::new("r1");
    assert_eq!(c.s.prompt(&c.t), "r1>");
    assert!(c.run("show running-config").contains("Ogiltig"));
    c.ok("en\nconf t\nint gi 0/0");
    assert_eq!(c.s.prompt(&c.t), "r1(config-if)#");
    c.ok("exit");
    assert_eq!(c.s.prompt(&c.t), "r1(config)#");
    c.ok("int fa0/1\nend\ndisable");
    assert_eq!(c.s.prompt(&c.t), "r1>");
    assert_eq!(c.run("exit"), "<stäng>");
    c.ok("enable");
    assert_eq!(c.run("wr"), "<spara>");
    assert_eq!(c.run("copy run start"), "<spara>");
}

#[test]
fn forkortningar_fel_och_markor() {
    let mut c = Cli::new("r1");
    c.ok("en");
    c.built = None;
    assert!(c.run("sh ip int br").contains("inte byggt"));
    // Markören står under ordet som är fel, efter prompten "r1#".
    assert_eq!(
        c.run("show ip intx brief"),
        format!("{}^\n% Ogiltig inmatning vid markören.", " ".repeat(3 + 8))
    );
    assert!(c.run("show ip").contains("Ofullständigt"));
    assert!(c.run("show i").contains("Tvetydigt"), "{}", c.run("show i"));
    assert!(c.run("show vlan brief").contains("bara på en switch"));
    assert!(c.run("show flash").contains("Stöds inte"));
    assert!(c.run("reload").contains("Stöds inte"));
    c.ok("conf t");
    assert!(c.run("crypto isakmp policy 1").contains("Stöds inte"));
    assert!(c.run("enable password b").contains("Stöds inte"));
    assert_eq!(c.run("! en kommentar"), "");
}

#[test]
fn hjalp_och_tab() {
    let mut c = Cli::new("r1");
    c.ok("en");
    let help = c.run("?");
    assert!(help.contains("show") && help.contains("configure") && help.contains("ping"));
    assert_eq!(c.run("sh?"), "show");
    let help = c.run("show ip ?");
    assert!(help.contains("route") && help.contains("interface"), "{help}");
    assert!(!help.contains("snooping"), "bara på switchar: {help}");
    assert!(c.run("show version ?").contains("<cr>"));
    assert!(c.run("ping ?").contains("<host>"));
    let ctx = Context {
        topo: &c.t,
        built: None,
    };
    assert_eq!(c.s.complete(ctx, "conf").as_deref(), Some("configure "));
    assert_eq!(
        c.s.complete(ctx, "show ip int").as_deref(),
        Some("show ip interface ")
    );
    assert_eq!(c.s.complete(ctx, "show i"), None, "ip, ipv6 eller interfaces");
    c.ok("conf t");
    let ctx = Context {
        topo: &c.t,
        built: None,
    };
    assert_eq!(c.s.complete(ctx, "do sho").as_deref(), Some("do show "));
    assert!(c.run("do sh run").contains("hostname r1"));
    assert!(c.run("do ?").contains("show"));
}

#[test]
fn filter_efter_lodstreck() {
    let mut c = Cli::new("r1");
    c.ok("en");
    let out = c.run("sh run | include ip address");
    assert_eq!(
        out,
        " ip address 10.0.0.1 255.255.255.0\n ip address 10.0.1.1 255.255.255.0"
    );
    let out = c.run("sh run | section interface Gi0/1");
    assert!(
        out.starts_with("interface Gi0/1") && !out.contains("10.0.0.1"),
        "{out}"
    );
    assert!(c.run("sh run | sort x").contains("include"));
}

#[test]
fn bara_lasning_nekar_andringar() {
    let mut c = Cli::new("r1");
    c.s.read_only = true;
    c.ok("en");
    assert!(c.run("conf t").contains("bara läsning"));
    assert!(c.run("write").contains("bara läsning"));
    assert!(c.run("sh run").contains("hostname r1"));
}

#[test]
fn adresser_rutter_och_routing() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nint eth0\nip address 10.0.0.2 255.255.255.0\nip address 10.0.5.2 255.255.255.0 secondary\nipv6 address fd00:1::1/64\nmtu 1400\nshutdown");
    let i = c.iface("r1", "eth0");
    assert_eq!(i.addrs, ["10.0.0.2/24", "10.0.5.2/24", "fd00:1::1/64"]);
    assert_eq!((i.mtu, i.up), (Some(1400), false));
    assert!(!c.node("r1").ns.disable_ipv6);
    c.ok("no shutdown\nno ip address");
    assert_eq!(c.iface("r1", "eth0").addrs, ["fd00:1::1/64"]);
    assert!(c.run("ip address 10.0.0.0 255.255.255.0").contains("nätets"));
    assert!(c.run("ip address 10.0.0.1 255.0.255.0").contains("nätmask"));
    c.ok("ip address 10.0.0.1 255.255.255.0\nexit");

    c.ok("ip route 192.168.0.0 255.255.0.0 10.0.0.9\nip route 0.0.0.0 0.0.0.0 10.0.0.254\nip route 172.16.0.0 255.240.0.0 gi0/1");
    assert_eq!(c.node("r1").ns.gateway, "10.0.0.254");
    let routes = &c.node("r1").ns.routes;
    assert_eq!(
        (routes[0].dest.as_str(), routes[0].via.as_str()),
        ("192.168.0.0/16", "10.0.0.9")
    );
    assert_eq!(
        (routes[1].dest.as_str(), routes[1].dev.as_str()),
        ("172.16.0.0/12", "eth1")
    );
    c.ok("no ip route 192.168.0.0 255.255.0.0\nno ip route 0.0.0.0 0.0.0.0");
    assert_eq!(
        (c.node("r1").ns.routes.len(), c.node("r1").ns.gateway.as_str()),
        (1, "")
    );

    c.ok("router ospf 1\nnetwork 10.0.0.0 0.0.255.255 area 0\npassive-interface gi0/1\nrouter-id 1.1.1.1\ndefault-information originate");
    let o = c.node("r1").ns.routing.ospf.clone().unwrap();
    assert_eq!(o.ifaces.len(), 2);
    assert!(o.ifaces.iter().any(|i| i.iface == "eth1" && i.passive));
    assert!(o.default_originate && o.router_id == "1.1.1.1");

    // Ett globalt kommando går direkt från ett underläge.
    c.ok("router bgp 65001\nneighbor 10.0.0.9 remote-as 65002\nneighbor 10.0.0.9 password hemlis123\nnetwork 10.0.1.0 mask 255.255.255.0\nredistribute connected");
    let b = c.node("r1").ns.routing.bgp.clone().unwrap();
    assert_eq!((b.asn, b.neighbors[0].password.as_str()), (65001, "hemlis123"));
    assert_eq!(b.networks, ["10.0.1.0/24"]);
    assert!(b.redistribute_connected);
    assert!(c.s.history.iter().all(|l| !l.contains("hemlis123")));
    let run = c.run("do sh run");
    assert!(
        run.contains("neighbor 10.0.0.9 password [dold]") && !run.contains("hemlis123"),
        "{run}"
    );
    c.ok("neighbor 10.0.0.9 password [dold]");
    assert_eq!(
        c.node("r1").ns.routing.bgp.as_ref().unwrap().neighbors[0].password,
        "hemlis123"
    );

    c.ok("router rip\nnetwork 10.0.0.0\ntimers basic 10");
    assert_eq!(c.node("r1").ns.routing.rip.as_ref().unwrap().ifaces.len(), 2);
    c.ok("no router rip\nno router bgp 65001\nno router ospf 1");
    assert!(c.node("r1").ns.routing.is_empty());
}

#[test]
fn undergranssnitt_vrf_nat_och_dhcp() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nint gi0/0.10\nencapsulation dot1q 10\nip address 10.10.0.1 255.255.255.0");
    assert_eq!(c.s.prompt(&c.t), "r1(config-subif)#");
    assert_eq!(c.iface("r1", "eth0").vlans[0].addrs, ["10.10.0.1/24"]);
    assert!(c.run("encapsulation dot1q 20").contains("interface eth0.20"));

    c.ok("vrf definition rod\nint eth1\nvrf forwarding rod");
    assert_eq!(c.iface("r1", "eth1").vrf, "rod");
    c.ok("no vrf forwarding\nno vrf definition rod");

    c.ok("ip nat inside source list 1 interface gi0/1 overload\nip nat inside source static tcp 10.0.0.11 80 interface gi0/1 8080");
    let ns = &c.node("r1").ns;
    assert_eq!(ns.nat_iface, "eth1");
    assert_eq!((ns.forwards[0].external, ns.forwards[0].internal), (8080, 80));
    c.ok("no ip nat inside source static tcp 10.0.0.11 80 interface gi0/1 8080\nno ip nat inside source list 1 interface gi0/1 overload");
    assert!(c.node("r1").ns.nat_iface.is_empty());

    c.ok("ip dhcp excluded-address 10.0.1.2 10.0.1.99\nip dhcp pool kontor\ndefault-router 10.0.1.1\nnetwork 10.0.1.0 255.255.255.0\ndns-server 10.0.0.53 1.1.1.1\nlease 0 2");
    let s = c.node("r1").ns.dhcp_servers[0].clone();
    assert_eq!(
        (s.iface.as_str(), s.pool_start.as_str(), s.pool_end.as_str()),
        ("eth1", "10.0.1.100", "10.0.1.254")
    );
    assert_eq!(
        (s.gateway.as_str(), s.dns.len(), s.lease_secs),
        ("10.0.1.1", 2, 7200)
    );
    c.ok("int eth0\nip helper-address 10.0.1.10");
    assert_eq!(c.node("r1").ns.dhcp_relay.as_ref().unwrap().ifaces, ["eth0"]);
    c.ok("no ip helper-address 10.0.1.10");
    assert!(c.node("r1").ns.dhcp_relay.is_none());
    c.ok("no ip dhcp pool kontor");
    assert!(c.node("r1").ns.dhcp_servers.is_empty());
    c.ok("ip dhcp pool tom\ndefault-router 10.0.1.1");
    assert!(c.run("end").contains("sparades inte"));
}

#[test]
fn switchportar_spanning_tree_och_spegling() {
    let mut c = Cli::new("sw1");
    c.ok("en\nconf t");
    assert!(c.run("vlan 10").contains("sparas med switchen"));
    let v = c.s.prompt(&c.t);
    assert_eq!(v, "sw1(config-vlan)#");
    c.ok("name kontor");
    assert_eq!(c.node("sw1").switch.vlan_names[&10], "kontor");
    // Portnumren: v-pc1, v-pc2, v-r1.
    c.ok("int gi0/0\nswitchport mode access\nswitchport access vlan 10\nint gi0/1\nswitchport access vlan 20\nint gi0/2\nswitchport mode trunk");
    assert_eq!(c.iface("sw1", "v-pc1").vlan, VlanMode::Access(10));
    assert_eq!(c.iface("sw1", "v-r1").vlan, VlanMode::Trunk(vec![1, 10, 20]));
    assert_eq!(c.iface("sw1", "v-r1").native_vlan, Some(1));
    c.ok("switchport trunk allowed vlan 10,20-22\nswitchport trunk allowed vlan remove 21\nswitchport trunk native vlan 99");
    assert_eq!(c.iface("sw1", "v-r1").vlan, VlanMode::Trunk(vec![10, 20, 22]));
    assert_eq!(c.iface("sw1", "v-r1").native_vlan, Some(99));
    assert!(c.run("switchport access vlan 5").contains("trunk"));

    c.ok("int v-pc1\nswitchport port-security maximum 2\nswitchport port-security mac-address 0200.0000.00aa\nswitchport port-security violation restrict\nswitchport port-security mac-address sticky\nspanning-tree cost 19\nip dhcp snooping trust\nip dhcp snooping limit rate 50");
    let p = c.iface("sw1", "v-pc1").port_security.unwrap();
    assert_eq!(
        (p.max_macs, p.allowed, p.sticky),
        (2, vec!["02:00:00:00:00:aa".to_string()], true)
    );
    c.ok("exit\nspanning-tree mode rapid-pvst\nspanning-tree vlan 1 priority 4096\nmonitor session 1 source interface gi0/0 rx");
    let s = &c.node("sw1").switch;
    assert!(s.rstp && s.stp && s.priority == Some(4096) && s.mirrors.is_empty());
    assert_eq!(s.snooping.as_ref().unwrap().trusted, ["v-pc1"]);
    c.ok("monitor session 1 destination interface gi0/1");
    assert_eq!(c.node("sw1").switch.mirrors[0].target, "v-pc2");
    c.ok("no monitor session 1\nno ip dhcp snooping\nno spanning-tree vlan 1");
    let s = &c.node("sw1").switch;
    assert!(s.mirrors.is_empty() && s.snooping.is_none() && !s.stp);
}

#[test]
fn bond_blir_port_channel() {
    let mut c = Cli::new("sw1");
    let (sw, other) = (id(&c.t, "sw1"), c.t.add_node(NodeKind::Switch, [0.0, 0.0]));
    c.t.node_mut(other).unwrap().name = "sw2".into();
    c.t.add_link(sw, other);
    c.t.add_link(sw, other);
    let peer_port = ifname::ports(&c.t, sw)
        .iter()
        .find(|p| c.t.link(p.link).unwrap().other(sw) == other)
        .unwrap()
        .alias();
    c.ok(&format!(
        "en\nconf t\nint {peer_port}\nchannel-group 1 mode active"
    ));
    assert_eq!(ifname::bonds(&c.t, sw).len(), 1);
    c.ok("int po1\nswitchport mode trunk");
    assert!(c.run("do sh run").contains("channel-group 1 mode active"));
    c.ok(&format!("int {peer_port}\nno channel-group"));
    assert!(ifname::bonds(&c.t, sw).is_empty());
}

#[test]
fn hostname_och_radbyte_foljer_enheten() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nhostname edge");
    assert_eq!(c.s.prompt(&c.t), "edge(config)#");
    assert!(c.run("hostname sw1").contains('%'));
}

/// Det `show running-config` skriver ger samma enhet när det klistras in.
#[test]
fn running_config_kan_klistras_in() {
    for (node, setup) in [
        (
            "r1",
            "int eth0\nip address 10.0.0.2 255.255.255.0\nmtu 1400\nint gi0/0.10\nip address 10.10.0.1 255.255.255.0\nip dhcp excluded-address 10.0.1.2 10.0.1.9\nip dhcp pool p\nnetwork 10.0.1.0 255.255.255.0\ndefault-router 10.0.1.1\nip route 192.168.0.0 255.255.0.0 10.0.0.9\nip route 0.0.0.0 0.0.0.0 10.0.0.254\nrouter ospf 1\nnetwork 10.0.0.2 0.0.0.0 area 0\nrouter bgp 65001\nneighbor 10.0.0.9 remote-as 65002\nrouter rip\nnetwork 10.0.0.0\nip nat inside source list 1 interface eth1 overload",
        ),
        (
            "sw1",
            "int v-pc1\nswitchport access vlan 10\nswitchport port-security\nint v-r1\nswitchport mode trunk\nswitchport trunk allowed vlan 10,20\nshutdown\nspanning-tree mode pvst\nspanning-tree vlan 1\nspanning-tree vlan 1 priority 8192\nmonitor session 1 source interface v-pc1\nmonitor session 1 destination interface v-pc2",
        ),
    ] {
        let mut c = Cli::new(node);
        c.ok("en\nconf t").ok(setup).ok("end");
        let config = c.run("show running-config");
        let mut again = Cli::new(node);
        again.ok("en\nconf t").ok(config.strip_suffix("\nend").unwrap());
        again.ok("end");
        assert_eq!(again.run("show running-config"), config, "{node}");
    }
}

#[test]
fn hemligheter_visas_aldrig() {
    let mut c = Cli::new("r1");
    let r = id(&c.t, "r1");
    let n = c.t.node_mut(r).unwrap();
    n.ns.pppoe = Some(crate::pppoe::PppoeClient {
        iface: "eth1".into(),
        password: "pppoe-hemlis".into(),
        ..Default::default()
    });
    n.ns.firewall_rules.push(FirewallRule::default());
    c.ok("en");
    for line in ["show running-config", "show run | include hemlis"] {
        assert!(!c.run(line).contains("pppoe-hemlis"), "{line}");
    }
}

#[test]
fn show_laser_det_byggda_natet() {
    let mut c = Cli::new("r1");
    c.answer = |a| {
        let line = a.join(" ");
        Ok(if line.contains("addr show") {
            r#"[{"ifname":"lo","flags":["UP"]},{"ifname":"eth0","flags":["UP","LOWER_UP"],"operstate":"UP","mtu":1500,"address":"02:00:00:00:00:01","addr_info":[{"family":"inet","local":"10.0.0.1","prefixlen":24}],"stats64":{"rx":{"bytes":10,"packets":2,"errors":0,"dropped":0},"tx":{"bytes":20,"packets":3,"errors":0,"dropped":0}}},{"ifname":"eth1","flags":[],"operstate":"DOWN","mtu":1500,"address":"02:00:00:00:00:02"}]"#.into()
        } else if line.contains("route show") {
            r#"[{"dst":"default","gateway":"10.0.0.254","dev":"eth0","protocol":"static"},{"dst":"10.0.0.0/24","dev":"eth0","protocol":"kernel"},{"dst":"10.9.0.0/16","gateway":"10.0.0.9","dev":"eth0","protocol":"ospf","metric":20}]"#.into()
        } else if line.contains("ping") {
            "64 bytes from 10.0.0.11: icmp_seq=1 ttl=64 time=0.1 ms\n\n--- 10.0.0.11 ping statistics ---\n2 packets transmitted, 1 received, 50% packet loss, time 1000ms\nrtt min/avg/max/mdev = 0.1/0.1/0.1/0.0 ms\n".into()
        } else {
            "[]".into()
        })
    };
    c.ok("en");
    let out = c.run("sh ip int br");
    assert!(out.contains("Gi0/0 (eth0)") && out.contains("10.0.0.1 "), "{out}");
    assert!(
        out.contains("administratively down") && out.contains("unassigned"),
        "{out}"
    );
    assert_eq!(c.reads.last().unwrap().join(" "), "ip -n r1 -s -j addr show");
    let out = c.run("sh int gi0/0");
    assert!(
        out.contains("2 packets input, 10 bytes") && !out.contains("eth1"),
        "{out}"
    );
    let out = c.run("sh ip route");
    assert!(out.contains("Gateway of last resort is 10.0.0.254"), "{out}");
    assert!(
        out.contains("C     10.0.0.0/24 is directly connected, Gi0/0 (eth0)"),
        "{out}"
    );
    assert!(out.contains("O     10.9.0.0/16 [110/20] via 10.0.0.9"), "{out}");
    let out = c.run("ping pc1 repeat 2");
    assert!(out.contains("!.") && out.contains("50 percent (1/2)"), "{out}");
    assert_eq!(
        c.reads.last().unwrap().join(" "),
        "ip netns exec r1 ping -n -c 2 -W 1 10.0.0.11"
    );
    assert!(c.run("ping -f").contains('%'));
}

#[test]
fn switchens_vlan_tolkas() {
    let linux = show::parse_bridge_vlans(
        r#"[{"ifname":"v-pc1","vlans":[{"vlan":10,"flags":["PVID","Egress Untagged"]}]},{"ifname":"v-r1","vlans":[{"vlan":10},{"vlan":20,"vlanEnd":22}]}]"#,
    );
    assert_eq!(linux["v-pc1"].untagged, Some(10));
    assert_eq!(linux["v-r1"].tagged, [10, 20, 21, 22]);
    let ovs = show::parse_ovs_vlans(
        r#"{"headings":["name","tag","trunks"],"data":[["a",10,["set",[]]],["b",["set",[]],["set",[10,20]]],["c",["set",[]],["set",[]]]]}"#,
    );
    assert_eq!(
        (ovs["a"].untagged, ovs["b"].tagged.clone(), ovs["c"].all),
        (Some(10), vec![10, 20], true)
    );
}

/// Varje kommando i tabellen går att köra: ingen funktion bygger en ändring
/// som inte finns.
#[test]
fn varje_kommando_i_tabellen_gar_att_kora() {
    for cmd in table::COMMANDS {
        let kinds = ["r1", "sw1"]
            .into_iter()
            .filter(|n| cmd.dev.allows(lab().node(id(&lab(), n)).unwrap().kind));
        for node in kinds {
            let mode = [
                (table::mode::PRIV, Mode::Priv),
                (table::mode::USER, Mode::User),
                (table::mode::CONFIG, Mode::Config),
                (
                    table::mode::IF,
                    Mode::If(if node == "r1" { "eth0" } else { "v-pc1" }.into()),
                ),
                (table::mode::OSPF, Mode::Ospf),
                (table::mode::BGP, Mode::Bgp(65001)),
                (table::mode::RIP, Mode::Rip),
                (table::mode::EIGRP, Mode::Eigrp),
                (table::mode::DHCP, Mode::Dhcp("eth1".into())),
                (table::mode::ACL, Mode::Acl("101".into(), true)),
                (table::mode::VLAN, Mode::Vlan(10)),
                (table::mode::RMAP, Mode::RouteMap("m".into(), 10)),
                (table::mode::SVI, Mode::Svi(10)),
                (table::mode::LINE, Mode::Line),
                (table::mode::CHAIN, Mode::PubkeyChain),
                (table::mode::CHAINUSER, Mode::PubkeyUser("admin".into())),
                (table::mode::SERVER, Mode::RadiusServer("s".into())),
                (table::mode::GROUP, Mode::AaaGroup("g".into())),
                (table::mode::KEYCHAIN, Mode::Key("kc".into())),
                (table::mode::MKA, Mode::MkaPolicy("p".into())),
            ]
            .into_iter()
            .find(|(bit, _)| {
                // Ett gränssnittskommando på en switch prövas på ett SVI.
                cmd.modes & bit != 0
                    && !(node == "sw1" && *bit == table::mode::IF && cmd.modes & table::mode::SVI != 0)
            })
            .unwrap()
            .1;
            for elems in expand(cmd.syntax) {
                let line: Vec<&str> = elems
                    .iter()
                    .map(|e| match e {
                        Elem::Lit(w) => *w,
                        Elem::Param("<num>") => "1",
                        Elem::Param("<ip>") => "10.0.0.0",
                        Elem::Param("<ip6>") => "fd00::1",
                        Elem::Param("<prefix6>") => "fd00::/64",
                        Elem::Param("<if>") => "gi0/0",
                        Elem::Param("<vlans>") => "1",
                        Elem::Param("<mac>") => "02:00:00:00:00:01",
                        Elem::Param("<line>") => "show version",
                        Elem::Param(_) => "1.1.1.1",
                    })
                    .collect();
                let line = line.join(" ");
                let mut c = Cli::new(node);
                c.s.mode = mode.clone();
                let out = c.run(&line);
                assert!(
                    !out.contains("Internt fel")
                        && !out.contains("Ogiltig")
                        && !out.contains("Ofullständigt")
                        && !out.contains("Tvetydigt"),
                    "{line}: {out}"
                );
            }
        }
    }
}

#[test]
fn readme_tabellen_ar_aktuell() {
    let readme = include_str!("../../docs/handbok/kommandorad.md");
    assert!(
        readme.contains(&table::readme_table()),
        "uppdatera tabellen i docs/handbok/kommandorad.md:\n{}",
        table::readme_table()
    );
}

/// Fönstret läser genom root-hjälpen, så varje avläsning måste stå på
/// hjälpens lista (`allow.rs`).
#[test]
fn varje_avlasning_slapps_igenom_av_hjalpen() {
    let mut r = Cli::new("r1");
    r.ok("en\nconf t\nrouter ospf 1\nnetwork 10.0.0.0 0.0.255.255 area 0\nrouter bgp 65001\nrouter rip\nnetwork 10.0.0.0\nip nat inside source list 1 interface eth1 overload\nvrf definition rod\nip dhcp pool p\nnetwork 10.0.1.0 255.255.255.0\nint eth0\nstandby 1 ip 10.0.0.254\nend".replace("standby 1 ip 10.0.0.254\n", "").as_str());
    let router = id(&r.t, "r1");
    let n = r.t.node_mut(router).unwrap();
    n.ns.firewall_rules.push(FirewallRule::default());
    n.ns.vrrp.push(crate::vrrp::VrrpInstance {
        iface: "eth0".into(),
        vrid: 1,
        address: "10.0.0.254".into(),
        ..Default::default()
    });
    r.built = Some(r.t.clone());

    let mut sw = Cli::new("sw1");
    sw.ok("en\nconf t\nip dhcp snooping\nend");
    let switch = id(&sw.t, "sw1");
    let other = sw.t.add_node(NodeKind::Switch, [0.0, 0.0]);
    sw.t.node_mut(other).unwrap().name = "sw2".into();
    for _ in 0..2 {
        let l = sw.t.add_link(switch, other);
        sw.t.link_mut(l).unwrap().bond = Some(crate::bond::BondMode::Lacp);
    }
    sw.built = Some(sw.t.clone());
    let mut ovs = Cli::new("sw1");
    ovs.t = sw.t.clone();
    ovs.t.node_mut(switch).unwrap().kind = NodeKind::OvsSwitch;
    ovs.s = Session::new(switch);
    ovs.built = Some(ovs.t.clone());

    for c in [&mut r, &mut sw, &mut ovs] {
        c.ok("en");
        let kind = c.t.node(c.s.node).unwrap().kind;
        for cmd in table::COMMANDS {
            let word = cmd.syntax.split(' ').next().unwrap();
            if !matches!(word, "show" | "ping" | "traceroute") || !cmd.dev.allows(kind) {
                continue;
            }
            let line = cmd
                .syntax
                .split(" [")
                .next()
                .unwrap()
                .replace("<host>", "10.0.0.11")
                .replace("<if>", "gi0/0");
            c.run(&line);
        }
        c.run("show ip route vrf rod");
        assert!(!c.reads.is_empty());
        for argv in &c.reads {
            assert_eq!(crate::allow::check(argv), Ok(()), "{argv:?}");
        }
    }
}

#[test]
fn brygga_utan_vlan_filter_har_portarna_i_vlan_1() {
    let mut c = Cli::new("sw1");
    c.answer = |_| Ok("[]".into());
    c.ok("en");
    let out = c.run("show vlan brief");
    assert!(out.contains("v-pc1") && out.contains("v-r1"), "{out}");
}

#[test]
fn ipv6_access_listor() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nipv6 access-list WEBB6\nremark webben\npermit tcp any host 2001:db8:2::10 eq www\nsequence 40 deny ipv6 any any log\n15 permit icmp any any echo-request");
    assert_eq!(c.s.prompt(&c.t), "r1(config-ipv6-acl)#");
    c.ok("no sequence 15\nno permit tcp any host 2001:db8:2::10 eq 80\npermit tcp any any eq 443 sequence 50\nexit");
    assert!(c.run("ipv6 access-list 101").contains('%'));
    c.ok("interface gi0/0\nipv6 traffic-filter WEBB6 in\nipv6 traffic-filter WEBB6 out\nno ipv6 traffic-filter WEBB6 out\nend");
    let r = c.t.node(id(&c.t, "r1")).unwrap();
    let list = crate::acl::v6::find(r, "WEBB6").unwrap();
    assert_eq!(
        list.entries.iter().map(|e| e.line()).collect::<Vec<_>>(),
        [
            "10 remark webben",
            "40 deny ipv6 any any log",
            "50 permit tcp any any eq 443"
        ]
    );
    assert_eq!(r.ns.acl6_bind.len(), 1);
    let config = running_config(&c.t, r.id);
    for want in [
        "ipv6 access-list WEBB6",
        " sequence 40 deny ipv6 any any log",
        " ipv6 traffic-filter WEBB6 in",
    ] {
        assert!(config.contains(want), "{want} saknas:\n{config}");
    }
    let shown = crate::acl::v6::show_text(std::slice::from_ref(list), &[]).join("\n");
    assert!(
        shown.contains("IPv6 access list WEBB6") && shown.contains("eq 443 sequence 50"),
        "{shown}"
    );
}

#[test]
fn access_listor() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\naccess-list 1 permit 10.0.0.0 0.0.0.255\naccess-list 1 deny any log");
    c.ok("ip access-list extended WEBB\nremark webben\npermit tcp any host 10.0.1.10 eq www 443\n30 deny ip any any\n15 permit icmp any any echo");
    assert_eq!(c.s.prompt(&c.t), "r1(config-ext-nacl)#");
    c.ok("no 30\nno permit icmp any any echo\nexit");
    assert!(c.run("ip access-list standard WEBB").contains("andra sorten"));
    assert!(c.run("access-list 500 permit any").contains("listnummer"));
    assert!(c.run("access-list 101 permit tcp any").contains('%'));
    c.ok("ip access-list resequence WEBB 100 5\ninterface gi0/0\nip access-group WEBB in\nip access-group 1 out\nno ip access-group 1 out\nexit\nip nat inside source list 1 interface gi0/1 overload\nend");
    let r = c.t.node(id(&c.t, "r1")).unwrap();
    let webb = crate::acl::find(r, "WEBB").unwrap();
    assert_eq!(
        webb.entries.iter().map(|e| e.line(true)).collect::<Vec<_>>(),
        ["100 remark webben", "105 permit tcp any host 10.0.1.10 eq 80 443",]
    );
    assert_eq!(r.ns.acl_bind.len(), 1);
    assert_eq!(r.ns.nat_list, "1");
    let config = running_config(&c.t, r.id);
    for want in [
        "access-list 1 permit 10.0.0.0 0.0.0.255",
        "access-list 1 deny any log",
        "ip access-list extended WEBB",
        " 105 permit tcp any host 10.0.1.10 eq 80 443",
        " ip access-group WEBB in",
        "ip nat inside source list 1 interface Gi0/1 overload",
    ] {
        assert!(config.contains(want), "{want} saknas:\n{config}");
    }
    let shown = c.run("show ip interface gi0/0");
    assert!(
        shown.contains("Inbound  access list is WEBB") && shown.contains("Outgoing access list is not set"),
        "{shown}"
    );
    // Räknarna kommer ur det byggda nätet.
    c.built = Some(c.t.clone());
    c.answer =
        |_| Ok("table ip natlabb_acl {\n\tcounter c.WEBB.105 {\n\t\tpackets 7 bytes 1\n\t}\n}\n".into());
    let shown = c.run("show access-lists");
    assert!(
        shown.contains("Standard IP access list 1") && shown.contains("eq 80 443 (7 matches)"),
        "{shown}"
    );
    assert_eq!(c.run("show ip access-lists 1").lines().count(), 3);
    assert_eq!(c.run("clear access-list counters"), "");
    let reset = c.reads.last().unwrap();
    assert_eq!(
        reset.join(" "),
        "ip netns exec r1 nft reset counters table ip natlabb_acl"
    );
    crate::allow::check(reset).unwrap();
}

#[test]
fn svi_pa_en_switch_blir_en_router_bredvid() {
    let mut c = Cli::new("sw1");
    c.ok("en\nconf t");
    assert!(c.run("ip default-gateway 10.0.0.1").contains("interface vlan"));
    let out = c.run("interface vlan 10");
    assert!(out.contains("sw1-l3"), "{out}");
    assert_eq!(c.s.prompt(&c.t), "sw1(config-if)#");
    c.ok("ip address 10.10.0.1 255.255.255.0\nip helper-address 10.0.0.11\nstandby 1 priority 110");
    c.ok("standby 1 ip 10.10.0.254\nstandby 1 preempt\nexit\ninterface vlan20\nip address 10.20.0.1 255.255.255.0\nshutdown");
    let router = c.node("sw1-l3").clone();
    assert!(router.ns.forwarding);
    assert_eq!(router.ns.dhcp_relay.as_ref().unwrap().ifaces, ["eth0.10"]);
    let g = &router.ns.hsrp[0];
    assert_eq!(
        (g.iface.as_str(), g.address.as_str(), g.priority, g.preempt),
        ("eth0.10", "10.10.0.254/24", 110, true)
    );
    let sw = id(&c.t, "sw1");
    let svis = crate::l3switch::svis(&c.t, sw);
    assert_eq!(svis.len(), 2);
    assert!(svis[1].down && !svis[0].down);
    let text = c.run("do show running-config");
    for want in [
        "ip routing",
        "interface Vlan10",
        " ip address 10.10.0.1 255.255.255.0",
        " ip helper-address 10.0.0.11",
        " shutdown",
        " standby 1 ip 10.10.0.254",
        " standby 1 priority 110",
        " standby 1 preempt",
    ] {
        assert!(text.contains(want), "{want} saknas i\n{text}");
    }
    // `no interface vlan` tar bort, och den sista tar med sig routern.
    c.ok("no interface vlan 10\nno interface vlan 20");
    assert!(c.t.nodes.iter().all(|n| n.name != "sw1-l3"), "{:?}", c.t.nodes);
    assert!(c.run("no interface vlan 20").contains("finns inget"));
}

#[test]
fn route_map_pa_ett_granssnitt_blir_regler() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nroute-map WEBB permit 10\nmatch ip dscp ef 8\nset ip next-hop 10.0.1.10");
    assert_eq!(c.s.prompt(&c.t), "r1(config-route-map)#");
    c.ok("route-map WEBB deny 20\nmatch ip address 101\nexit");
    let out = c.run("interface gi0/0");
    assert_eq!(out, "");
    c.ok("ip policy route-map WEBB\nexit");
    let n = c.node("r1").clone();
    assert_eq!(n.ns.ip_policy[0].iface, "eth0");
    assert_eq!(n.ns.route_maps[0].clauses[0].match_dscp, [46, 8]);
    assert!(n.ns.route_maps[0].clauses[1].deny);
    let text = c.run("do show running-config");
    for want in [
        "route-map WEBB permit 10",
        " match ip dscp 46 8",
        " set ip next-hop 10.0.1.10",
        "route-map WEBB deny 20",
        " match ip address 101",
        " ip policy route-map WEBB",
    ] {
        assert!(text.contains(want), "{want} saknas i\n{text}");
    }
    assert!(c.run("do show ip policy").contains("WEBB"));
    c.built = None;
    let shown = c.run("do show route-map");
    assert!(shown.contains("route-map WEBB permit 10"), "{shown}");
    c.ok("no route-map WEBB deny 20\nno route-map WEBB");
    assert!(c.node("r1").ns.route_maps.is_empty());
}

#[test]
fn smakommandon_svarar_ur_ritningen() {
    let mut c = Cli::new("r1");
    c.ok("en");
    c.built = None;
    let cdp = c.run("show cdp neighbors");
    assert!(cdp.contains("ritningens kablar") && cdp.contains("sw1"), "{cdp}");
    assert!(c.run("show clock").contains("UTC"));
    assert!(c.run("show interfaces description").contains("Gi0/0"));
    c.ok("conf t\nip domain-name kontor.lab\nno ip domain-lookup\nint gi0/0\nspeed 10");
    assert_eq!(c.node("r1").ns.domain_name, "kontor.lab");
    let l = c.t.links_of(id(&c.t, "r1")).next().unwrap();
    assert_eq!(l.netem.unwrap().rate_kbit, 10_000);
    assert!(c.run("duplex full").contains("full duplex"));
}

/// En access-lista skriven på en switch ligger på dess `interface vlan`.
#[test]
fn access_listor_pa_en_switch() {
    let mut c = Cli::new("sw1");
    c.ok("en\nconf t");
    assert!(c.run("access-list 10 permit any").contains("interface vlan"));
    c.ok("interface vlan 10\nip address 10.10.0.1 255.255.255.0\nexit");
    c.ok("ip access-list extended WEBB\npermit tcp any any eq 80\nexit\ninterface vlan 10\nip access-group WEBB in");
    let n = c.node("sw1-l3");
    assert_eq!(n.ns.acls[0].name, "WEBB");
    assert_eq!(n.ns.acl_bind[0].iface, "eth0.10");
    let text = c.run("do show running-config");
    assert!(
        text.contains("ip access-list extended WEBB") && text.contains(" ip access-group WEBB in"),
        "{text}"
    );
    let shown = c.run("do show ip interface vlan10");
    assert!(
        shown.contains("Vlan10 is up") && shown.contains("Inbound  access list is WEBB"),
        "{shown}"
    );
    // En route-map använder samma lista, så den räknas som använd.
    c.ok("no ip access-group WEBB in\nroute-map M permit 10\nmatch ip address WEBB\nset ip next-hop 10.10.0.2\ninterface vlan 10\nip policy route-map M");
    let n = c.node("sw1-l3").clone();
    let e = crate::wan::routemap::expand(&n);
    assert_eq!((e.len(), e[0].cond.dport), (1, (80, 80)));
    let p = crate::validate::validate(&c.t);
    assert!(
        !p.iter().any(|p| p.message.contains("WEBB")),
        "{:?}",
        p.iter().map(|p| &p.message).collect::<Vec<_>>()
    );
}

#[test]
fn tunnelgranssnitt_stalls_in_och_visas() {
    let mut c = Cli::new("r1");
    c.ok("enable\nconfigure terminal\ninterface Tunnel0");
    c.ok("ip address 10.255.0.1 255.255.255.252\ntunnel source Gi0/0\ntunnel destination 10.0.1.10");
    c.ok("tunnel key 42\nip mtu 1400\ntunnel protection ipsec shared-key hemlig-nyckel");
    let r1 = id(&c.t, "r1");
    let g = c.t.node(r1).unwrap().ns.gre[0].clone();
    assert_eq!(
        (g.name.as_str(), g.local.as_str(), g.remote.as_str()),
        ("tunnel0", "eth0", "10.0.1.10")
    );
    assert_eq!(
        (g.address.as_str(), g.key, g.mtu, g.ipsec),
        ("10.255.0.1/30", 42, 1400, true)
    );
    let text = running_config(&c.t, r1);
    assert!(
        text.contains("interface Tunnel0\n ip address 10.255.0.1 255.255.255.252"),
        "{text}"
    );
    assert!(!text.contains("hemlig-nyckel"), "{text}");
    assert!(!masked("tunnel protection ipsec shared-key hemlig-nyckel").contains("hemlig"));
    c.ok("end\nconfigure terminal\nno interface tunnel0");
    assert!(c.t.node(r1).unwrap().ns.gre.is_empty());
}

#[test]
fn multipunktstunnel_blir_dmvpn() {
    let mut c = Cli::new("r1");
    c.ok("enable\nconfigure terminal\ninterface Tunnel0\nip address 10.255.0.2 255.255.255.0");
    c.ok("tunnel source Gi0/0\ntunnel mode gre multipoint\nip nhrp network-id 5");
    c.ok("ip nhrp authentication hemlig\nip nhrp nhs 10.255.0.1 nbma 192.0.2.1\ntunnel key 7");
    let r1 = id(&c.t, "r1");
    let n = c.t.node(r1).unwrap();
    assert!(n.ns.gre.is_empty());
    let d = n.ns.dmvpn.clone().unwrap();
    assert_eq!(
        (d.tunnel.as_str(), d.network_id, d.key, d.hub_underlay.as_str()),
        ("tunnel0", 5, 7, "192.0.2.1")
    );
    assert_eq!(d.role, crate::dmvpn::Role::Spoke);
    let text = running_config(&c.t, r1);
    assert!(text.contains(" ip nhrp nhs 10.255.0.1 nbma 192.0.2.1"), "{text}");
    assert!(!text.contains("authentication hemlig"), "{text}");
    c.ok("ip nhrp redirect\nend\nconfigure terminal\nno interface tunnel0");
    assert!(c.t.node(r1).unwrap().ns.dmvpn.is_none());
}

#[test]
fn flodesexport_i_klassisk_form() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t");
    assert!(c.run("ip flow-export version 9").contains("destination"));
    assert!(c.run("ip flow-export destination 10.0.9.9").contains("10.0.9.9"));
    assert!(
        c.run("ip flow-export destination 10.0.1.10 9996")
            .contains("2055")
    );
    c.ok("ip flow-export destination 10.0.1.10 2055\nip flow-export version 10");
    let f = c.node("r1").flow_export.clone().unwrap();
    assert_eq!(f.collector, id(&c.t, "pc3"));
    assert_eq!(f.address, "10.0.1.10");
    assert_eq!(f.version, crate::model::FlowVersion::Ipfix);
    assert!(f.interfaces.is_empty());
    let running = running_config(&c.t, id(&c.t, "r1"));
    assert!(
        running.contains("ip flow-export destination 10.0.1.10 2055"),
        "{running}"
    );
    assert!(running.contains("ip flow-export version 10"));
    assert_eq!(running.matches(" ip flow ingress").count(), 2);

    c.ok("int gi0/1\nip flow ingress");
    assert_eq!(c.node("r1").flow_export.as_ref().unwrap().interfaces, ["eth1"]);
    assert!(c.run("no ip flow ingress").contains("Minst ett"));
    c.ok("exit\nno ip flow-export destination");
    assert!(c.node("r1").flow_export.is_none());

    // show läser det byggda nätet, och utan insamlare finns inget att visa.
    c.built = Some(c.t.clone());
    c.ok("end");
    assert!(c.run("show ip cache flow").contains("ingen flödesinsamlare"));
    assert!(c.run("show ip flow export").contains("inte påslagen"));
}

#[test]
fn natatkomst_pa_en_port() {
    let mut c = Cli::new("sw1");
    c.ok("en\nconf t\nint v-pc1\nauthentication port-control auto\ndot1x pae authenticator\nmab\nauthentication event no-response action authorize vlan 99\nauthentication event fail action authorize vlan 98");
    let i = c.iface("sw1", "v-pc1");
    let nac = i.nac.unwrap();
    assert!(i.dot1x && nac.mab);
    assert_eq!((nac.guest_vlan, nac.fail_vlan), (Some(99), Some(98)));
    c.ok("end");
    let config = c.run("show running-config");
    for line in [
        "dot1x port-control auto",
        "mab",
        "authentication event no-response action authorize vlan 99",
        "authentication event fail action authorize vlan 98",
    ] {
        assert!(config.contains(line), "{line}: {config}");
    }
    let all = c.run("show dot1x all");
    assert!(
        all.contains("Guest VLAN = 99") && all.contains("MAB = enabled"),
        "{all}"
    );
    c.answer = |_| Ok("godkänd: anna (aa:bb:cc:dd:ee:ff), 802.1X, VLAN 10\n".into());
    c.built = Some(c.t.clone());
    let sessions = c.run("show authentication sessions interface v-pc1");
    assert!(
        sessions.contains("anna") && sessions.contains("10") && sessions.contains("Authorized"),
        "{sessions}"
    );
    assert!(
        c.reads.iter().all(|a| crate::allow::check(a).is_ok()),
        "{:?}",
        c.reads
    );
    c.ok("conf t\nint v-pc1\nno mab\nno authentication event no-response\nno authentication event fail\nno authentication port-control");
    let i = c.iface("sw1", "v-pc1");
    assert!(i.nac.is_none() && !i.dot1x);
}

/// `standby` ger HSRP och `vrrp` ger VRRP, och raderna finns i running-config.
#[test]
fn standby_ger_hsrp_med_alla_installningar() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nint eth0\nip address 10.0.0.2 255.255.255.0\nstandby version 2\nstandby 300 priority 110");
    c.ok("standby 300 ip 10.0.0.254\nstandby 300 preempt delay minimum 5\nstandby 300 timers 1 3");
    c.ok("standby 300 authentication text hemlis\nstandby 300 track eth1 decrement 30\nvrrp 7 ip 10.0.0.253");
    let n = c.node("r1").clone();
    let g = &n.ns.hsrp[0];
    assert_eq!((g.group, g.v2, g.priority, g.preempt_delay), (300, true, 110, 5));
    assert_eq!((g.hello, g.hold, g.password.as_str()), (1, 3, "hemlis"));
    assert_eq!((g.track[0].iface.as_str(), g.track[0].decrement), ("eth1", 30));
    assert_eq!(n.ns.vrrp.len(), 1);
    assert!(n.ns.forwarding);
    let text = c.run("do show running-config");
    for want in [
        " standby version 2",
        " standby 300 ip 10.0.0.254",
        " standby 300 priority 110",
        " standby 300 preempt delay minimum 5",
        " standby 300 timers 1 3",
        " standby 300 authentication [dold]",
        " decrement 30",
    ] {
        assert!(text.contains(want), "{want} saknas i:\n{text}");
    }
    assert!(c.run("standby 300 authentication niotecken").starts_with('%'));
    c.ok("no standby 300 preempt\nno standby 300");
    assert!(c.node("r1").ns.hsrp.is_empty());
}
#[test]
fn macsec_pa_kommandoraden() {
    let mut r = Cli::new("r1");
    r.ok(
        "en\nconf t\nkey chain kc macsec\nkey 4e41\nkey-string 00112233445566778899aabbccddeeff\nexit\nexit\n\
          mka policy stark\nmacsec-cipher-suite gcm-aes-256\nexit\ninterface eth0\nmacsec\n\
          mka pre-shared-key key-chain kc\nmka policy stark\nend",
    );
    let shown = r.run("show running-config");
    for want in [
        "key chain kc macsec",
        " macsec cipher-suite gcm-aes-256",
        " mka pre-shared-key ckn 4e41 cak",
        "mka policy stark",
    ] {
        assert!(shown.contains(want), "{want}\n{shown}");
    }
    assert!(!shown.contains("00112233445566778899aabbccddeeff"), "{shown}");
}

#[test]
fn eigrp_stalls_in_och_syns_i_running_config() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nrouter eigrp 10\nnetwork 10.0.0.0\nnetwork 10.0.1.0 0.0.0.255\nno auto-summary\npassive-interface gi0/0\neigrp router-id 1.1.1.1\nredistribute static\nint gi0/1\ndelay 100\nbandwidth 1000\nip hello-interval eigrp 10 2\nip hold-time eigrp 10 6\nend");
    let r = id(&c.t, "r1");
    let e = c.t.node(r).unwrap().ns.eigrp.clone().unwrap();
    assert_eq!((e.asn, e.router_id.as_str()), (10, "1.1.1.1"));
    assert_eq!(e.networks, ["10.0.0.0", "10.0.1.0 0.0.0.255"]);
    assert!(e.is_passive("eth0") && e.redistribute_static);
    let i = e.iface("eth1");
    assert_eq!((i.delay, i.bandwidth, i.hello, i.hold), (100, 1000, 2, 6));
    let out = c.run("show running-config");
    for line in [
        "router eigrp 10",
        " network 10.0.0.0 0.255.255.255",
        " network 10.0.1.0 0.0.0.255",
        " redistribute static",
        " delay 100",
        " ip hello-interval eigrp 10 2",
    ] {
        assert!(out.contains(line), "{line}: {out}");
    }
    c.ok("conf t");
    assert!(c.run("router eigrp 20").contains('%'));
    c.ok("no router eigrp 10\nend");
    assert_eq!(c.t.node(r).unwrap().ns.eigrp, None);
}

#[test]
fn eigrp_raderna_kravs_i_ratt_ordning() {
    let mut c = Cli::new("r1");
    c.ok("en\nconf t\nint gi0/1");
    assert!(c.run("delay 10").contains("EIGRP"));
    assert!(c.run("bandwidth 100").contains("EIGRP"));
}
