use super::*;
use crate::validate::{Severity, validate};

fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "l3vpn")
        .unwrap()
        .build)()
}

fn node<'a>(t: &'a Topology, name: &str) -> &'a Node {
    t.nodes.iter().find(|n| n.name == name).unwrap()
}

fn conf_of(t: &Topology, name: &str, daemon: &str) -> String {
    frr::configs(t, node(t, name))
        .into_iter()
        .find(|c| c.0 == daemon)
        .map(|c| c.1)
        .unwrap_or_default()
}

#[test]
fn pe_far_vpnv4_och_p_bara_ldp() {
    let t = lab();
    let names = |n: &str| {
        frr::configs(&t, node(&t, n))
            .iter()
            .map(|c| c.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(names("pe1"), ["zebra", "ospfd", "bgpd", "ldpd"]);
    assert_eq!(names("p"), ["zebra", "ospfd", "ldpd"]);
    let bgp = conf_of(&t, "pe1", "bgpd");
    for line in [
        "router bgp 65000\n bgp router-id 10.255.0.1\n no bgp default ipv4-unicast\n",
        " neighbor 10.255.0.3 update-source 10.255.0.1\n",
        "  neighbor 10.255.0.3 send-community extended\n",
        "router bgp 65000 vrf roda\n",
        "  rd vpn export 65000:2\n  rt vpn import 65000:2\n  rt vpn export 65000:2\n",
    ] {
        assert!(bgp.contains(line), "{line}\n{bgp}");
    }
    let ldp = conf_of(&t, "p", "ldpd");
    assert!(ldp.contains(" router-id 10.255.0.2\n"), "{ldp}");
    assert!(
        ldp.contains("  interface eth0\n  exit\n  interface eth1\n"),
        "{ldp}"
    );
    assert!(!ldp.contains("password"), "{ldp}");
    // Loopbacken annonseras av underlaget.
    assert!(conf_of(&t, "p", "ospfd").contains("interface lo\n ip ospf area 0.0.0.0\n"));
}

#[test]
fn losenord_och_egna_rt_och_ospf_mot_kunden() {
    let mut t = lab();
    for n in &mut t.nodes {
        if let Some(m) = &mut n.ns.routing.mpls {
            m.password = "hemligt".into();
        }
    }
    let id = node(&t, "pe1").id;
    let n = t.node_mut(id).unwrap();
    n.ns.routing.mpls.as_mut().unwrap().vrfs[0].import = vec!["65000:9".into()];
    n.ns.routing.vrfs = vec![vrf::VrfRouting {
        vrf: "roda".into(),
        ospf: Some(frr::Ospf {
            ifaces: vec![frr::OspfIface {
                iface: "eth1".into(),
                ..Default::default()
            }],
            ..Default::default()
        }),
        bgp: None,
    }];
    let ldp = conf_of(&t, "pe1", "ldpd");
    assert!(ldp.contains(" neighbor 10.255.0.3 password hemligt\n"), "{ldp}");
    let bgp = conf_of(&t, "pe1", "bgpd");
    assert!(bgp.contains(" neighbor 10.255.0.3 password hemligt\n"));
    assert!(
        bgp.contains("rt vpn import 65000:9\n  rt vpn export 65000:1\n"),
        "{bgp}"
    );
    assert!(bgp.contains("  redistribute ospf\n"));
    // VRF:ens `unreachable default` får inte spridas till kundens andra kontor.
    assert!(bgp.contains("  redistribute kernel route-map NL-VPN-STATISKA\n"));
    assert!(bgp.contains("route-map NL-VPN-STATISKA deny 10\n match ip next-hop type blackhole\n"));
    assert!(conf_of(&t, "pe1", "ospfd").contains(" redistribute bgp\n"));
    let argv = frr::setup_argv(&t, node(&t, "pe1"));
    assert_eq!(argv[3], frr::SECRET_SETUP_NAME);
}

#[test]
fn planen_satter_karnan_fore_frr_och_allow_slapper_igenom() {
    let t = lab();
    let plan = crate::plan::build_plan(&t, &crate::plan::PlanOptions::detect(None));
    let lines: Vec<String> = plan.cmds().map(|c| c.argv.join(" ")).collect();
    let at = |s: &str| {
        lines
            .iter()
            .position(|l| l.contains(s))
            .unwrap_or_else(|| panic!("{s} saknas"))
    };
    assert!(at("modprobe mpls_router") < at("net.mpls.platform_labels=100000"));
    let start = at("ip netns exec pe1 sh -c #!/bin/sh\n# Nätlabb: startar");
    assert!(at("ip netns exec pe1 sysctl -w net/mpls/conf/eth0/input=1") < start);
    assert!(at("ip netns exec pe1 ip addr replace 10.255.0.1/32 dev lo") < start);
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("conf/eth1/input=1") && l.contains("exec pe1"))
    );
    for c in plan.cmds() {
        crate::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
    }
    let words = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
    for bad in [
        "modprobe mpls_router extra=1",
        "modprobe dummy",
        "sysctl -w net.mpls.platform_labels=10",
        "sysctl -w net/mpls/conf/eth0/input=1",
        "ip netns exec pe1 sysctl -w net.mpls.ip_ttl_propagate=0",
        "ip netns exec pe1 sysctl -w net/mpls/conf/../input=1",
    ] {
        assert!(crate::allow::check(&words(bad)).is_err(), "{bad}");
    }
}

#[test]
fn gamla_filer_ser_likadana_ut() {
    let t = Topology::default();
    assert!(!serde_json::to_string(&t).unwrap().contains("mpls"));
    let n = frr::Routing::default();
    assert_eq!(serde_json::to_string(&n).unwrap(), "{}");
}

#[test]
fn felen_sags() {
    let mut t = lab();
    let id = node(&t, "pe2").id;
    let m = t.node_mut(id).unwrap().ns.routing.mpls.as_mut().unwrap();
    m.loopback = "10.255.0.1".into();
    m.vrfs[0].rd = "fel".into();
    m.vrfs[1].vrf = "gron".into();
    let text: String = validate(&t)
        .into_iter()
        .filter(|p| p.severity == Severity::Error)
        .map(|p| p.message + "\n")
        .collect();
    for part in ["samma loopback-adress", "behöver en RD", "`gron` finns inte"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(rd_ok("65000:1") && rd_ok("10.0.0.1:5") && rd_ok("4200000000:7"));
    assert!(!rd_ok("65000") && !rd_ok("a:1") && !rd_ok("4200000000:70000"));
}

#[test]
fn rutter_med_etiketter_behaller_malet() {
    let json = r#"[{"dst":"10.1.2.0/24","nhid":24,"encap":"mpls","dst":"17/80","gateway":"10.0.1.2","dev":"eth0","protocol":"bgp","metric":20,"table":"1000","flags":[]}]"#;
    let routes = crate::inspect::parse_routes(json).unwrap();
    assert_eq!(routes[0].dst, "10.1.2.0/24");
}

#[test]
fn liveinfon_tolkas() {
    let out = r#"{"neighbors":[{"neighborId":"10.255.0.2","state":"OPERATIONAL","upTime":"00:00:34"}]}
--- lfib ---
{"18":{"inLabel":18,"nexthops":[{"type":"LDP","outLabelStack":[17],"nexthop":"10.0.1.2"}]},
 "16":{"inLabel":16,"nexthops":[{"type":"LDP","outLabelStack":[3],"nexthop":"10.0.1.2"}]},
 "80":{"inLabel":80,"nexthops":[{"type":"BGP","outLabelStack":[3],"interface":"kunda"}]}}
--- vpn ---
{"routes":{"routeDistinguishers":{"65000:1":{
 "10.1.1.0/24":[{"nexthops":[{"ip":"0.0.0.0"}]}],
 "10.1.2.0/24":[{"nexthops":[{"ip":"10.255.0.3"}]}]}}}}
{"routes":{"routeDistinguishers":{"65000:1":{
 "fd00:1::/64":[{"nexthops":[{"ip":"::"}]}],
 "fd00:2::/64":[{"nexthops":[{"ip":"2001:db8:ff::3"}]}]}}}}
"#;
    let live = parse_show(out);
    assert_eq!(live.neighbors[0].state, "OPERATIONAL");
    let lfib: Vec<_> = live
        .lfib
        .iter()
        .map(|x| (x.in_label, x.out_labels.as_str(), x.next.as_str()))
        .collect();
    assert_eq!(
        lfib,
        [(16, "", "10.0.1.2"), (18, "17", "10.0.1.2"), (80, "", "kunda")]
    );
    assert_eq!(live.routes[1].next_hop, "10.255.0.3");
    assert_eq!(live.routes[0].next_hop, "");
    assert_eq!(live.routes[2].next_hop, "");
    assert_eq!(live.routes[3].next_hop, "2001:db8:ff::3");
    assert_eq!(parse_show(""), Live::default());
}
