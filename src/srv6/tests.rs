use std::net::IpAddr;

use super::*;
use crate::model::Topology;
use crate::{pathtrace, templates, validate};

fn lab() -> Topology {
    (templates::all()
        .into_iter()
        .find(|t| t.id == "srv6")
        .unwrap()
        .build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn srv6_of<'a>(t: &'a mut Topology, name: &str) -> &'a mut Srv6 {
    let n = id(t, name);
    t.node_mut(n).unwrap().ns.routing.srv6.as_mut().unwrap()
}

#[test]
fn locator_forms() {
    assert!(locator_text("fc00:0:1::/48").is_some());
    assert!(locator_text("2001:db8:1:2::/64").is_some());
    for bad in [
        "fc00:0:1::/56",
        "fc00:0:1::1/48",
        "fe80::/64",
        "ff00::/48",
        "::/48",
        "10.0.0.0/8",
        "x",
    ] {
        assert!(locator_text(bad).is_none(), "{bad}");
    }
}

#[test]
fn automatic_locators_skip_taken() {
    let mut t = lab();
    for n in ["pe1", "p1", "p2", "p3", "pe2"] {
        srv6_of(&mut t, n).locator.clear();
    }
    srv6_of(&mut t, "pe2").locator = "fc00:0:1::/48".into();
    let l = locators(&t);
    let all: std::collections::BTreeSet<_> = l.values().collect();
    assert_eq!(all.len(), 5);
    assert_eq!(l[&id(&t, "pe1")].0.to_string(), "fc00:0:2::");
}

#[test]
fn steered_path_and_shortest_path() {
    let t = lab();
    let pe1 = id(&t, "pe1");
    let v4: IpAddr = "10.1.2.10".parse().unwrap();
    let e = entries(&t, pe1);
    let r = e.iter().find(|e| e.net == net_of(v4, 24)).unwrap();
    let path: Vec<&str> = r
        .segments
        .iter()
        .map(|s| t.node(s.node).unwrap().name.as_str())
        .collect();
    assert_eq!(path, ["p2", "p3", "pe2"]);
    assert_eq!(r.policy, "bakvagen");
    assert_eq!(r.dev, "eth2");
    assert_eq!(r.segments.last().unwrap().sid.to_string(), "fc00:0:5::d000");
    // Båda familjerna.
    assert!(e.iter().any(|e| e.net.to_string() == "fd00:2::"));
    // Utan vägen går det kortaste hållet, genom p1.
    let mut plain = t.clone();
    srv6_of(&mut plain, "pe1").policies.clear();
    let r = &entries(&plain, pe1)[0];
    assert_eq!((r.segments.len(), r.dev.as_str()), (1, "eth0"));
}

#[test]
fn commands() {
    let t = lab();
    let node = t.node(id(&t, "pe1")).unwrap();
    let a: Vec<String> = plan_argv(&t, node).into_iter().map(|a| a.join(" ")).collect();
    let has = |x: &str| assert!(a.iter().any(|c| c.contains(x)), "{x}\n{a:#?}");
    has("sysctl -w net/ipv6/conf/eth0/seg6_enabled=1");
    has("sysctl -w net.vrf.strict_mode=1");
    // Annars stannar IPv4 i VRF:en på datorer där rp_filter är 2.
    has("sysctl -w net.ipv4.conf.all.rp_filter=0");
    for i in ["eth0", "eth2", "kund"] {
        has(&format!("sysctl -w net/ipv4/conf/{i}/rp_filter=0"));
    }
    assert!(!a.iter().any(|c| c.contains("eth1/rp_filter")), "{a:#?}");
    has("ip sr tunsrc set fc00:0:1::ffff");
    has("fc00:0:1::1/128 encap seg6local action End dev eth0 proto 157");
    has("encap seg6local action End.X nh6 2001:db8:3::2 dev eth2");
    has("fc00:0:1::d000/128 encap seg6local action End.DT46 vrftable");
    has("fc00:0:5::/48 via 2001:db8:1::2 dev eth0");
    has("fc00:0:3::/48 via 2001:db8:3::2 dev eth2 table 1000 proto 157");
    has(
        "ip route replace 10.1.2.0/24 encap seg6 mode encap segs fc00:0:3::1,fc00:0:4::1,fc00:0:5::d000 dev eth2",
    );
    // Kundens gränssnitt är inte betrott.
    let nft = a.iter().find(|c| c.starts_with("nft ")).unwrap();
    assert!(
        nft.contains(r#"iifname != { "lo", "eth0", "eth2" } ip6 daddr fc00:0:1::/48 counter drop"#),
        "{nft}"
    );
    assert!(nft.contains("rt type 4 counter drop"));
    // Allt planen gör släpps igenom.
    for argv in plan_argv(&t, node).into_iter().chain(clear_argv(&t, node)) {
        let mut full: Vec<String> = ["ip", "netns", "exec", "pe1"].map(String::from).to_vec();
        full.extend(argv.clone());
        assert_eq!(crate::allow::check(&full), Ok(()), "{argv:?}");
    }
    let mut show = show_argv("pe1");
    assert_eq!(crate::allow::check(&show), Ok(()));
    show.push("x".into());
    assert!(crate::allow::check(&show).is_err());
}

#[test]
fn allow_denies() {
    let deny = |a: &str| {
        let argv: Vec<String> = a.split(' ').map(String::from).collect();
        assert!(crate::allow::check(&argv).is_err(), "{a}");
    };
    deny("ip -6 route replace fc00::1/128 encap seg6local action End dev eth0");
    deny("ip route replace 10.0.0.0/24 encap seg6 mode encap segs fc00::1 dev eth0");
    deny("ip sr tunsrc set fc00::1");
    deny("ip netns exec r1 ip sr tunsrc set fc00::1;reboot");
    deny("ip netns exec r1 ip sr hmac set 1 sha256");
    deny("ip netns exec r1 sysctl -w net/ipv6/conf/eth0/seg6_enabled=2");
    deny("ip netns exec r1 sysctl -w net/ipv6/conf/eth0/seg6_require_hmac=1");
    deny("sysctl -w net.vrf.strict_mode=1");
    deny("sysctl -w net.ipv6.conf.all.seg6_enabled=1");
}

#[test]
fn template_is_clean_and_path_trace_shows_segments() {
    let t = lab();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    // Byggdatorns kärna kan sakna VRF och IPv6; det räknas inte.
    let found: Vec<_> = validate::validate(&t)
        .into_iter()
        .filter(|p| !p.message.starts_with("Kärnan "))
        .collect();
    assert!(found.is_empty(), "{found:?}");
    for dst in ["10.1.2.10", "fd00:2::10"] {
        let r = pathtrace::trace(&t, id(&t, "kund1"), dst, None).unwrap();
        let text = format!("{r:?}");
        assert!(
            text.contains("SRv6 in till pe2 (VRF kund) (väg bakvagen)"),
            "{dst}: {text}"
        );
        assert!(text.contains("SRv6 mot pe2"), "{text}");
        assert!(text.contains("fc00:0:4::1"), "{text}");
    }
}

#[test]
fn problems_found() {
    let mut t = lab();
    srv6_of(&mut t, "p1").locator = "fc00:0:1::/48".into();
    srv6_of(&mut t, "pe1").policies[0].via = vec!["p2>pe2".into()];
    srv6_of(&mut t, "pe2").vrfs = vec!["saknas".into()];
    let n = id(&t, "p3");
    t.node_mut(n).unwrap().ns.disable_ipv6 = true;
    let all: Vec<String> = problems(&t).into_iter().map(|p| p.2).collect();
    let has = |x: &str| assert!(all.iter().any(|m| m.contains(x)), "{x}: {all:#?}");
    has("överlappande locatorer");
    has("\"p2>pe2\" är ingen");
    has("VRF:en `saknas` finns inte");
    has("IPv6 är avstängt");
    // För liten MTU.
    let mut t = lab();
    for l in &mut t.links {
        l.a.iface.mtu = None;
        l.b.iface.mtu = None;
    }
    assert!(problems(&t).iter().any(|p| p.2.contains("MTU")));
}

#[test]
fn incremental_change_does_not_rebuild() {
    let t = lab();
    let mut u = t.clone();
    srv6_of(&mut u, "pe1").policies.clear();
    let plan = crate::plan::diff_plan(&t, &u, &Default::default());
    let text: Vec<String> = plan
        .steps
        .iter()
        .flat_map(|s| &s.cmds)
        .map(|c| c.argv.join(" "))
        .collect();
    assert!(
        !text
            .iter()
            .any(|c| c.contains("netns del") || c.contains("netns add")),
        "{text:#?}"
    );
    assert!(
        text.iter().any(|c| c.contains("route flush table all proto 157")),
        "{text:#?}"
    );
    assert!(
        text.iter()
            .any(|c| c.contains("10.1.2.0/24 encap seg6 mode encap segs fc00:0:5::d000")),
        "{text:#?}"
    );
    // Övriga routrar rörs inte.
    assert!(!text.iter().any(|c| c.contains("netns exec p1 ")), "{text:#?}");
    assert!(
        crate::plan::diff_plan(&t, &t, &Default::default())
            .steps
            .is_empty()
    );
}
