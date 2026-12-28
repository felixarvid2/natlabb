use std::net::IpAddr;

use super::*;
use crate::model::Route;
use crate::validate::{Severity, validate};

fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "segmentrouting")
        .unwrap()
        .build)()
}

fn node<'a>(t: &'a Topology, name: &str) -> &'a Node {
    t.nodes.iter().find(|n| n.name == name).unwrap()
}

fn sr_mut<'a>(t: &'a mut Topology, name: &str) -> &'a mut Sr {
    let id = node(t, name).id;
    t.node_mut(id)
        .unwrap()
        .ns
        .routing
        .mpls
        .as_mut()
        .unwrap()
        .sr
        .as_mut()
        .unwrap()
}

fn conf_of(t: &Topology, name: &str, daemon: &str) -> String {
    frr::configs(t, node(t, name))
        .into_iter()
        .find(|c| c.0 == daemon)
        .map(|c| c.1)
        .unwrap_or_default()
}

fn daemons(t: &Topology, name: &str) -> Vec<&'static str> {
    frr::configs(t, node(t, name)).iter().map(|c| c.0).collect()
}

fn messages(t: &Topology, severity: Severity) -> String {
    validate(t)
        .into_iter()
        .filter(|p| p.severity == severity)
        .map(|p| p.message)
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn mallen_ar_felfri_och_startar_utan_ldp() {
    let t = lab();
    assert_eq!(messages(&t, Severity::Error), "");
    assert_eq!(daemons(&t, "pe1"), ["zebra", "ospfd", "bgpd", "pathd"]);
    assert_eq!(daemons(&t, "p1"), ["zebra", "ospfd"]);
}

#[test]
fn ospf_far_nod_sid_och_srgb() {
    let conf = conf_of(&lab(), "p3", "ospfd");
    for line in [
        " capability opaque\n mpls-te on\n mpls-te router-address 10.255.0.4\n",
        " segment-routing on\n segment-routing global-block 16000 23999\n",
        " segment-routing prefix 10.255.0.4/32 index 4\n",
    ] {
        assert!(conf.contains(line), "{line}\n{conf}");
    }
}

#[test]
fn isis_far_samma_nod_sid() {
    let mut t = lab();
    for name in ["pe1", "p1"] {
        let id = node(&t, name).id;
        let mut isis = crate::isis::defaults(&t, t.node(id).unwrap());
        isis.ifaces.retain(|i| i.iface == "eth0");
        let n = t.node_mut(id).unwrap();
        n.ns.routing.ospf = None;
        n.ns.routing.isis = Some(isis);
    }
    let conf = conf_of(&t, "pe1", "isisd");
    for line in [
        " segment-routing on\n segment-routing global-block 16000 23999\n",
        " segment-routing prefix 10.255.0.1/32 index 1\n",
    ] {
        assert!(conf.contains(line), "{line}\n{conf}");
    }
}

#[test]
fn pathd_far_segmentlistan_som_etiketter() {
    let conf = conf_of(&lab(), "pe1", "pathd");
    assert!(
        conf.contains(
            "  segment-list NL1\n   index 10 mpls label 16003\n   index 20 mpls label 16004\n   \
             index 30 mpls label 16005\n  exit\n  policy color 1 endpoint 10.255.0.5\n   name bakvagen\n   \
             binding-sid 5000\n   candidate-path preference 100 name bakvagen explicit segment-list NL1\n"
        ),
        "{conf}"
    );
}

#[test]
fn vpn_rutterna_fargas_av_vrf_en() {
    let bgp = conf_of(&lab(), "pe1", "bgpd");
    for line in [
        "  neighbor 10.255.0.5 route-map NL-SR-10.255.0.5 in\n",
        "bgp extcommunity-list standard NL-SR-bla permit rt 65000:2\n",
        "route-map NL-SR-10.255.0.5 permit 10\n match extcommunity NL-SR-bla\n set sr-te color 1\nexit\n",
        "route-map NL-SR-10.255.0.5 permit 1000\n",
    ] {
        assert!(bgp.contains(line), "{line}\n{bgp}");
    }
    assert!(!bgp.contains("NL-SR-roda"), "{bgp}");
}

#[test]
fn statiska_nat_gar_till_staticd_och_kandidaterna_sorteras() {
    let mut t = lab();
    let sr = sr_mut(&mut t, "pe1");
    sr.policies[0].prefixes = vec!["10.9.0.5/24".into()];
    let mut low = sr.policies[0].clone();
    low.name = "reserv".into();
    low.preference = 50;
    low.segments = vec!["16005".into()];
    sr.policies.insert(0, low);
    assert_eq!(
        conf_of(&t, "pe1", "staticd").lines().nth(1),
        Some("ip route 10.9.0.0/24 10.255.0.5 color 1")
    );
    let conf = conf_of(&t, "pe1", "pathd");
    assert!(
        conf.contains(
            "candidate-path preference 100 name bakvagen explicit segment-list NL1\n   \
             candidate-path preference 50 name reserv explicit segment-list NL2\n"
        ),
        "{conf}"
    );
}

#[test]
fn index_valjs_ur_ritningen() {
    let mut t = lab();
    for name in ["pe1", "p1", "p3", "pe2"] {
        sr_mut(&mut t, name).index = 0;
    }
    sr_mut(&mut t, "p2").index = 1;
    let index = indices(&t);
    let of = |name: &str| index[&node(&t, name).id];
    assert_eq!(
        [of("pe1"), of("p1"), of("p2"), of("p3"), of("pe2")],
        [2, 3, 1, 4, 5]
    );
}

#[test]
fn fel_som_upptacks() {
    let mut t = lab();
    sr_mut(&mut t, "p1").index = 1;
    sr_mut(&mut t, "p2").index = 9000;
    sr_mut(&mut t, "p3").srgb_start = 17000;
    let p = &mut sr_mut(&mut t, "pe1").policies[0];
    p.segments = vec!["finnsinte".into(), "pe2".into()];
    let errors = messages(&t, Severity::Error);
    for want in ["samma nod-index (1)", "utanför SRGB", "går genom \"finnsinte\""] {
        assert!(errors.contains(want), "{want}\n{errors}");
    }
    assert!(messages(&t, Severity::Warning).contains("då betyder samma index"));
}

#[test]
fn ldp_och_sr_hos_grannar_ar_ett_fel() {
    let mut t = lab();
    let id = node(&t, "p1").id;
    t.node_mut(id).unwrap().ns.routing.mpls.as_mut().unwrap().sr = None;
    assert!(messages(&t, Severity::Error).contains("men grannen `p1` kör LDP"));
}

#[test]
fn gamla_filer_far_ldp() {
    let t = (crate::templates::all()
        .into_iter()
        .find(|x| x.id == "l3vpn")
        .unwrap()
        .build)();
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("\"sr\""), "{json}");
    let back: Topology = serde_json::from_str(&json).unwrap();
    assert!(!used(&back));
}

#[test]
fn stapeln_byts_hopp_for_hopp() {
    let t = lab();
    let id = |name: &str| node(&t, name).id;
    let mut lsp =
        crate::mpls::vpn_route(&t, id("pe1"), "bla", "10.1.2.10".parse::<IpAddr>().unwrap()).unwrap();
    assert_eq!(lsp.policy, "bakvagen");
    advance(&t, id("pe1"), &mut lsp);
    assert_eq!(wire_labels(&lsp, id("p2")), ["16004", "16005", "VPN"]);
    advance(&t, id("p2"), &mut lsp);
    assert_eq!(wire_labels(&lsp, id("p3")), ["16005", "VPN"]);
    advance(&t, id("p3"), &mut lsp);
    assert_eq!(wire_labels(&lsp, id("pe2")), ["VPN"]);
    let plain = crate::mpls::vpn_route(&t, id("pe1"), "roda", "10.1.2.10".parse().unwrap()).unwrap();
    assert_eq!(plain.policy, "");
    assert_eq!(wire_labels(&plain, id("p1")), ["16005", "VPN"]);
}

#[test]
fn vagsparningen_visar_stapeln_och_den_langa_vagen() {
    let t = lab();
    let id = |name: &str| node(&t, name).id;
    let trace = crate::pathtrace::trace(&t, id("bla1"), "10.1.2.10", None).unwrap();
    let text = format!("{trace:?}");
    for want in [
        "(VRF bla, SR-policy bakvagen) etiketter [16004, 16005, VPN]",
        "etiketter [16005, VPN]",
        "etiketter [VPN]",
    ] {
        assert!(text.contains(want), "{want}\n{text}");
    }
}

#[test]
fn en_statisk_rutt_i_policyn_gar_den_vagen() {
    let mut t = lab();
    let pe2 = node(&t, "pe2").id;
    sr_mut(&mut t, "pe1").policies[0].prefixes = vec!["10.9.0.0/24".into()];
    t.node_mut(pe2).unwrap().ns.routes.push(Route {
        dest: "10.9.0.0/24".into(),
        via: "10.1.2.10".into(),
        ..Route::default()
    });
    let lsp = prefix_lsp(&t, node(&t, "pe1").id, "10.9.0.7".parse().unwrap()).unwrap();
    assert_eq!((lsp.egress, lsp.vrf.as_str()), (pe2, ""));
    assert_eq!(wire_labels(&lsp, pe2), ["16003", "16004", "16005"]);
}

#[test]
fn policyernas_lage_tolkas() {
    let out = "\nEndpoint: 10.255.0.5  Color: 1  Name: bakvagen  BSID: 5000  Status: Active\n  \
               * Preference: 100  Name: A  Type: explicit  Segment-List: NL1  Protocol-Origin: Local\n\n\
               Endpoint: 10.255.0.3  Color: 2  Name: x  BSID: -  Status: Inactive\n    \
               Preference: 100  Name: B  Type: explicit  Segment-List: NL2  Protocol-Origin: Local\n";
    let all = parse_policies(out);
    assert_eq!(all.len(), 2);
    assert_eq!(
        (all[1].endpoint.as_str(), all[1].active, all[1].preference),
        ("10.255.0.5", true, 100)
    );
    assert_eq!(
        (all[0].bsid.as_str(), all[0].active, all[0].preference),
        ("", false, 0)
    );
    let live = crate::mpls::parse_show(&format!("--- lfib ---\n{{}}\n--- vpn ---\n--- policy ---\n{out}"));
    assert_eq!(live.policies.len(), 2);
    assert!(live.routes.is_empty());
}

/// Mallen med IS-IS och IPv6-loopbackar överallt.
fn lab6() -> Topology {
    let mut t = lab();
    let ids: Vec<NodeId> = t
        .nodes
        .iter()
        .filter(|n| crate::mpls::of(n).is_some())
        .map(|n| n.id)
        .collect();
    for (k, id) in ids.into_iter().enumerate() {
        let isis = crate::isis::defaults(&t, t.node(id).unwrap());
        let n = t.node_mut(id).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.routing.ospf = None;
        n.ns.routing.isis = Some(isis);
        let m = n.ns.routing.mpls.as_mut().unwrap();
        m.loopback6 = format!("2001:db8:ff::{}", k + 1);
    }
    t
}

#[test]
fn ipv6_far_egna_sid_och_vpnv6() {
    let t = lab6();
    assert_eq!(messages(&t, Severity::Error), "");
    let isis = conf_of(&t, "pe1", "isisd");
    let index = indices(&t)[&node(&t, "pe1").id];
    for line in [
        format!(
            " segment-routing prefix 2001:db8:ff::1/128 index {}\n",
            index + INDEX6
        ),
        "interface lo\n ip router isis".to_string(),
        " ipv6 router isis".to_string(),
    ] {
        assert!(isis.contains(&line), "{line}\n{isis}");
    }
    let bgp = conf_of(&t, "pe1", "bgpd");
    for line in [
        " address-family ipv6 vpn\n",
        " address-family ipv6 unicast\n",
        "  redistribute kernel route-map NL-",
    ] {
        assert!(bgp.contains(line), "{line}\n{bgp}");
    }
    // IPv6-målets policy har ett eget namn (pathd kräver det).
    let pathd = conf_of(&t, "pe1", "pathd");
    assert!(
        pathd.contains("endpoint 2001:db8:ff::5\n   name bakvagen-v6\n"),
        "{pathd}"
    );
    assert!(
        pathd.contains("endpoint 10.255.0.5\n   name bakvagen\n"),
        "{pathd}"
    );
    // Utan IPv6-loopback: som förut.
    let bgp = conf_of(&lab(), "pe1", "bgpd");
    assert!(!bgp.contains("ipv6"), "{bgp}");
}

#[test]
fn ipv6_loopbacken_kraver_isis_och_en_riktig_adress() {
    let mut t = lab();
    let id = node(&t, "pe1").id;
    let n = t.node_mut(id).unwrap();
    n.ns.disable_ipv6 = false;
    n.ns.routing.mpls.as_mut().unwrap().loopback6 = "2001:db8:ff::1".into();
    assert!(
        messages(&t, Severity::Error).contains("kräver IS-IS"),
        "{}",
        messages(&t, Severity::Error)
    );
    t.node_mut(id)
        .unwrap()
        .ns
        .routing
        .mpls
        .as_mut()
        .unwrap()
        .loopback6 = "fe80::1".into();
    assert!(messages(&t, Severity::Error).contains("IPv6-loopbacken ska vara"));
}

/// Vakten tar bort policyerna och lägger in dem igen när vägarna ändras. Den som
/// läser av under tiden ska vänta, inte visa att noden saknar policyer.
#[test]
fn avlasningen_vantar_medan_vakten_lagger_om() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("natlabb-sr-las-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let busy = dir.join("srwatch.busy");
    // En vtysh som svarar som pathd: inget medan vakten lägger om.
    let fake = dir.join("vtysh");
    std::fs::write(
        &fake,
        "#!/bin/sh\ncase \"$4\" in *sr-te*) [ -e \"$2/srwatch.busy\" ] || echo 'Endpoint: 10.255.0.5  Color: 1  Name: bakvagen  BSID: 5000  Status: Inactive';; esac\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let read = || {
        let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap_or_default());
        let out = std::process::Command::new("sh")
            .args(["-c", show_script(), "namn"])
            .arg(&dir)
            .env("PATH", path)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::write(&busy, "").unwrap();
    let after = {
        let busy = busy.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(700));
            std::fs::remove_file(busy).unwrap();
        })
    };
    let during = read();
    after.join().unwrap();
    // En fil som blivit kvar får inte hänga avläsningen.
    std::fs::write(&busy, "").unwrap();
    let start = std::time::Instant::now();
    let stale = read();
    let took = start.elapsed();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(during.contains("Name: bakvagen"), "{during}");
    assert!(stale.contains("--- policy ---"), "{stale}");
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}
