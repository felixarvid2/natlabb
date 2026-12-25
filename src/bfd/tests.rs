use super::*;
use crate::model::{NodeKind, Topology};

/// Två routrar i samma AS-par med OSPF och BGP på en kabel.
fn lab(bfd: bool) -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let b = t.add_node(NodeKind::Router, [1.0, 0.0]);
    let l = t.add_link(a, b);
    let link = t.link_mut(l).unwrap();
    link.a.iface.name = "eth0".into();
    link.a.iface.addrs = vec!["10.0.0.1/30".into()];
    link.b.iface.name = "eth0".into();
    link.b.iface.addrs = vec!["10.0.0.2/30".into()];
    for (id, name, asn, peer) in [(a, "r1", 65001, "10.0.0.2"), (b, "r2", 65002, "10.0.0.1")] {
        let n = t.node_mut(id).unwrap();
        n.name = name.into();
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(frr::Ospf {
            ifaces: vec![frr::OspfIface {
                iface: "eth0".into(),
                bfd,
                ..Default::default()
            }],
            ..Default::default()
        });
        n.ns.routing.bgp = Some(frr::Bgp {
            asn,
            neighbors: vec![frr::BgpNeighbor {
                address: peer.into(),
                remote_as: if asn == 65001 { 65002 } else { 65001 },
                bfd,
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    (t, a, b)
}

#[test]
fn bfdd_startas_bara_med_bfd_och_demonerna_far_profilen() {
    let (t, a, _) = lab(false);
    let names = |t: &Topology| {
        frr::configs(t, t.node(a).unwrap())
            .iter()
            .map(|c| c.0)
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&t), ["zebra", "ospfd", "bgpd"]);
    let (mut t, a2, _) = lab(true);
    assert_eq!(a, a2);
    assert_eq!(names(&t), ["zebra", "bfdd", "ospfd", "bgpd"]);
    t.node_mut(a).unwrap().ns.routing.bfd = Some(Bfd {
        interval: 100,
        multiplier: 5,
    });
    let files = frr::configs(&t, t.node(a).unwrap());
    let get = |d: &str| files.iter().find(|c| c.0 == d).unwrap().1.clone();
    assert!(get("bfdd").contains(
        " profile natlabb\n  detect-multiplier 5\n  receive-interval 100\n  transmit-interval 100\n"
    ));
    assert!(get("ospfd").contains(" ip ospf bfd\n ip ospf bfd profile natlabb\n"));
    assert!(get("bgpd").contains(" neighbor 10.0.0.2 bfd\n neighbor 10.0.0.2 bfd profile natlabb\n"));
}

#[test]
fn gamla_filer_ser_likadana_ut() {
    let (t, a, _) = lab(false);
    let json = serde_json::to_string(&t).unwrap();
    assert!(!json.contains("bfd"), "{json}");
    assert!(conf(t.node(a).unwrap()).is_none());
}

#[test]
fn tiderna_hor_till_granserna() {
    assert_eq!(Bfd::default().timers(), (300, 3));
    assert_eq!(
        Bfd {
            interval: 1,
            multiplier: 1
        }
        .timers(),
        (50, 2)
    );
    assert!((Bfd::default().detect_secs() - 0.9).abs() < 1e-9);
}

#[test]
fn varnar_nar_bara_ena_anden_har_bfd() {
    let (mut t, _, b) = lab(true);
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let n = t.node_mut(b).unwrap();
    n.ns.routing.ospf.as_mut().unwrap().ifaces[0].bfd = false;
    n.ns.routing.bgp.as_mut().unwrap().neighbors[0].bfd = false;
    let all: String = problems(&t).into_iter().map(|p| p.1 + "\n").collect();
    assert!(all.contains("r1 har BFD i OSPF men r2"), "{all}");
    assert!(all.contains("BGP-grannen 10.0.0.2 men r2"), "{all}");
}

#[test]
fn sessionerna_tolkas_aven_nar_de_tagits_bort() {
    let out = r#"[
  {"peer":"10.0.0.2","vrf":"default","interface":"eth0","status":"up","uptime":16,"diagnostic":"ok"},
  {"peer":"10.0.9.2","vrf":"kunda","interface":"eth1","status":"down","downtime":4,"diagnostic":"control detection time expired"}
]
--- logg ---
2026/12/25 08:27:16 BFD: [SEY1D-NT8EQ] state-change: [mhop:no peer:10.0.0.6 local:10.0.0.5 vrf:default ifname:eth2] up -> down reason:control-expired
2026/12/25 08:27:16 BFD: [NW21R-MRYNT] session-delete: mhop:no peer:10.0.0.6 local:10.0.0.5 vrf:default ifname:eth2
"#;
    let list = parse_show(out);
    let got: Vec<_> = list
        .iter()
        .map(|s| {
            (
                s.vrf.as_str(),
                s.peer.as_str(),
                s.iface.as_str(),
                s.up,
                s.uptime,
                s.reason.as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("", "10.0.0.2", "eth0", true, 16, ""),
            (
                "",
                "10.0.0.6",
                "eth2",
                false,
                0,
                "inga paket kom från grannen i tid"
            ),
            (
                "kunda",
                "10.0.9.2",
                "eth1",
                false,
                0,
                "inga paket kom från grannen i tid"
            ),
        ]
    );
    assert!(parse_show("").is_empty());
}

#[test]
fn feltestet_jamfor_med_och_utan_bfd() {
    use crate::faulttest::{Fault, Run, verdict};
    let text = |bfd| {
        let (t, _, _) = lab(bfd);
        let cable = t.links[0].id;
        verdict(&t, &[Fault::Cable(cable)], &Run::default()).join("\n")
    };
    let with = text(true);
    assert!(
        with.contains("BFD är på") && with.contains("BGP upp till 180 s, OSPF upp till 40 s"),
        "{with}"
    );
    assert!(with.contains("0,9 s"), "{with}");
    assert!(text(false).contains("BFD är av"));
}
