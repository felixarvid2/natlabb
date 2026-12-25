use super::*;
use crate::packetflow::{parse_tcpdump_line, simulate_ping};
use crate::pathtrace::{self, Outcome};

fn l3vpn() -> Topology {
    crate::templates::all()
        .into_iter()
        .find(|x| x.id == "l3vpn")
        .map(|x| (x.build)())
        .unwrap()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

#[test]
fn vagen_gar_med_etiketter_till_ratt_kund() {
    let t = l3vpn();
    for (src, other) in [("roda1", "roda2"), ("bla1", "bla2")] {
        let tr = pathtrace::trace(&t, id(&t, src), "10.1.2.10", None).unwrap();
        assert!(
            !matches!(tr.outcome, Outcome::Stopped { .. }),
            "{:?}",
            tr.findings
        );
        let path: Vec<NodeId> = tr.hops.iter().map(|h| h.node).collect();
        let want: Vec<NodeId> = [src, "pe1", "p", "pe2", other]
            .iter()
            .map(|n| id(&t, n))
            .collect();
        assert_eq!(path, want);
    }
}

#[test]
fn utan_gemensam_rt_finns_ingen_vag() {
    let mut t = l3vpn();
    let pe2 = id(&t, "pe2");
    let m = t.node_mut(pe2).unwrap().ns.routing.mpls.as_mut().unwrap();
    m.vrfs[0].export = vec!["65000:9".into()];
    let tr = pathtrace::trace(&t, id(&t, "roda1"), "10.1.2.10", None).unwrap();
    assert!(matches!(tr.outcome, Outcome::Stopped { .. }));
}

#[test]
fn paketflodet_visar_etiketterna() {
    let t = l3vpn();
    let f = simulate_ping(&t, id(&t, "roda1"), "10.1.2.10", None).unwrap();
    assert!(f.delivered, "{}", f.summary);
    let on = |a: &str, b: &str| -> Vec<usize> {
        let (a, b) = (id(&t, a), id(&t, b));
        f.steps
            .iter()
            .filter(|s| s.headers.icmp.as_ref().is_some_and(|i| i.type_ == 8))
            .filter(|s| matches!(s.at, Location::Link { from_node, to_node, .. } if from_node == a && to_node == b))
            .map(|s| s.headers.mpls.len())
            .collect()
    };
    assert_eq!(on("roda1", "pe1"), [0]);
    assert_eq!(on("pe1", "p"), [2]);
    assert_eq!(on("p", "pe2"), [1]);
    assert_eq!(on("pe2", "roda2"), [0]);
    // Tre steg dit och tre tillbaka.
    assert_eq!(f.count(|k| *k == StepKind::Mpls), 6);
    let s = f.steps.iter().find(|s| s.kind == StepKind::Mpls).unwrap();
    assert_eq!(s.packet_label(), "MPLS");
}

#[test]
fn fangsten_ger_numren_och_ip_huvudets_ttl() {
    let line = "1700000000.000000 02:00:00:00:00:01 > 02:00:00:00:00:02, ethertype MPLS unicast (0x8847), length 106: MPLS (label 16, tc 0, ttl 62) (label 80, tc 0, [S], ttl 62) IP (tos 0x0, ttl 63, id 1, offset 0, flags [DF], proto ICMP (1), length 84) 10.1.1.10 > 10.1.2.10: ICMP echo request, id 7, seq 1, length 64";
    let c = parse_tcpdump_line(line).unwrap();
    assert_eq!(c.headers.mpls, ["16", "80"]);
    assert_eq!(c.headers.ip.unwrap().ttl, 63);
}
