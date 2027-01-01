//! Tester för "Vad händer om?".

use super::*;
use crate::model::NodeKind;
use crate::templates;

fn template(id: &str) -> Topology {
    (templates::all().into_iter().find(|t| t.id == id).unwrap().build)()
}

fn lost(r: &Impact) -> Vec<(String, String)> {
    r.lost
        .iter()
        .filter(|p| p.service.is_none())
        .map(|p| (p.from.clone(), p.to.clone()))
        .collect()
}

#[test]
fn ospf_gar_en_annan_vag() {
    let t = template("ospf");
    let i = parse(&t, "r1-r2").unwrap();
    let r = analyze(&t, &[i]).unwrap();
    assert!(r.lost.is_empty(), "{}", text(&r));
    let c = r
        .changed
        .iter()
        .find(|c| c.pair.from == "pc1" && c.pair.to == "pc2")
        .unwrap();
    assert!(c.after.contains(&"r3".to_string()), "{:?}", c.after);
    // Utan routern framför datorn finns ingen reserv.
    let r = analyze(&t, &[parse(&t, "r1").unwrap()]).unwrap();
    assert!(lost(&r).contains(&("pc1".into(), "pc2".into())), "{}", text(&r));
}

#[test]
fn vrrp_tar_over() {
    let t = template("vrrp");
    let master = t
        .nodes
        .iter()
        .filter(|n| !n.ns.vrrp.is_empty())
        .max_by_key(|n| n.ns.vrrp[0].priority)
        .unwrap();
    let r = analyze(&t, &[Item::Node(master.id)]).unwrap();
    assert!(!lost(&r).iter().any(|p| p.0.starts_with("pc")), "{}", text(&r));
    assert!(!r.changed.is_empty(), "{}", text(&r));
}

#[test]
fn bondet_haller_och_datorns_kabel_inte() {
    let t = template("bond");
    let g = crate::bond::groups(&t)[0].clone();
    let r = analyze(&t, &[Item::Cable(g.primary())]).unwrap();
    assert!(r.lost.is_empty(), "{}", text(&r));
    let r = analyze(&t, &g.links.iter().map(|l| Item::Cable(*l)).collect::<Vec<_>>()).unwrap();
    assert!(!r.lost.is_empty(), "{}", text(&r));
}

#[test]
fn mlag_klarar_en_switch() {
    let t = template("mlag");
    let g = crate::bond::groups(&t)
        .into_iter()
        .find(|g| g.second.is_some())
        .unwrap();
    // Varje switch har en dator kvar på sig; bara den tappar något.
    for (sw, own, other) in [(g.b, "pc1", "pc2"), (g.second.unwrap(), "pc2", "pc1")] {
        let r = analyze(&t, &[Item::Node(sw)]).unwrap();
        let l = lost(&r);
        assert!(l.iter().all(|p| p.0 == own || p.1 == own), "{}", text(&r));
        assert!(!l.contains(&("srv1".into(), other.into())), "{}", text(&r));
        assert!(!l.contains(&(other.into(), "srv1".into())), "{}", text(&r));
    }
}

/// Brandväggen släpper bara webben in i DMZ: tjänsten provas med sin port.
#[test]
fn tjanster_provas_med_sin_port_genom_brandvaggen() {
    let t = template("foretagsnat");
    let r = analyze(&t, &[parse(&t, "br1").unwrap()]).unwrap();
    assert!(
        r.lost
            .iter()
            .any(|p| p.from == "pc1" && p.to == "lb1" && p.service.is_some()),
        "{}",
        text(&r)
    );
    assert!(
        !r.lost
            .iter()
            .any(|p| p.from == "pc1" && p.to == "lb1" && p.service.is_none())
    );
}

#[test]
fn tolkar_det_som_ska_bort() {
    let t = template("ospf");
    let r1 = t.nodes.iter().find(|n| n.name == "r1").unwrap().id;
    assert_eq!(parse(&t, "r1"), Ok(Item::Node(r1)));
    assert!(matches!(parse(&t, "r1 eth0"), Ok(Item::Cable(_))));
    assert!(matches!(parse(&t, "r1:eth0"), Ok(Item::Cable(_))));
    assert!(parse(&t, "r9").is_err());
    assert!(parse(&t, "r1 eth9").is_err());
    assert!(analyze(&t, &[]).is_err());
    assert!(analyze(&t, &[Item::Node(999)]).is_err());
}

#[test]
fn labbtester_som_gar_sonder_namns() {
    let t = template("ospf");
    assert!(!t.tests.is_empty());
    let router = t.nodes.iter().find(|n| n.name == "r2").unwrap();
    assert_eq!(router.kind, NodeKind::Router);
    let r = analyze(&t, &[Item::Node(router.id)]).unwrap();
    assert!(!r.tests.is_empty(), "{}", text(&r));
}

#[test]
fn svaga_punkter_sorteras_och_gar_att_avbryta() {
    let t = template("ospf");
    let w = weak_points(&t, &|_, _| {}, &AtomicBool::new(false)).unwrap();
    assert!(
        w.points
            .windows(2)
            .all(|p| p[0].pairs + p[0].services >= p[1].pairs + p[1].services)
    );
    // Kablarna i triangeln är inga enda felpunkter.
    assert!(
        !w.points.iter().any(|p| p.item == parse(&t, "r1-r2").unwrap()),
        "{}",
        weak_text(&w)
    );
    assert!(w.points.iter().any(|p| p.part == "r1"), "{}", weak_text(&w));
    assert!(weak_points(&t, &|_, _| {}, &AtomicBool::new(true)).is_none());
}

#[test]
fn alla_mallar_klarar_alla_delar() {
    for tpl in templates::all() {
        let t = (tpl.build)();
        let w = weak_points(&t, &|_, _| {}, &AtomicBool::new(false)).unwrap();
        assert!(w.points.iter().all(|p| p.pairs + p.services > 0), "{}", tpl.id);
    }
}

/// Ett labb med 60 enheter ska gå igenom på några sekunder.
#[test]
fn sextio_enheter_gar_snabbt() {
    let mut t = Topology::default();
    let mut routers = Vec::new();
    for r in 0..6u8 {
        let n = t.add_node(NodeKind::Router, [0.0, 0.0]);
        t.node_mut(n).unwrap().ns.forwarding = true;
        routers.push(n);
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let l = t.add_link(n, sw);
        let end = t.link_mut(l).unwrap();
        end.a.iface.addrs = vec![format!("10.{r}.0.1/24")];
        for i in 0..8u8 {
            let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
            let l = t.add_link(pc, sw);
            t.link_mut(l).unwrap().a.iface.addrs = vec![format!("10.{r}.0.{}/24", 10 + i)];
            t.node_mut(pc).unwrap().ns.gateway = format!("10.{r}.0.1");
        }
    }
    // En ring av routrar med OSPF.
    for i in 0..routers.len() {
        let l = t.add_link(routers[i], routers[(i + 1) % routers.len()]);
        let link = t.link_mut(l).unwrap();
        link.a.iface.addrs = vec![format!("10.100.{i}.1/30")];
        link.b.iface.addrs = vec![format!("10.100.{i}.2/30")];
    }
    for r in routers {
        let names: Vec<String> = crate::frr::interfaces(&t, t.node(r).unwrap())
            .into_iter()
            .map(|i| i.0)
            .collect();
        t.node_mut(r).unwrap().ns.routing.ospf = Some(crate::frr::Ospf {
            ifaces: names
                .into_iter()
                .map(|iface| crate::frr::OspfIface {
                    iface,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
    }
    assert_eq!(t.nodes.len(), 60);
    let start = std::time::Instant::now();
    let w = weak_points(&t, &|_, _| {}, &AtomicBool::new(false)).unwrap();
    println!(
        "svaga punkter i {} enheter: {:.1} s, {} prov, {} punkter",
        t.nodes.len(),
        start.elapsed().as_secs_f32(),
        w.tested,
        w.points.len()
    );
    assert!(w.tested > 100);
    assert!(w.points.len() >= 48);
    let one = std::time::Instant::now();
    analyze(&t, &[Item::Cable(t.links[0].id)]).unwrap();
    println!("en fråga: {:.1} s", one.elapsed().as_secs_f32());
}
