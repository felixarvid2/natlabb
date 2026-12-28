use super::view::{self, Filter};
use super::*;
use crate::model::{FlowVersion, NodeKind, ServiceEngine};

fn collector_service() -> Service {
    Service {
        kind: ServiceKind::FlowCollector,
        engine: ServiceEngine::Flowcollector,
        ..Service::default()
    }
}

/// pc1 - r1 - insamlare, och pc1 på en Linuxbrygga och en OVS.
fn lab() -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    let r = t.add_node(NodeKind::Router, [1.0, 0.0]);
    let c = t.add_node(NodeKind::Pc, [2.0, 0.0]);
    let a = t.add_link(pc, r);
    let l = t.link_mut(a).unwrap();
    l.a.iface.addrs = vec!["10.1.0.2/24".into()];
    l.b.iface.addrs = vec!["10.1.0.1/24".into()];
    let b = t.add_link(r, c);
    let l = t.link_mut(b).unwrap();
    l.a.iface.addrs = vec!["10.2.0.1/24".into()];
    l.b.iface.addrs = vec!["10.2.0.2/24".into()];
    t.node_mut(pc).unwrap().ns.gateway = "10.1.0.1".into();
    t.node_mut(c).unwrap().ns.gateway = "10.2.0.1".into();
    t.node_mut(c).unwrap().ns.services = vec![collector_service()];
    t.node_mut(r).unwrap().flow_export = Some(FlowExport::new(c));
    (t, r, c)
}

fn switches(t: &mut Topology, c: NodeId) -> (NodeId, NodeId) {
    let a = t.add_node(NodeKind::Switch, [0.0, 1.0]);
    let b = t.add_node(NodeKind::OvsSwitch, [1.0, 1.0]);
    t.add_link(a, b);
    for id in [a, b] {
        t.node_mut(id).unwrap().flow_export = Some(FlowExport::new(c));
    }
    (a, b)
}

#[test]
fn gamla_filer_och_tomma_falt() {
    let json = serde_json::to_string(&Topology::default()).unwrap();
    assert!(!json.contains("flow"));
    let (t, r, c) = lab();
    let json = serde_json::to_string(t.node(r).unwrap()).unwrap();
    assert!(json.contains("flow_export") && !json.contains("interfaces"));
    let f: FlowExport = serde_json::from_str(&format!("{{\"collector\":{c}}}")).unwrap();
    assert_eq!(f, FlowExport::new(c));
}

#[test]
fn planen_startar_river_och_tillats() {
    let (mut t, r, c) = lab();
    let (bridge, ovs) = switches(&mut t, c);
    let s = setup(&t, t.node(r).unwrap()).unwrap();
    assert!(s.start.iter().any(|a| a == "10.2.0.2"), "{:?}", s.start);
    assert!(s.netns.is_some() && s.ovs.is_none());
    assert!(setup(&t, t.node(bridge).unwrap()).unwrap().netns.is_none());
    assert!(setup(&t, t.node(ovs).unwrap()).unwrap().ovs.is_some());

    let opts = crate::plan::PlanOptions::default();
    let build = crate::plan::build_plan(&t, &opts);
    let text: Vec<String> = build.cmds().map(|c| c.argv.join(" ")).collect();
    for want in [COLLECTOR_COMMAND, EXPORT_COMMAND, RELAY_COMMAND, "create sflow"] {
        assert!(text.iter().any(|x| x.contains(want)), "{want}: {text:?}");
    }
    let down = crate::plan::teardown_plan(&t);
    for p in [&build, &down] {
        for c in p.cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
            let starts = [EXPORT_COMMAND, RELAY_COMMAND, COLLECTOR_COMMAND, "sflow=@sf"];
            if c.argv.iter().any(|a| starts.contains(&a.as_str())) {
                assert!(c.undo.is_some(), "{:?}", c.argv);
            }
        }
    }
    let down: Vec<String> = down.cmds().map(|c| c.argv.join(" ")).collect();
    for n in [r, bridge, ovs] {
        let pid = format!("{}/service.pid", exporter_dir(&t.node(n).unwrap().name));
        assert!(down.iter().any(|x| x.contains(&pid)), "{pid}: {down:?}");
    }
}

#[test]
fn andring_startar_bara_exportoren() {
    let (t, r, _) = lab();
    let mut new = t.clone();
    new.node_mut(r).unwrap().flow_export.as_mut().unwrap().version = FlowVersion::Ipfix;
    let opts = crate::plan::PlanOptions::default();
    let text: Vec<String> = crate::plan::diff_plan(&t, &new, &opts)
        .cmds()
        .map(|c| c.argv.join(" "))
        .collect();
    assert!(
        text.iter()
            .any(|x| x.contains(EXPORT_COMMAND) && x.contains(" 10 ")),
        "{text:?}"
    );
    assert!(!text.iter().any(|x| x.contains("netns add")), "{text:?}");
    assert!(!text.iter().any(|x| x.contains(COLLECTOR_COMMAND)), "{text:?}");
    // Utan ändring görs inget.
    assert!(crate::plan::diff_plan(&t, &t, &opts).cmds().next().is_none());
}

#[test]
fn allow_nekar_andra_former() {
    use crate::allow::check;
    let (mut t, r, c) = lab();
    let (bridge, ovs) = switches(&mut t, c);
    let ns = |name: &str, v: &[String]| {
        let mut a: Vec<String> = ["ip", "netns", "exec", name].map(String::from).to_vec();
        a.extend(v.iter().cloned());
        a
    };
    let router = setup(&t, t.node(r).unwrap()).unwrap();
    let name = router.netns.clone().unwrap();
    assert_eq!(check(&ns(&name, &router.start)), Ok(()));
    // Utanför namnrymden får bara switchens form köras.
    assert!(check(&router.start).is_err());
    for (i, v) in [
        (2, "/etc"),
        (2, "/run/natlabb/svc/../flode"),
        (4, "5"),
        (5, "0"),
        (7, "0.0.0.0"),
        (7, "exempel.se"),
        (8, "r1"),
        (10, "e th"),
        (10, "-i"),
    ] {
        let mut bad = router.start.clone();
        bad[i] = v.into();
        assert!(check(&ns(&name, &bad)).is_err(), "{i} {v}");
    }
    let sw = setup(&t, t.node(bridge).unwrap()).unwrap();
    assert_eq!(check(&sw.start), Ok(()));
    assert!(check(&ns(&name, &sw.start)).is_err());
    let relay = setup(&t, t.node(ovs).unwrap()).unwrap();
    assert_eq!(check(&relay.start), Ok(()));
    let mut bad = relay.start.clone();
    bad[4] = "514".into();
    assert!(check(&bad).is_err());
    let flow = relay.ovs.unwrap();
    assert_eq!(check(&flow), Ok(()));
    for (i, v) in [
        (6, "target=\"10.0.0.1:6343\""),
        (5, "agent=eth0"),
        (14, "stp_enable=true"),
    ] {
        let mut bad = flow.clone();
        bad[i] = v.into();
        assert!(check(&bad).is_err(), "{i} {v}");
    }
    let clear = sflow_clear_argv("br0");
    assert_eq!(check(&clear), Ok(()));
    let mut bad = clear;
    bad[5] = "ports".into();
    assert!(check(&bad).is_err());
}

#[test]
fn varningar() {
    let (mut t, r, c) = lab();
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    let text = |t: &Topology| problems(t).into_iter().map(|p| p.2).collect::<Vec<_>>().join(" ");
    // Ingen insamlare på noden.
    t.node_mut(c).unwrap().ns.services.clear();
    assert!(text(&t).contains("inte har någon flödesinsamlare"));
    // Två insamlare.
    t.node_mut(c).unwrap().ns.services = vec![collector_service(), collector_service()];
    assert!(problems(&t).iter().any(|p| p.1 == Severity::Error));
    t.node_mut(c).unwrap().ns.services = vec![collector_service()];
    // Ingen väg dit: en adress utanför näten.
    t.node_mut(r).unwrap().flow_export.as_mut().unwrap().address = "192.0.2.1".into();
    assert!(text(&t).contains("når inte insamlaren"), "{}", text(&t));
    let f = t.node_mut(r).unwrap().flow_export.as_mut().unwrap();
    f.address.clear();
    f.interfaces = vec!["finnsinte".into()];
    assert!(text(&t).contains("finnsinte"));
    t.node_mut(r).unwrap().flow_export = Some(FlowExport::new(999));
    assert!(text(&t).contains("finns inte"));
}

#[test]
fn sammanstallningen_raknar_dubbletter_en_gang() {
    let (mut t, r, c) = lab();
    let (bridge, _) = switches(&mut t, c);
    let [hi, lo] = (bridge as u16).to_be_bytes();
    let now = 1_700_000_100_000u64;
    let s = Snapshot {
        time_ms: now,
        started_ms: now - 100_000,
        exporters: vec![
            Exporter {
                addr: "10.2.0.1".parse().unwrap(),
                domain: r,
                last_ms: now - 2_000,
                ..Exporter::default()
            },
            Exporter {
                addr: IpAddr::from([127, 1, hi, lo]),
                domain: bridge,
                ..Exporter::default()
            },
        ],
        keys: vec![
            (
                "10.1.0.2".parse().unwrap(),
                "10.2.0.2".parse().unwrap(),
                6,
                40000,
                80,
                46,
            ),
            (
                "10.2.0.2".parse().unwrap(),
                "192.0.2.9".parse().unwrap(),
                17,
                53,
                50000,
                0,
            ),
        ],
        buckets: vec![
            (
                1_700_000_050,
                vec![(0, 0, 1000, 2), (1, 0, 900, 2), (1, 1, 100, 1)],
            ),
            (1_700_000_060, vec![(0, 0, 500, 1)]),
        ],
        ..Snapshot::default()
    };
    let all = view::summarize(
        &t,
        &s,
        Filter {
            minutes: 5,
            ..Filter::default()
        },
    );
    assert_eq!(all.bytes, 1600);
    assert_eq!(all.seconds, 100);
    let pc = t.nodes[0].name.clone();
    assert_eq!(all.sources[0].name, pc);
    assert_eq!(all.destinations[1].name, "192.0.2.9");
    assert_eq!(all.ports[0].name, "80/tcp");
    assert_eq!(all.ports[1].name, "53/udp");
    assert_eq!(all.dscp[0].name, "46 (EF)");
    let router = t.node(r).unwrap().name.clone();
    let switch = t.node(bridge).unwrap().name.clone();
    assert_eq!(all.exporters[0].name, router);
    assert_eq!(all.exporters[1].name, switch);
    assert_eq!(all.exporters[0].seen_secs, 2);
    assert_eq!(all.series.len(), 2);
    assert!(all.series[0].kbit.iter().any(|&v| v > 0.0));
    let only = view::summarize(
        &t,
        &s,
        Filter {
            minutes: 5,
            exporter: Some(bridge),
            ..Filter::default()
        },
    );
    assert_eq!(only.bytes, 1000);
    let node = view::summarize(
        &t,
        &s,
        Filter {
            minutes: 5,
            node: Some(t.nodes[0].id),
            ..Filter::default()
        },
    );
    assert_eq!(node.bytes, 1500);
    assert!(view::lines(&all).iter().any(|l| l.contains("80/tcp")));
    // Filen måste hänga ihop.
    let json = serde_json::to_string(&s).unwrap();
    assert_eq!(Snapshot::parse(&json), Some(s.clone()));
    let mut bad = s;
    bad.buckets[0].1[0].1 = 7;
    assert_eq!(Snapshot::parse(&serde_json::to_string(&bad).unwrap()), None);
}

#[test]
fn en_switch_mater_bara_sina_egna_portar() {
    let (mut t, r, c) = lab();
    let (bridge, ovs) = switches(&mut t, c);
    let own = link_interfaces(&t, bridge);
    for id in [bridge, ovs] {
        let f = t.node_mut(id).unwrap().flow_export.as_mut().unwrap();
        f.interfaces = vec!["eno1".into(), "wlp2s0".into()];
    }
    // Exportören för en switch kör på datorn, där eno1 kan vara dess riktiga nätkort.
    for id in [bridge, ovs] {
        let s = setup(&t, t.node(id).unwrap());
        assert!(!format!("{s:?}").contains("eno1"), "{s:?}");
    }
    assert!(setup(&t, t.node(bridge).unwrap()).is_none());
    let f = t.node_mut(bridge).unwrap().flow_export.as_mut().unwrap();
    f.interfaces.push(own[0].clone());
    let s = setup(&t, t.node(bridge).unwrap()).unwrap();
    assert_eq!(s.start.last(), Some(&own[0]));
    assert!(!s.start.iter().any(|a| a == "eno1"));
    // En router kör i sin egen namnrymd och får välja till exempel ett VLAN.
    let f = t.node_mut(r).unwrap().flow_export.as_mut().unwrap();
    f.interfaces = vec!["eth0.10".into()];
    assert!(
        setup(&t, t.node(r).unwrap())
            .unwrap()
            .start
            .iter()
            .any(|a| a == "eth0.10")
    );
}

/// Byten som sammanställningen räknar när två routrar rapporterar samma flöde i hinkarna.
fn total_of(rows: &[(u64, &[(u16, u64)])]) -> u64 {
    let (t, r, _) = lab();
    let now = 1_700_000_100_000u64;
    let exporter = |last: u8| Exporter {
        addr: IpAddr::from([10, 2, 0, last]),
        domain: r,
        ..Exporter::default()
    };
    let s = Snapshot {
        time_ms: now,
        started_ms: now - 100_000,
        exporters: vec![exporter(1), exporter(3)],
        keys: vec![(
            "10.1.0.2".parse().unwrap(),
            "10.2.0.2".parse().unwrap(),
            17,
            40000,
            8888,
            0,
        )],
        buckets: rows
            .iter()
            .map(|(i, v)| {
                let time = 1_700_000_000 + i * BUCKET_SECS;
                (time, v.iter().map(|&(e, bytes)| (e, 0, bytes, 1)).collect())
            })
            .collect(),
        ..Snapshot::default()
    };
    let minutes = 5;
    let all = view::summarize(
        &t,
        &s,
        Filter {
            minutes,
            ..Filter::default()
        },
    );
    assert_eq!(all.flows.iter().map(|f| f.bytes).sum::<u64>(), all.bytes);
    all.bytes
}

#[test]
fn tva_routrar_som_delar_upp_flodet_olika_raknas_en_gang() {
    // Samma 100 byte, men uppdelade 60 + 40 hos den ena och 40 + 60 hos den andra.
    assert_eq!(
        total_of(&[(1, &[(0, 60), (1, 40)]), (2, &[(0, 40), (1, 60)])]),
        100
    );
    // Den ena hann in i en hink till.
    assert_eq!(total_of(&[(1, &[(0, 100), (1, 50)]), (2, &[(1, 50)])]), 100);
    // Vägen byttes: den första routern ser början och den andra fortsättningen.
    assert_eq!(
        total_of(&[(1, &[(0, 100)]), (8, &[(1, 70)]), (9, &[(1, 30)])]),
        200
    );
}
