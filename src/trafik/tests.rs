use super::profile::generate;
use super::run::{client_argv, server_argv};
use super::*;
use crate::model::{Node, Topology};

fn template() -> Topology {
    let t = crate::templates::all()
        .into_iter()
        .find(|t| t.id == "trafik")
        .unwrap();
    (t.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

#[test]
fn old_labs_load_and_plan_identically() {
    let t = template();
    let json = serde_json::to_string(&t).unwrap();
    let back: Topology = serde_json::from_str(&json).unwrap();
    assert_eq!(back.traffic, t.traffic);
    let mut without = t.clone();
    without.traffic = Traffic::default();
    let json = serde_json::to_string(&without).unwrap();
    assert!(!json.contains("traffic"), "{json}");
    let opts = crate::plan::PlanOptions::detect(None);
    assert_eq!(
        crate::plan::build_plan(&t, &opts).cmds().count(),
        crate::plan::build_plan(&without, &opts).cmds().count()
    );
    assert!(
        crate::plan::diff_plan(&without, &t, &opts)
            .cmds()
            .next()
            .is_none()
    );
}

#[test]
fn template_streams_are_valid() {
    let t = template();
    assert_eq!(problems(&t), Vec::<String>::new());
    assert_eq!(t.traffic.streams.len(), 5);
}

#[test]
fn profiles_pick_sources_and_targets_from_the_drawing() {
    let t = template();
    for p in [Profile::Kontor, Profile::Skola, Profile::Hemma] {
        for i in Intensity::ALL {
            let s = generate(&t, p, i).unwrap();
            assert!(!s.is_empty() && s.len() <= STREAMS_MAX, "{p:?} {i:?}");
            let mut with = t.clone();
            with.traffic.streams = s.clone();
            assert_eq!(problems(&with), Vec::<String>::new(), "{p:?} {i:?}");
            assert_eq!(generate(&t, p, i).unwrap(), s, "deterministiskt");
            for x in &s {
                let from = t.node(x.from).unwrap();
                assert!(from.ns.services.is_empty(), "{}: {}", x.name, from.name);
                if matches!(x.kind, Kind::Webb | Kind::Dns) {
                    assert_eq!(x.to, id(&t, "server"), "{}", x.name);
                }
            }
        }
    }
    let low = generate(&t, Profile::Kontor, Intensity::Lag).unwrap().len();
    let high = generate(&t, Profile::Kontor, Intensity::Hog).unwrap().len();
    assert!(low < high);
    assert!(generate(&Topology::default(), Profile::Kontor, Intensity::Normal).is_err());
}

#[test]
fn problems_and_limits() {
    let mut t = template();
    let (phone, server, router) = (id(&t, "telefon"), id(&t, "server"), id(&t, "r-huvud"));
    let check = |t: &Topology, s: Stream| stream_problem(t, &s);
    assert!(check(&t, Stream::new("a", Kind::Samtal, phone, phone)).is_some());
    assert!(check(&t, Stream::new("a", Kind::Samtal, phone, 999)).is_some());
    assert!(check(&t, Stream::new("a", Kind::Dns, phone, router)).is_some());
    assert!(check(&t, Stream::new("a", Kind::Samtal, id(&t, "sw-filial"), server)).is_some());
    let mut own = Stream::new("a", Kind::Eget, phone, server);
    own.port = 80;
    assert!(check(&t, own.clone()).is_some());
    own.port = 0;
    own.size = 10;
    assert!(check(&t, own).is_some());
    // En VM kan ta emot webb och DNS men aldrig skicka eller vara mottagare för annat.
    let vm = t.add_node(crate::model::NodeKind::Vm, [0.0, 0.0]);
    assert_eq!(check(&t, Stream::new("a", Kind::Webb, phone, vm)), None);
    assert!(check(&t, Stream::new("a", Kind::Samtal, phone, vm)).is_some());
    assert!(
        check(&t, Stream::new("a", Kind::Webb, vm, server))
            .unwrap()
            .contains("virtuell")
    );
    t.traffic.streams = (0..STREAMS_MAX + 1)
        .map(|i| Stream {
            kbit: STREAM_KBIT_MAX,
            ..Stream::new(format!("n{i}"), Kind::Nedladdning, phone, server)
        })
        .collect();
    let p = problems(&t).join("\n");
    assert!(p.contains("högst 24") && p.contains("500 Mbit/s"), "{p}");
}

#[test]
fn only_the_exact_commands_are_allowed() {
    for argv in [server_argv("a"), client_argv("a")] {
        crate::allow::check(&argv).unwrap();
        let mut more = argv.clone();
        more.push("x".into());
        assert!(crate::allow::check(&more).is_err());
        // Utan namnrymd: aldrig på datorn själv.
        assert!(crate::allow::check(&argv[4..]).is_err());
    }
}

#[test]
fn stream_nodes_have_namespaces() {
    let t = template();
    let with_ns: Vec<&Node> = t.nodes.iter().filter(|n| source_ok(n)).collect();
    assert_eq!(with_ns.len(), 7);
}
