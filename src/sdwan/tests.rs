use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::agent::{Choice, ClassConf, Config, Metrics};
use super::*;
use crate::model::Topology;
use crate::plan::{self, PlanOptions};
use crate::vpn::Keypair;

fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|t| t.id == "sdwan")
        .unwrap()
        .build)()
}

fn key(c: char) -> String {
    format!("{}=", c.to_string().repeat(43))
}

fn keys(b: &Built) -> BTreeMap<usize, Keypair> {
    (0..b.offices.len())
        .map(|i| {
            let c = (b'a' + i as u8) as char;
            (
                i,
                Keypair {
                    private: key(c),
                    public: key(c.to_ascii_uppercase()),
                },
            )
        })
        .collect()
}

fn argv(b: &Built, office: usize) -> Vec<Vec<String>> {
    plan_argv(b, office, &keys(b), "/usr/bin/natlabb")
}

#[test]
fn mallen_ger_nav_och_tva_tunnlar_per_filial() {
    let t = lab();
    let b = build(&t).unwrap();
    assert_eq!(b.colours, ["internet", "mpls"]);
    assert_eq!(b.hub, Some(0));
    assert_eq!(b.tunnels.len(), 4);
    // Filialen har bara tunnlar till navet, men når även den andra filialen.
    assert_eq!(b.peers(1), [0]);
    let nets = b.behind(1, 0);
    assert!(nets.contains(&(Ipv4Addr::new(10, 10, 0, 0), 24)), "{nets:?}");
    assert!(nets.contains(&(Ipv4Addr::new(10, 30, 0, 0), 24)), "{nets:?}");
    assert_eq!(nets.len(), 2);
    assert_eq!(b.behind(0, 2), [(Ipv4Addr::new(10, 30, 0, 0), 24)]);
    // Samtal föredrar MPLS, video Internet.
    assert_eq!(b.default_side(1, 0, 0).unwrap().own.iface, "sdw101");
    assert_eq!(b.default_side(1, 0, 1).unwrap().own.iface, "sdw100");
    assert!(problems(&t).iter().all(|p| !p.0), "{:?}", problems(&t));
}

/// `wireguard-go` har sin styrsocket i en katalog som alla namnrymder delar.
#[test]
fn tunnlarna_har_egna_namn_i_hela_labbet() {
    let b = build(&lab()).unwrap();
    let names: Vec<&str> = b
        .tunnels
        .iter()
        .flat_map(|t| [t.a.iface.as_str(), t.b.iface.as_str()])
        .collect();
    let unique: std::collections::BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(unique.len(), names.len(), "{names:?}");
    assert!(names.iter().all(|n| iface_ok(n)), "{names:?}");
}

#[test]
fn fullt_nat_och_portar_utan_krockar() {
    let mut t = lab();
    t.sdwan.as_mut().unwrap().hub = None;
    let b = build(&t).unwrap();
    assert_eq!(b.tunnels.len(), 6);
    for i in 0..b.offices.len() {
        let sides = b.sides(i);
        let mut ports: Vec<u16> = sides.iter().map(|s| s.own.port).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), sides.len());
        assert!(sides.iter().all(|s| iface_ok(&s.own.iface)));
        // Båda ändarna pekar på varandra.
        for s in &sides {
            assert!(b.sides(s.peer).iter().any(|x| x.peer == i && x.own == s.other));
        }
    }
}

#[test]
fn prefixen_tas_fran_ritningen_utan_underlagen() {
    let mut t = lab();
    for m in &mut t.sdwan.as_mut().unwrap().members {
        m.prefixes.clear();
    }
    let b = build(&t).unwrap();
    assert_eq!(b.offices[1].prefixes, [(Ipv4Addr::new(10, 20, 0, 0), 24)]);
}

#[test]
fn planen_har_regler_tabeller_och_agent() {
    let t = lab();
    let b = build(&t).unwrap();
    let a = argv(&b, 1);
    let lines: Vec<String> = a.iter().map(|x| x.join(" ")).collect();
    for want in [
        "ip route replace 198.51.100.2/32 via 198.51.100.5 dev eth0",
        "ip route replace 10.10.0.0/24 dev sdw101 table 5000",
        "ip route replace 10.10.0.0/24 dev sdw100 table 5001",
        "ip rule add priority 900 fwmark 5000 table 5000",
        "ip rule add priority 903 fwmark 5003 table 5003",
    ] {
        assert!(lines.iter().any(|l| l == want), "{want} saknas: {lines:#?}");
    }
    let nft = &a.iter().find(|x| x[0] == "nft").unwrap()[1];
    assert!(nft.contains("ip dscp 46 meta mark set 5000 return"), "{nft}");
    assert!(nft.contains("    meta mark set 5003 return"), "{nft}");
    assert!(nft.contains("elements = { 10.10.0.0/24, 10.30.0.0/24 }"), "{nft}");
    // Allt som körs går igenom listan över tillåtna kommandon.
    crate::rstpd::set_exe(std::path::Path::new("/usr/bin/natlabb"));
    for i in 0..b.offices.len() {
        for mut c in argv(&b, i) {
            if c.contains(&START_NAME.to_string()) {
                c[5] = crate::rstpd::exe();
            }
            let mut full: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
            full.extend(c);
            crate::allow::check(&full).unwrap_or_else(|e| panic!("{full:?}: {e}"));
        }
    }
    for c in [down_argv("r1"), show_argv("r1")] {
        let mut full: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
        full.extend(c);
        crate::allow::check(&full).unwrap();
    }
}

#[test]
fn allow_nekar_andra_former() {
    let ns = |a: &[&str]| {
        let mut full: Vec<String> = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
        full.extend(a.iter().map(|s| s.to_string()));
        crate::allow::check(&full)
    };
    let setup = wg_setup_script();
    let dir = node_dir("r1");
    assert!(
        ns(&[
            "sh",
            "-c",
            setup,
            WG_SETUP_NAME,
            &dir,
            "YQ==",
            "sdw101",
            "100.100.0.1/31"
        ])
        .is_ok()
    );
    for bad in [
        ["/tmp/x", "YQ==", "sdw101", "100.100.0.1/31"],
        [dir.as_str(), "a;b", "sdw101", "100.100.0.1/31"],
        [dir.as_str(), "YQ==", "eth0", "100.100.0.1/31"],
        [dir.as_str(), "YQ==", "sdw101", "10.0.0.1/24"],
    ] {
        let mut a = vec!["sh", "-c", setup, WG_SETUP_NAME];
        a.extend(bad);
        assert!(ns(&a).is_err(), "{bad:?}");
    }
    assert!(ns(&["sh", "-c", start_script(), START_NAME, &dir, "/bin/sh", "YQ=="]).is_err());
    assert!(ns(&["sh", "-c", down_script(), DOWN_NAME, "/run/natlabb/wan/r1"]).is_err());
    assert!(
        ns(&[
            "ip", "rule", "add", "priority", "900", "fwmark", "5000", "table", "5000"
        ])
        .is_ok()
    );
    assert!(
        ns(&[
            "ip", "rule", "add", "priority", "900", "fwmark", "6000", "table", "5000"
        ])
        .is_err()
    );
    assert!(
        ns(&[
            "ip", "rule", "add", "priority", "700", "fwmark", "5000", "table", "5000"
        ])
        .is_err()
    );
    let script = start_script().to_string();
    assert!(
        crate::allow::check(&["sh", "-c", &script, START_NAME, &dir, "x", "YQ=="].map(String::from)).is_err(),
        "agenten får inte startas utanför en namnrymd"
    );
}

#[test]
fn nycklar_visas_aldrig() {
    let t = lab();
    let b = build(&t).unwrap();
    let k = keys(&b);
    for c in argv(&b, 0) {
        let shown = plan::cmd_line(&c);
        for pair in k.values() {
            assert!(!shown.contains(&pair.private));
        }
        if c.contains(&WG_SETUP_NAME.to_string()) {
            assert!(shown.contains("<dolt>") && !shown.contains(&c[5]), "{shown}");
            assert!(!plan::journal_argv(&c).iter().any(|a| a == &c[5]));
        }
    }
    let config = serde_json::to_string(&agent_config(&b, 0)).unwrap();
    for pair in k.values() {
        assert!(!config.contains(&pair.private) && !config.contains(&pair.public));
    }
    assert!(!serde_json::to_string(&t).unwrap().contains("PrivateKey"));
}

#[test]
fn agentens_installningar_tolkas_strikt() {
    let b = build(&lab()).unwrap();
    for i in 0..3 {
        let c = agent_config(&b, i);
        c.check().unwrap();
        let text = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<Config>(&text).unwrap(), c);
    }
    let mut c = agent_config(&b, 1);
    c.peers[0].tunnels[0].iface = "eth0".into();
    assert!(c.check().is_err());
    assert!(serde_json::from_str::<Config>("{\"node\":\"a\",\"peers\":[],\"classes\":[],\"x\":1}").is_err());
}

#[test]
fn rutterna_byggs_bara_ur_installningarna() {
    let b = build(&lab()).unwrap();
    let c = agent_config(&b, 1);
    let r = agent::route_argv(&c, 0, 0, &[1]).unwrap();
    assert_eq!(r[0].join(" "), "route replace 10.10.0.0/24 table 5000 dev sdw101");
    let both = agent::route_argv(&c, 3, 0, &[0, 1]).unwrap();
    assert!(
        both[0]
            .join(" ")
            .ends_with("table 5003 nexthop dev sdw100 nexthop dev sdw101")
    );
    assert!(agent::route_argv(&c, 9, 0, &[0]).is_none());
    assert!(agent::route_argv(&c, 0, 1, &[0]).is_none());
    assert!(agent::route_argv(&c, 0, 0, &[2]).is_none());
    assert!(agent::route_argv(&c, 0, 0, &[]).is_none());
}

fn samtal(share: bool) -> ClassConf {
    ClassConf {
        name: "Samtal".into(),
        loss: 1,
        latency: 150,
        jitter: 30,
        prefer: "mpls".into(),
        share,
    }
}

fn m(loss: f64, latency: f64) -> Metrics {
    Metrics {
        loss,
        latency,
        jitter: 1.0,
        samples: 50,
        dead: false,
    }
}

#[test]
fn byter_fort_och_gar_tillbaka_efter_en_halv_minut() {
    let c = samtal(false);
    // Tunnel 1 (mpls) föredras.
    let order = [1, 0];
    let mut ch = Choice::new(1, 2);
    let ok = [m(0.0, 20.0), m(0.0, 5.0)];
    let bad = [m(0.0, 20.0), m(6.0, 5.0)];
    assert_eq!(ch.update(&c, &ok, &order, 1.0), None);
    assert_eq!(ch.update(&c, &bad, &order, 2.0).as_deref(), Some("förlust 6 %"));
    assert_eq!(ch.current, [0]);
    // Bra igen: väntar 30 sekunder.
    assert_eq!(ch.update(&c, &ok, &order, 10.0), None);
    assert_eq!(ch.update(&c, &ok, &order, 39.0), None);
    assert_eq!(
        ch.update(&c, &ok, &order, 40.5).as_deref(),
        Some("kraven hålls igen")
    );
    assert_eq!(ch.current, [1]);
    // En kort störning nollställer klockan.
    ch.update(&c, &bad, &order, 50.0);
    ch.update(&c, &ok, &order, 60.0);
    ch.update(&c, &bad, &order, 80.0);
    ch.update(&c, &ok, &order, 81.0);
    assert_eq!(ch.update(&c, &ok, &order, 100.0), None);
    assert_eq!(ch.current, [0]);
}

#[test]
fn nar_ingen_haller_kraven_valjs_den_basta() {
    let c = samtal(false);
    let mut ch = Choice::new(1, 2);
    let both = [m(3.0, 20.0), m(20.0, 5.0)];
    assert!(ch.update(&c, &both, &[1, 0], 1.0).is_some());
    assert_eq!(ch.current, [0]);
    // Ungefär lika dåliga: ingen flaxning.
    let near = [m(4.0, 20.0), m(3.5, 20.0)];
    assert_eq!(ch.update(&c, &near, &[1, 0], 2.0), None);
    // Utan mätningar rörs inget.
    let mut ch = Choice::new(1, 2);
    let none = [Metrics::default(), Metrics::default()];
    assert_eq!(ch.update(&c, &none, &[1, 0], 1.0), None);
    let dead = Metrics {
        dead: true,
        loss: 100.0,
        samples: 50,
        ..Metrics::default()
    };
    assert_eq!(
        ch.update(&c, &[m(0.0, 20.0), dead], &[1, 0], 2.0).as_deref(),
        Some("inget svar")
    );
}

#[test]
fn lastdelning_tar_med_alla_som_haller() {
    let c = samtal(true);
    let mut ch = Choice::new(1, 2);
    let ok = [m(0.0, 20.0), m(0.0, 5.0)];
    assert_eq!(ch.update(&c, &ok, &[1, 0], 1.0), None);
    assert!(ch.update(&c, &ok, &[1, 0], 32.0).is_some());
    assert_eq!(ch.current, [1, 0]);
    let bad = [m(5.0, 20.0), m(0.0, 5.0)];
    assert!(ch.update(&c, &bad, &[1, 0], 33.0).is_some());
    assert_eq!(ch.current, [1]);
}

#[test]
fn klassningen_foljer_dscp_port_och_nat() {
    let mut classes = default_classes();
    classes[2] = Class {
        name: "Ekonomi".into(),
        proto: "tcp".into(),
        port: 5432,
        net: "10.10.0.0/24".into(),
        ..classes[2].clone()
    };
    classes[2].dscp = None;
    let dst = Ipv4Addr::new(10, 10, 0, 10);
    let of = |proto, port, dscp, dst| classify(&classes, proto, (None, port), dscp, None, dst);
    assert_eq!(of("udp", Some(5004), Some(46), dst), 0);
    assert_eq!(of("tcp", Some(5432), None, dst), 2);
    assert_eq!(of("tcp", Some(5432), None, Ipv4Addr::new(10, 9, 0, 1)), 3);
    assert_eq!(of("udp", Some(5432), None, dst), 3);
}

#[test]
fn kontrollen_hittar_fel() {
    let mut t = lab();
    let s = t.sdwan.as_mut().unwrap();
    s.members[2].prefixes = vec!["10.20.0.0/16".into()];
    s.members[1].underlays[1].colour = "fiber".into();
    s.classes[0].prefer = "lte".into();
    let text = format!("{:?}", problems(&t));
    for want in ["överlappar", "ingen motpart", "föredrar lte"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert!(problems(&t).iter().any(|p| p.0));
}

#[test]
fn gamla_labb_far_inget_sdwan_och_en_diff_bygger_om() {
    let t = lab();
    let mut plain = t.clone();
    plain.sdwan = None;
    assert!(!serde_json::to_string(&plain).unwrap().contains("sdwan"));
    let back: Topology = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
    assert_eq!(back.sdwan, t.sdwan);
    let opts = PlanOptions::detect(None);
    let has = |p: &plan::Plan, what: &str| p.cmds().any(|c| c.argv.iter().any(|a| a == what));
    // Samma ritning och bara ändrade kabelegenskaper rör inte SD-WAN.
    let same = plan::diff_plan(&t, &t, &opts);
    assert!(!has(&same, DOWN_NAME));
    let mut lossy = t.clone();
    let l = lossy.links.iter_mut().find(|l| l.netem.is_some()).unwrap();
    l.netem.as_mut().unwrap().loss_hundredths = 500;
    assert!(!has(&plan::diff_plan(&t, &lossy, &opts), DOWN_NAME));
    let mut changed = t.clone();
    changed.sdwan.as_mut().unwrap().classes[1].prefer = "mpls".into();
    assert!(has(&plan::diff_plan(&t, &changed, &opts), DOWN_NAME));
    assert!(has(&plan::teardown_plan(&t), DOWN_NAME));
    // En borttagen medlem försvinner ur nätet.
    let mut removed = t.clone();
    let id = removed.sdwan.as_ref().unwrap().members[2].node;
    removed.remove_node(id);
    assert_eq!(removed.sdwan.as_ref().unwrap().members.len(), 2);
}

#[test]
fn vagsparningen_foljer_foredragen_transport() {
    let t = lab();
    let id = |name: &str| t.nodes.iter().find(|n| n.name == name).unwrap().id;
    let b = crate::sdwan::build(&t).unwrap();
    let to = b.offices.iter().find(|o| o.name == "k1").unwrap().prefixes[0].0;
    let to = std::net::Ipv4Addr::from(u32::from(to) + 10).to_string();
    let tr = crate::pathtrace::trace(&t, id("pc0"), &to, None).unwrap();
    assert!(
        matches!(tr.outcome, crate::pathtrace::Outcome::Reached),
        "{tr:#?}"
    );
    let outer: Vec<_> = tr.hops.iter().filter_map(|h| h.tunnel.as_ref()).collect();
    assert!(!outer.is_empty(), "{tr:#?}");
    assert!(
        outer
            .iter()
            .all(|x| x.gre.is_none() && x.port >= crate::sdwan::PORT)
    );
    assert!(
        tr.hops.iter().any(|h| h.note.contains("WireGuard till")),
        "{tr:#?}"
    );
}

#[test]
fn andringen_bygger_samma_nat_och_exporten_sager_till() {
    use crate::control::{Edit, apply_edit};
    let t = lab();
    let mut other = t.clone();
    apply_edit(&mut other, &Edit::SetSdwan { sdwan: None }).unwrap();
    assert!(other.sdwan.is_none());
    let name = |id| t.node(id).unwrap().name.clone();
    let s = t.sdwan.as_ref().unwrap();
    let members: Vec<_> = s
        .members
        .iter()
        .map(
            |m| serde_json::json!({"device": name(m.node), "underlays": m.underlays, "prefixes": m.prefixes}),
        )
        .collect();
    let edit: Edit = serde_json::from_value(serde_json::json!({
        "op": "set_sdwan",
        "sdwan": {"members": members, "hub": s.hub.map(name), "classes": s.classes},
    }))
    .unwrap();
    apply_edit(&mut other, &edit).unwrap();
    assert_eq!(other.sdwan, t.sdwan);
    let pc: Edit = serde_json::from_value(serde_json::json!({
        "op": "set_sdwan",
        "sdwan": {"members": [{"device": "pc0", "underlays": []}]},
    }))
    .unwrap();
    assert!(apply_edit(&mut other, &pc).is_err());
    for skipped in [
        crate::clab::export(&t).skipped,
        crate::ansible::export(&t).skipped,
    ] {
        assert!(skipped.iter().any(|x| x.starts_with("SD-WAN")), "{skipped:?}");
    }
}
