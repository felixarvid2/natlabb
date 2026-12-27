use super::*;
use crate::model::{Appliance, NodeKind};
use crate::voip::agent::{self, Leg};
use crate::voip::{calls, pbx, phone};

/// Växel och två telefoner på en switch, med en dator bakom den första.
fn lab(voice: Option<u16>) -> (Topology, NodeId, NodeId, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let x = t.add_appliance(Appliance::Telefonvaxel, [0.0, 0.0]);
    let a = t.add_appliance(Appliance::Iptelefon, [0.0, 0.0]);
    let b = t.add_appliance(Appliance::Iptelefon, [0.0, 0.0]);
    for (n, addr) in [(x, "10.20.0.10/24"), (a, "10.20.0.11/24"), (b, "10.20.0.12/24")] {
        let l = t.add_link(n, sw);
        let l = t.link_mut(l).unwrap();
        l.a.iface.addrs = vec![addr.into()];
        l.b.iface.vlan = VlanMode::Access(if n == x { voice.unwrap_or(1) } else { 1 });
        if n != x {
            l.b.iface.voice_vlan = voice;
        }
    }
    let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
    if voice.is_some() {
        t.add_link(pc, a);
    }
    (t, x, a, b, pc)
}

fn node(t: &Topology, id: NodeId) -> &Node {
    t.node(id).unwrap()
}

#[test]
fn nya_telefoner_far_nasta_nummer() {
    let (t, _, a, b, _) = lab(None);
    assert_eq!(phone_of(node(&t, a)).unwrap().number, "101");
    assert_eq!(phone_of(node(&t, b)).unwrap().number, "102");
    assert!(number_ok("101") && !number_ok("1") && !number_ok("10a") && !number_ok("123456789"));
    assert!(password_ok("a.b_c-1") && !password_ok("a b") && !password_ok("a\nb") && !password_ok(""));
}

#[test]
fn utan_rost_vlan_byggs_ritningen_som_den_ar() {
    let (t, ..) = lab(None);
    assert!(matches!(effective(&t), Cow::Borrowed(_)));
    assert!(matches!(analysis(&t), Cow::Borrowed(_)));
    let old: Topology = serde_json::from_str(r#"{"nodes":[],"links":[]}"#).unwrap();
    assert!(!used(&old));
    let text = serde_json::to_string(&Topology::default()).unwrap();
    assert!(!text.contains("voice_vlan") && !text.contains("phone") && !text.contains("ring_group"));
}

#[test]
fn rost_vlan_blir_trunk_och_vlan_granssnitt() {
    let (t, _, a, _, pc) = lab(Some(20));
    let eff = effective(&t);
    let (link, data, voice) = voice_port(&t, a).unwrap();
    assert_eq!((data, voice), (1, 20));
    let (me, peer) = eff.link(link).unwrap().ends_for(a).unwrap();
    assert_eq!(peer.iface.vlan, VlanMode::Trunk(vec![1, 20]));
    assert_eq!(peer.iface.native_vlan, Some(1));
    assert!(me.iface.addrs.is_empty());
    assert_eq!(me.iface.vlans[0].vid, 20);
    assert_eq!(me.iface.vlans[0].addrs, ["10.20.0.11/24"]);
    // En gång till ändrar ingenting.
    assert_eq!(effective(&eff).as_ref(), eff.as_ref());
    // Datorn bakom telefonen räknas som kopplad till switchen i portens VLAN.
    let view = analysis(&t);
    let l = view.links_of(pc).next().unwrap();
    let (_, peer) = l.ends_for(pc).unwrap();
    assert!(node(&view, peer.node).kind.is_switch());
    assert_eq!(peer.iface.vlan, VlanMode::Access(1));
    assert_eq!(passthrough(&t, a).len(), 2);
}

#[test]
fn kontrollen_sager_vad_som_ar_fel() {
    let (mut t, _, a, b, _) = lab(Some(20));
    let errors =
        |t: &Topology| -> Vec<String> { problems(t).into_iter().filter(|p| p.1).map(|p| p.2).collect() };
    assert_eq!(errors(&t), Vec::<String>::new());
    t.node_mut(b).unwrap().ns.phone.as_mut().unwrap().number = "101".into();
    assert!(
        errors(&t)
            .iter()
            .any(|m| m.contains("används av en annan telefon"))
    );
    let (link, ..) = voice_port(&t, a).unwrap();
    let l = t.link_mut(link).unwrap();
    l.b.iface.voice_vlan = Some(1);
    assert!(errors(&t).iter().any(|m| m.contains("ska vara olika")));
    t.link_mut(link).unwrap().b.iface.voice_vlan = None;
    assert!(errors(&t).iter().any(|m| m.contains("kräver röst-VLAN")));
}

#[test]
fn vaxelns_och_telefonens_filer() {
    let (mut t, x, a, ..) = lab(None);
    t.node_mut(x).unwrap().ns.services[0].ring_group = "200".into();
    t.node_mut(a).unwrap().ns.phone.as_mut().unwrap().password = "hemlis".into();
    let files = pbx::files(&t, node(&t, x), 0);
    assert!(files.iter().all(|f| pbx::file_ok(f.0)));
    let file = |name: &str| files.iter().find(|f| f.0 == name).unwrap().1.clone();
    assert!(file("pjsip.conf").contains("password=hemlis\n"));
    assert!(file("pjsip.conf").contains("tos_audio=ef"));
    assert!(file("extensions.conf").contains("Dial(PJSIP/101&PJSIP/102,30)"));
    assert!(file("extensions.conf").contains("exten => *43,1,Answer()"));
    assert!(file("modules.conf").contains("autoload=no"));
    for no in ["manager", "res_ari", "res_http", "chan_sip"] {
        assert!(!file("modules.conf").contains(no), "{no}");
    }
    assert!(phone::ready(&t, node(&t, a)));
    // Hemligheten syns inte i förhandsgranskningen.
    for argv in [
        pbx::setup_argv(&t, node(&t, x), 0),
        phone::setup_argv(&t, node(&t, a)),
    ] {
        let line = crate::plan::cmd_line(&argv);
        assert!(line.contains("<dolt>"), "{line}");
        assert!(!line.contains(&crate::services::base64("hemlis")));
    }
}

#[test]
fn bara_planens_kommandon_slapps_igenom() {
    let (t, x, a, ..) = lab(Some(20));
    let t = effective(&t);
    let in_ns = |ns: &str, argv: Vec<String>| {
        let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
        v.extend(argv);
        v
    };
    let (x, a) = (node(&t, x), node(&t, a));
    let good = [
        in_ns(&x.name, pbx::setup_argv(&t, x, 0)),
        in_ns(&x.name, pbx::start_argv(x, 0)),
        phone::setup_argv(&t, a),
        phone::sound_argv(a),
        in_ns(&a.name, phone::start_argv(a)),
        in_ns(&a.name, phone::bridge_argv(&t, a).unwrap()),
        phone::stop_argv(&a.name),
        calls::agent_argv(&a.name),
    ];
    for argv in &good {
        crate::allow::check(argv).unwrap_or_else(|e| panic!("{e}: {argv:?}"));
    }
    let change = |argv: &Vec<String>, at: usize, to: &str| {
        let mut v = argv.clone();
        v[at] = to.into();
        v
    };
    let setup = phone::setup_argv(&t, a);
    let sound = phone::sound_argv(a);
    let pbx_setup = pbx::setup_argv(&t, x, 0);
    let agent = calls::agent_argv(&a.name);
    let mut extra = agent.clone();
    extra.push("--x".into());
    let bad = [
        change(&setup, 4, "/etc"),
        change(&setup, 4, "/run/natlabb/svc/../../etc/tel"),
        change(&setup, 5, "inte base64!"),
        change(&setup, 2, "rm -rf /"),
        change(&sound, 2, "/tmp/tel"),
        change(&sound, 3, "1;reboot"),
        change(&pbx_setup, 4, "/etc/asterisk"),
        change(&pbx_setup, 5, "../../etc/passwd"),
        in_ns(
            &a.name,
            change(&phone::bridge_argv(&t, a).unwrap(), 4, "eth0;reboot"),
        ),
        extra,
    ];
    for argv in &bad {
        assert!(crate::allow::check(argv).is_err(), "borde nekas: {argv:?}");
    }
}

#[test]
fn andrad_telefon_startas_om() {
    let (old, ..) = lab(None);
    let mut new = old.clone();
    let id = new.nodes.iter().find(|n| n.ns.phone.is_some()).unwrap().id;
    new.node_mut(id).unwrap().ns.phone.as_mut().unwrap().number = "150".into();
    let opts = crate::plan::PlanOptions::default();
    let same = crate::plan::diff_plan(&old, &old, &opts);
    assert_eq!(same.cmds().count(), 0);
    let lines: Vec<String> = crate::plan::diff_plan(&old, &new, &opts)
        .cmds()
        .map(|c| crate::plan::cmd_line(&c.argv))
        .collect();
    assert!(lines.iter().any(|l| l.contains(pbx::SETUP_NAME)), "{lines:?}");
}

/// Telefonerna avanmäler sig hos växeln när de stoppas, så den stoppas sist.
#[test]
fn telefonerna_stoppas_fore_vaxeln() {
    let t = (crate::templates::all()
        .iter()
        .find(|t| t.id == "telefoni")
        .unwrap()
        .build)();
    let stops: Vec<String> = crate::plan::teardown_plan(&t)
        .cmds()
        .filter(|c| c.argv.iter().any(|a| a == crate::services::STOP_NAME))
        .filter_map(|c| c.argv.last().cloned())
        .collect();
    let pbx = stops.iter().position(|s| s.contains("/s0/")).unwrap();
    let phones: Vec<usize> = (0..stops.len()).filter(|i| stops[*i].contains("/tel/")).collect();
    assert_eq!(phones.len(), 4, "{stops:?}");
    assert!(phones.iter().all(|p| *p < pbx), "{stops:?}");
}

fn leg(sent: u64, lost_sent: u64, expected: u64, lost_received: u64) -> Leg {
    Leg {
        rtcp: true,
        sent,
        lost_sent,
        expected,
        lost_received,
        jitter_ms: 2.0,
        rtt_ms: 20.0,
        ..Leg::default()
    }
}

#[test]
fn kvaliteten_raknas_at_bada_hallen() {
    let clean = calls::directions("tel1", "tel2", &leg(500, 0, 500, 0), Some(&leg(500, 0, 500, 0)));
    assert_eq!(clean.len(), 2);
    assert!(clean.iter().all(|d| d.mos > 4.0 && d.rtt_ms == 40.0));
    // Lyssnaren tappar en tiondel av det den skulle få.
    let lossy = calls::directions("tel1", "tel2", &leg(500, 0, 500, 0), Some(&leg(500, 0, 500, 50)));
    let to_b = lossy.iter().find(|d| d.to == "tel2").unwrap();
    assert_eq!(to_b.loss_percent, 10.0);
    assert!(to_b.mos < clean[0].mos - 0.3, "{}", to_b.mos);
    let echo = calls::directions("tel1", "*43", &leg(500, 0, 500, 0), None);
    assert_eq!(echo.len(), 1);
    assert!(calls::directions("tel1", "*43", &Leg::default(), None).is_empty());
}

#[test]
fn rtcp_meddelanden_och_lage() {
    let event = serde_json::json!({"event": true, "rtcp_stats":
        {"tx": {"sent": 100, "lost": 1, "jit": 500}, "rx": {"sent": 90, "lost": -1, "jit": 3000}, "rtt": 40000}});
    let mut l = Leg::default();
    agent::add_rtcp(&mut l, &event);
    assert_eq!(
        (l.sent, l.lost_sent, l.expected, l.lost_received),
        (100, 1, 90, 0)
    );
    assert_eq!((l.jitter_ms, l.rtt_ms), (3.0, 40.0));

    let m = br#"{"event":true}"#;
    let mut buf = format!("{}:", m.len()).into_bytes();
    buf.extend_from_slice(m);
    assert!(agent::take_message(&mut buf).is_none(), "kommat saknas");
    buf.push(b',');
    assert_eq!(agent::take_message(&mut buf).unwrap()["event"], true);
    assert!(buf.is_empty());

    assert!(!agent::state_of("", "").registered);
    let s = agent::state_of(
        "0 - sip:101@10.0.0.1  \u{1b}[32mOK \u{1b}[;m",
        "ESTABLISHED sip:102@10.0.0.1",
    );
    assert!(s.registered && s.state == "i samtal");
}

#[test]
fn samtalslistan_tolkas() {
    let row = r#""","101","102","telefoner","""Tel ett"" <101>","PJSIP/101-0","PJSIP/102-1","Dial","PJSIP/102,30","2026-12-27 10:00:00","2026-12-27 10:00:01","2026-12-27 10:00:11",11,10,"ANSWERED","DOCUMENTATION","1.0",""#;
    let rows = calls::parse_cdr(row);
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].from.as_str(), rows[0].to.as_str()), ("101", "102"));
    assert_eq!((rows[0].seconds, rows[0].result.as_str()), (10, "besvarat"));
    assert!(calls::parse_cdr("trasig rad").is_empty());
}

#[test]
fn talet_ar_en_wav_med_ljud_och_pauser() {
    let s = phone::speech(101);
    assert_eq!(s.len(), 60 * 8000);
    assert!(s.iter().any(|v| v.unsigned_abs() > 3000));
    assert!(s.windows(400).any(|w| w.iter().all(|v| v.unsigned_abs() < 100)));
    assert_ne!(s, phone::speech(102));
    let w = phone::wav(&s);
    assert_eq!(&w[..4], b"RIFF");
    assert_eq!(w.len(), 44 + 2 * s.len());
}

#[test]
fn brandvagg_som_stoppar_ljudet_varnas() {
    let t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "telefoni")
        .unwrap();
    let mut t = (t.build)();
    assert!(blocked(&t).is_empty());
    let r = t.nodes.iter().find(|n| n.name == "r-a").unwrap().id;
    t.node_mut(r).unwrap().ns.firewall_rules = vec![crate::model::FirewallRule {
        action: crate::model::FirewallAction::Deny,
        proto: crate::model::FirewallProto::Udp,
        ..Default::default()
    }];
    let found = blocked(&t);
    assert!(!found.is_empty(), "regeln stoppar UDP genom r-a");
}
