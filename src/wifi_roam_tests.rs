use super::*;
use crate::plan::{self, Plan, PlanOptions};
use crate::validate::{Severity, validate};
use crate::wifi::Ssid;

fn lab() -> Topology {
    (crate::templates::all()
        .into_iter()
        .find(|t| t.id == "tradlost-kontor")
        .unwrap()
        .build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn config<'a>(t: &'a mut Topology, name: &str) -> &'a mut ApConfig {
    let id = id(t, name);
    t.node_mut(id).unwrap().ns.ap.as_mut().unwrap()
}

fn lines(p: &Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn allowed(p: &Plan) {
    for c in p.cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
}

#[test]
fn mallen_har_inga_problem_och_sparas() {
    let t = lab();
    // Modulen och programmen finns inte på alla datorer som kör testerna.
    let found: Vec<_> = validate(&t)
        .into_iter()
        .filter(|p| !p.message.contains("mac80211_hwsim") && !p.message.contains("installerat"))
        .collect();
    assert!(found.is_empty(), "{found:?}");
    let back = Topology::from_json(&t.to_json().unwrap()).unwrap();
    assert_eq!(back, t);
}

#[test]
fn en_accesspunkt_utan_grupp_far_samma_konfiguration_som_forr() {
    let n = Node {
        name: "ap1".into(),
        ..lab().nodes[0].clone()
    };
    let conf = wifi::hostapd_conf(&n, &ApConfig::default(), false);
    assert!(
        !conf.contains("bssid") && !conf.contains("bss=") && !conf.contains("FT"),
        "{conf}"
    );
    let json = serde_json::to_string(&ApConfig::default()).unwrap();
    assert_eq!(json, r#"{"ssid":"natlabb","security":"wpa2","channel":6}"#);
}

#[test]
fn tva_natnamn_far_var_sin_brygga_och_gruppen_delar_radiokort() {
    let t = lab();
    let build = plan::build_plan(&t, &PlanOptions::default());
    allowed(&build);
    allowed(&plan::teardown_plan(&t));
    let l = lines(&build);
    // Alla fyra korten skapas i den första accesspunktens namnrymd.
    let radios: Vec<_> = l.iter().filter(|x| x.contains("wifi-radio add")).collect();
    assert_eq!(radios.len(), 4, "{radios:?}");
    assert!(
        radios.iter().all(|x| x.starts_with("ip netns exec ap1 ")),
        "{radios:?}"
    );
    for bridge in ["wlanbr", "wlanbr20"] {
        let add = format!("ip netns exec ap2 ip link add name {bridge} type bridge");
        assert!(l.contains(&add), "{add}");
    }
    let ap = id(&t, "ap2");
    let c = wifi::ap(t.node(ap).unwrap()).unwrap();
    let conf = wifi::hostapd_conf(t.node(ap).unwrap(), c, false);
    assert!(conf.contains("bss=wlan0_1\nbridge=wlanbr20\n"), "{conf}");
    assert!(conf.contains(&format!("bssid={}\n", bssid("ap2", 1))), "{conf}");
    assert_eq!(conf.matches("ap_isolate=1").count(), 1, "{conf}");
    // Den flyttbara datorn hör båda kanalerna och börjar vid ap1.
    let laptop = id(&t, "laptop");
    let (at, _) = station_of(&t, laptop).unwrap();
    let r = roaming(&t, at, "").unwrap();
    assert_eq!(r.preferred, bssid("ap1", 0));
    assert_eq!(r.frequencies, [2412, 2462]);
    assert!(
        l.iter()
            .any(|x| x.contains(START_NAME) && x.ends_with("laptop wlan0"))
    );
    let down = lines(&plan::teardown_plan(&t));
    assert_eq!(down.iter().filter(|x| x.contains("wifi-radio del")).count(), 4);
}

#[test]
fn snabb_overgang_skrivs_i_bada_konfigurationerna() {
    let mut t = lab();
    for ap in ["ap1", "ap2"] {
        config(&mut t, ap).fast = true;
    }
    config(&mut t, "ap1").extra[0].security = Security::Wpa3;
    config(&mut t, "ap2").extra[0].security = Security::Wpa3;
    let ap = id(&t, "ap1");
    let c = wifi::ap(t.node(ap).unwrap()).unwrap();
    let conf = wifi::hostapd_conf(t.node(ap).unwrap(), c, false);
    for want in [
        "wpa_key_mgmt=WPA-PSK FT-PSK",
        "wpa_key_mgmt=SAE FT-SAE",
        "nas_identifier=ap1-0",
        "nas_identifier=ap1-1",
        "ft_over_ds=0",
    ] {
        assert!(conf.contains(want), "{want}: {conf}");
    }
    let r = roaming(&t, ap, "").unwrap();
    let sta = wifi::supplicant_conf("laptop", c, &Default::default(), Some(&r));
    assert!(sta.contains("key_mgmt=FT-PSK"), "{sta}");
    let guest = wifi::supplicant_conf("gast", c, &Default::default(), None);
    assert!(!guest.contains("FT-"), "{guest}");
}

#[test]
fn skripten_nekar_andra_argument() {
    let good = roam_argv("laptop", "wlan0", &bssid("ap2", 0));
    assert_eq!(crate::allow::check(&good), Ok(()));
    for bad in ["any", "02:00:00:00:00:00", "02:4e:00:00:00:0;id"] {
        let mut a = good.clone();
        *a.last_mut().unwrap() = bad.into();
        assert!(crate::allow::check(&a).is_err(), "{bad}");
    }
    // På datorn körs inget av dem.
    assert!(crate::allow::check(&good[4..]).is_err());
    assert!(crate::allow::check(&start_argv("laptop", "wlan0")).is_err());
    let mut start: Vec<String> = ["ip", "netns", "exec", "laptop"].map(String::from).to_vec();
    start.extend(start_argv("laptop", "wlan0"));
    assert_eq!(crate::allow::check(&start), Ok(()));
    start[8] = "/etc".into();
    assert!(crate::allow::check(&start).is_err());
}

#[test]
fn olika_skydd_och_saknat_vlan_sags_till() {
    let mut t = lab();
    config(&mut t, "ap2").security = Security::Wpa3;
    config(&mut t, "ap2").channel = 1;
    let sw = id(&t, "sw1");
    let ap = id(&t, "ap2");
    let link = t.links_of(ap).find(|l| !l.is_radio()).unwrap().id;
    let l = t.link_mut(link).unwrap();
    for ep in [&mut l.a, &mut l.b] {
        if ep.node == sw {
            ep.iface.vlan = VlanMode::Trunk(vec![10]);
        }
    }
    let found = validate(&t);
    let has = |sev: Severity, text: &str| {
        found
            .iter()
            .any(|p| p.severity == sev && p.message.contains(text))
    };
    assert!(has(Severity::Error, "olika skydd"), "{found:?}");
    assert!(has(Severity::Warning, "samma kanal"), "{found:?}");
    assert!(has(Severity::Warning, "VLAN 20"), "{found:?}");
    // Ett nät datorn valt men som inte sänds, och två nät med samma namn.
    let mut t = lab();
    config(&mut t, "ap2").extra.clear();
    let found = validate(&t);
    assert!(
        found.iter().any(|p| p.message.contains("sänder inte nätet Gäst")),
        "{found:?}"
    );
    config(&mut t, "ap1").extra.push(Ssid {
        ssid: "Kontor".into(),
        ..Default::default()
    });
    assert!(wifi::ap(t.node(id(&t, "ap1")).unwrap()).is_none());
}

#[test]
fn vagen_gar_via_den_accesspunkt_datorn_ar_ansluten_till() {
    let t = lab();
    let laptop = id(&t, "laptop");
    let path = |t: &Topology, live: Option<&crate::inspect::LiveState>| {
        let tr = crate::pathtrace::trace(t, laptop, "10.70.10.10", live).unwrap();
        use crate::pathtrace::Certainty;
        assert!(
            tr.findings.iter().all(|f| f.certainty == Certainty::Hypothesis),
            "{:?}",
            tr.findings
        );
        tr.hops
            .iter()
            .map(|h| t.node(h.node).unwrap().name.clone())
            .collect::<Vec<_>>()
    };
    path(&t, None);
    let at = BTreeMap::from([("laptop".to_string(), "ap2".to_string())]);
    let moved = associated(&t, &at);
    assert_eq!(station_of(&moved, laptop).unwrap().0, id(&t, "ap2"));
    let segments = crate::addressing::l2_segments(&moved);
    // Kontorets VLAN och gästernas är olika nät.
    let radio = |name: &str| {
        let n = id(&moved, name);
        segments
            .iter()
            .position(|s| s.ends.iter().any(|e| e.1 == n))
            .unwrap()
    };
    assert_eq!(radio("laptop"), radio("intranat"));
    assert_ne!(radio("laptop"), radio("gast"));
}

#[test]
fn feltestet_flyttar_datorn_till_den_andra_accesspunkten() {
    use crate::faulttest::{self, Fault};
    let t = lab();
    let f = faulttest::parse_fault(&t, "accesspunkt ap1").unwrap();
    assert_eq!(f, Fault::AccessPoint(id(&t, "ap1")));
    assert_eq!(faulttest::spec(&t, &f), "accesspunkt ap1");
    assert_eq!(faulttest::mechanisms(&t, &[f]), ["roaming"]);
}

#[test]
fn loggen_ger_byten_med_tid() {
    let a = bssid("ap1", 0);
    let b = bssid("ap2", 0);
    let log: Vec<String> = [
        format!("100.000000: wlan0: SME: Trying to authenticate with {a} (SSID='Kontor')"),
        format!("100.100000: wlan0: CTRL-EVENT-CONNECTED - Connection to {a} completed [id=0]"),
        format!("110.000000: wlan0: SME: Trying to authenticate with {b} (SSID='Kontor')"),
        format!("110.045000: wlan0: CTRL-EVENT-CONNECTED - Connection to {b} completed [id=0]"),
        format!("120.000000: wlan0: CTRL-EVENT-DISCONNECTED bssid={b} reason=3"),
        format!("120.100000: wlan0: SME: Trying to authenticate with {a}"),
        format!("120.300000: wlan0: CTRL-EVENT-CONNECTED - Connection to {a} completed [id=0]"),
        "skräp".into(),
    ]
    .to_vec();
    let t = lab();
    assert_eq!(
        move_lines(&t, "laptop", &log),
        [
            "laptop bytte från ap1 till ap2 på 45 ms",
            "laptop bytte från ap2 till ap1 på 300 ms"
        ]
    );
    assert_eq!(
        parse_ping("80 packets transmitted, 78 received, 2% packet loss, time 4s"),
        Some((80, 78))
    );
}
