use std::collections::BTreeSet;

use super::daemon::{Claim, Method, decide, parse_seen, vlans_of};
use super::packet::{self, Packet, hmac_md5};
use super::*;
use crate::model::{Account, Dot1x, EapLogin, MacAccount, NodeId};
use crate::mstp::md5;
use crate::plan::{self, PlanOptions};

/// En switch med RADIUS-server, en dator med 802.1X, en skrivare med MAB och en
/// okänd dator.
fn lab(kind: NodeKind) -> (Topology, NodeId, NodeId) {
    let mut t = Topology::default();
    let sw = t.add_node(kind, [0.0, 0.0]);
    let radius = t.add_appliance(crate::model::Appliance::Radiusserver, [1.0, 0.0]);
    let pc = t.add_node(NodeKind::Pc, [2.0, 0.0]);
    let printer = t.add_node(NodeKind::Pc, [3.0, 0.0]);
    let l = t.add_link(sw, radius);
    let link = t.link_mut(l).unwrap();
    link.b.iface.addrs = vec!["10.0.0.1/24".into()];
    link.a.iface.vlan = VlanMode::Access(1);
    let l = t.add_link(sw, pc);
    let link = t.link_mut(l).unwrap();
    link.a.iface.dot1x = true;
    link.a.iface.vlan = VlanMode::Access(1);
    link.b.iface.dhcp = true;
    link.b.iface.eap = Some(EapLogin {
        identity: "anna".into(),
        password: "natlabb".into(),
    });
    let l = t.add_link(sw, printer);
    let link = t.link_mut(l).unwrap();
    link.a.iface.dot1x = true;
    link.a.iface.nac = Some(PortNac {
        mab: true,
        guest_vlan: Some(99),
        fail_vlan: None,
        wait: None,
    });
    link.b.iface.mac = "02:00:00:00:00:30".into();
    let s = &mut t.node_mut(radius).unwrap().ns.services[0];
    s.accounts[0].vlan = Some(10);
    s.mac_accounts.push(MacAccount {
        mac: "02:00:00:00:00:30".into(),
        name: "skrivare".into(),
        vlan: Some(30),
    });
    let switch = &mut t.node_mut(sw).unwrap().switch;
    switch.dot1x = Some(Dot1x {
        address: "10.0.0.250/24".into(),
        server: "10.0.0.1".into(),
        secret: "hemlis".into(),
        vlan: None,
    });
    for v in [10, 30, 99] {
        switch.vlan_names.insert(v, format!("v{v}"));
    }
    (t, sw, radius)
}

fn lines(t: &Topology) -> Vec<String> {
    plan::build_plan(t, &PlanOptions::default())
        .cmds()
        .map(|c| c.argv.join(" "))
        .collect()
}

#[test]
fn bara_nagon_med_natatkomst_far_den_nya_vakten() {
    let (t, sw, _) = lab(NodeKind::Switch);
    assert!(applies(&t, t.node(sw).unwrap()));
    let mut plain = t.clone();
    for l in &mut plain.links {
        l.a.iface.nac = None;
    }
    for n in &mut plain.nodes {
        for s in &mut n.ns.services {
            s.mac_accounts.clear();
            for a in &mut s.accounts {
                a.vlan = None;
            }
        }
    }
    assert!(!applies(&plain, plain.node(sw).unwrap()));
    // Utan nätåtkomst skrivs exakt det förra regelverket och konfigurationen.
    let n = plain.node(sw).unwrap();
    let c = dot1x::config(n).unwrap();
    let conf = dot1x::hostapd_conf(n, &c, 0, false);
    assert!(conf.contains("auth_server_addr=10.0.0.1\n") && !conf.contains(SERVER_COMMENT));
    let ports = dot1x::port_devices(&plain, n);
    assert!(!dot1x::script(n.kind, n.id, &ports).contains("seen"));
    let radius = plain.nodes.iter().find(|n| !n.ns.services.is_empty()).unwrap();
    let conf = &crate::radius::files(&plain, radius, 0)[0].1;
    assert!(!conf.contains("use_tunneled_reply") && !conf.contains("Call-Check"));
}

#[test]
fn argumenten_tolkas_bara_i_planens_form() {
    for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
        let (t, sw, _) = lab(kind);
        let a = Args::of(&t, t.node(sw).unwrap());
        assert_eq!(a.ports.len(), 2);
        assert_eq!(a.ports.iter().filter(|p| p.client.is_some()).count(), 1);
        assert_eq!(Args::parse(&a.args()), Some(a.clone()));
        let argv = start_argv(&t, t.node(sw).unwrap());
        assert!(args_ok(&argv[2..]), "{argv:?}");
        assert_eq!(crate::allow::check(&argv), Ok(()), "{argv:?}");
        let good = a.args();
        for (i, bad) in [
            (0, "/tmp/x"),
            (1, "annat"),
            (2, "-br"),
            (3, "1+5000"),
            (4, "v-x;-a;-;0;10;-;-;-"),
            (4, "v-x;v-x;-;0;10;-;-;a b/eth0"),
            (4, "v-x;v-x;-;0;0;-;-;-"),
            (4, "v-x;v-x;-;0;10;0;-;-"),
        ] {
            let mut args = good.clone();
            args[i] = bad.into();
            assert!(Args::parse(&args).is_none(), "{bad}");
        }
    }
}

#[test]
fn planen_startar_vakten_och_angrar_den() {
    if !dot1x::installed() {
        return;
    }
    for kind in [NodeKind::Switch, NodeKind::OvsSwitch] {
        let (t, sw, _) = lab(kind);
        let all = lines(&t);
        let at = |s: &str| {
            all.iter()
                .position(|l| l.contains(s))
                .unwrap_or_else(|| panic!("{s}: {all:#?}"))
        };
        assert!(at(" seen {") < at("nac-vakt start"));
        assert!(!all.iter().any(|l| l.contains("natlabb-1x-watch")));
        if kind == NodeKind::Switch {
            assert!(at("vlan_filtering 1") < at("nac-vakt start"));
        }
        for c in plan::build_plan(&t, &PlanOptions::default()).cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
        let built = plan::build_plan(&t, &PlanOptions::default());
        let start = built
            .cmds()
            .find(|c| c.argv.get(1).is_some_and(|a| a == COMMAND))
            .unwrap();
        assert!(
            start
                .undo
                .as_ref()
                .is_some_and(|u| u.contains(&dot1x::switch_dir(sw)))
        );
        let down: Vec<String> = plan::teardown_plan(&t).cmds().map(|c| c.argv.join(" ")).collect();
        assert!(down.iter().any(|l| l.contains("natlabb-1x-stop")), "{down:#?}");
        // Ändrad nätåtkomst bygger om 802.1X.
        let mut t2 = t.clone();
        for l in &mut t2.links {
            if let Some(n) = &mut l.a.iface.nac {
                n.guest_vlan = Some(98);
            }
        }
        assert_ne!(dot1x::signature(&t), dot1x::signature(&t2));
    }
}

#[test]
fn serverns_filer_ger_vlan_och_mac_inloggning() {
    let (t, _, radius) = lab(NodeKind::Switch);
    let files = crate::radius::files(&t, t.node(radius).unwrap(), 0);
    let get = |name: &str| &files.iter().find(|f| f.0 == name).unwrap().1;
    let conf = get("radiusd.conf");
    assert!(conf.contains("use_tunneled_reply = yes"));
    assert!(conf.contains("if (&Service-Type == Call-Check)"));
    let users = get("users");
    assert!(users.contains("Tunnel-Private-Group-Id := \"10\"\n"), "{users}");
    assert!(
        users.contains("020000000030 Cleartext-Password := \"020000000030\", Service-Type == Call-Check\n")
    );
    assert!(users.contains("Tunnel-Private-Group-Id := \"30\"\n"));
    assert!(!users.contains("skrivare"));

    // Text ur labbfilen som inte är en adress eller ett VLAN kommer inte med.
    let mut t = t.clone();
    let s = &mut t.node_mut(radius).unwrap().ns.services[0];
    s.mac_accounts[0].mac = "02:00:00:00:00:30\", x".into();
    s.mac_accounts.push(MacAccount {
        mac: "02:00:00:00:00:31".into(),
        name: "a\nDEFAULT Auth-Type := Accept".into(),
        vlan: Some(9999),
    });
    s.accounts.push(Account {
        name: "bo\"\n".into(),
        vlan: Some(5),
        ..Account::default()
    });
    let s = &t.node(radius).unwrap().ns.services[0];
    let users = crate::radius::files(&t, t.node(radius).unwrap(), 0)[2].1.clone();
    assert!(!users.contains("DEFAULT") && !users.contains("9999") && !users.contains("bo\""));
    assert!(server_problems(s).iter().any(|p| p.contains("aa:bb")));
}

#[test]
fn validate_hittar_felen() {
    let (mut t, sw, radius) = lab(NodeKind::Switch);
    assert!(problems(&t).is_empty(), "{:?}", problems(&t));
    t.node_mut(sw).unwrap().switch.dot1x.as_mut().unwrap().vlan = Some(99);
    assert!(problems(&t).iter().any(|p| p.1.contains("management")));
    t.node_mut(sw).unwrap().switch.dot1x.as_mut().unwrap().vlan = None;
    t.node_mut(sw).unwrap().switch.vlan_names.remove(&10);
    assert!(
        problems(&t)
            .iter()
            .any(|p| p.0 == radius && p.1.contains("VLAN 10"))
    );
    t.node_mut(radius).unwrap().ns.services[0].mac_accounts.clear();
    assert!(problems(&t).iter().any(|p| p.1.contains("ingen MAC-adress")));
    for l in &mut t.links {
        l.a.iface.dot1x = false;
    }
    assert!(problems(&t).iter().any(|p| p.1.contains("kräver 802.1X")));
}

#[test]
fn vagsparningen_ser_anvandarens_vlan() {
    let (t, _, _) = lab(NodeKind::Switch);
    let view = analysis(&t);
    let vlans: Vec<VlanMode> = view.links.iter().map(|l| l.a.iface.vlan.clone()).collect();
    assert_eq!(vlans[1], VlanMode::Access(10));
    assert_eq!(vlans[2], VlanMode::Access(30));
    let mut wrong = t.clone();
    wrong.links[1].b.iface.eap.as_mut().unwrap().password = "fel".into();
    assert_eq!(analysis(&wrong).links[1].a.iface.vlan, VlanMode::Access(1));
}

fn spec() -> PortSpec {
    PortSpec {
        name: "v-pc".into(),
        devs: vec!["v-pc".into()],
        orig: Orig::Default,
        mab: true,
        wait: 10,
        guest: Some(99),
        fail: Some(98),
        client: None,
    }
}

#[test]
fn portens_beslut() {
    let known = BTreeSet::from([1, 10, 20, 30, 98, 99]);
    let c = |m: &str, c: Claim| (m.to_string(), c);
    let user = |v| Claim::Dot1x("anna".into(), Ok(v));
    let s = spec();
    let d = |claims: &[(String, Claim)]| decide(&s, false, &known, claims);

    assert_eq!(d(&[]), Default::default());
    assert_eq!(d(&[c("a", Claim::Waiting)]), Default::default());
    let one = d(&[c("a", user(Some(10)))]);
    assert_eq!((one.vlan, one.admit.len()), (Some(10), 1));
    // Utan VLAN i svaret står porten kvar i sitt eget.
    assert_eq!(d(&[c("a", user(None))]).vlan, None);
    assert_eq!(d(&[c("a", user(Some(1)))]).vlan, None);
    // Ett andra VLAN nekas, samma VLAN släpps in.
    let two = d(&[
        c("a", user(Some(10))),
        c("b", user(Some(20))),
        c("c", user(Some(10))),
    ]);
    assert_eq!(two.vlan, Some(10));
    assert_eq!(two.admit.keys().collect::<Vec<_>>(), ["a", "c"]);
    assert!(two.denied["b"].contains("redan"));
    // 802.1X går före MAC-inloggning.
    let both = d(&[c("p", Claim::Mab(Ok(Some(30)))), c("a", user(Some(10)))]);
    assert_eq!(both.vlan, Some(10));
    assert!(both.admit.contains_key("a") && both.denied.contains_key("p"));
    // VLAN som inte finns eller inte går att läsa stänger porten, utan gäst.
    for claim in [user(Some(77)), Claim::Dot1x("a".into(), Err("trasigt"))] {
        let bad = d(&[c("a", claim), c("b", Claim::Silent)]);
        assert!(bad.admit.is_empty() && bad.denied.contains_key("a"), "{bad:?}");
    }
    let guest = d(&[c("g", Claim::Silent)]);
    assert_eq!((guest.vlan, guest.admit["g"].clone()), (Some(99), Method::Guest));
    let fail = d(&[c("f", Claim::Failed), c("g", Claim::Silent)]);
    assert_eq!(fail.vlan, Some(98));
    assert_eq!(fail.admit.keys().collect::<Vec<_>>(), ["f"]);
    // Utan nekad-VLAN förblir porten spärrad.
    let mut s2 = spec();
    s2.fail = None;
    s2.guest = None;
    assert!(
        decide(&s2, false, &known, &[c("f", Claim::Failed)])
            .admit
            .is_empty()
    );
    // En trunk byter aldrig VLAN.
    s2.orig = Orig::Trunk;
    let trunk = decide(&s2, false, &known, &[c("a", user(Some(10)))]);
    assert!(trunk.admit.is_empty() && trunk.denied["a"].contains("trunk"));
    // En accessport återställs till sitt VLAN, och VLAN 1 är ett byte från det.
    s2.orig = Orig::Access(20);
    assert_eq!(decide(&s2, true, &known, &[c("a", user(Some(20)))]).vlan, None);
    assert_eq!(decide(&s2, true, &known, &[c("a", user(Some(1)))]).vlan, Some(1));
}

#[test]
fn mangderna_och_vlanlistan_lases() {
    let json = r#"{"nftables": [{"metainfo": {}}, {"set": {"name": "seen", "elem": [
        {"elem": {"val": {"concat": ["v-pc", "02:00:00:00:00:30"]}, "expires": 3}},
        {"concat": ["v-x", "AA:BB:CC:DD:EE:FF"]},
        {"concat": ["v-x", "skräp"]}]}}]}"#;
    assert_eq!(
        parse_seen(json),
        [
            ("v-pc".to_string(), "02:00:00:00:00:30".to_string()),
            ("v-x".to_string(), "aa:bb:cc:dd:ee:ff".to_string())
        ]
    );
    assert!(parse_seen("{}").is_empty() && parse_seen("nej").is_empty());
    let show = r#"[{"ifname":"v-pc","vlans":[{"vlan":1},{"vlan":10,"flags":["PVID"]}]}]"#;
    assert_eq!(vlans_of(show), [1, 10]);
}

/// Ett svar från en server som kan hemligheten.
fn reply(code: u8, id: u8, request: &[u8; 16], secret: &str, attrs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut p = vec![code, id, 0, 0];
    p.extend_from_slice(request);
    for (kind, value) in [(80u8, vec![0u8; 16])].iter().chain(attrs) {
        p.push(*kind);
        p.push(value.len() as u8 + 2);
        p.extend_from_slice(value);
    }
    let len = p.len() as u16;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    let ma = hmac_md5(secret.as_bytes(), &p);
    p[22..38].copy_from_slice(&ma);
    let mut data = p.clone();
    data.extend_from_slice(secret.as_bytes());
    let auth = md5(&data);
    p[4..20].copy_from_slice(&auth);
    p
}

fn tunnel(group: &[u8]) -> Vec<(u8, Vec<u8>)> {
    vec![
        (64, vec![0, 0, 0, 13]),
        (65, vec![0, 0, 0, 6]),
        (81, group.to_vec()),
    ]
}

#[test]
fn svaret_maste_vara_signerat() {
    let request = [7u8; 16];
    let data = reply(2, 5, &request, "hemlis", &tunnel(b"20"));
    let p = Packet::parse(&data).unwrap();
    assert!(p.verify_reply(&request, "hemlis"));
    assert!(!p.verify_reply(&request, "annan"));
    assert!(!p.verify_reply(&[8; 16], "hemlis"));
    assert_eq!(p.vlan(), Ok(Some(20)));
    // En ändrad byte någonstans gör svaret ogiltigt.
    for i in [0, 1, 25, data.len() - 1] {
        let mut bad = data.clone();
        bad[i] ^= 1;
        assert!(
            !Packet::parse(&bad).is_some_and(|p| p.verify_reply(&request, "hemlis")),
            "{i}"
        );
    }
}

#[test]
fn vlan_i_svaret_kontrolleras() {
    let vlan = |attrs: &[(u8, Vec<u8>)]| {
        let data = reply(2, 1, &[0; 16], "x", attrs);
        Packet::parse(&data).unwrap().vlan()
    };
    assert_eq!(vlan(&[]), Ok(None));
    assert_eq!(vlan(&tunnel(&[0, b'3', b'0'])), Ok(Some(30)));
    for bad in [&b"0"[..], b"4095", b"-1", b"10;id", b"", b"kontor"] {
        assert!(vlan(&tunnel(bad)).is_err(), "{bad:?}");
    }
    assert!(vlan(&[(81, b"10".to_vec())]).is_err());
}

#[test]
fn skrap_ger_ingen_panik() {
    for data in [&[][..], &[2, 1, 0, 20], &[2, 1, 0xff, 0xff, 0, 0], &[0; 19]] {
        assert!(Packet::parse(data).is_none());
    }
    let mut long = reply(2, 1, &[0; 16], "x", &[]);
    long[21] = 0;
    assert!(Packet::parse(&long).is_none());
    long[21] = 200;
    assert!(Packet::parse(&long).is_none());
    let mut seed = 1u32;
    for _ in 0..2000 {
        let data: Vec<u8> = (0..64)
            .map(|_| {
                seed = seed.wrapping_mul(48271).wrapping_add(11);
                (seed >> 16) as u8
            })
            .collect();
        let mut data = data;
        data[2] = 0;
        data[3] = 40;
        if let Some(p) = Packet::parse(&data) {
            let _ = (
                p.vlan(),
                p.verify_reply(&[0; 16], "x"),
                p.attr(31).and_then(packet::station),
            );
        }
    }
}

#[test]
fn mac_fragan() {
    // HMAC-MD5 ur RFC 2202.
    let out = hmac_md5(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(out[..4], [0x75, 0x0c, 0x78, 0x3e]);
    let auth = [3u8; 16];
    let data = packet::mab_request(
        9,
        &auth,
        "02:00:00:00:00:30",
        "hemlis",
        "10.0.0.250".parse().unwrap(),
    );
    let p = Packet::parse(&data).unwrap();
    assert_eq!((p.code, p.id, p.raw.len()), (1, 9, data.len()));
    assert_eq!(p.attr(1), Some(&b"020000000030"[..]));
    assert_eq!(
        p.attr(31).and_then(packet::station).as_deref(),
        Some("02:00:00:00:00:30")
    );
    assert_eq!(p.attr(6), Some(&[0, 0, 0, 10][..]));
    let password = p.attr(2).unwrap();
    assert_eq!(password.len(), 16);
    let mut first = b"hemlis".to_vec();
    first.extend(auth);
    let plain: Vec<u8> = password.iter().zip(md5(&first)).map(|(a, b)| a ^ b).collect();
    assert_eq!(&plain[..12], b"020000000030");
    let mut zeroed = data.clone();
    zeroed[22..38].fill(0);
    assert_eq!(p.attr(80), Some(&hmac_md5(b"hemlis", &zeroed)[..]));
}

#[test]
fn lagesfilen_tolkas() {
    let text = "godkänd: anna (aa:bb:cc:dd:ee:ff), 802.1X, VLAN 10\n\
                godkänd: 020000000030 (02:00:00:00:00:30), MAB, VLAN 30\n\
                gäst: (02:00:00:00:00:99), VLAN 99\n\
                godkänd: bo (aa:bb:cc:dd:ee:00)\nspärrad\n";
    let s = sessions(text);
    assert_eq!(s.len(), 4);
    assert_eq!(
        (s[0].method, s[0].vlan, s[0].user.as_str()),
        (How::Dot1x, Some(10), "anna")
    );
    assert_eq!((s[1].method, s[1].vlan), (How::Mab, Some(30)));
    assert_eq!((s[2].method, s[2].user.as_str()), (How::Guest, "-"));
    assert_eq!((s[3].method, s[3].vlan), (How::Dot1x, None));
}

#[test]
fn fast_mac_satts_bara_i_namnrymden_och_byggs_om() {
    let mut t = Topology::default();
    let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let pc = t.add_node(NodeKind::Pc, [1.0, 1.0]);
    let l = t.add_link(sw, pc);
    let without = plan::build_plan(&t, &PlanOptions::default());
    assert!(!without.cmds().any(|c| c.argv.iter().any(|a| a == "address")));
    let mut with = t.clone();
    with.link_mut(l).unwrap().b.iface.mac = "02:00:00:00:00:30".into();
    let plan = plan::build_plan(&with, &PlanOptions::default());
    let set = plan
        .cmds()
        .find(|c| c.argv.iter().any(|a| a == "02:00:00:00:00:30"))
        .expect("adressen sätts");
    assert!(
        set.argv.starts_with(&["ip".into(), "netns".into()]),
        "{:?}",
        set.argv
    );
    assert!(crate::allow::check(&set.argv).is_ok());
    let diff = plan::diff_plan(&t, &with, &PlanOptions::default());
    assert!(
        diff.cmds()
            .any(|c| c.argv.iter().any(|a| a == "02:00:00:00:00:30"))
    );
    // En gruppadress sätts aldrig.
    with.link_mut(l).unwrap().b.iface.mac = "01:00:00:00:00:30".into();
    let plan = plan::build_plan(&with, &PlanOptions::default());
    assert!(!plan.cmds().any(|c| c.argv.iter().any(|a| a.starts_with("01:00"))));
}

#[test]
fn ett_svar_utan_message_authenticator_kastas() {
    let request = [7u8; 16];
    // Samma svar med rätt MD5-signatur men utan attributet (Blast-RADIUS).
    let mut p = vec![2u8, 5, 0, 20];
    p.extend_from_slice(&request);
    let mut data = p.clone();
    data.extend_from_slice(b"hemlis");
    let auth = md5(&data);
    p[4..20].copy_from_slice(&auth);
    assert!(!Packet::parse(&p).unwrap().verify_reply(&request, "hemlis"));
}

#[test]
fn vakten_och_switchskriptet_ror_inte_datorns_kort() {
    let (t, sw, _) = lab(NodeKind::Switch);
    let n = t.node(sw).unwrap();
    let start = start_argv(&t, n);
    let c = dot1x::config(n).unwrap();
    let setup = dot1x::switch_setup_argv(&t, n, &c, &dot1x::port_devices(&t, n));
    for argv in [&start, &setup] {
        assert_eq!(crate::allow::check(argv), Ok(()));
        // Samma kommando med loopback, som alltid är skyddat, i portens ställe.
        let port = &port_specs(&t, n)[0].name;
        let bad: Vec<String> = argv
            .iter()
            .enumerate()
            .map(|(i, a)| {
                if i < 4 {
                    a.clone()
                } else {
                    a.replace(port.as_str(), "lo")
                }
            })
            .collect();
        assert_ne!(&bad, argv);
        let e = crate::allow::check(&bad).unwrap_err();
        assert!(e.contains("skyddat"), "{e}");
    }
}

#[test]
fn radiusfilerna_far_bara_ha_planens_innehall() {
    let (t, _, radius) = lab(NodeKind::Switch);
    let n = t.node(radius).unwrap();
    let dir = crate::services::paths(&n.name, 0).dir;
    let b64 = crate::services::base64;
    for (name, text) in crate::radius::files(&t, n, 0) {
        assert!(crate::radius::content_ok(&dir, &name, &b64(&text)), "{name}");
        if name == "radiusd.conf" || name == "clients.conf" {
            let more = format!("{text}modules {{\n  exec x {{\n    program = \"/bin/id\"\n  }}\n}}\n");
            assert!(!crate::radius::content_ok(&dir, &name, &b64(&more)), "{name}");
        }
    }
}
