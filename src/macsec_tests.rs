use super::*;
use crate::model::NodeKind;

fn lab(cipher: Cipher) -> (Topology, LinkId) {
    let mut t = Topology::default();
    let a = t.add_node(NodeKind::Router, [0.0, 0.0]);
    let b = t.add_node(NodeKind::Router, [100.0, 0.0]);
    let l = t.add_link(a, b);
    t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
    t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
    t.link_mut(l).unwrap().macsec = Some(Macsec {
        cipher,
        ..Default::default()
    });
    (t, l)
}

#[test]
fn gamla_labbfiler_och_standardvarden() {
    let (mut t, l) = lab(Cipher::Aes128);
    let json = serde_json::to_string(&t.link(l).unwrap().macsec).unwrap();
    assert_eq!(json, r#"{"cipher":"gcm-aes-128"}"#);
    let back: Macsec = serde_json::from_str("{}").unwrap();
    assert_eq!(back, Macsec::default());
    t.link_mut(l).unwrap().macsec = None;
    assert!(!serde_json::to_string(&t).unwrap().contains("macsec"));
}

#[test]
fn planens_filer_godkanns_och_andra_nekas() {
    let (t, l) = lab(Cipher::Aes256);
    let link = t.link(l).unwrap();
    let m = link.macsec.as_ref().unwrap();
    let dir = end_dir(l, true);
    let c = conf(&dir, m, true);
    let b64 = crate::services::base64;
    assert!(content_ok(&dir, "wpa.conf", &b64(&c)));
    for bad in [
        c.replace("key_mgmt=NONE", "key_mgmt=NONE\n  pkcs11_module_path=/tmp/x.so"),
        format!("{c}blob-base64-x={{\n}}\n"),
        c.replace(&dir, "/tmp/annan"),
    ] {
        assert!(!content_ok(&dir, "wpa.conf", &b64(&bad)), "{bad}");
    }
    let peer = mac(&t, link, false).unwrap();
    let batch = batch("eth0", m, true, &peer);
    assert!(content_ok(&dir, "sa.batch", &b64(&batch)));
    for bad in [
        format!("{batch}link set lo down\n"),
        batch.replace("macsec add eth0 tx", "netns exec x"),
        batch.replace(&peer, "-force"),
    ] {
        assert!(!content_ok(&dir, "sa.batch", &b64(&bad)), "{bad}");
    }
}

#[test]
fn nycklarna_passar_ihop_bara_med_samma_cak() {
    let same = Macsec {
        cipher: Cipher::Aes256,
        ..Default::default()
    };
    let words = |s: &str| -> (String, String) {
        let w: Vec<&str> = s.split_whitespace().collect();
        (w[11].to_string(), w[w.len() - 1].to_string())
    };
    let (atx, arx) = words(&batch("eth0", &same, true, "02:4d:53:00:00:02"));
    let (btx, brx) = words(&batch("eth0", &same, false, "02:4d:53:00:00:01"));
    assert_eq!((&atx, &arx), (&brx, &btx));
    assert_ne!(atx, btx);
    let other = Macsec {
        cak_b: "00112233445566778899aabbccddeeff".into(),
        ..same
    };
    assert!(other.mismatched());
    let (_, brx) = words(&batch("eth0", &other, false, "02:4d:53:00:00:01"));
    assert_ne!(atx, brx);
}

#[test]
fn mtu_och_namn() {
    let (mut t, l) = lab(Cipher::Aes128);
    let link = t.link(l).unwrap();
    assert_eq!(underlay_mtu(&t, link), 1500);
    let ends = ends(&t, link);
    assert_eq!(ends.len(), 2);
    assert_eq!(
        (ends[0].under.as_str(), ends[0].mtu),
        (format!("nlms{l}a").as_str(), L3_MTU)
    );
    assert!(underlay_ok(&ends[1].under) && dir_ok(&ends[1].dir));
    for bad in ["nlms", "nlmsa", "nlms1c", "eth0", "nlms1a;x"] {
        assert!(!underlay_ok(bad), "{bad}");
    }
    assert!(!dir_ok("/run/natlabb/macsec/l1a/..") && !dir_ok("/run/natlabb/macsec"));
    t.link_mut(l).unwrap().a.iface.mtu = Some(9000);
    assert_eq!(underlay_mtu(&t, t.link(l).unwrap()), 9032);
}

#[test]
fn problemen_forklaras() {
    let (mut t, l) = lab(Cipher::Aes128);
    assert!(problems(&t, true, true).is_empty());
    assert!(problems(&t, true, false)[0].2.contains("är inte installerat"));
    t.link_mut(l).unwrap().macsec.as_mut().unwrap().cak = "hemligt".into();
    assert!(
        problems(&t, true, true)
            .iter()
            .any(|p| p.0 && p.2.contains("32 eller 64"))
    );
    t.link_mut(l).unwrap().macsec.as_mut().unwrap().cak.clear();
    t.link_mut(l).unwrap().bond = Some(crate::bond::BondMode::default());
    let p = problems(&t, true, true);
    assert!(p[0].0 && p[0].2.contains("länkaggregat"), "{p:?}");
    assert!(of(&t, t.link(l).unwrap()).is_none());
}

#[test]
fn laget_tolkas() {
    let out = "mka\nSecured=Yes\nlive_peers=1\nIs Key Server=Yes\nckn=4e41\n--- macsec ---\n\
        [{\"sci\":\"0x1\",\"cipher_suite\":\"GCM-AES-128\",\"encrypt\":true,\"replay\":true,\
        \"OutPktsEncrypted\":7,\"InPktsNoTag\":2,\"rx_sc\":[{\"sci\":\"0x2\",\"InPktsOK\":5,\"InPktsNotValid\":3}]}]\n";
    let s = parse_status(out);
    assert!(s.secured && s.key_server && s.encrypt);
    assert_eq!((s.peers, s.out_protected, s.in_ok, s.in_dropped), (1, 7, 5, 5));
    assert_eq!(parse_status("stoppad\n--- macsec ---\n").mode, "stoppad");
}

use crate::plan::{Plan, PlanOptions, build_plan, diff_plan, teardown_plan};

fn lines(p: &Plan) -> Vec<String> {
    p.cmds().map(|c| c.argv.join(" ")).collect()
}

fn allowed(p: &Plan) {
    for c in p.cmds() {
        assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
    }
}

#[test]
fn planen_lagger_macsec_pa_portens_namn() {
    for cipher in Cipher::ALL {
        let (t, l) = lab(cipher);
        let up = build_plan(&t, &PlanOptions::default());
        allowed(&up);
        let all = lines(&up).join("\n");
        assert!(all.contains(&format!("ip link add name nlms{l}a netns")), "{all}");
        assert!(all.contains(&format!("ip link add link nlms{l}a name eth0 type macsec")));
        assert!(all.contains("ip link set eth0 mtu 1468"), "{all}");
        assert!(all.contains(&format!("ip link set nlms{l}a mtu 1500")));
        // Nyckeln står aldrig i klartext i något argument eller i förhandsvisningen.
        assert!(!all.contains(DEFAULT_CAK));
        let shown: Vec<String> = up.cmds().map(|c| crate::plan::cmd_line(&c.argv)).collect();
        let secret = crate::services::base64(&conf(&end_dir(l, true), &Macsec::default(), true));
        assert!(!shown.join("\n").contains(&secret));
        let down = teardown_plan(&t);
        allowed(&down);
        let down = lines(&down);
        assert!(!down.iter().any(|c| c.ends_with("ip link del eth0")));
    }
}

#[test]
fn nya_nycklar_startar_bara_om_mka() {
    let (t, l) = lab(Cipher::Aes128);
    let mut new = t.clone();
    new.link_mut(l).unwrap().macsec.as_mut().unwrap().cak = "00112233445566778899aabbccddeeff".into();
    let p = diff_plan(&t, &new, &PlanOptions::default());
    allowed(&p);
    let all = lines(&p).join("\n");
    assert!(all.contains(STOP_NAME) && all.contains(START_NAME), "{all}");
    assert!(
        !all.contains("type veth") && !all.contains("type macsec"),
        "{all}"
    );
    assert!(all.contains("10.0.0.1") || !all.contains("ip addr add"), "{all}");

    // Fasta nycklar får inte börja om på samma ramnummer: kabeln byggs om.
    let (t, l) = lab(Cipher::Aes256);
    let mut new = t.clone();
    new.link_mut(l).unwrap().macsec.as_mut().unwrap().cak = "00112233445566778899aabbccddeeff".into();
    let p = diff_plan(&t, &new, &PlanOptions::default());
    allowed(&p);
    assert!(lines(&p).join("\n").contains("type veth"));

    // På och av bygger om kabeln.
    let mut plain = t.clone();
    plain.link_mut(l).unwrap().macsec = None;
    for (a, b) in [(&t, &plain), (&plain, &t)] {
        let p = diff_plan(a, b, &PlanOptions::default());
        allowed(&p);
        assert!(lines(&p).join("\n").contains("type veth"));
    }
    // Utan ändring händer ingenting.
    assert!(diff_plan(&t, &t, &PlanOptions::default()).cmds().next().is_none());
}

#[test]
fn skripten_med_fel_argument_nekas() {
    let dir = end_dir(1, true);
    let good = wait_argv(&dir, "nlms1a", "br1-p1", 20, false);
    assert_eq!(crate::allow::check(&good), Ok(()));
    for bad in [
        wait_argv("/tmp/x", "nlms1a", "eth0", 20, true),
        wait_argv(&dir, "eth1", "eth0", 20, true),
        wait_argv(&dir, "nlms1a", "-a", 20, true),
        start_argv("/etc", "nlms1a"),
        start_argv(&dir, "eth0"),
        stop_argv("/run/natlabb/macsec/../x", true),
        setup_argv(&dir, "wpa.conf", "ctrl_interface=/tmp\n"),
        setup_argv(&dir, "annan", "x"),
        show_argv(None, &dir, "nlms1a", "a b"),
    ] {
        assert!(crate::allow::check(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn mellan_switchar_rivs_veth_paret() {
    let mut t = Topology::default();
    let a = t.add_node(NodeKind::Switch, [0.0, 0.0]);
    let b = t.add_node(NodeKind::Switch, [100.0, 0.0]);
    let l = t.add_link(a, b);
    t.link_mut(l).unwrap().macsec = Some(Macsec::default());
    let up = build_plan(&t, &PlanOptions::default());
    allowed(&up);
    let all = lines(&up).join("\n");
    assert!(
        all.contains(&format!("ip link add name nlms{l}a type veth peer name nlms{l}b")),
        "{all}"
    );
    assert!(all.contains("mtu 1532"), "{all}");
    let down = teardown_plan(&t);
    allowed(&down);
    let down = lines(&down).join("\n");
    assert!(down.contains(&format!("ip link del nlms{l}a")), "{down}");
}
