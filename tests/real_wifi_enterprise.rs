//! Riktigt test av WPA2- och WPA3-Enterprise (mac80211_hwsim, hostapd,
//! wpa_supplicant och FreeRADIUS): rätt konto kommer in i sitt VLAN, fel
//! lösenord nekas, datorn nekar en server med fel certifikat, roaming loggar in
//! på nytt och riv lämnar ingenting. Bygger mallen `wifi-foretag` med namn som
//! börjar på `we`. Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeId, NodeKind, Topology, WebCert};
use natlabb::wifi::{self, Security, Status};
use natlabb::{services, wifi_roam};

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !wifi::installed() || !wifi::module_available() || !natlabb::radius::installed() {
        eprintln!("SKIPPAR {test}: iw, hostapd, wpasupplicant, freeradius eller mac80211_hwsim saknas");
        return false;
    }
    natlabb::rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    true
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Mallen med egna namn och en dator till med fel lösenord.
fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "wifi-foretag")
        .unwrap()
        .build)();
    for (old, new) in [
        ("r1", "wer"),
        ("sw1", "wesw"),
        ("intranat", "wesrv"),
        ("radius1", "weradius"),
        ("ap1", "weap1"),
        ("ap2", "weap2"),
        ("anna-dator", "weanna"),
        ("gast-dator", "wegast"),
    ] {
        let n = id(&t, old);
        t.node_mut(n).unwrap().name = new.into();
    }
    let ap = id(&t, "weap1");
    let pc = node(&mut t, NodeKind::Pc, "wefel");
    let l = t.add_link(pc, ap);
    let i = end(&mut t, l, pc);
    i.dhcp = true;
    let w = i.wifi.as_mut().unwrap();
    w.user = "anna".into();
    w.password = "helt-fel-losen".into();
    t
}

fn status(node: &str, ap: bool) -> Status {
    let argv = wifi::show_argv(node, "wlan0", ap);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    wifi::parse_status(&o.stdout)
}

fn address(node: &str) -> String {
    ns(node, &["ip", "-4", "-o", "addr", "show", "dev", "wlan0"]).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for (n, ap) in [
        ("weap1", true),
        ("weap2", true),
        ("weanna", false),
        ("wegast", false),
        ("wefel", false),
    ] {
        if !netns_exists(n) {
            continue;
        }
        let s = status(n, ap);
        out.push_str(&format!(
            "--- {n} ---\n{:?}\n{}{}",
            s.clients,
            ns(n, &["ip", "-br", "addr"]).stdout,
            ns(n, &["iw", "dev"]).stdout
        ));
        let tail: Vec<&String> = s.log.iter().rev().take(30).collect();
        for line in tail.into_iter().rev() {
            out.push_str(line);
            out.push('\n');
        }
    }
    for f in ["log/radius.log", "error.log"] {
        let path = format!("{}/weradius/s0/{f}", services::RUN_DIR);
        out.push_str(&format!("--- {f} ---\n"));
        out.push_str(&std::fs::read_to_string(path).unwrap_or_default());
    }
    if netns_exists("weap1") {
        out.push_str(&ns("weap1", &["bridge", "link"]).stdout);
        out.push_str(&ns("weap1", &["ping", "-c1", "-W1", "10.30.0.10"]).text());
    }
    out
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(secs), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Användaren och VLAN:et som accesspunkten säger.
fn logged_in(ap: &str, user: &str, vlan: u16) -> bool {
    status(ap, true)
        .clients
        .iter()
        .any(|c| c.authorized && c.user.as_deref() == Some(user) && c.vlan == Some(vlan))
}

fn checked_plans(plans: &[natlabb::plan::Plan]) {
    for p in plans {
        for c in p.cmds() {
            if let Err(e) = natlabb::allow::check(&c.argv) {
                panic!("{:?}: {e}", c.argv);
            }
        }
    }
}

fn gone(t: &Topology) {
    for n in &t.nodes {
        assert!(!netns_exists(&n.name), "{} finns kvar", n.name);
    }
    assert!(!Path::new(wifi::RUN_DIR).exists());
    assert!(!Path::new(natlabb::webcert::CA_DIR).exists());
    let left = run(&["pgrep", "-af", "hostapd|wpa_supplicant|freeradius"]).stdout;
    assert!(!left.contains("/run/natlabb/"), "{left}");
}

#[test]
fn ratt_konto_kommer_in_i_sitt_vlan_och_kan_byta_accesspunkt() {
    if !ready("ratt_konto_kommer_in_i_sitt_vlan_och_kan_byta_accesspunkt") {
        return;
    }
    let t = lab();
    let mut lab_ = Lab::new();
    checked_plans(&[
        natlabb::plan::build_plan(&t, &lab_.opts),
        natlabb::plan::teardown_plan(&t),
    ]);
    lab_.apply(&t);

    wait_for("anna i VLAN 10 och når intranätet", 120, || {
        address("weanna").contains("10.30.10.") && ping_ok("weanna", "10.30.10.10").ok
    });
    wait_for("gäst i VLAN 20", 120, || address("wegast").contains("10.30.20."));
    wait_for("accesspunkterna vet vem som är inne", 30, || {
        logged_in("weap1", "anna", 10) && logged_in("weap2", "gast", 20)
    });
    wait_for("fel lösenord nekas av servern", 90, || {
        std::fs::read_to_string(format!("{}/weradius/s0/log/radius.log", services::RUN_DIR))
            .unwrap_or_default()
            .contains("Login incorrect")
    });
    assert_eq!(status("wefel", false).ssid, None, "{}", diag());
    assert!(address("wefel").is_empty(), "{}", diag());

    // Byte av accesspunkt: ny inloggning, samma VLAN och adress går att nå.
    let ap2 = wifi_roam::bssid("weap2", 0);
    let argv = wifi_roam::roam_argv("weanna", "wlan0", &ap2);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    wait_for("anna på ap2 i VLAN 10", 90, || {
        logged_in("weap2", "anna", 10) && ping_ok("weanna", "10.30.10.10").ok
    });

    lab_.teardown();
    gone(&t);
}

#[test]
fn datorn_nekar_en_server_med_fel_certifikat() {
    if !ready("datorn_nekar_en_server_med_fel_certifikat") {
        return;
    }
    // WPA2-Enterprise, en accesspunkt, en dator.
    let mut good = lab();
    for name in ["weap2", "wegast", "wefel"] {
        let n = id(&good, name);
        good.remove_node(n);
    }
    let ap = id(&good, "weap1");
    good.node_mut(ap).unwrap().ns.ap.as_mut().unwrap().security = Security::Wpa2Enterprise;
    let mut bad = good.clone();
    let radius = id(&bad, "weradius");
    bad.node_mut(radius).unwrap().ns.services[0].web_cert = WebCert::UnknownCa;

    let mut lab_ = Lab::new();
    checked_plans(&[
        natlabb::plan::build_plan(&bad, &lab_.opts),
        natlabb::plan::diff_plan(&bad, &good, &lab_.opts),
    ]);
    lab_.apply(&bad);
    wait_for("datorn säger att certifikatet är fel", 120, || {
        status("weanna", false)
            .log
            .iter()
            .any(|l| l.contains("CTRL-EVENT-EAP-TLS-CERT-ERROR"))
    });
    // Datorn försöker om och om igen, men kommer aldrig in.
    for _ in 0..10 {
        assert_eq!(status("weanna", false).ssid, None, "{}", diag());
        let ap = status("weap1", true).clients;
        assert!(ap.iter().all(|c| !c.authorized && c.user.is_none()), "{}", diag());
        assert!(address("weanna").is_empty(), "{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }

    lab_.apply_diff(&bad, &good);
    wait_for("rätt certifikat släpper in datorn", 150, || {
        address("weanna").contains("10.30.10.") && ping_ok("weanna", "10.30.10.10").ok
    });
    assert!(logged_in("weap1", "anna", 10), "{}", diag());
    lab_.teardown();
    gone(&good);
}
