//! Riktigt test av det trådlösa nätet (mac80211_hwsim, hostapd och
//! wpa_supplicant). Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`), och bara när modulen och programmen finns. Namnen har
//! prefixet `wif`.

mod common;

#[path = "common/procs.rs"]
#[allow(dead_code)]
mod procs;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{Appliance, DhcpServer, NodeKind, Topology, VlanMode};
use natlabb::wifi::{self, Security, Status};

const PASSWORD: &str = "Radio-losen-4711";
const SERVER: &str = "10.91.0.10";

/// router och server - switch - accesspunkt ~ två datorer (den andra med fel
/// lösenord). Med `vlan` går allt trådlöst i det VLAN:et.
fn lab(security: Security, vlan: Option<u16>) -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "wifsw");
    let r = node(&mut t, NodeKind::Router, "wifr");
    let srv = node(&mut t, NodeKind::Pc, "wifsrv");
    let ap = t.add_appliance(Appliance::Accesspunkt, [0.0, 0.0]);
    let a = t.node_mut(ap).unwrap();
    a.name = "wifap".into();
    let c = a.ns.ap.as_mut().unwrap();
    c.ssid = "natlabb test".into();
    c.security = security;
    c.password = PASSWORD.into();
    c.vlan = vlan;

    let lr = cable(&mut t, (sw, "v-wifr", None), (r, "eth0", None));
    let ls = cable(&mut t, (sw, "v-wifsrv", None), (srv, "eth0", None));
    let la = cable(&mut t, (sw, "v-wifap", None), (ap, "eth0", None));
    for (link, node, addr) in [(lr, r, "10.91.0.1/24"), (ls, srv, "10.91.0.10/24")] {
        end(&mut t, link, node).addrs = vec![addr.into()];
    }
    if let Some(vid) = vlan {
        for (link, node, mode) in [
            (lr, sw, VlanMode::Access(vid)),
            (ls, sw, VlanMode::Access(vid)),
            (la, sw, VlanMode::Trunk(vec![vid])),
        ] {
            end(&mut t, link, node).vlan = mode;
        }
    }
    for (name, password) in [("wifpc1", ""), ("wifpc2", "helt-fel-losen")] {
        let pc = node(&mut t, NodeKind::Pc, name);
        let link = t.add_link(pc, ap);
        let iface = end(&mut t, link, pc);
        iface.dhcp = true;
        iface.wifi.as_mut().unwrap().password = password.into();
    }
    t.node_mut(r).unwrap().ns.dhcp_servers = vec![DhcpServer {
        iface: "eth0".into(),
        pool_start: "10.91.0.100".into(),
        pool_end: "10.91.0.150".into(),
        gateway: "10.91.0.1".into(),
        dns: Vec::new(),
        lease_secs: 3600,
    }];
    t
}

/// Läget, läst som liveinfon gör, med hjälpprocessens kontroll.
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
    for (n, ap) in [("wifap", true), ("wifpc1", false), ("wifpc2", false)] {
        let s = status(n, ap);
        out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-br", "addr"]).stdout));
        out.push_str(&ns(n, &["iw", "dev"]).stdout);
        out.push_str(&s.log.join("\n"));
        out.push('\n');
    }
    out
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}\n{}", diag());
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// Rätt lösenord ger DHCP och når servern, fel lösenord ger ingenting.
fn check(what: &str) {
    wait_for(&format!("{what}: adress och ping"), || {
        address("wifpc1").contains("10.91.0.1") && ping_ok("wifpc1", SERVER).ok
    });
    let pc1 = status("wifpc1", false);
    assert_eq!(pc1.ssid.as_deref(), Some("natlabb test"), "{}", diag());
    assert!(pc1.signal.is_some(), "{}", diag());
    let ap = status("wifap", true);
    assert!(ap.running, "{}", diag());
    assert_eq!(
        ap.clients.iter().filter(|c| c.authorized).count(),
        1,
        "{what}: {:?}\n{}",
        ap.clients,
        diag()
    );
    assert_eq!(status("wifpc2", false).ssid, None, "{}", diag());
    assert!(address("wifpc2").is_empty(), "{}", diag());
    assert!(ping_fails("wifpc2", SERVER), "{}", diag());
}

/// Alla simulerade radiokort i kärnan (oavsett namnrymd).
fn radios() -> usize {
    std::fs::read_dir("/sys/devices/virtual/mac80211_hwsim")
        .map(|d| d.count())
        .unwrap_or(0)
}

#[test]
fn ratt_losenord_ger_nat_med_wpa2_och_wpa3() {
    if !real("ratt_losenord_ger_nat_med_wpa2_och_wpa3") {
        return;
    }
    if !wifi::installed() {
        eprintln!("SKIPPAR trådlöst: iw, hostapd eller wpa_supplicant saknas");
        return;
    }
    if !wifi::module_available() {
        eprintln!("SKIPPAR trådlöst: kärnan saknar modulen mac80211_hwsim");
        return;
    }
    natlabb::rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let radios_before = radios();
    let wpa2 = lab(Security::Wpa2, None);
    let wpa3 = lab(Security::Wpa3, Some(30));
    let mut lab_ = Lab::new();
    // Varje kommando ska gå igenom hjälpprocessens tillåtelselista.
    for p in [
        natlabb::plan::build_plan(&wpa2, &lab_.opts),
        natlabb::plan::diff_plan(&wpa2, &wpa3, &lab_.opts),
        natlabb::plan::teardown_plan(&wpa3),
    ] {
        for c in p.cmds() {
            if let Err(e) = natlabb::allow::check(&c.argv) {
                panic!("{:?}: {e}", c.argv);
            }
        }
    }
    let start = Instant::now();
    lab_.apply(&wpa2);
    println!("bygget: {:.1} s", start.elapsed().as_secs_f32());
    // Datorns egen namnrymd ser aldrig korten.
    let own = run(&["ls", "/sys/class/ieee80211"]).stdout;
    assert!(!own.contains("nl-"), "{own}");
    assert_eq!(radios(), radios_before + 3);
    check("WPA2");

    // Lösenordet står bara i filerna, som bara root får läsa.
    use std::os::unix::fs::PermissionsExt;
    for f in ["wifap/hostapd.conf", "wifpc1/wpa.conf"] {
        let path = format!("{}/{f}", wifi::RUN_DIR);
        assert!(std::fs::read_to_string(&path).unwrap().contains(PASSWORD));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{f}");
    }
    for p in std::fs::read_dir("/proc").unwrap().flatten() {
        let c = std::fs::read(p.path().join("cmdline")).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&c).contains(PASSWORD),
            "lösenordet syns i en kommandorad"
        );
    }

    let start = Instant::now();
    lab_.apply_diff(&wpa2, &wpa3);
    println!("diffen: {:.1} s", start.elapsed().as_secs_f32());
    check("WPA3 i VLAN 30");

    let start = Instant::now();
    lab_.teardown();
    println!("nedrivningen: {:.1} s", start.elapsed().as_secs_f32());
    wait_for_radios(radios_before);
    for n in ["wifap", "wifpc1", "wifpc2"] {
        assert!(!netns_exists(n));
        let dir = wifi::node_dir(n);
        for conf in ["hostapd.conf", "wpa.conf"] {
            let left = procs::with_arg(&format!("{dir}/{conf}"));
            assert!(left.is_empty(), "processer kvar på {n}: {left:?}");
        }
    }
    assert!(!Path::new(wifi::RUN_DIR).exists());
}

fn wait_for_radios(want: usize) {
    let start = Instant::now();
    while radios() != want {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "radiokort kvar: {}",
            radios()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}
