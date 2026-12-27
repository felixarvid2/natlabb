//! Riktigt test av flera nätnamn per accesspunkt och roaming, byggt på mallen
//! `tradlost-kontor`. Körs bara med `NATLABB_REAL=1` som root (se
//! `common::real`), och bara när modulen och programmen finns. Namnen har
//! prefixet `wro`.

mod common;

#[path = "common/procs.rs"]
#[allow(dead_code)]
mod procs;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::faulttest;
use natlabb::model::{NodeKind, Topology};
use natlabb::wifi::{self, Status};
use natlabb::wifi_roam;

const INTRANET: &str = "10.70.10.10";
const INTERNET: &str = "203.0.113.10";

/// Mallen med egna namn och en andra gäst hos samma accesspunkt som den första.
fn lab(fast: bool) -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "tradlost-kontor")
        .expect("mallen finns")
        .build)();
    for n in &mut t.nodes {
        n.name = format!("wro{}", n.name);
        if let Some(c) = &mut n.ns.ap {
            c.fast = fast;
        }
    }
    let ap2 = id(&t, "wroap2");
    let pc = t.add_node(NodeKind::Pc, [760.0, 500.0]);
    t.node_mut(pc).unwrap().name = "wrogast2".into();
    let link = t.add_link(pc, ap2);
    let l = t.link_mut(link).unwrap();
    let end = if l.a.node == pc { &mut l.a } else { &mut l.b };
    end.iface.dhcp = true;
    end.iface.wifi.as_mut().unwrap().ssid = "Gäst".into();
    t
}

fn id(t: &Topology, name: &str) -> natlabb::model::NodeId {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

/// Kör ett av programmets kommandon, med hjälpprocessens kontroll.
fn exec(argv: &[String]) -> Out {
    natlabb::allow::check(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    run(&argv)
}

fn status(node: &str, iface: &str, ap: bool) -> Status {
    let o = exec(&wifi::show_argv(node, iface, ap));
    assert!(o.ok, "{}", o.text());
    wifi::parse_status(&o.stdout)
}

/// Accesspunkten datorn är ansluten till.
fn at(t: &Topology, station: &str) -> Option<String> {
    let s = status(station, "wlan0", false);
    wifi_roam::owner(t, &s.bssid?).map(|o| o.0)
}

fn address(node: &str) -> String {
    ns(node, &["ip", "-4", "-o", "addr", "show", "dev", "wlan0"]).stdout
}

fn diag() -> String {
    let mut out = String::new();
    for n in ["wrolaptop", "wrogast", "wrogast2"] {
        if netns_exists(n) {
            let s = status(n, "wlan0", false);
            out.push_str(&format!("--- {n} ---\n{}", ns(n, &["ip", "-br", "addr"]).stdout));
            let tail = s.log.len().saturating_sub(30);
            out.push_str(&s.log[tail..].join("\n"));
            out.push('\n');
        }
    }
    for n in ["wroap1", "wroap2"] {
        if netns_exists(n) {
            out.push_str(&format!("--- {n} ---\n{}", ns(n, &["iw", "dev"]).stdout));
            out.push_str(&ns(n, &["ip", "-br", "link"]).stdout);
        }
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

fn radios() -> usize {
    std::fs::read_dir("/sys/devices/virtual/mac80211_hwsim")
        .map(|d| d.count())
        .unwrap_or(0)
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

fn ready() -> bool {
    if !wifi::installed() || !Path::new("/usr/sbin/wpa_cli").is_file() {
        eprintln!("SKIPPAR roaming: iw, hostapd, wpa_supplicant eller wpa_cli saknas");
        return false;
    }
    if !wifi::module_available() {
        eprintln!("SKIPPAR roaming: kärnan saknar modulen mac80211_hwsim");
        return false;
    }
    if !have_8021q() {
        eprintln!("SKIPPAR roaming: kärnan saknar 8021q");
        return false;
    }
    natlabb::rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    true
}

fn check_plans(t: &Topology, lab_: &Lab) {
    for p in [
        natlabb::plan::build_plan(t, &lab_.opts),
        natlabb::plan::teardown_plan(t),
    ] {
        for c in p.cmds() {
            natlabb::allow::check(&c.argv).unwrap_or_else(|e| panic!("{:?}: {e}", c.argv));
        }
    }
}

fn connected(t: &Topology) {
    wait_for("adresser och ping", || {
        address("wrolaptop").contains("10.70.10.1")
            && address("wrogast").contains("10.70.20.1")
            && address("wrogast2").contains("10.70.20.1")
            && ping_ok("wrolaptop", INTRANET).ok
            && ping_ok("wrogast", INTERNET).ok
            && ping_ok("wrogast2", INTERNET).ok
    });
    // Datorn börjar vid accesspunkten den är kopplad till i ritningen.
    assert_eq!(at(t, "wrolaptop").as_deref(), Some("wroap1"), "{}", diag());
}

/// Flyttar datorn som knappen gör. Ger antalet skickade och förlorade ping.
fn roam(t: &Topology, to: &str) -> (u32, u32) {
    let ap = id(t, "wroap1");
    let target = wifi_roam::targets(t, ap, "")
        .into_iter()
        .find(|x| x.name == to)
        .expect("accesspunkten finns i gruppen");
    let argv = wifi_roam::roam_argv("wrolaptop", "wlan0", &target.bssid);
    let start = Instant::now();
    let o = exec(&argv);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    println!("flytten till {to}: {:.1} s", start.elapsed().as_secs_f32());
    assert_eq!(at(t, "wrolaptop").as_deref(), Some(to), "{}", diag());
    let (sent, got) = wifi_roam::parse_ping(&o.stdout).unwrap_or_else(|| panic!("{}", o.text()));
    let log = status("wrolaptop", "wlan0", false).log;
    let lines = wifi_roam::move_lines(t, "wrolaptop", &log);
    println!("{:?}, förlorade ping: {} av {sent}", lines.last(), sent - got);
    assert!(
        lines
            .last()
            .is_some_and(|l| l.contains(&format!("till {to} på "))),
        "{lines:?}\n{}",
        diag()
    );
    (sent, sent - got)
}

#[test]
fn natnamn_vlan_och_roaming() {
    if !real("natnamn_vlan_och_roaming") || !ready() {
        return;
    }
    let radios_before = radios();
    let t = lab(false);
    let mut lab_ = Lab::new();
    check_plans(&t, &lab_);
    lab_.apply(&t);
    assert_eq!(radios(), radios_before + 5);
    connected(&t);

    // Gästerna når bara internet, och inte varandra genom accesspunkten.
    assert!(ping_fails("wrogast", INTRANET), "{}", diag());
    let other = address("wrogast2");
    let other = other
        .split_whitespace()
        .find_map(|w| w.split_once('/').map(|x| x.0))
        .expect("adress");
    assert!(ping_fails("wrogast", other), "{}", diag());

    // Gästnätet sänds som eget nät, och båda gästerna är anslutna till det.
    let guests = status("wroap2", "wlan0_1", true);
    assert_eq!(
        guests.clients.iter().filter(|c| c.authorized).count(),
        2,
        "{}",
        diag()
    );

    let (sent, lost) = roam(&t, "wroap2");
    assert!(lost <= sent / 3, "{lost} av {sent}\n{}", diag());
    assert!(ping_ok("wrolaptop", INTRANET).ok, "{}", diag());
    // Switchen har lärt sig att datorn nu finns bakom ap2.
    let mac = ns("wrolaptop", &["cat", "/sys/class/net/wlan0/address"]).stdout;
    let fdb = run(&["bridge", "fdb", "show", "br", "wrosw1"]).stdout;
    let port = natlabb::inspect::collect(&t, &|a| {
        let o = exec(a);
        if o.ok {
            Ok(o.stdout)
        } else {
            Err(anyhow::anyhow!(o.stderr))
        }
    });
    assert_eq!(port.wifi.get("wrolaptop").map(String::as_str), Some("wroap2"));
    let l = t.links_of(id(&t, "wroap2")).find(|l| !l.is_radio()).unwrap();
    let sw = id(&t, "wrosw1");
    let (me, peer) = l.ends_for(sw).unwrap();
    let ifname = t.placement(me, peer).unwrap().ifname;
    assert!(
        fdb.lines()
            .any(|x| x.starts_with(mac.trim()) && x.contains(&ifname)),
        "{ifname}: {fdb}"
    );
    // Spårningen går via den accesspunkt datorn är ansluten till.
    let trace = natlabb::pathtrace::trace(&t, id(&t, "wrolaptop"), INTRANET, Some(&port)).unwrap();
    let cable = |ap: &str| {
        t.links_of(id(&t, ap))
            .find(|l| !l.is_radio())
            .map(|l| l.id)
            .unwrap()
    };
    let used: Vec<_> = trace.hops.iter().flat_map(|h| h.links.clone()).collect();
    assert!(
        used.contains(&cable("wroap2")) && !used.contains(&cable("wroap1")),
        "{:?}",
        trace.hops
    );
    roam(&t, "wroap1");
    roam(&t, "wroap2");

    // Accesspunkten går ner med feltestets vakt, som slår på den igen efter en minut.
    let fault = faulttest::Fault::AccessPoint(id(&t, "wroap2"));
    let c = faulttest::commands(&t, &lab_.opts, &[fault], &faulttest::Live::default()).unwrap();
    let o = exec(&faulttest::guard_argv(60, &c));
    assert!(o.ok, "{}", o.text());
    wait_for("ap2 borta: datorn går över till ap1", || {
        at(&t, "wrolaptop").as_deref() == Some("wroap1") && ping_ok("wrolaptop", INTRANET).ok
    });
    let lines = wifi_roam::move_lines(&t, "wrolaptop", &status("wrolaptop", "wlan0", false).log);
    println!("{:?}", lines.last());
    assert!(
        lines.last().is_some_and(|l| l.contains("till wroap1")),
        "{lines:?}"
    );
    // Gästerna fanns bara på ap2 i ritningen men hittar ap1:s gästnät.
    wait_for("gästen går över", || ping_ok("wrogast", INTERNET).ok);
    wait_for("vakten har slagit på ap2 igen", || {
        !procs::with_arg(&format!("{}/hostapd.conf", wifi::node_dir("wroap2"))).is_empty()
    });
    // Vakten städar klart innan labbet rivs.
    let o = exec(&faulttest::stop_argv());
    assert!(o.ok, "{}", o.text());
    lab_.teardown();
    wait_for_radios(radios_before);
    for n in ["wroap1", "wroap2", "wrolaptop", "wrogast", "wrogast2"] {
        assert!(!netns_exists(n));
        let dir = wifi::node_dir(n);
        for conf in ["hostapd.conf", "wpa.conf"] {
            let left = procs::with_arg(&format!("{dir}/{conf}"));
            assert!(left.is_empty(), "processer kvar på {n}: {left:?}");
        }
    }
    assert!(!Path::new(wifi::RUN_DIR).exists());
}

#[test]
fn snabb_overgang_med_802_11r() {
    if !real("snabb_overgang_med_802_11r") || !ready() {
        return;
    }
    let radios_before = radios();
    let t = lab(true);
    let mut lab_ = Lab::new();
    check_plans(&t, &lab_);
    lab_.apply(&t);
    connected(&t);
    let status_line = ns(
        "wrolaptop",
        &["wpa_cli", "-p", "/run/natlabb/wifi/wrolaptop/ctrl", "status"],
    );
    assert!(
        status_line.stdout.contains("key_mgmt=FT-PSK"),
        "{}",
        status_line.text()
    );
    for to in ["wroap2", "wroap1", "wroap2"] {
        roam(&t, to);
    }
    let log = status("wrolaptop", "wlan0", false).log.join("\n");
    assert!(log.contains("FT: "), "{log}");
    assert!(ping_ok("wrolaptop", INTRANET).ok, "{}", diag());
    lab_.teardown();
    wait_for_radios(radios_before);
}
