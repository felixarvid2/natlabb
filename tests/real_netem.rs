//! Riktigt test av kabelegenskaperna (netem): fördröjning, förlust och
//! bandbredd, och att de ändras utan att kabeln byggs om.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::*;
use natlabb::deps;
use natlabb::model::{LinkId, NodeKind, Topology};
use natlabb::netem::{self, Netem};

/// Stöder kärnan netem på riktigt?
fn have_netem() -> bool {
    let _ = run(&["modprobe", "sch_netem"]);
    let probe = "nmprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let ok = ns(
        probe,
        &[
            "tc", "qdisc", "replace", "dev", "lo", "root", "netem", "delay", "1ms",
        ],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

/// Kortaste svarstiden i ms av några ping.
fn rtt(from: &str, ip: &str) -> f64 {
    assert!(ping_ok(from, ip).ok, "{ip} svarar inte");
    let o = ns(from, &["ping", "-c", "4", "-i", "0.3", "-q", "-W", "3", ip]);
    o.stdout
        .lines()
        .find_map(|l| l.split_once(" = ")?.1.split('/').next()?.parse().ok())
        .unwrap_or_else(|| panic!("ingen svarstid: {}", o.text()))
}

fn ifindex(ns_name: Option<&str>, dev: &str) -> String {
    let path = format!("/sys/class/net/{dev}/ifindex");
    let o = match ns_name {
        Some(n) => ns(n, &["cat", &path]),
        None => run(&["cat", &path]),
    };
    assert!(o.ok, "{dev}: {}", o.text());
    o.stdout.trim().to_string()
}

fn qdisc(ns_name: Option<&str>, dev: &str) -> Option<String> {
    let argv = netem::show_argv(ns_name, dev);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    netem::parse_show(&run(&argv).stdout)
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Mottagen bandbredd (bit/s) för en TCP-överföring från `from` till `to`.
fn throughput(from: &str, to: &str, ip: &str) -> f64 {
    let _server = Server(
        Command::new("ip")
            .args(["netns", "exec", to, "iperf3", "-s", "-1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iperf3 -s"),
    );
    let mut last = Out::default();
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        last = ns(from, &["iperf3", "-c", ip, "-t", "6", "-J"]);
        if last.ok {
            break;
        }
    }
    let v: serde_json::Value = serde_json::from_str(&last.stdout).unwrap_or_default();
    v["end"]["sum_received"]["bits_per_second"]
        .as_f64()
        .unwrap_or_else(|| panic!("iperf3 misslyckades: {}", last.text()))
}

fn set_netem(t: &Topology, l: LinkId, n: Netem) -> Topology {
    let mut new = t.clone();
    new.link_mut(l).unwrap().netem = (!n.is_empty()).then_some(n);
    new
}

/// Två datorer på en switch av slaget `sw`.
fn lab_on(p: &str, sw: NodeKind) -> (Topology, LinkId) {
    let mut t = Topology::default();
    let s = node(&mut t, sw, &format!("{p}sw"));
    let a = node(&mut t, NodeKind::Pc, &format!("{p}a"));
    let b = node(&mut t, NodeKind::Pc, &format!("{p}b"));
    let la = cable(
        &mut t,
        (s, &format!("{p}-a"), None),
        (a, "eth0", Some("10.73.1.1/24")),
    );
    cable(
        &mut t,
        (s, &format!("{p}-b"), None),
        (b, "eth0", Some("10.73.1.2/24")),
    );
    (t, la)
}

fn check(p: &str, sw: NodeKind) {
    let (t0, l) = lab_on(p, sw);
    let (a, b) = (format!("{p}a"), format!("{p}b"));
    let port = format!("{p}-a");
    let peer = "10.73.1.2";

    let mut lab = Lab::new();
    lab.apply(&t0);
    let base = rtt(&a, peer);
    let before = (ifindex(None, &port), ifindex(Some(&a), "eth0"));
    assert_eq!(qdisc(None, &port), None);

    // Fördröjning: 100 ms åt varje håll ger 200 ms längre tur och retur.
    let delayed = set_netem(
        &t0,
        l,
        Netem {
            delay_ms: 100,
            ..Netem::default()
        },
    );
    lab.apply_diff(&t0, &delayed);
    assert_eq!(qdisc(None, &port).as_deref(), Some("delay 100ms"));
    assert_eq!(qdisc(Some(&a), "eth0").as_deref(), Some("delay 100ms"));
    let slow = rtt(&a, peer);
    eprintln!("{p}: utan {base} ms, med 100 ms fördröjning {slow} ms");
    assert!(slow >= 195.0 && slow >= base + 150.0, "{base} -> {slow}");
    assert_eq!(
        (ifindex(None, &port), ifindex(Some(&a), "eth0")),
        before,
        "kabeln byggdes om"
    );

    // Full förlust stoppar allt.
    let lost = set_netem(
        &t0,
        l,
        Netem {
            loss_hundredths: netem::LOSS_MAX,
            ..Netem::default()
        },
    );
    lab.apply_diff(&delayed, &lost);
    assert!(ping_fails(&a, peer), "ping borde försvinna med 100 % förlust");

    // Bandbreddsgräns, i båda riktningarna.
    let limited = set_netem(
        &t0,
        l,
        Netem {
            rate_kbit: 2000,
            ..Netem::default()
        },
    );
    lab.apply_diff(&lost, &limited);
    if deps::find_in_path("iperf3").is_some() {
        for (from, to, ip) in [(&a, &b, peer), (&b, &a, "10.73.1.1")] {
            let bps = throughput(from, to, ip);
            eprintln!("{p}: {from} till {to}: {:.2} Mbit/s", bps / 1e6);
            assert!(bps < 2.2e6 && bps > 0.5e6, "{bps} bit/s");
        }
    } else {
        eprintln!("SKIPPAR bandbreddsmätningen: `iperf3` saknas");
    }

    // En ny port på switchen får inte ta bort kön på de gamla.
    let mut more = limited.clone();
    let s = more.nodes[0].id;
    let c = node(&mut more, NodeKind::Pc, &format!("{p}c"));
    cable(
        &mut more,
        (s, &format!("{p}-c"), None),
        (c, "eth0", Some("10.73.1.3/24")),
    );
    lab.apply_diff(&limited, &more);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(qdisc(None, &port).as_deref(), Some("rate 2Mbit"));

    // Borttaget: kön försvinner, kabeln står kvar.
    let plain = set_netem(&more, l, Netem::default());
    lab.apply_diff(&more, &plain);
    assert_eq!(qdisc(None, &port), None);
    assert_eq!(qdisc(Some(&a), "eth0"), None);
    assert!(rtt(&a, peer) < 150.0);
    assert_eq!((ifindex(None, &port), ifindex(Some(&a), "eth0")), before);

    // Ett nytt bygge från början sätter dem också.
    lab.teardown();
    assert!(link_gone(&port));
    lab.apply(&delayed);
    assert!(rtt(&a, peer) >= 195.0);
}

#[test]
fn netem_pa_linuxbrygga() {
    if !real("netem_pa_linuxbrygga") {
        return;
    }
    if !have_netem() {
        eprintln!("SKIPPAR netem_pa_linuxbrygga: kärnan saknar sch_netem");
        return;
    }
    check("nml", NodeKind::Switch);
}

#[test]
fn netem_pa_open_vswitch() {
    if !real("netem_pa_open_vswitch") {
        return;
    }
    if !have_netem() || !have_ovs() {
        eprintln!("SKIPPAR netem_pa_open_vswitch: sch_netem eller Open vSwitch saknas");
        return;
    }
    check("nmo", NodeKind::OvsSwitch);
}
