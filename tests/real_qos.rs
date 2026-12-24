//! Riktigt test av QoS: en prioriterad ström behåller sin fördröjning när en
//! överföring fyller en kabel på 10 Mbit/s, garanterad bandbredd hålls mellan
//! två flöden, och köerna byts utan att något byggs om.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::deps;
use natlabb::model::{LinkId, NodeId, NodeKind, Topology};
use natlabb::netem::Netem;
use natlabb::qos::{self, Qos, QosClass, QosMatch, QosProto};

/// Stöder kärnan köerna och filtren?
fn have_qos() -> bool {
    for m in [
        "sch_netem",
        "sch_htb",
        "sch_fq_codel",
        "cls_flower",
        "act_pedit",
        "act_csum",
    ] {
        let _ = run(&["modprobe", m]);
    }
    let probe = "qsprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    if !run(&["ip", "netns", "add", probe]).ok {
        return false;
    }
    let q = Qos {
        rate_kbit: 1000,
        classes: vec![QosClass {
            name: "x".into(),
            set_dscp: Some(46),
            matches: vec![QosMatch {
                proto: QosProto::Udp,
                port: 5,
                ..QosMatch::default()
            }],
            ..QosClass::default()
        }],
    };
    let ok = q.argv("lo", None).iter().all(|c| {
        let v: Vec<&str> = c.iter().map(String::as_str).collect();
        ns(probe, &v).ok
    }) && ns(
        probe,
        &[
            "tc", "qdisc", "replace", "dev", "lo", "root", "netem", "delay", "1ms",
        ],
    )
    .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    ok
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(netns: &str, argv: &[&str]) -> Proc {
    Proc(
        Command::new("ip")
            .args(["netns", "exec", netns])
            .args(argv)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start"),
    )
}

/// En iperf3-server i b som lyssnar.
fn server(port: &str) -> Proc {
    let s = spawn("qsb", &["iperf3", "-s", "-p", port]);
    wait_for("iperf3-servern", || {
        ns("qsb", &["ss", "-Hltn", "sport", "=", &format!(":{port}")])
            .stdout
            .contains(port)
    });
    s
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !ok() {
        assert!(Instant::now() < end, "väntade förgäves på {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Byte som skickats ut genom routerns gränssnitt mot b.
fn sent() -> u64 {
    ns("qsr", &["cat", "/sys/class/net/eth1/statistics/tx_bytes"])
        .stdout
        .trim()
        .parse()
        .unwrap_or(0)
}

/// Snitt (ms) och förlust (%) för 25 ping från a till b.
fn latency() -> (f64, f64) {
    let o = ns(
        "qsa",
        &[
            "ping",
            "-n",
            "-q",
            "-c",
            "25",
            "-i",
            "0.2",
            "-W",
            "4",
            "10.70.2.2",
        ],
    );
    let p = natlabb::speedtest::parse_ping(&o.stdout);
    p.map_or((f64::INFINITY, 100.0), |p| (p.avg_ms, p.loss_percent))
}

/// Fördröjningen medan en överföring med fyra strömmar fyller kabeln, och
/// ett UDP-flöde på 200 kbit/s till port 5004 samtidigt: (ms, förlust, UDP-förlust).
fn under_load() -> (f64, f64, f64) {
    let _s = server("5201");
    let _v = server("5004");
    let before = sent();
    let _bulk = spawn(
        "qsa",
        &["iperf3", "-c", "10.70.2.2", "-p", "5201", "-t", "60", "-P", "4"],
    );
    // Kön ska vara full innan det mäts.
    wait_for("överföringen", || sent() > before + 3_000_000);
    let (ms, loss) = latency();
    let o = ns(
        "qsa",
        &[
            "iperf3",
            "-c",
            "10.70.2.2",
            "-p",
            "5004",
            "-u",
            "-b",
            "200K",
            "-l",
            "200",
            "-t",
            "5",
            "-J",
            "--connect-timeout",
            "20000",
        ],
    );
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap_or_default();
    let udp_loss = v["end"]["sum"]["lost_percent"].as_f64().unwrap_or(100.0);
    (ms, loss, udp_loss)
}

/// Mottagen bandbredd (Mbit/s) för två samtidiga överföringar till port 5201 och 5202.
fn competing() -> (f64, f64) {
    let _a = server("5201");
    let _b = server("5202");
    let client = |port: &str| {
        spawn(
            "qsa",
            &["iperf3", "-c", "10.70.2.2", "-p", port, "-t", "10", "-J"],
        )
    };
    let mut clients = [client("5201"), client("5202")];
    let v: Vec<f64> = clients
        .iter_mut()
        .map(|c| {
            let mut s = String::new();
            std::io::Read::read_to_string(c.0.stdout.as_mut().unwrap(), &mut s).unwrap();
            let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
            v["end"]["sum_received"]["bits_per_second"]
                .as_f64()
                .unwrap_or_else(|| panic!("iperf3 misslyckades: {s}"))
                / 1e6
        })
        .collect();
    (v[0], v[1])
}

fn lab() -> (Topology, LinkId, NodeId) {
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, "qsa");
    let r = node(&mut t, NodeKind::Router, "qsr");
    let b = node(&mut t, NodeKind::Pc, "qsb");
    cable(
        &mut t,
        (a, "eth0", Some("10.70.1.2/24")),
        (r, "eth0", Some("10.70.1.1/24")),
    );
    let l = cable(
        &mut t,
        (r, "eth1", Some("10.70.2.1/24")),
        (b, "eth0", Some("10.70.2.2/24")),
    );
    t.node_mut(a).unwrap().ns.gateway = "10.70.1.1".into();
    t.node_mut(b).unwrap().ns.gateway = "10.70.2.1".into();
    t.link_mut(l).unwrap().netem = Some(Netem {
        rate_kbit: 10_000,
        ..Netem::default()
    });
    (t, l, r)
}

fn class(name: &str, min: u32, priority: u8, matches: Vec<QosMatch>) -> QosClass {
    QosClass {
        name: name.into(),
        min_kbit: min,
        priority,
        matches,
        ..QosClass::default()
    }
}

fn port(proto: QosProto, port: u16) -> QosMatch {
    QosMatch {
        proto,
        port,
        ..QosMatch::default()
    }
}

fn with_qos(t: &Topology, l: LinkId, r: NodeId, classes: Vec<QosClass>) -> Topology {
    let mut n = t.clone();
    end(&mut n, l, r).qos = Some(Qos {
        rate_kbit: 0,
        classes,
    });
    n
}

fn root_qdisc() -> String {
    let o = ns("qsr", &["tc", "qdisc", "show", "dev", "eth1", "root"]);
    assert!(o.ok, "{}", o.text());
    o.stdout
}

fn stats() -> Vec<qos::ClassStats> {
    let argv = qos::show_argv("qsr", "eth1");
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    qos::parse_stats(&run(&argv).stdout)
}

#[test]
fn qos_prioritet_och_garanti() {
    if !real("qos") {
        return;
    }
    if deps::find_in_path("iperf3").is_none() || deps::find_in_path("tcpdump").is_none() {
        eprintln!("SKIPPAR qos: iperf3 eller tcpdump saknas");
        return;
    }
    if !have_qos() {
        eprintln!("SKIPPAR qos: kärnan saknar sch_htb, cls_flower, act_pedit eller sch_netem");
        return;
    }
    let (plain, l, r) = lab();
    let mut lab = Lab::new();
    lab.apply(&plain);
    assert!(ping_ok("qsa", "10.70.2.2").ok);
    let index = || ns("qsr", &["cat", "/sys/class/net/eth1/ifindex"]).stdout;
    let built_index = index();

    // Utan QoS står ping i samma kö som överföringen.
    let (slow_ms, slow_loss, slow_udp) = under_load();
    eprintln!("utan QoS: {slow_ms} ms, {slow_loss} % förlust, UDP {slow_udp} %");
    assert!(slow_ms > 100.0, "kön fylldes inte: {slow_ms} ms");

    // Telefoni först. Bara köerna byts.
    let mut phone = class(
        "telefoni",
        1000,
        0,
        vec![
            QosMatch {
                proto: QosProto::Icmp,
                ..QosMatch::default()
            },
            port(QosProto::Any, 5004),
        ],
    );
    phone.set_dscp = Some(46);
    let prio = with_qos(&plain, l, r, vec![phone]);
    lab.apply_diff(&plain, &prio);
    assert!(root_qdisc().contains("htb"), "{}", root_qdisc());
    assert_eq!(index(), built_index, "gränssnittet byggdes om");
    assert!(ping_ok("qsa", "10.70.2.2").ok);
    let (ms, loss, udp) = under_load();
    eprintln!("med QoS: {ms} ms, {loss} % förlust, UDP {udp} %");
    assert!(
        ms < slow_ms / 2.0 && ms < 120.0,
        "{ms} ms mot {slow_ms} ms utan QoS"
    );
    assert!(loss <= 8.0 && udp <= 8.0, "förlust {loss} % och {udp} %");
    let s = stats();
    let of = |id: u32| s.iter().find(|c| c.id == id).copied().unwrap_or_default();
    assert!(of(10).bytes > 10_000, "{s:?}");
    assert!(of(999).bytes > 1_000_000, "{s:?}");

    // Märkningen syns hos mottagaren.
    let mut dump = spawn(
        "qsb",
        &[
            "timeout",
            "30",
            "tcpdump",
            "-n",
            "-v",
            "-l",
            "-c",
            "1",
            "-i",
            "eth0",
            "icmp[icmptype] = icmp-echo",
        ],
    );
    let mut text = String::new();
    wait_for("tcpdump", || {
        let _ = ns("qsa", &["ping", "-c", "1", "-W", "1", "10.70.2.2"]);
        dump.0.try_wait().unwrap().is_some()
    });
    std::io::Read::read_to_string(dump.0.stdout.as_mut().unwrap(), &mut text).unwrap();
    assert!(text.contains("tos 0xb8"), "{text}");

    // Två flöden: det garanterade får sitt.
    let shares = with_qos(
        &plain,
        l,
        r,
        vec![
            class("viktig", 7000, 4, vec![port(QosProto::Tcp, 5201)]),
            class("annat", 1000, 4, vec![port(QosProto::Tcp, 5202)]),
        ],
    );
    lab.apply_diff(&prio, &shares);
    let (important, other) = competing();
    eprintln!("garanti: {important} och {other} Mbit/s");
    assert!(important > 5.0, "{important} Mbit/s");
    assert!(other > 0.3 && important > other * 1.8, "{important} mot {other}");
    assert_eq!(index(), built_index);

    // Kabelns fördröjning gäller också med QoS.
    let mut delayed = shares.clone();
    delayed.link_mut(l).unwrap().netem = Some(Netem {
        rate_kbit: 10_000,
        delay_ms: 30,
        ..Netem::default()
    });
    lab.apply_diff(&shares, &delayed);
    let (ms, _) = latency();
    assert!(ms >= 55.0, "fördröjningen saknas: {ms} ms");
    assert!(root_qdisc().contains("htb"));
    assert_eq!(index(), built_index);

    // Utan QoS igen: kabelns vanliga netem-kö.
    lab.apply_diff(&delayed, &plain);
    assert!(root_qdisc().contains("netem"), "{}", root_qdisc());
    assert!(ping_ok("qsa", "10.70.2.2").ok);

    // Ett nytt bygge med QoS från början, och allt försvinner vid nedrivning.
    lab.teardown();
    lab.apply(&prio);
    assert!(root_qdisc().contains("htb"), "{}", root_qdisc());
    assert!(ping_ok("qsa", "10.70.2.2").ok);
    lab.teardown();
    for n in ["qsa", "qsr", "qsb"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
}
