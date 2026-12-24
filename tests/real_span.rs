//! Riktigt test av portspegling: en IDS på en målport larmar på trafik mellan
//! två datorer som inte går genom den, i en Linuxbrygga och i Open vSwitch
//! (kärnans dataväg och användarläge). Körs bara med `NATLABB_REAL=1` som root
//! (se `common::real`). Namnen har prefixet `sp`.

mod common;

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::bond::BondMode;
use natlabb::model::{
    Appliance, Dot1x, EapLogin, Mirror, MirrorDirection, MirrorSource, NodeId, NodeKind, Topology,
};
use natlabb::netem::Netem;
use natlabb::{bond, deps, dot1x, ids, span};

const PC2: &str = "10.71.0.12";
const PINGS: usize = 4;

struct Ids {
    sw: NodeId,
    ids: NodeId,
}

fn source(port: &str, direction: MirrorDirection) -> MirrorSource {
    MirrorSource {
        port: port.into(),
        direction,
    }
}

/// Två datorer och en IDS på en switch. Speglingen kopierar `sppc1`:s port till
/// IDS:ens port, där IDS:en lyssnar utan adress.
fn lab(kind: NodeKind, netem: bool) -> (Topology, Ids) {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "spsw");
    let a = node(&mut t, NodeKind::Pc, "sppc1");
    let b = node(&mut t, NodeKind::Pc, "sppc2");
    let i = t.add_appliance(Appliance::Ids, [0.0, 0.0]);
    t.node_mut(i).unwrap().name = "spids".into();
    let l = cable(&mut t, (sw, "v-sppc1", None), (a, "eth0", Some("10.71.0.11/24")));
    cable(&mut t, (sw, "v-sppc2", None), (b, "eth0", Some("10.71.0.12/24")));
    cable(&mut t, (sw, "v-spids", None), (i, "eth0", None));
    if netem {
        t.link_mut(l).unwrap().netem = Some(Netem {
            delay_ms: 5,
            ..Netem::default()
        });
    }
    t.node_mut(sw).unwrap().switch.mirrors = vec![Mirror {
        sources: vec![source("v-sppc1", MirrorDirection::Both)],
        target: "v-spids".into(),
        keep_traffic: false,
    }];
    (t, Ids { sw, ids: i })
}

/// Ramarna som `tcpdump` på `name` ser komma in medan `send` körs.
fn captured(name: &str, filter: &str, send: impl FnOnce()) -> String {
    let child = Command::new("ip")
        .args([
            "netns", "exec", name, "timeout", "14", "tcpdump", "-nn", "-l", "-Q", "in", "-i", "eth0",
        ])
        .arg(filter)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dump = listening(child);
    send();
    dump.text()
}

fn count(text: &str, what: &str) -> usize {
    text.lines().filter(|l| l.contains(what)).count()
}

fn ping(n: usize) -> Out {
    ns(
        "sppc1",
        &["ping", "-c", &n.to_string(), "-i", "0.3", "-W", "2", PC2],
    )
}

fn tx_packets(port: &str) -> u64 {
    let [p, _] = span::counter_paths(port);
    std::fs::read_to_string(p).unwrap().trim().parse().unwrap()
}

fn rules() -> String {
    run(&["nft", "list", "ruleset"]).stdout
        + &run(&["tc", "filter", "show", "dev", "v-sppc1", "ingress"]).text()
        + &run(&["tc", "filter", "show", "dev", "v-sppc1", "egress"]).text()
        + &run(&["ovs-vsctl", "--timeout=10", "list", "mirror"]).text()
}

/// Väntar på ett larm om en ping från `sppc1` till `sppc2`.
fn alert(t: &Topology, ids_node: NodeId) -> bool {
    let n = t.node(ids_node).unwrap();
    let s = &n.ns.services[0];
    let (_, path) = ids::alert_file(&n.name, s, 0);
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if ids::parse_alerts(s.engine, &text)
            .iter()
            .any(|a| a.text.contains("ICMP-ping") && a.text.contains(PC2))
        {
            return true;
        }
        ping(1);
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

fn mirrored_alerts(test: &str, kind: NodeKind, userspace: bool) {
    if !real(test) {
        return;
    }
    if deps::find_in_path("suricata").is_none() || deps::find_in_path("tcpdump").is_none() {
        eprintln!("SKIPPAR {test}: suricata eller tcpdump saknas");
        return;
    }
    if kind == NodeKind::OvsSwitch && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch saknas");
        return;
    }
    let netem = natlabb::netem::kernel_has_netem();
    if !netem {
        eprintln!("{test}: kärnan saknar sch_netem, så kabelegenskapen provas inte");
    }
    let (t, ids_lab) = lab(kind, netem);
    let mut lab = Lab::new();
    lab.opts.ovs_userspace |= userspace;
    lab.apply(&t);

    let p = ping_ok("sppc1", PC2);
    assert!(p.ok, "{}\n{}", p.text(), rules());
    assert!(alert(&t, ids_lab.ids), "inget larm\n{}", rules());

    // Trafiken dubbleras inte hos mottagaren, och IDS:en ser båda riktningarna.
    let before = tx_packets("v-spids");
    let mut out = Out::default();
    let at_ids = captured("spids", "icmp", || out = ping(PINGS));
    assert!(out.ok && !out.stdout.contains("DUP"), "{}", out.text());
    assert_eq!(count(&at_ids, "echo request"), PINGS, "{at_ids}\n{}", rules());
    assert_eq!(count(&at_ids, "echo reply"), PINGS, "{at_ids}\n{}", rules());
    assert!(tx_packets("v-spids") >= before + 2 * PINGS as u64);
    let at_pc2 = captured("sppc2", "icmp", || {
        ping(PINGS);
    });
    assert_eq!(count(&at_pc2, "echo request"), PINGS, "{at_pc2}");
    if netem {
        let q = run(&["tc", "qdisc", "show", "dev", "v-sppc1"]).stdout;
        assert!(q.contains("netem"), "{q}");
        assert_eq!(q.contains("clsact"), kind == NodeKind::Switch, "{q}");
    }

    // Målporten bär bara kopiorna: även med en adress når IDS:en ingen, och
    // ingen når den.
    let extra = ["ip", "addr", "add", "10.71.0.13/24", "dev", "eth0"];
    assert!(ns("spids", &extra).ok);
    ns("spids", &["ip", "link", "set", "eth0", "arp", "on"]);
    assert!(ping_fails("spids", PC2), "målporten släpper in\n{}", rules());
    assert!(ping_fails("sppc2", "10.71.0.13"), "{}", rules());
    ns("spids", &["ip", "addr", "del", "10.71.0.13/24", "dev", "eth0"]);
    ns("spids", &["ip", "link", "set", "eth0", "arp", "off"]);

    // Bara in i porten: bara förfrågningarna speglas.
    let mut only_in = t.clone();
    only_in.node_mut(ids_lab.sw).unwrap().switch.mirrors[0].sources =
        vec![source("v-sppc1", MirrorDirection::In)];
    lab.apply_diff(&t, &only_in);
    let at_ids = captured("spids", "icmp", || {
        ping(PINGS);
    });
    assert_eq!(count(&at_ids, "echo request"), PINGS, "{at_ids}\n{}", rules());
    assert_eq!(count(&at_ids, "echo reply"), 0, "{at_ids}\n{}", rules());

    // Utan session är allt återställt.
    let mut off = t.clone();
    off.node_mut(ids_lab.sw).unwrap().switch.mirrors.clear();
    lab.apply_diff(&only_in, &off);
    let at_ids = captured("spids", "icmp", || {
        assert!(ping(PINGS).ok);
    });
    assert_eq!(count(&at_ids, "ICMP echo"), 0, "{at_ids}\n{}", rules());
    let left = rules();
    assert!(!left.contains("mirred"), "{left}");
    assert!(!left.contains(&span::table_name(ids_lab.sw)), "{left}");
    assert!(!left.contains("natlabb_span_"), "{left}");
    let q = run(&["tc", "qdisc", "show", "dev", "v-sppc1"]).stdout;
    assert!(!q.contains("clsact"), "{q}");
    let link = ns("spids", &["ip", "-d", "link", "show", "eth0"]).stdout;
    // Räknaren `promiscuity` höjs även av IDS:ens egna socketar, så bara
    // flaggorna (som `ip link set` styr) kontrolleras.
    let flags = link.lines().next().unwrap_or_default();
    assert!(!flags.contains("NOARP") && !flags.contains("PROMISC"), "{link}");

    // Och går att slå på igen.
    lab.apply_diff(&off, &t);
    let at_ids = captured("spids", "icmp", || {
        ping(PINGS);
    });
    assert_eq!(count(&at_ids, "echo reply"), PINGS, "{at_ids}\n{}", rules());

    lab.teardown();
    let left = rules();
    assert!(!left.contains("natlabb_span_"), "{left}");
    assert!(link_gone("v-sppc1"));
}

#[test]
fn ids_larmar_pa_speglad_trafik_i_linuxbryggan() {
    mirrored_alerts("real_span linux", NodeKind::Switch, false);
}

#[test]
fn ids_larmar_pa_speglad_trafik_i_open_vswitch() {
    mirrored_alerts("real_span ovs", NodeKind::OvsSwitch, false);
}

#[test]
fn ids_larmar_pa_speglad_trafik_i_open_vswitch_i_anvandarlage() {
    mirrored_alerts("real_span ovs-netdev", NodeKind::OvsSwitch, true);
}

/// Ett bond speglas som en port, även när källan anges med en av kablarna.
fn mirrored_bond(test: &str, kind: NodeKind) {
    if !real(test) {
        return;
    }
    if !bond::kernel_has_bonding() || deps::find_in_path("tcpdump").is_none() {
        eprintln!("SKIPPAR {test}: bonding eller tcpdump saknas");
        return;
    }
    if kind == NodeKind::OvsSwitch && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch saknas");
        return;
    }
    let (mut t, i) = lab(kind, false);
    let a = t.nodes.iter().find(|n| n.name == "sppc1").unwrap().id;
    cable(&mut t, (i.sw, "v-sppc1b", None), (a, "eth1", None));
    bond::set(&mut t, i.sw, a, Some(BondMode::Lacp)).unwrap();
    t.node_mut(i.ids).unwrap().ns.services.clear();
    t.node_mut(i.sw).unwrap().switch.mirrors[0].sources = vec![source("v-sppc1b", MirrorDirection::Both)];
    let mut lab = Lab::new();
    lab.apply(&t);
    let p = ping_ok("sppc1", PC2);
    assert!(p.ok, "{}\n{}", p.text(), rules());
    let mut seen = String::new();
    // LACP kan behöva en stund innan båda kablarna är med.
    for _ in 0..5 {
        seen = captured("spids", "icmp", || {
            ping(PINGS);
        });
        if count(&seen, "echo reply") == PINGS {
            break;
        }
    }
    assert_eq!(count(&seen, "echo request"), PINGS, "{seen}\n{}", rules());
    assert_eq!(count(&seen, "echo reply"), PINGS, "{seen}\n{}", rules());
    lab.teardown();
}

#[test]
fn ett_bond_speglas_i_linuxbryggan() {
    mirrored_bond("real_span bond linux", NodeKind::Switch);
}

#[test]
fn ett_bond_speglas_i_open_vswitch() {
    mirrored_bond("real_span bond ovs", NodeKind::OvsSwitch);
}

/// Speglingen delar `clsact`-kön med 802.1X: inloggningen går igenom, och
/// kopiorna kommer fram även efter att speglingen byggts om.
#[test]
fn spegling_och_8021x_pa_samma_port() {
    let test = "real_span 802.1X";
    if !real(test) {
        return;
    }
    if !dot1x::installed() || !natlabb::radius::installed() || deps::find_in_path("tcpdump").is_none() {
        eprintln!("SKIPPAR {test}: hostapd, wpasupplicant, freeradius eller tcpdump saknas");
        return;
    }
    let (mut t, i) = lab(NodeKind::Switch, false);
    t.node_mut(i.ids).unwrap().ns.services.clear();
    let radius = t.add_appliance(Appliance::Radiusserver, [0.0, 0.0]);
    t.node_mut(radius).unwrap().name = "spradius".into();
    cable(
        &mut t,
        (i.sw, "v-spradius", None),
        (radius, "eth0", Some("10.71.0.10/24")),
    );
    t.node_mut(radius).unwrap().ns.services[0].accounts[0].password = "hemligt ord".into();
    t.node_mut(i.sw).unwrap().switch.dot1x = Some(Dot1x {
        address: "10.71.0.250/24".into(),
        server: "10.71.0.10".into(),
        secret: String::new(),
        vlan: None,
    });
    let pc = t.nodes.iter().find(|n| n.name == "sppc1").unwrap().id;
    let l = t.links_of(pc).next().unwrap().id;
    end(&mut t, l, i.sw).dot1x = true;
    end(&mut t, l, pc).eap = Some(EapLogin {
        identity: "anna".into(),
        password: "hemligt ord".into(),
    });
    let logged_in = || {
        let until = Instant::now() + Duration::from_secs(90);
        while Instant::now() < until {
            if ns("sppc1", &["ping", "-c1", "-W1", PC2]).ok {
                return true;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        false
    };
    let mut lab = Lab::new();
    lab.apply(&t);
    assert!(logged_in(), "{}", rules());
    let seen = captured("spids", "icmp", || {
        ping(PINGS);
    });
    assert_eq!(count(&seen, "echo reply"), PINGS, "{seen}\n{}", rules());
    // Utan speglingen ligger 802.1X kvar.
    let mut off = t.clone();
    off.node_mut(i.sw).unwrap().switch.mirrors.clear();
    lab.apply_diff(&t, &off);
    let f = run(&["tc", "filter", "show", "dev", "v-sppc1", "ingress"]).stdout;
    assert!(f.contains("Redirect") && !f.contains("v-spids"), "{f}");
    assert!(logged_in(), "{}", rules());
    lab.apply_diff(&off, &t);
    assert!(logged_in(), "{}", rules());
    let seen = captured("spids", "icmp", || {
        ping(PINGS);
    });
    assert_eq!(count(&seen, "echo reply"), PINGS, "{seen}\n{}", rules());
    lab.teardown();
    assert!(!run(&["nft", "list", "ruleset"]).stdout.contains("natlabb_"));
}
