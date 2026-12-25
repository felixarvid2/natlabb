//! Riktigt test av MSTP: mallen `mstp` byggs, VLAN 10 och VLAN 20 går olika
//! vägar mellan sw2 och sw3, en bruten kabel läker, och en switch med vanlig
//! RSTP i ringen ger ett gemensamt träd utan slinga. Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeId, Topology};
use natlabb::rstpd;

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    // MST i bryggan kom i Linux 5.18.
    let br = "mstpprov";
    let made = run(&["ip", "link", "add", br, "type", "bridge", "vlan_filtering", "1"]).ok;
    let index = std::fs::read_to_string(format!("/sys/class/net/{br}/ifindex"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    let ok = made && index.is_some_and(|i| natlabb::mstp::enable(i).is_ok());
    if made {
        run(&["ip", "link", "del", br]);
    }
    if !ok {
        eprintln!("SKIPPAR {test}: kärnans brygga saknar MST");
    }
    ok
}

fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "mstp")
        .expect("mallen mstp");
    (t.build)()
}

fn id(t: &Topology, name: &str) -> NodeId {
    t.nodes.iter().find(|n| n.name == name).expect(name).id
}

/// Portens (roll, tillstånd) i instansen.
fn port(node: NodeId, msti: u16, name: &str) -> Option<(String, String)> {
    let argv = rstpd::show_argv(node);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    let instances = o.ok.then(|| rstpd::parse_instances(&o.stdout))?;
    instances
        .into_iter()
        .find(|i| i.id == msti)?
        .ports
        .into_iter()
        .find(|p| p.0 == name)
        .map(|p| (p.1, p.2))
}

/// Kärnans tillstånd för VLAN:et på porten.
fn vlan_state(port: &str, vlan: u16) -> String {
    let o = run(&["bridge", "-d", "vlan", "show", "dev", port]);
    let mut inside = false;
    for line in o.stdout.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.contains(&vlan.to_string().as_str()) {
            inside = true;
        } else if inside && let Some(i) = words.iter().position(|w| *w == "state") {
            return words.get(i + 1).copied().unwrap_or_default().to_string();
        }
    }
    String::new()
}

fn wait(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "{what}: {}",
            run(&["bridge", "-d", "vlan", "show"]).stdout
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Ramarna (trafik) som porten har skickat.
fn sent(port: &str) -> u64 {
    std::fs::read_to_string(format!("/sys/class/net/{port}/statistics/tx_bytes"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn ping_vlans() {
    wait("ping VLAN 10", || ping_ns("a10", "10.1.10.2").ok);
    wait("ping VLAN 20", || ping_ns("a20", "10.1.20.2").ok);
}

fn ping_ns(ns: &str, ip: &str) -> Out {
    run(&["ip", "netns", "exec", ns, "ping", "-c", "1", "-W", "1", ip])
}

/// Går en stor ping över `port` (och inte bara BPDU:er)?
fn carries(ns: &str, ip: &str, port: &str) -> bool {
    let before = sent(port);
    let ok = run(&[
        "ip", "netns", "exec", ns, "ping", "-c", "5", "-i", "0.2", "-s", "1400", "-W", "1", ip,
    ])
    .ok;
    assert!(ok, "ping {ip} från {ns}");
    sent(port) - before > 5000
}

#[test]
fn mstp_tva_vlan_tva_vagar() {
    if !ready("mstp_tva_vlan_tva_vagar") {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let t = template();
    let (sw1, sw2, sw3) = (id(&t, "sw1"), id(&t, "sw2"), id(&t, "sw3"));
    let mut lab = Lab::new();
    for c in natlabb::plan::build_plan(&t, &lab.opts)
        .cmds()
        .chain(natlabb::plan::teardown_plan(&t).cmds())
    {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }
    lab.apply(&t);

    // Instans 1 (VLAN 10) spärrar mot sw1, instans 2 (VLAN 20) mellan sw2 och sw3.
    let is = |node, msti, name: &str, role: &str| port(node, msti, name).is_some_and(|p| p.0 == role);
    wait("rollerna", || {
        is(sw3, 1, "s3-s2", "root")
            && is(sw3, 1, "s3-s1", "alternate")
            && is(sw2, 2, "s2-s1", "root")
            && is(sw3, 2, "s3-s2", "alternate")
            && is(sw1, 2, "s1-s2", "designated")
    });
    wait("kärnans tillstånd", || {
        vlan_state("s3-s1", 10) == "blocking"
            && vlan_state("s3-s1", 20) == "forwarding"
            && vlan_state("s3-s2", 10) == "forwarding"
            && vlan_state("s3-s2", 20) == "blocking"
    });
    ping_vlans();
    assert!(carries("a10", "10.1.10.2", "s2-s3"), "VLAN 10 ska gå direkt");
    assert!(
        !carries("a20", "10.1.20.2", "s2-s3"),
        "VLAN 20 ska inte gå direkt"
    );
    assert!(carries("a20", "10.1.20.2", "s2-s1"), "VLAN 20 ska gå via sw1");

    // Kabeln mellan sw2 och sw3 bryts: VLAN 10 går runt.
    assert!(run(&["ip", "link", "set", "s2-s3", "down"]).ok);
    wait("omvägen", || is(sw3, 1, "s3-s1", "root"));
    ping_vlans();
    assert!(run(&["ip", "link", "set", "s2-s3", "up"]).ok);
    wait("tillbaka", || is(sw3, 1, "s3-s2", "root"));
    ping_vlans();

    lab.teardown();
    assert!(link_gone("sw1") && !netns_exists("a10"));
}

#[test]
fn mstp_mot_vanlig_rstp() {
    if !ready("mstp_mot_vanlig_rstp") {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let mut t = template();
    let sw3 = id(&t, "sw3");
    t.node_mut(sw3).unwrap().switch.mstp = None;
    let mut lab = Lab::new();
    lab.apply(&t);
    ping_vlans();
    // sw1 är rot, och i det gemensamma trädet spärrar någon av sw2 och sw3
    // länken mellan dem (vilken beror på MAC-adresserna). sw3 kör RSTP, och
    // sw2 följer det trädet i båda instanserna.
    let roles = |node| {
        let argv = rstpd::show_argv(node);
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        rstpd::parse_roles(&run(&argv).stdout)
    };
    let sw2 = id(&t, "sw2");
    wait("porten mot RSTP-switchen", || {
        let mine = roles(sw2).get("s2-s3").cloned().unwrap_or_default();
        let theirs = roles(sw3).get("s3-s2").cloned().unwrap_or_default();
        let blocked = |p: &str| vlan_state(p, 10) == "blocking" && vlan_state(p, 20) == "blocking";
        match (mine.as_str(), theirs.as_str()) {
            ("alternate", "designated") => blocked("s2-s3"),
            ("designated", "alternate") => {
                port(sw2, 1, "s2-s3").is_some_and(|p| p.1 == "forwarding")
                    && port(sw2, 2, "s2-s3").is_some_and(|p| p.1 == "forwarding")
            }
            _ => false,
        }
    });
    ping_vlans();
    lab.teardown();
    assert!(link_gone("sw3") && !netns_exists("a10"));
}
