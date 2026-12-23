//! Riktigt test av redundant gateway med VRRP (keepalived). Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`), och bara när `keepalived`
//! finns på datorn. Namnen har prefixet `vrr`.

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{NodeId, NodeKind, Topology};
use natlabb::vrrp::{self, State, VrrpInstance};

/// Mallen **Redundant gateway** med egna namn på allt som hamnar i kärnan.
fn template() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "vrrp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("vrr{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-vrr{rest}");
            }
        }
    }
    t
}

/// Vad den byggda noden säger om sin första virtuella adress, lästa som
/// liveinfon gör, med hjälpprocessens kontroll.
fn state(t: &Topology, node: &str) -> State {
    let n = t.nodes.iter().find(|n| n.name == node).unwrap();
    let argv = vrrp::show_argv(node);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    vrrp::parse_status(&o.stdout, n).states[0]
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["vrrr1", "vrrr2"] {
        out.push_str(&format!("--- {r} ---\n{}", ns(r, &["ip", "-br", "addr"]).stdout));
        for f in ["keepalived.conf", "keepalived.log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", vrrp::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

/// Väntar tills routrarna har tillstånden och klienten når servern.
fn wait(t: &Topology, what: &str, r1: State, r2: State) {
    let start = Instant::now();
    loop {
        let now = (state(t, "vrrr1"), state(t, "vrrr2"));
        if now == (r1, r2) && ping_ok("vrrpc1", "203.0.113.10").ok {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{what}: nu {now:?}, väntade på {:?}\n{}",
            (r1, r2),
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

fn keepalived_pids() -> Vec<u32> {
    ["vrrr1", "vrrr2"]
        .iter()
        .flat_map(|r| ["keepalived.pid", "vrrp.pid"].map(|f| format!("{}/{f}", vrrp::node_dir(r))))
        .filter_map(|f| std::fs::read_to_string(f).ok()?.trim().parse().ok())
        .collect()
}

fn link(node: &str, iface: &str, state: &str) {
    let o = ns(node, &["ip", "link", "set", iface, state]);
    assert!(o.ok, "{}", o.text());
}

#[test]
fn klienten_nar_malet_nar_den_aktiva_routern_faller_bort() {
    if !real("klienten_nar_malet_nar_den_aktiva_routern_faller_bort") {
        return;
    }
    if !vrrp::installed() {
        eprintln!("SKIPPAR VRRP: keepalived saknas");
        return;
    }
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait(&t, "start", State::Master, State::Backup);
    let pids = keepalived_pids();
    assert_eq!(pids.len(), 4, "{pids:?}");

    // Den virtuella adressen är ingen främmande adress för felsökningen.
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let o = run(&argv);
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(&t, &runner);
    let findings = natlabb::pathtrace::troubleshoot(&t, Some(&live));
    assert!(
        !findings.iter().any(|f| f.message.contains("skiljer sig")),
        "{findings:?}"
    );

    // Routerns gränssnitt mot datorerna går ner och kommer tillbaka.
    link("vrrr1", "eth0", "down");
    wait(&t, "eth0 nere på r1", State::Fault, State::Master);
    link("vrrr1", "eth0", "up");
    wait(&t, "r1 tar tillbaka rollen", State::Master, State::Backup);

    // Bara upplänken går ner, i andra änden som när en kabel dras ur:
    // bevakningen lämnar över, och r1 har kvar sin väg ut när den är tillbaka.
    link("vrrisp", "eth0", "down");
    wait(&t, "upplänken nere", State::Fault, State::Master);
    link("vrrisp", "eth0", "up");
    wait(&t, "upplänken tillbaka", State::Master, State::Backup);

    // En ändrad prioritet startar bara om keepalived.
    let mut new = t.clone();
    let r2 = new.nodes.iter_mut().find(|n| n.name == "vrrr2").unwrap();
    r2.ns.vrrp[0].priority = 200;
    lab.apply_diff(&t, &new);
    wait(&new, "r2 får högre prioritet", State::Backup, State::Master);

    let pids = keepalived_pids();
    lab.teardown();
    for p in pids {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            stat.is_empty() || stat.contains(") Z "),
            "processen {p} lever kvar: {stat}"
        );
    }
    assert!(!std::path::Path::new(vrrp::RUN_DIR).exists());
}

/// En värd och en server på var sin switch, mellan två routrar med en
/// VRRP-grupp på varje sida, i IPv6 (med IPv4 bredvid):
///
/// ```text
///   vr6pc -- vr6lan -- vr6r1 / vr6r2 -- vr6wan -- vr6srv
/// ```
fn lab6() -> Topology {
    let mut t = Topology::default();
    let lan = node(&mut t, NodeKind::Switch, "vr6lan");
    let wan = node(&mut t, NodeKind::Switch, "vr6wan");
    let pc = node(&mut t, NodeKind::Pc, "vr6pc");
    let srv = node(&mut t, NodeKind::Pc, "vr6srv");
    let r1 = node(&mut t, NodeKind::Router, "vr6r1");
    let r2 = node(&mut t, NodeKind::Router, "vr6r2");
    let mut plug = |sw: NodeId, port: &str, n: NodeId, iface: &str, addrs: [&str; 2]| {
        let l = cable(&mut t, (sw, port, None), (n, iface, None));
        end(&mut t, l, n).addrs = addrs.map(String::from).to_vec();
    };
    plug(lan, "v-vr6pc", pc, "eth0", ["fd00:10::10/64", "10.66.10.10/24"]);
    plug(wan, "v-vr6srv", srv, "eth0", ["fd00:20::10/64", "10.66.20.10/24"]);
    plug(lan, "v-vr6r1a", r1, "eth0", ["fd00:10::2/64", "10.66.10.2/24"]);
    plug(wan, "v-vr6r1b", r1, "eth1", ["fd00:20::2/64", "10.66.20.2/24"]);
    plug(lan, "v-vr6r2a", r2, "eth0", ["fd00:10::3/64", "10.66.10.3/24"]);
    plug(wan, "v-vr6r2b", r2, "eth1", ["fd00:20::3/64", "10.66.20.3/24"]);
    for (id, net) in [(pc, 10), (srv, 20)] {
        let n = t.node_mut(id).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.gateway6 = format!("fd00:{net}::254");
        n.ns.gateway = format!("10.66.{net}.254");
    }
    for (id, priority) in [(r1, 150), (r2, 100)] {
        let n = t.node_mut(id).unwrap();
        n.ns.disable_ipv6 = false;
        n.ns.forwarding = true;
        // En IPv6- och en IPv4-grupp på varje sida, med bevakning av den andra.
        for (iface, track, net, vrid) in [("eth0", "eth1", 10, 10), ("eth1", "eth0", 20, 20)] {
            for address in [format!("fd00:{net}::254/64"), format!("10.66.{net}.254/24")] {
                n.ns.vrrp.push(VrrpInstance {
                    iface: iface.into(),
                    vrid,
                    priority,
                    address,
                    track: track.into(),
                    ..VrrpInstance::default()
                });
            }
        }
    }
    t
}

/// Tillståndet för nodens alla instanser.
fn states(t: &Topology, node: &str) -> Vec<State> {
    let n = t.nodes.iter().find(|n| n.name == node).unwrap();
    let o = run(&vrrp::show_argv(node)
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>());
    assert!(o.ok, "{}", o.text());
    vrrp::parse_status(&o.stdout, n).states
}

/// Väntar tills alla instanser har tillstånden och pc:n når servern i båda
/// familjerna. Skriver hur lång tid det tog.
fn wait6(t: &Topology, what: &str, r1: State, r2: State) {
    let start = Instant::now();
    loop {
        let now = (states(t, "vr6r1"), states(t, "vr6r2"));
        let ping = |v: &str, ip: &str| ns("vr6pc", &["ping", v, "-c", "1", "-W", "1", ip]).ok;
        if now.0.iter().all(|s| *s == r1)
            && now.1.iter().all(|s| *s == r2)
            && ping("-6", "fd00:20::10")
            && ping("-4", "10.66.20.10")
        {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "{what}: {now:?}\n{}\n{}",
            ns("vr6r1", &["ip", "addr"]).stdout,
            std::fs::read_to_string(format!("{}/keepalived.log", vrrp::node_dir("vr6r1")))
                .unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// MAC-adressen som pc:n har för den virtuella gatewayen.
fn gateway_mac() -> String {
    let o = ns("vr6pc", &["ip", "-6", "neigh", "show", "fd00:10::254"]).stdout;
    let mut words = o.split_whitespace().skip_while(|w| *w != "lladdr");
    words.nth(1).unwrap_or_default().to_string()
}

fn mac_of(node: &str) -> String {
    ns(node, &["cat", "/sys/class/net/eth0/address"])
        .stdout
        .trim()
        .to_string()
}

#[test]
fn ipv6_gatewayen_tas_over_vid_fel() {
    if !real("ipv6_gatewayen_tas_over_vid_fel") {
        return;
    }
    if !vrrp::installed() || !std::path::Path::new("/proc/sys/net/ipv6/conf").exists() {
        eprintln!("SKIPPAR VRRP v6: keepalived eller IPv6 saknas");
        return;
    }
    let t = lab6();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait6(&t, "start", State::Master, State::Backup);
    // Den virtuella länklokala och globala adressen finns hos MASTER.
    let addrs = ns("vr6r1", &["ip", "-6", "addr", "show", "eth0"]).stdout;
    assert!(
        addrs.contains("fe80::200:5eff:fe00:20a/64") && addrs.contains("fd00:10::254/64"),
        "{addrs}"
    );
    assert_eq!(gateway_mac(), mac_of("vr6r1"));

    // Felsökningen på det avlästa nätet: inga avvikelser, och vägen når målet.
    let runner = |argv: &[String]| -> anyhow::Result<String> {
        let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
        anyhow::ensure!(o.ok, "{}", o.text());
        Ok(o.stdout)
    };
    let live = natlabb::inspect::collect(&t, &runner);
    let findings = natlabb::pathtrace::troubleshoot(&t, Some(&live));
    assert!(
        !findings.iter().any(|f| f.message.contains("skiljer sig")),
        "{findings:?}"
    );
    let pc = t.nodes.iter().find(|n| n.name == "vr6pc").unwrap().id;
    let tr = natlabb::pathtrace::trace(&t, pc, "fd00:20::10", Some(&live)).unwrap();
    assert_eq!(tr.outcome, natlabb::pathtrace::Outcome::Reached, "{tr:?}");

    // Ett enda ping direkt efter bytet ska gå fram: ingen väntan på DAD.
    link("vr6r1", "eth0", "down");
    let start = Instant::now();
    while states(&t, "vr6r2")[0] != State::Master {
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(100));
    }
    let p = ns("vr6pc", &["ping", "-6", "-c", "1", "-W", "3", "fd00:10::254"]);
    assert!(p.ok, "{}", p.text());
    wait6(&t, "eth0 nere på r1", State::Fault, State::Master);
    assert_eq!(gateway_mac(), mac_of("vr6r2"));
    link("vr6r1", "eth0", "up");
    wait6(&t, "r1 tar tillbaka rollen", State::Master, State::Backup);
    assert_eq!(gateway_mac(), mac_of("vr6r1"));

    // En ändrad prioritet startar bara om keepalived.
    let mut new = t.clone();
    for n in new.nodes.iter_mut().filter(|n| n.name == "vr6r2") {
        n.ns.vrrp.iter_mut().for_each(|v| v.priority = 200);
    }
    lab.apply_diff(&t, &new);
    wait6(&new, "r2 får högre prioritet", State::Backup, State::Master);
    lab.teardown();
    assert!(!std::path::Path::new(vrrp::RUN_DIR).exists());
}
