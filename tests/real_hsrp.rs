//! Riktigt test av redundant gateway med HSRP (`natlabb hsrp-vakt`). Körs bara
//! med `NATLABB_REAL=1` som root (se `common::real`), och bara när kärnan har
//! `macvlan`. Namnen har prefixet `hsr`.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use natlabb::hsrp::{self, State};
use natlabb::model::Topology;

const VIP: &str = "10.50.0.254";
const MAC: &str = "00:00:0c:9f:f0:01";

/// Mallen **Redundant gateway med HSRP** med egna namn på allt i kärnan.
fn template() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "hsrp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("hsr{}", n.name);
    }
    for l in &mut t.links {
        for ep in [&mut l.a, &mut l.b] {
            if let Some(rest) = ep.iface.name.strip_prefix("v-") {
                ep.iface.name = format!("v-hsr{rest}");
            }
        }
    }
    t
}

/// Gruppens läge, läst som liveinfon gör, med hjälpprocessens kontroll.
fn state(node: &str) -> State {
    let argv = hsrp::show_argv(node);
    natlabb::allow::check(&argv).unwrap();
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    hsrp::parse_status(&o.stdout)
        .first()
        .map_or(State::Initial, |g| g.state)
}

fn diag() -> String {
    let mut out = String::new();
    for r in ["hsrr1", "hsrr2"] {
        out.push_str(&format!("--- {r} ---\n{}", ns(r, &["ip", "-br", "addr"]).stdout));
        for f in ["config.json", "state.json", "log"] {
            let body = std::fs::read_to_string(format!("{}/{f}", hsrp::node_dir(r)))
                .unwrap_or_else(|e| format!("({e})"));
            out.push_str(&format!("-- {f} --\n{body}\n"));
        }
    }
    out
}

/// Väntar tills routrarna har tillstånden och klienten når servern.
fn wait(what: &str, r1: State, r2: State) {
    let start = Instant::now();
    loop {
        let now = (state("hsrr1"), state("hsrr2"));
        if now == (r1, r2) && ping_ok("hsrpc1", "203.0.113.10").ok {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{what}: nu {now:?}, väntade på {:?}\n{}",
            (r1, r2),
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    println!("{what}: {:.1} s", start.elapsed().as_secs_f32());
}

/// MAC-adressen som pc1 har för den virtuella gatewayen.
fn gateway_mac() -> String {
    let o = ns("hsrpc1", &["ip", "neigh", "show", VIP]).stdout;
    let mut words = o.split_whitespace().skip_while(|w| *w != "lladdr");
    words.nth(1).unwrap_or_default().to_string()
}

fn has_vip(node: &str) -> bool {
    ns(node, &["ip", "-4", "addr"]).stdout.contains(VIP)
}

fn link(node: &str, iface: &str, state: &str) {
    let o = ns(node, &["ip", "link", "set", iface, state]);
    assert!(o.ok, "{}", o.text());
}

fn daemons() -> Vec<u32> {
    ["hsrr1", "hsrr2"]
        .iter()
        .filter_map(|r| std::fs::read_to_string(format!("{}/pid", hsrp::node_dir(r))).ok())
        .filter_map(|p| p.trim().parse().ok())
        .collect()
}

/// Kör ett kommando i routern, prövat som hjälpprocessen gör.
fn helper(node: &str, command: Vec<String>) {
    let mut argv: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
    argv.extend(command);
    natlabb::allow::check(&argv).unwrap();
    let o = run(&argv.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(o.ok, "{}", o.text());
}

#[test]
fn gatewayen_tas_over_och_tas_tillbaka() {
    if !real("gatewayen_tas_over_och_tas_tillbaka") {
        return;
    }
    let _ = run(&["modprobe", "macvlan"]);
    let probe = "hsrprobe";
    let _ = run(&["ip", "netns", "del", probe]);
    let macvlan = run(&["ip", "netns", "add", probe]).ok
        && ns(probe, &["ip", "link", "add", "d0", "type", "dummy"]).ok
        && ns(
            probe,
            &["ip", "link", "add", "link", "d0", "name", "m0", "type", "macvlan"],
        )
        .ok;
    let _ = run(&["ip", "netns", "del", probe]);
    if !macvlan {
        eprintln!("SKIPPAR HSRP: kärnan saknar macvlan");
        return;
    }
    natlabb::rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let t = template();
    let mut lab = Lab::new();
    lab.apply(&t);
    wait("start", State::Active, State::Standby);
    assert_eq!(gateway_mac(), MAC, "{}", diag());
    assert!(has_vip("hsrr1") && !has_vip("hsrr2"), "{}", diag());

    // Trafiken genom den virtuella adressen går in på eth0, så regler för det
    // gränssnittet gäller.
    let table = "table inet rakna { chain in { type filter hook prerouting priority 0; \
                 iifname \"eth0\" ip daddr 203.0.113.10 counter; }; }";
    assert!(ns("hsrr1", &["nft", table]).ok);
    assert!(ping_ok("hsrpc1", "203.0.113.10").ok);
    let rules = ns("hsrr1", &["nft", "list", "table", "inet", "rakna"]).stdout;
    assert!(
        rules.contains("counter packets") && !rules.contains("packets 0 "),
        "{rules}"
    );

    // Tjänsten kör som nobody med bara CAP_NET_ADMIN.
    for pid in daemons() {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(status.contains("Uid:\t65534\t65534\t65534\t65534"), "{status}");
        assert!(status.contains("CapEff:\t0000000000001000"), "{status}");
    }
    assert_eq!(daemons().len(), 2);

    // Den virtuella adressen är ingen främmande adress för felsökningen.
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

    // Den aktiva routerns gränssnitt mot datorerna går ner.
    link("hsrr1", "eth0", "down");
    wait("eth0 nere på r1", State::Initial, State::Active);
    assert_eq!(gateway_mac(), MAC);
    assert!(!has_vip("hsrr1") && has_vip("hsrr2"), "{}", diag());
    link("hsrr1", "eth0", "up");
    wait("r1 tar tillbaka rollen (preempt)", State::Active, State::Standby);
    assert!(has_vip("hsrr1") && !has_vip("hsrr2"), "{}", diag());

    // Bara upplänken går ner: bevakningen sänker prioriteten.
    link("hsrisp", "eth0", "down");
    wait("upplänken nere", State::Standby, State::Active);
    link("hsrisp", "eth0", "up");
    wait("upplänken tillbaka", State::Active, State::Standby);

    // Tjänsten dör utan avsked: standby väntar ut holdtiden.
    helper("hsrr1", hsrp::crash_argv("hsrr1"));
    let start = Instant::now();
    while state("hsrr2") != State::Active {
        assert!(start.elapsed() < Duration::from_secs(30), "{}", diag());
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("r1:s tjänst död: {:.1} s", start.elapsed().as_secs_f32());
    helper("hsrr1", hsrp::start_argv("hsrr1"));
    wait("r1:s tjänst igen", State::Active, State::Standby);
    assert!(has_vip("hsrr1") && !has_vip("hsrr2"), "{}", diag());

    // En ändrad prioritet startar bara om tjänsten.
    let mut new = t.clone();
    let r2 = new.nodes.iter_mut().find(|n| n.name == "hsrr2").unwrap();
    r2.ns.hsrp[0].priority = 200;
    lab.apply_diff(&t, &new);
    wait("r2 får högre prioritet", State::Standby, State::Active);
    assert!(has_vip("hsrr2") && !has_vip("hsrr1"), "{}", diag());

    let pids = daemons();
    lab.teardown();
    for p in pids {
        let stat = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
        assert!(
            stat.is_empty() || stat.contains(") Z "),
            "processen {p} lever kvar: {stat}"
        );
    }
    assert!(!Path::new(hsrp::RUN_DIR).exists());
}
