//! Riktigt test av policybaserad routing, byggt på mallen "Policybaserad
//! routing på kontoret": portar och portintervall, källport, DSCP, undantag,
//! kastregler, spårning av nästa hopp, räknare, ändring med diff och rivning.
//! Körs bara med `NATLABB_REAL=1` som root. Namnen har prefixet `pol`.
//!
//! ```text
//!   polpc1, polbackup -- polbr0 -- polr1 -- polisp1 -- polbr1 -- polserver
//!                                    \---- polisp2 ----/
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::wan::{self, PolicyRule, RuleAction, policy};

const SERVER: &str = "198.51.100.10";
const PORTS: [u16; 8] = [23, 80, 873, 7000, 8500, 8888, 9005, 9999];

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "policyrouting")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("pol{}", n.name);
    }
    t
}

/// Mallen med fler regler: intervall, källport, undantag och spårning.
fn more_rules(t: &Topology) -> Topology {
    let mut t = t.clone();
    let n = t.nodes.iter_mut().find(|n| n.name == "polr1").unwrap();
    let tcp = |name: &str| PolicyRule {
        name: name.into(),
        proto: "tcp".into(),
        src: "192.168.10.0/24".into(),
        ..PolicyRule::default()
    };
    n.ns.policy.extend([
        PolicyRule {
            port: 9000,
            port_to: 9010,
            uplink: "eth2".into(),
            ..tcp("intervall")
        },
        PolicyRule {
            sport: 40000,
            sport_to: 40100,
            uplink: "eth2".into(),
            ..tcp("kallport")
        },
        PolicyRule {
            port: 8888,
            action: RuleAction::Ordinary,
            ..tcp("undantag")
        },
        PolicyRule {
            port: 8000,
            port_to: 8999,
            uplink: "eth2".into(),
            ..tcp("breda")
        },
        PolicyRule {
            port: 7000,
            via: "203.0.113.5".into(),
            track: true,
            ..tcp("sparad")
        },
    ]);
    t
}

fn allowed(p: &natlabb::plan::Plan) {
    for c in p.cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
}

fn check(argv: &[String]) -> String {
    natlabb::allow::check(argv).unwrap();
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    assert!(o.ok, "{}", o.text());
    o.stdout
}

fn diag() -> String {
    let mut out = String::new();
    for args in [
        &["ip", "-br", "addr"][..],
        &["ip", "rule"],
        &["ip", "route", "show", "table", "all"],
        &["nft", "list", "ruleset"],
    ] {
        out.push_str(&format!("--- polr1 {args:?} ---\n{}", ns("polr1", args).text()));
    }
    for f in ["state", "log"] {
        let body = std::fs::read_to_string(format!("{}/{f}", wan::node_dir("polr1")))
            .unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("-- {f} --\n{body}\n"));
    }
    out
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{what} hände aldrig\n{}",
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Ett anslutningsförsök (ingen lyssnar) med vald källport och TOS.
fn knock(from: &str, port: u16, sport: u16, tos: u8) {
    let script = format!(
        "import random, socket\n\
         s = socket.socket()\n\
         s.settimeout(2)\n\
         s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, {tos})\n\
         s.bind(('', {sport} or random.randint(20000, 30000)))\n\
         s.connect_ex(('{SERVER}', {port}))\n"
    );
    let o = ns(from, &["python3", "-I", "-c", &script]);
    assert!(o.ok, "{}", o.text());
}

fn counters() {
    for isp in ["polisp1", "polisp2"] {
        let rules: String = PORTS.iter().map(|p| format!("tcp dport {p} counter; ")).collect();
        let table =
            format!("table inet rakna {{ chain fram {{ type filter hook forward priority 0; {rules}}}; }}");
        assert!(ns(isp, &["nft", &table]).ok);
    }
}

fn packets(isp: &str, port: u16) -> u64 {
    let list = ns(isp, &["nft", "list", "table", "inet", "rakna"]).stdout;
    list.lines()
        .find(|l| l.contains(&format!("dport {port} ")))
        .and_then(|l| l.split("packets ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("ingen räknare för {port}: {list}"))
}

/// Går en anslutning (från `from`, med källport och TOS) genom just `isp`?
fn through(from: &str, port: u16, sport: u16, tos: u8, isp: &str) {
    let other = if isp == "polisp1" { "polisp2" } else { "polisp1" };
    let before = (packets(isp, port), packets(other, port));
    knock(from, port, sport, tos);
    let after = (packets(isp, port), packets(other, port));
    assert!(
        after.0 > before.0 && after.1 == before.1,
        "port {port} från {from} skulle gå genom {isp}: {before:?} -> {after:?}\n{}",
        diag()
    );
}

/// Träffarna för regeln med namnet `name`.
fn hits(t: &Topology, name: &str) -> u64 {
    let n = t.nodes.iter().find(|n| n.name == "polr1").unwrap();
    let nr = n.ns.policy.iter().position(|r| r.name == name).unwrap() + 1;
    policy::parse_counters(&check(&policy::counters_argv("polr1")))
        .iter()
        .find(|r| r.0 == nr)
        .unwrap_or_else(|| panic!("ingen räknare för {name}\n{}", diag()))
        .1
}

fn resting() -> bool {
    wan::parse_status(&check(&wan::show_argv("polr1")))
        .rules
        .iter()
        .any(|r| !r.1)
}

#[test]
fn portar_dscp_undantag_kast_sparning_och_raknare() {
    if !real("portar_dscp_undantag_kast_sparning_och_raknare") {
        return;
    }
    if !run(&["nft", "--version"]).ok || !run(&["ping", "-V"]).ok || !run(&["python3", "-V"]).ok {
        eprintln!("SKIPPAR policy: nft, ping eller python3 saknas");
        return;
    }
    let start = Instant::now();
    let step = |s: &str| eprintln!("{:>4} s: {s}", start.elapsed().as_secs());
    let t = lab();
    let mut lab = Lab::new();
    allowed(&natlabb::plan::build_plan(&t, &lab.opts));
    lab.apply(&t);
    wait("standardrutten via isp1", || {
        ns("polr1", &["ip", "route", "show", "default"])
            .stdout
            .contains("via 203.0.113.1")
    });
    wait("servern svarar", || ping_ok("polpc1", SERVER).ok);
    counters();
    step("byggt");

    // Mallens regler: webben snabbt, säkerhetskopior och CS1 långsamt, telnet kastas.
    through("polpc1", 80, 0, 0, "polisp1");
    through("polbackup", 873, 0, 0, "polisp2");
    through("polpc1", 9999, 0, 0x20, "polisp2");
    through("polpc1", 9999, 0, 0, "polisp1");
    knock("polpc1", 23, 0, 0);
    assert_eq!(
        (packets("polisp1", 23), packets("polisp2", 23)),
        (0, 0),
        "telnet kom förbi routern\n{}",
        diag()
    );
    assert!(hits(&t, "telnet") > 0);
    assert!(hits(&t, "web") > 0 && hits(&t, "backup") > 0 && hits(&t, "bulk") > 0);

    step("mallens regler");

    // Fler regler med diffen.
    let new = more_rules(&t);
    allowed(&natlabb::plan::diff_plan(&t, &new, &lab.opts));
    lab.apply_diff(&t, &new);
    wait("servern svarar", || ping_ok("polpc1", SERVER).ok);
    step("diffen");
    counters_reset();
    through("polpc1", 9005, 0, 0, "polisp2");
    through("polpc1", 9999, 40050, 0, "polisp2");
    through("polpc1", 9999, 41000, 0, "polisp1");
    through("polpc1", 8500, 0, 0, "polisp2");
    through("polpc1", 8888, 0, 0, "polisp1");
    assert!(hits(&new, "intervall") > 0 && hits(&new, "kallport") > 0 && hits(&new, "undantag") > 0);
    assert_eq!(hits(&new, "sparad"), 0);

    step("intervall, källport, undantag");

    // Spårningen: nästa hopp slutar svara och regeln vilar.
    through("polpc1", 7000, 0, 0, "polisp2");
    assert!(
        hits(&new, "sparad") > 0,
        "{}\n{}",
        check(&policy::counters_argv("polr1")),
        diag()
    );
    let deaf =
        "table inet dov { chain in { type filter hook input priority 0; icmp type echo-request drop; }; }";
    assert!(ns("polisp2", &["nft", deaf]).ok);
    wait("regeln vilar", resting);
    wait("tabellen töms", || {
        !ns("polr1", &["ip", "route", "show", "table", "all"])
            .stdout
            .lines()
            .any(|l| l.starts_with("default via 203.0.113.5") && l.contains("table 2009"))
    });
    through("polpc1", 7000, 0, 0, "polisp1");
    assert!(ns("polisp2", &["nft", "delete", "table", "inet", "dov"]).ok);
    wait("regeln vaknar", || !resting());
    through("polpc1", 7000, 0, 0, "polisp2");

    step("spårningen");

    // Utan regler: tabellen och `ip rule` försvinner.
    let mut none = new.clone();
    let r1 = none.nodes.iter_mut().find(|n| n.name == "polr1").unwrap();
    r1.ns.policy.clear();
    allowed(&natlabb::plan::diff_plan(&new, &none, &lab.opts));
    lab.apply_diff(&new, &none);
    assert!(!ns("polr1", &["nft", "list", "table", "inet", policy::TABLE]).ok);
    assert!(!ns("polr1", &["ip", "rule"]).stdout.contains("dport"));

    step("utan regler");
    lab.teardown();
    assert!(!netns_exists("polr1"));
    assert!(!std::path::Path::new(&wan::node_dir("polr1")).exists());
}

/// Leverantörernas räknare nollställs, om de finns kvar efter diffen.
fn counters_reset() {
    for isp in ["polisp1", "polisp2"] {
        ns(isp, &["nft", "delete", "table", "inet", "rakna"]);
    }
    counters();
}
