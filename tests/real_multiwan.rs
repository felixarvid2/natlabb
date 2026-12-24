//! Riktigt test av två internetleverantörer och policybaserad routing, byggt
//! på mallen "Två internetleverantörer". En regel skickar port 8080 genom den
//! andra leverantören, och när den föredragna leverantören tappar sin väg ut
//! (länken till routern är kvar) går trafiken den andra vägen och tillbaka.
//! Körs bara med `NATLABB_REAL=1` som root. Namnen har prefixet `wan`.
//!
//! ```text
//!   wanpc1, wanpc2 -- wanbr0 -- wanr1 -- wanisp1 -- wanbr1 -- wanserver
//!                                  \---- wanisp2 ----/
//! ```

mod common;

use std::time::{Duration, Instant};

use common::*;
use natlabb::model::Topology;
use natlabb::wan;

const SERVER: &str = "198.51.100.10";

fn lab() -> Topology {
    let mut t = (natlabb::templates::all()
        .into_iter()
        .find(|x| x.id == "tvaisp")
        .unwrap()
        .build)();
    for n in &mut t.nodes {
        n.name = format!("wan{}", n.name);
    }
    t
}

fn show(node: &str, args: &[&str]) -> String {
    ns(node, args).stdout
}

fn check(argv: &[String]) -> anyhow::Result<String> {
    natlabb::allow::check(argv).map_err(anyhow::Error::msg)?;
    let v: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&v);
    anyhow::ensure!(o.ok, "{}", o.text());
    Ok(o.stdout)
}

fn diag() -> String {
    let mut out = String::new();
    for args in [
        &["ip", "-br", "addr"][..],
        &["ip", "rule"],
        &["ip", "route", "show", "table", "all"],
        &["nft", "list", "ruleset"],
    ] {
        out.push_str(&format!("--- wanr1 {args:?} ---\n{}", show("wanr1", args)));
    }
    for f in ["state", "log"] {
        let body = std::fs::read_to_string(format!("{}/{f}", wan::node_dir("wanr1")))
            .unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("-- {f} --\n{body}\n"));
    }
    out
}

/// Väntar tills vakten säger att `iface` är uppe eller nere och standardrutten
/// går via `via`.
fn wait_default(iface: &str, up: bool, via: &str) {
    let start = Instant::now();
    loop {
        let status = wan::parse_status(&check(&wan::show_argv("wanr1")).unwrap_or_default());
        let state = status.uplinks.iter().any(|u| u.iface == iface && u.up == up);
        let route = show("wanr1", &["ip", "route", "show", "default"]);
        if state && route.contains(via) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{iface} blev aldrig {} eller standardrutten via {via}\n{}",
            if up { "uppe" } else { "nere" },
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Räknar paket till `port` hos båda leverantörerna.
fn counters() {
    for isp in ["wanisp1", "wanisp2"] {
        let rules = "table ip rakna { chain fram { type filter hook forward priority 0; \
                     tcp dport 80 counter; tcp dport 8080 counter; }; }";
        assert!(ns(isp, &["nft", rules]).ok);
    }
}

fn packets(isp: &str, port: u16) -> u64 {
    let list = show(isp, &["nft", "list", "table", "ip", "rakna"]);
    list.lines()
        .find(|l| l.contains(&format!("dport {port} ")))
        .and_then(|l| l.split("packets ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("ingen räknare för {port}: {list}"))
}

/// Ett anslutningsförsök (ingen lyssnar, men paketet går hela vägen).
fn knock(port: u16) {
    let script = format!("echo > /dev/tcp/{SERVER}/{port}");
    let _ = ns("wanpc1", &["timeout", "3", "bash", "-c", &script]);
}

/// Ökar räknaren för `port` hos just `isp` när pc1 ansluter?
fn goes_through(port: u16, isp: &str) {
    let other = if isp == "wanisp1" { "wanisp2" } else { "wanisp1" };
    let before = (packets(isp, port), packets(other, port));
    knock(port);
    let after = (packets(isp, port), packets(other, port));
    assert!(
        after.0 > before.0 && after.1 == before.1,
        "port {port} skulle gå genom {isp}: {before:?} -> {after:?}\n{}",
        diag()
    );
}

#[test]
fn regel_och_vaxling_mellan_tva_leverantorer() {
    if !real("regel_och_vaxling_mellan_tva_leverantorer") {
        return;
    }
    if !run(&["nft", "--version"]).ok || !run(&["ping", "-V"]).ok {
        eprintln!("SKIPPAR multiwan: nft eller ping saknas");
        return;
    }
    let t = lab();
    let mut lab = Lab::new();
    let allowed = |p: &natlabb::plan::Plan| {
        for c in p.cmds() {
            if let Err(e) = natlabb::allow::check(&c.argv) {
                panic!("nekas: {:?}: {e}", c.argv);
            }
        }
    };
    allowed(&natlabb::plan::build_plan(&t, &lab.opts));
    lab.apply(&t);
    wait_default("eth1", true, "via 203.0.113.1");
    for pc in ["wanpc1", "wanpc2"] {
        let o = ping_ok(pc, SERVER);
        assert!(o.ok, "{pc}: {}\n{}", o.text(), diag());
    }

    // Regeln skickar 8080 genom isp2, allt annat går genom isp1.
    counters();
    goes_through(80, "wanisp1");
    goes_through(8080, "wanisp2");

    // Leverantören bakom länken dör: länken till routern är kvar uppe. En
    // ping som redan pågår ska följa med till den andra länken.
    let flow = std::thread::spawn(|| {
        ns(
            "wanpc1",
            &["ping", "-n", "-i", "1", "-c", "45", "-W", "1", SERVER],
        )
        .text()
    });
    std::thread::sleep(Duration::from_secs(3));
    assert!(ns("wanisp1", &["ip", "link", "set", "eth1", "down"]).ok);
    let start = Instant::now();
    wait_default("eth1", false, "via 203.0.113.5");
    eprintln!("bytet tog {:?}", start.elapsed());
    let o = ping_ok("wanpc1", SERVER);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    goes_through(80, "wanisp2");
    assert!(show("wanr1", &["ip", "link", "show", "eth1"]).contains("LOWER_UP"));
    let flow = flow.join().unwrap();
    let last = flow
        .lines()
        .filter_map(|l| l.split("icmp_seq=").nth(1))
        .filter_map(|r| r.split_whitespace().next()?.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    assert!(
        last >= 35,
        "den pågående pingen kom inte tillbaka:\n{flow}\n{}",
        diag()
    );
    let snap = wan::parse_status(&check(&wan::show_argv("wanr1")).unwrap());
    assert!(
        snap.uplinks.iter().any(|u| u.iface == "eth1" && !u.up),
        "{snap:?}"
    );

    // Tillbaka när den svarar igen.
    assert!(ns("wanisp1", &["ip", "link", "set", "eth1", "up"]).ok);
    wait_default("eth1", true, "via 203.0.113.1");
    let o = ping_ok("wanpc1", SERVER);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    goes_through(80, "wanisp1");

    // Regelns länk dör: då gäller huvudtabellen för regelns trafik.
    assert!(ns("wanisp2", &["ip", "link", "set", "eth1", "down"]).ok);
    wait_default("eth2", false, "via 203.0.113.1");
    goes_through(8080, "wanisp1");
    assert!(ns("wanisp2", &["ip", "link", "set", "eth1", "up"]).ok);
    wait_default("eth2", true, "via 203.0.113.1");
    goes_through(8080, "wanisp2");

    // Lastdelning med diffen: båda leverantörerna i standardrutten.
    let mut new = t.clone();
    let r1 = new.nodes.iter_mut().find(|n| n.name == "wanr1").unwrap();
    r1.ns.wan.as_mut().unwrap().balance = true;
    allowed(&natlabb::plan::diff_plan(&t, &new, &lab.opts));
    lab.apply_diff(&t, &new);
    wait_default("eth2", true, "nexthop via 203.0.113.5");
    assert!(ping_ok("wanpc1", SERVER).ok, "{}", diag());

    lab.teardown();
    assert!(!netns_exists("wanr1"));
    assert!(!std::path::Path::new(&wan::node_dir("wanr1")).exists());
}
