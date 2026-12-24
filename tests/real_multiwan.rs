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
use natlabb::model::{Route, Topology};
use natlabb::wan;

const SERVER: &str = "198.51.100.10";
const SERVER6: &str = "fd00:100::10";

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

/// Samma labb med IPv6 bredvid IPv4 på alla gränssnitt.
fn lab6() -> Topology {
    let mut t = lab();
    let extra = [
        ("192.168.10.10/24", "fd00:10::10/64"),
        ("192.168.10.11/24", "fd00:10::11/64"),
        ("192.168.10.1/24", "fd00:10::1/64"),
        ("203.0.113.2/30", "fd00:1::2/64"),
        ("203.0.113.1/30", "fd00:1::1/64"),
        ("203.0.113.6/30", "fd00:2::2/64"),
        ("203.0.113.5/30", "fd00:2::1/64"),
        ("198.51.100.1/24", "fd00:100::1/64"),
        ("198.51.100.2/24", "fd00:100::2/64"),
        ("198.51.100.10/24", "fd00:100::10/64"),
    ];
    for l in &mut t.links {
        for end in [&mut l.a, &mut l.b] {
            let more: Vec<String> = extra
                .iter()
                .filter(|(v4, _)| end.iface.addrs.iter().any(|a| a == v4))
                .map(|(_, v6)| v6.to_string())
                .collect();
            end.iface.addrs.extend(more);
        }
    }
    for n in &mut t.nodes {
        n.ns.disable_ipv6 = false;
        if n.name.starts_with("wanpc") {
            n.ns.gateway6 = "fd00:10::1".into();
        }
        if n.name == "wanserver" {
            n.ns.routes.extend(
                [("fd00:1::/64", "fd00:100::1"), ("fd00:2::/64", "fd00:100::2")].map(|(dest, via)| Route {
                    dest: dest.into(),
                    via: via.into(),
                    ..Route::default()
                }),
            );
        }
        if let Some(w) = &mut n.ns.wan {
            for (u, gw) in w.uplinks.iter_mut().zip(["fd00:1::1", "fd00:2::1"]) {
                u.gateway6 = gw.into();
                u.check6 = SERVER6.into();
            }
            let mut rule = n.ns.policy[0].clone();
            rule.src = "fd00:10::/64".into();
            n.ns.policy.push(rule);
        }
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
        &["ip", "-6", "route", "show", "table", "all"],
        &["ip", "-6", "rule"],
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

/// Som [`wait_default`], för IPv6.
fn wait6(iface: &str, up: bool, via: &str) {
    let start = Instant::now();
    loop {
        let status = wan::parse_status(&check(&wan::show_argv("wanr1")).unwrap_or_default());
        let state = status
            .uplinks
            .iter()
            .any(|u| u.iface == iface && u.up6 == Some(up));
        let route = show("wanr1", &["ip", "-6", "route", "show", "default"]);
        if state && route.contains(via) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "{iface} blev aldrig {} eller IPv6-standardrutten {via}\n{}",
            if up { "uppe" } else { "nere" },
            diag()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn allowed(p: &natlabb::plan::Plan) {
    for c in p.cmds() {
        if let Err(e) = natlabb::allow::check(&c.argv) {
            panic!("nekas: {:?}: {e}", c.argv);
        }
    }
}

/// Körs testet, och finns programmen? Annars skrivs `SKIPPAR`.
fn tools(name: &str) -> bool {
    if !real(name) {
        return false;
    }
    if !run(&["nft", "--version"]).ok || !run(&["ping", "-V"]).ok {
        eprintln!("SKIPPAR multiwan: nft eller ping saknas");
        return false;
    }
    true
}

/// Sista `icmp_seq` som fick svar.
fn last_reply(out: &str) -> u32 {
    out.lines()
        .filter(|l| l.contains("bytes from"))
        .filter_map(|l| l.split("icmp_seq=").nth(1))
        .filter_map(|r| r.split_whitespace().next()?.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
}

/// Räknar paket till `port` hos båda leverantörerna.
fn counters() {
    for isp in ["wanisp1", "wanisp2"] {
        let rules = "table inet rakna { chain fram { type filter hook forward priority 0; \
                     tcp dport 80 counter; tcp dport 8080 counter; }; }";
        assert!(ns(isp, &["nft", rules]).ok);
    }
}

fn packets(isp: &str, port: u16) -> u64 {
    let list = show(isp, &["nft", "list", "table", "inet", "rakna"]);
    list.lines()
        .find(|l| l.contains(&format!("dport {port} ")))
        .and_then(|l| l.split("packets ").nth(1))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("ingen räknare för {port}: {list}"))
}

/// Ett anslutningsförsök (ingen lyssnar, men paketet går hela vägen).
fn knock(server: &str, port: u16) {
    let script = format!("echo > /dev/tcp/{server}/{port}");
    let _ = ns("wanpc1", &["timeout", "3", "bash", "-c", &script]);
}

/// Ökar räknaren för `port` hos just `isp` när pc1 ansluter?
fn goes_through(server: &str, port: u16, isp: &str) {
    let other = if isp == "wanisp1" { "wanisp2" } else { "wanisp1" };
    let before = (packets(isp, port), packets(other, port));
    knock(server, port);
    let after = (packets(isp, port), packets(other, port));
    assert!(
        after.0 > before.0 && after.1 == before.1,
        "port {port} skulle gå genom {isp}: {before:?} -> {after:?}\n{}",
        diag()
    );
}

/// Öppnar 40 förbindelser från wanpc1. Alla ska få svar (nekad anslutning)
/// och båda leverantörerna ska ha burit en del av dem.
fn spread(server: &str) {
    let before = (packets("wanisp1", 80), packets("wanisp2", 80));
    let script =
        format!("for i in $(seq 40); do timeout 3 bash -c 'echo > /dev/tcp/{server}/80' 2>&1; done; true");
    let out = ns("wanpc1", &["bash", "-c", &script]).text();
    let answered = out.matches("Connection refused").count();
    let after = (packets("wanisp1", 80), packets("wanisp2", 80));
    let (one, two) = (after.0 - before.0, after.1 - before.1);
    eprintln!("{server}: {one} förbindelser via isp1, {two} via isp2");
    assert!(answered >= 38, "bara {answered} fick svar:\n{out}\n{}", diag());
    assert!(one >= 8 && two >= 8, "lasten delas inte: {one}/{two}\n{}", diag());
}

#[test]
fn ipv6_har_egen_halsokontroll_och_egen_regel() {
    if !tools("ipv6_har_egen_halsokontroll_och_egen_regel") {
        return;
    }
    let t = lab6();
    let mut lab = Lab::new();
    allowed(&natlabb::plan::build_plan(&t, &lab.opts));
    lab.apply(&t);
    wait_default("eth1", true, "via 203.0.113.1");
    wait6("eth1", true, "via fd00:1::1");
    let o = ping_ok("wanpc1", SERVER6);
    assert!(o.ok, "{}\n{}", o.text(), diag());

    counters();
    goes_through(SERVER6, 80, "wanisp1");
    goes_through(SERVER6, 8080, "wanisp2");

    // Bara IPv6 dör bakom isp1: IPv6 byter länk, IPv4 ligger kvar. En ping som
    // redan pågår följer med.
    let flow = std::thread::spawn(|| {
        ns(
            "wanpc1",
            &["ping", "-n", "-i", "1", "-c", "45", "-W", "1", SERVER6],
        )
        .text()
    });
    std::thread::sleep(Duration::from_secs(3));
    let stop = "table ip6 stopp { chain fram { type filter hook forward priority -10; policy drop; }; }";
    assert!(ns("wanisp1", &["nft", stop]).ok);
    wait6("eth1", false, "via fd00:2::1");
    let route = show("wanr1", &["ip", "route", "show", "default"]);
    assert!(route.contains("via 203.0.113.1"), "{route}\n{}", diag());
    goes_through(SERVER, 80, "wanisp1");
    goes_through(SERVER6, 80, "wanisp2");
    let flow = flow.join().unwrap();
    assert!(
        last_reply(&flow) >= 35,
        "pingen kom inte tillbaka:\n{flow}\n{}",
        diag()
    );

    assert!(ns("wanisp1", &["nft", "delete", "table", "ip6", "stopp"]).ok);
    wait6("eth1", true, "via fd00:1::1");
    goes_through(SERVER6, 80, "wanisp1");

    // Regelns länk tappar IPv6: regelns trafik följer standardrutten.
    assert!(ns("wanisp2", &["nft", stop]).ok);
    wait6("eth2", false, "via fd00:1::1");
    goes_through(SERVER6, 8080, "wanisp1");
    goes_through(SERVER, 8080, "wanisp2");
    lab.teardown();
    assert!(!netns_exists("wanr1"));
}

#[test]
fn lastdelningen_sprider_forbindelserna() {
    if !tools("lastdelningen_sprider_forbindelserna") {
        return;
    }
    let mut t = lab6();
    let r1 = t.nodes.iter_mut().find(|n| n.name == "wanr1").unwrap();
    r1.ns.policy.clear();
    r1.ns.wan.as_mut().unwrap().balance = true;
    let mut lab = Lab::new();
    allowed(&natlabb::plan::build_plan(&t, &lab.opts));
    lab.apply(&t);
    wait_default("eth2", true, "nexthop via 203.0.113.5");
    wait6("eth2", true, "nexthop via fd00:2::1");
    let o = ping_ok("wanpc1", SERVER6);
    assert!(o.ok, "{}\n{}", o.text(), diag());
    counters();
    spread(SERVER);
    spread(SERVER6);

    // Den ena leverantören dör: allt går genom den andra, och tillbaka.
    assert!(ns("wanisp1", &["ip", "link", "set", "eth1", "down"]).ok);
    wait_default("eth1", false, "via 203.0.113.5");
    wait6("eth1", false, "via fd00:2::1");
    goes_through(SERVER, 80, "wanisp2");
    goes_through(SERVER6, 80, "wanisp2");
    assert!(ns("wanisp1", &["ip", "link", "set", "eth1", "up"]).ok);
    // IPv6-adressen på isp1 försvann med länken.
    assert!(
        ns(
            "wanisp1",
            &["ip", "addr", "replace", "fd00:100::1/64", "dev", "eth1"]
        )
        .ok
    );
    wait_default("eth1", true, "nexthop via 203.0.113.1");
    wait6("eth1", true, "nexthop via fd00:1::1");
    spread(SERVER);
    lab.teardown();
    assert!(!netns_exists("wanr1"));
}

#[test]
fn regel_och_vaxling_mellan_tva_leverantorer() {
    if !tools("regel_och_vaxling_mellan_tva_leverantorer") {
        return;
    }
    let t = lab();
    let mut lab = Lab::new();
    allowed(&natlabb::plan::build_plan(&t, &lab.opts));
    lab.apply(&t);
    wait_default("eth1", true, "via 203.0.113.1");
    for pc in ["wanpc1", "wanpc2"] {
        let o = ping_ok(pc, SERVER);
        assert!(o.ok, "{pc}: {}\n{}", o.text(), diag());
    }

    // Regeln skickar 8080 genom isp2, allt annat går genom isp1.
    counters();
    goes_through(SERVER, 80, "wanisp1");
    goes_through(SERVER, 8080, "wanisp2");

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
    goes_through(SERVER, 80, "wanisp2");
    assert!(show("wanr1", &["ip", "link", "show", "eth1"]).contains("LOWER_UP"));
    let flow = flow.join().unwrap();
    let last = last_reply(&flow);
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
    goes_through(SERVER, 80, "wanisp1");

    // Regelns länk dör: då gäller huvudtabellen för regelns trafik.
    assert!(ns("wanisp2", &["ip", "link", "set", "eth1", "down"]).ok);
    wait_default("eth2", false, "via 203.0.113.1");
    goes_through(SERVER, 8080, "wanisp1");
    assert!(ns("wanisp2", &["ip", "link", "set", "eth1", "up"]).ok);
    wait_default("eth2", true, "via 203.0.113.1");
    goes_through(SERVER, 8080, "wanisp2");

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
