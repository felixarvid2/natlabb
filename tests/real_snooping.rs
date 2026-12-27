//! Riktigt test av DHCP snooping och ARP-inspektion: en falsk `dnsmasq` på en
//! obetrodd port får aldrig svara medan den riktiga fungerar, och ett förfalskat
//! ARP om gatewayen stoppas medan vanlig trafik går fram. I en Linuxbrygga och i
//! Open vSwitch (kärnans dataväg och användarläge). Körs bara med
//! `NATLABB_REAL=1` som root (se `common::real`). Namnen har prefixet `sn`.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::model::{DhcpServer, NodeId, NodeKind, Snooping, Topology};
use natlabb::{allow, deps, plan, rstpd, snoop};

const GW: &str = "10.72.0.1";
const EVIL: &str = "10.72.0.66";
const FIXED: &str = "10.72.0.5";

struct Net {
    t: Topology,
    sw: NodeId,
}

/// En router med DHCP-server (betrodd port), en DHCP-klient, en dator med fast
/// adress och en angripare med en egen DHCP-server, alla på en switch.
fn lab(kind: NodeKind) -> Net {
    let mut t = Topology::default();
    let sw = node(&mut t, kind, "snsw");
    let gw = node(&mut t, NodeKind::Router, "sngw");
    let pc = node(&mut t, NodeKind::Pc, "snpc");
    let fix = node(&mut t, NodeKind::Pc, "snfix");
    let bad = node(&mut t, NodeKind::Pc, "snond");
    cable(&mut t, (sw, "v-sngw", None), (gw, "eth0", Some("10.72.0.1/24")));
    let l = cable(&mut t, (sw, "v-snpc", None), (pc, "eth0", None));
    end(&mut t, l, pc).dhcp = true;
    cable(&mut t, (sw, "v-snfix", None), (fix, "eth0", Some("10.72.0.5/24")));
    cable(
        &mut t,
        (sw, "v-snond", None),
        (bad, "eth0", Some("10.72.0.66/24")),
    );
    for (id, first, last, gateway) in [(gw, "100", "110", GW), (bad, "200", "210", EVIL)] {
        t.node_mut(id).unwrap().ns.dhcp_servers = vec![DhcpServer {
            iface: "eth0".into(),
            pool_start: format!("10.72.0.{first}"),
            pool_end: format!("10.72.0.{last}"),
            gateway: gateway.into(),
            ..Default::default()
        }];
    }
    Net { t, sw }
}

fn with_snooping(n: &Net) -> Topology {
    let mut t = n.t.clone();
    t.node_mut(n.sw).unwrap().switch.snooping = Some(Snooping {
        trusted: vec!["v-sngw".into()],
        rate_limit: None,
        ..Default::default()
    });
    t
}

fn wait(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(90);
    while !f() {
        assert!(Instant::now() < end, "väntade förgäves på {what}");
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn address() -> String {
    ns("snpc", &["ip", "-4", "-o", "addr", "show", "dev", "eth0"]).stdout
}

/// Klientens adress ur `10.72.0.1NN`, den riktiga serverns pool.
fn leased() -> Option<String> {
    let a = address();
    let ip = a.split_whitespace().skip_while(|w| *w != "inet").nth(1)?;
    let ip = ip.split('/').next()?;
    let last: u8 = ip.strip_prefix("10.72.0.")?.parse().ok()?;
    (100..=110).contains(&last).then(|| ip.to_string())
}

fn mac(name: &str) -> String {
    ns(name, &["cat", "/sys/class/net/eth0/address"])
        .stdout
        .trim()
        .to_string()
}

/// Gatewayens MAC enligt datorns ARP-tabell.
fn neighbour() -> String {
    let o = ns("snpc", &["ip", "neigh", "show", GW]).stdout;
    o.split_whitespace()
        .skip_while(|w| *w != "lladdr")
        .nth(1)
        .unwrap_or_default()
        .to_string()
}

/// Angriparen skickar förfalskade ARP (svar och förfrågningar) om att gatewayens
/// adress finns hos den, som en råram så att ingen verktygslåda behövs.
fn spoof_gateway() {
    let script = "import socket,sys\n\
        s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)\n\
        s.bind(('eth0',0))\n\
        m=s.getsockname()[4]\n\
        ip=socket.inet_aton(sys.argv[1])\n\
        for op in (1,2):\n\
        \x20   s.send(b'\\xff'*6+m+b'\\x08\\x06\\x00\\x01\\x08\\x00\\x06\\x04\\x00'+bytes([op])+m+ip+b'\\xff'*6+ip)\n";
    for _ in 0..3 {
        let o = ns("snond", &["python3", "-c", script, GW]);
        assert!(o.ok, "{}", o.text());
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// DHCP-svar (från port 67) som når klienten medan `during` körs.
fn replies(during: impl FnOnce()) -> String {
    let child = Command::new("ip")
        .args([
            "netns",
            "exec",
            "snpc",
            "timeout",
            "45",
            "tcpdump",
            "-nn",
            "-e",
            "-l",
            "-tt",
            "-Q",
            "in",
            "-i",
            "eth0",
            "udp src port 67",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let dump = listening(child);
    during();
    dump.text()
}

/// När skyddet var på: tjänsten skriver sin pid-fil när reglerna är laddade
/// och den lyssnar. Klienten begär sin nya adress efter det.
fn protected_since(sw: NodeId) -> f64 {
    let file = format!("/run/natlabb/snoop/{sw}/pid");
    let time = std::fs::metadata(file).unwrap().modified().unwrap();
    time.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

/// Paketen ur `seen` från och med `since`. Den falska servern kan ha ett svar på
/// klientens förra begäran i kö (den pingar adressen i tre sekunder först), och
/// det får komma fram innan skyddet slås på.
fn after(seen: &str, since: f64) -> String {
    let time = |l: &str| l.split(' ').next().and_then(|t| t.parse::<f64>().ok());
    seen.lines()
        .filter(|l| time(l).is_some_and(|t| t >= since))
        .map(|l| format!("{l}\n"))
        .collect()
}

/// Kastade paket av slaget `what` från porten.
fn dropped(t: &Topology, sw: NodeId, port: &str, what: &str) -> u64 {
    let n = t.node(sw).unwrap();
    let argv = snoop::counters_argv(n);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    let counts = if n.kind == NodeKind::OvsSwitch {
        snoop::parse_ovs_counters(&o.stdout)
    } else {
        snoop::parse_nft_counters(&o.stdout)
    };
    counts
        .get(&(port.to_string(), what.to_string()))
        .copied()
        .unwrap_or(0)
}

fn bindings(sw: NodeId) -> Vec<snoop::Binding> {
    let argv = snoop::show_argv(sw);
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    let o = run(&argv);
    assert!(o.ok, "{}", o.text());
    snoop::parse_show(&o.stdout)
}

fn daemons(sw: NodeId) -> bool {
    run(&["pgrep", "-f", &format!("snoopd run {sw} ")]).ok
}

fn skip(test: &str, ovs: bool) -> bool {
    if !real(test) {
        return true;
    }
    let missing = ["dnsmasq", "dhclient", "tcpdump", "nft", "python3"]
        .iter()
        .find(|p| deps::find_in_path(p).is_none());
    if let Some(p) = missing {
        eprintln!("SKIPPAR {test}: `{p}` saknas");
        return true;
    }
    if ovs && !have_ovs() {
        eprintln!("SKIPPAR {test}: Open vSwitch kör inte");
        return true;
    }
    false
}

fn check(test: &str, kind: NodeKind, userspace: bool) {
    if skip(test, kind == NodeKind::OvsSwitch) {
        return;
    }
    rstpd::set_exe(Path::new(env!("CARGO_BIN_EXE_natlabb")));
    let net = lab(kind);
    let on = with_snooping(&net);
    let mut lab = Lab::new();
    lab.opts.ovs_userspace = userspace;
    // Varje kommando ska gå igenom hjälpprocessens tillåtelselista.
    for c in plan::build_plan(&on, &lab.opts)
        .cmds()
        .chain(plan::diff_plan(&net.t, &on, &lab.opts).cmds())
        .chain(plan::diff_plan(&on, &net.t, &lab.opts).cmds())
        .chain(plan::teardown_plan(&on).cmds())
    {
        if let Err(e) = allow::check(&c.argv) {
            panic!("{:?}: {e}", c.argv);
        }
    }

    // Utan snooping går angreppet igenom: det visar att testet mäter något.
    lab.apply(&net.t);
    wait("en adress", || address().contains("inet 10.72.0."));
    assert!(ping_ok("snpc", GW).ok);
    let real_mac = mac("sngw");
    wait("gatewayen i ARP-tabellen", || neighbour() == real_mac);
    std::thread::sleep(Duration::from_millis(1500));
    spoof_gateway();
    assert_eq!(neighbour(), mac("snond"), "förfalskningen biter inte utan skydd");

    // Slås på med en ändring: klienten begär en ny adress.
    let evil = mac("snond");
    let seen = replies(|| {
        lab.apply_diff(&net.t, &on);
        wait("en adress ur den riktiga poolen", || leased().is_some());
    });
    assert!(daemons(net.sw));
    assert!(
        seen.contains(&real_mac),
        "inget svar från den riktiga servern: {seen}"
    );
    let late = after(&seen, protected_since(net.sw));
    assert!(!late.contains(&evil), "den falska servern fick svara: {seen}");
    assert!(late.contains(&real_mac), "{seen}");
    // Open vSwitch läser av sina räknare någon gång i sekunden.
    wait("att räknaren visar det kastade svaret", || {
        dropped(&on, net.sw, "v-snond", "dhcp") > 0
    });
    let ip = leased().unwrap();
    wait("bindningen", || {
        bindings(net.sw)
            .iter()
            .any(|b| b.ip.to_string() == ip && b.port == "v-snpc" && b.mac == mac("snpc"))
    });

    // Vanlig trafik: den utdelade och den fasta adressen.
    assert!(ping_ok("snpc", GW).ok, "den utdelade adressen når inte gatewayen");
    assert!(ping_ok("snfix", GW).ok, "den fasta adressen når inte gatewayen");
    assert!(ping_ok("snpc", FIXED).ok);
    assert_eq!(neighbour(), real_mac);

    // Det förfalskade svaret om gatewayen kommer inte fram.
    std::thread::sleep(Duration::from_millis(1500));
    let before = dropped(&on, net.sw, "v-snond", "arp");
    spoof_gateway();
    assert_eq!(neighbour(), real_mac, "förfalskningen kom igenom");
    wait("att räknaren visar de sex stoppade ramarna", || {
        dropped(&on, net.sw, "v-snond", "arp") >= before + 6
    });
    assert!(ping_ok("snpc", GW).ok);
    // Angriparens egen adress (i ritningen) fungerar fortfarande.
    assert!(ping_ok("snond", GW).ok);

    // En adress som inte står i ritningen kommer inte ut.
    let o = ns("snfix", &["ip", "addr", "add", "10.72.0.77/24", "dev", "eth0"]);
    assert!(o.ok, "{}", o.text());
    let _ = ns("sngw", &["ip", "neigh", "flush", "dev", "eth0"]);
    let o = ns("snfix", &["ping", "-c", "2", "-W", "1", "-I", "10.72.0.77", GW]);
    assert!(!o.ok, "en okänd adress släpptes fram: {}", o.text());
    ns("snfix", &["ip", "addr", "del", "10.72.0.77/24", "dev", "eth0"]);

    // Dör tjänsten öppnas ingenting.
    assert!(run(&["pkill", "-f", &format!("snoopd run {} ", net.sw)]).ok);
    wait("att tjänsten slutar", || !daemons(net.sw));
    spoof_gateway();
    assert_eq!(neighbour(), real_mac, "förfalskningen kom igenom utan tjänsten");
    assert!(ping_ok("snpc", GW).ok, "bindningen ska gälla tills lånet går ut");

    // En ändring startar tjänsten igen, med bindningarna kvar.
    let mut limited = on.clone();
    limited
        .node_mut(net.sw)
        .unwrap()
        .switch
        .snooping
        .as_mut()
        .unwrap()
        .rate_limit = Some(100);
    lab.apply_diff(&on, &limited);
    assert!(daemons(net.sw));
    assert!(bindings(net.sw).iter().any(|b| b.ip.to_string() == ip));
    assert!(ping_ok("snpc", GW).ok, "bindningen försvann vid ombygget");
    spoof_gateway();
    assert_eq!(neighbour(), real_mac);

    // Stängs den av försvinner reglerna och tjänsten.
    lab.apply_diff(&limited, &net.t);
    assert!(!daemons(net.sw));
    assert!(!Path::new(&format!("{}/{}", snoop::RUN_DIR, net.sw)).exists());
    assert!(!run(&["nft", "list", "table", "bridge", &snoop::table_name(net.sw)]).ok);
    if kind == NodeKind::OvsSwitch {
        let o = run(&["ovs-ofctl", "dump-flows", "snsw"]);
        assert!(o.ok && !o.stdout.contains("0x4e415350"), "{}", o.text());
    }
    assert!(ping_ok("snfix", GW).ok);
    std::thread::sleep(Duration::from_millis(1500));
    spoof_gateway();
    assert_eq!(neighbour(), evil, "spärren ligger kvar fast snoopingen är av");

    // På igen, och rivningen städar allt.
    lab.apply_diff(&net.t, &on);
    wait("en adress igen", || leased().is_some());
    lab.teardown();
    assert!(!daemons(net.sw), "tjänsten lever kvar");
    assert!(!run(&["nft", "list", "table", "bridge", &snoop::table_name(net.sw)]).ok);
    assert!(!Path::new(snoop::RUN_DIR).exists());
    for n in ["sngw", "snpc", "snfix", "snond"] {
        assert!(!netns_exists(n), "{n} finns kvar");
    }
    assert!(!link_exists("snsw"));
}

#[test]
fn falska_svar_stoppas_i_linuxbryggan() {
    check("falska_svar_stoppas_i_linuxbryggan", NodeKind::Switch, false);
}

#[test]
fn falska_svar_stoppas_i_open_vswitch() {
    check("falska_svar_stoppas_i_open_vswitch", NodeKind::OvsSwitch, false);
}

#[test]
fn falska_svar_stoppas_i_open_vswitch_i_anvandarlage() {
    check(
        "falska_svar_stoppas_i_open_vswitch_i_anvandarlage",
        NodeKind::OvsSwitch,
        true,
    );
}
