//! Tidsserver och tidssynk i labben: NTP med chrony.
//!
//! En tidsserver är en tjänst (`ServiceKind::Ntp`) på en dator eller router.
//! En klient är en inställning per nod (`ns.ntp_servers`) som startar en egen
//! `chronyd`. En nod som har båda får serveradresserna i tjänstens
//! konfiguration (servern hämtar då tiden vidare) och ingen egen klient.
//!
//! **Datorns klocka ändras aldrig.** En namnrymd har ingen egen klocka, så
//! varje `chronyd` körs med `-x` (ingen klockstyrning). Skriptet som startar
//! programmet har flaggan fast, och `allow` tillåter inget annat sätt att
//! starta `chronyd`.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/   (server)  eller .../<nod>/ntp/ (klient)
//!     conf/chrony.conf   konfigurationen (visas för chronyd som /etc/chrony)
//!     lib/               driftfilen (visas som /var/lib)
//!     log/chrony/        loggen chronyd.log (log/ visas som /var/log)
//!     run/chrony/        socketen och pid-filen (run/ visas som /run)
//!     service.pid        chronyds pid, som stoppet och liveinfon läser
//!     error.log          utskrifter från startskriptet
//! ```
//!
//! Ubuntus AppArmor-profil för `chronyd` tillåter bara de vanliga sökvägarna.
//! Därför körs varje instans i en egen mountnamnrymd (`unshare -m`) där de är
//! bindningar mot tjänstekatalogen, som hos `crate::ipsec`. `chronyc` körs i
//! samma mountnamnrymd med `nsenter` och pratar över unix-socketen.

use std::net::Ipv4Addr;

use crate::model::{Node, Service, ServiceKind};

/// `$0` i skriptet som skriver konfigurationen.
pub const SETUP_NAME: &str = "natlabb-ntp";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-ntp-start";
/// `$0` i skriptet som frågar `chronyd` om läget.
pub const SHOW_NAME: &str = "natlabb-ntp-show";
/// Stratum servern anger för sin egen klocka.
pub const LOCAL_STRATUM: u8 = 10;
/// Frågorna liveinfon får ställa till `chronyc`.
pub const QUERIES: [&str; 2] = ["sources", "tracking"];

/// Är `s` en tidsserver?
pub fn is_ntp(s: &Service) -> bool {
    s.kind == ServiceKind::Ntp
}

/// Ska noden ha en egen klient (inga tidsserver-tjänster, men serveradresser)?
pub fn has_client(n: &Node) -> bool {
    !servers(&n.ns.ntp_servers).is_empty() && !n.ns.services.iter().any(is_ntp)
}

/// Katalogen för nodens klient.
pub fn client_dir(node: &str) -> String {
    format!("{}/ntp", crate::services::node_dir(node))
}

/// Klientens pid-fil.
pub fn client_pid(node: &str) -> String {
    format!("{}/service.pid", client_dir(node))
}

/// Är `d` en katalog för en tidsserver eller klient?
pub fn dir_ok(d: &str) -> bool {
    crate::services::dir_ok(d)
        || d.strip_suffix("/ntp")
            .and_then(|p| p.strip_prefix(crate::services::RUN_DIR))
            .and_then(|r| r.strip_prefix('/'))
            .is_some_and(|node| !node.is_empty() && !node.contains('/') && node != "..")
}

/// De välformade serveradresserna (IPv4).
pub fn servers(list: &[String]) -> Vec<Ipv4Addr> {
    list.iter().filter_map(|s| s.trim().parse().ok()).collect()
}

fn server_lines(list: &[String]) -> String {
    servers(list)
        .iter()
        .map(|a| format!("server {a} iburst minpoll 2 maxpoll 4\n"))
        .collect()
}

/// Gemensamma rader: sökvägarna inuti mountnamnrymden. `cmdport 0` gör att
/// `chronyd` bara styrs över unix-socketen.
const COMMON: &str = "cmdport 0\n\
    bindcmdaddress /run/chrony/chronyd.sock\n\
    pidfile /run/chrony/chronyd.pid\n\
    driftfile /var/lib/chrony/drift\n";

/// Serverns `chrony.conf`. `local stratum` gör att servern svarar med sin egen
/// klocka även utan någon källa att hämta från.
pub fn server_config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let mut c = format!("# Nätlabb: tidsserver på {}.\n{COMMON}", n.name);
    c.push_str(&server_lines(&n.ns.ntp_servers));
    c.push_str(&format!("local stratum {LOCAL_STRATUM}\n"));
    if s.port != 0 {
        c.push_str(&format!("port {}\n", s.port));
    }
    let nets: Vec<&str> = s
        .allowed_networks
        .iter()
        .map(|x| x.trim())
        .filter(|x| crate::vpn::cidr_ok(x))
        .collect();
    // Bara felskrivna nät får inte öppna servern för alla.
    if s.allowed_networks.iter().all(|x| x.trim().is_empty()) {
        c.push_str("allow all\n");
    }
    for net in nets {
        c.push_str(&format!("allow {net}\n"));
    }
    c
}

/// Klientens `chrony.conf`. `port 0`: klienten svarar inte på NTP-frågor.
pub fn client_config(n: &Node) -> String {
    format!(
        "# Nätlabb: tidssynk på {}.\n{COMMON}port 0\n{}",
        n.name,
        server_lines(&n.ns.ntp_servers)
    )
}

/// Skriptet som skriver konfigurationen. Argument: katalogen och filen (base64).
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver chronyds konfiguration.
set -e
d="$1"
mkdir -p "$d/conf" "$d/lib" "$d/log/chrony" "$d/run"
printf '%s' "$2" | base64 -d > "$d/conf/chrony.conf"
: > "$d/error.log"
: > "$d/log/chrony/chronyd.log"
chmod 700 "$d"
"#
}

fn setup_for(dir: String, config: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        dir,
        crate::services::base64(config),
    ]
}

/// argv som skriver serverns konfiguration.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    setup_for(
        crate::services::paths(&n.name, index).dir,
        &server_config(n, index),
    )
}

/// argv som skriver klientens konfiguration.
pub fn client_setup_argv(n: &Node) -> Vec<String> {
    setup_for(client_dir(&n.name), &client_config(n))
}

/// Skriptet som startar `chronyd` i tjänstekatalogen, alltid med `-x`.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar chronyd utan att den får röra klockan (-x).
d="$1"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
rm -f "$d/service.pid" "$d/run/chrony/chronyd.pid"
unshare -m --propagation private sh -c 'mount --bind "$1/conf" /etc/chrony && mount --bind "$1/lib" /var/lib && mount --bind "$1/log" /var/log && mount --bind "$1/run" /run && mkdir -p /var/lib/chrony /var/log/chrony /run/chrony && chmod 750 /run/chrony && exec chronyd -x -u root -f /etc/chrony/chrony.conf -l /var/log/chrony/chronyd.log' chronyd "$d" </dev/null >>"$d/error.log" 2>&1
r=$?
if [ "$r" -ne 0 ] || [ ! -s "$d/run/chrony/chronyd.pid" ]; then
    cat "$d/error.log" "$d/log/chrony/chronyd.log" >&2
    echo "Nätlabb: chronyd startade inte" >&2
    exit 1
fi
cp "$d/run/chrony/chronyd.pid" "$d/service.pid"
"#
}

fn start_for(dir: String) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        start_script().into(),
        START_NAME.into(),
        dir,
    ]
}

/// argv (utan `ip netns exec`) som startar tidsservern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    start_for(crate::services::paths(&n.name, index).dir)
}

/// argv (utan `ip netns exec`) som startar klienten.
pub fn client_start_argv(n: &Node) -> Vec<String> {
    start_for(client_dir(&n.name))
}

/// argv som stoppar klienten.
pub fn client_stop_argv(node: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        client_pid(node),
    ]
}

/// Skriptet som frågar `chronyd` i dess mountnamnrymd.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser chronyds källor eller uppmätta skillnad.
d="$1"
pid=$(cat "$d/service.pid") || exit 1
exec nsenter -t "$pid" -m chronyc -h /run/chrony/chronyd.sock -n "$2"
"#
}

/// argv (med `ip netns exec`) som läser `sources` eller `tracking`.
pub fn show_argv(ns: &str, dir: &str, query: &str) -> Vec<String> {
    [
        "ip",
        "netns",
        "exec",
        ns,
        "sh",
        "-c",
        show_script(),
        SHOW_NAME,
        dir,
        query,
    ]
    .map(String::from)
    .to_vec()
}

/// Adressen till den valda källan (`^*`) i utskriften av `chronyc sources`.
pub fn selected_source(sources: &str) -> Option<&str> {
    sources
        .lines()
        .find(|l| l.starts_with("^*"))?
        .split_whitespace()
        .nth(1)
}

/// Raderna i `chronyc tracking` som liveinfon visar: källan och den uppmätta
/// skillnaden mot den (klockan ändras aldrig).
pub fn tracking_lines(tracking: &str) -> Vec<String> {
    let value = |key: &str| {
        tracking
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim() == key))
            .map(|(_, v)| v.trim())
    };
    [
        ("Reference ID", "Källa"),
        ("Stratum", "Stratum"),
        ("System time", "Uppmätt skillnad"),
        ("Last offset", "Senaste mätningen"),
    ]
    .iter()
    .filter_map(|(k, label)| {
        let v = value(k)?
            .replace("seconds slow of NTP time", "sekunder efter källan")
            .replace("seconds fast of NTP time", "sekunder före källan")
            .replace("seconds", "sekunder");
        Some(format!("{label}: {v}"))
    })
    .collect()
}

/// Varningar för tidsservern och klienten, till `validate`.
pub fn problems(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    for a in &n.ns.ntp_servers {
        let a = a.trim();
        if !a.is_empty() && a.parse::<Ipv4Addr>().is_err() {
            out.push(format!(
                "Tidsservern \"{a}\" i {} är ingen IPv4-adress, så den används inte.",
                n.name
            ));
        }
    }
    for s in n.ns.services.iter().filter(|s| is_ntp(s)) {
        for net in &s.allowed_networks {
            if !net.trim().is_empty() && !crate::vpn::cidr_ok(net.trim()) {
                out.push(format!(
                    "Nätet \"{}\" för tidsservern i {} är inget giltigt nät, så det tillåts inte.",
                    net.trim(),
                    n.name
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceEngine, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "ntp1".into();
        n
    }

    fn server() -> Service {
        Service {
            kind: ServiceKind::Ntp,
            engine: ServiceEngine::Chrony,
            ..Service::default()
        }
    }

    #[test]
    fn konfigurationen_styr_aldrig_klockan() {
        let mut n = node();
        n.ns.services = vec![server()];
        let c = server_config(&n, 0);
        assert!(c.contains("local stratum 10") && c.contains("allow all"));
        assert!(!c.contains("makestep") && !c.contains("rtcsync"));
        assert!(start_script().contains("exec chronyd -x "));
        assert_eq!(start_script().matches("chronyd -x").count(), 1);
        n.ns.services[0].allowed_networks = vec!["10.0.0.0/24".into()];
        let c = server_config(&n, 0);
        assert!(c.contains("allow 10.0.0.0/24") && !c.contains("allow all"));
        n.ns.services[0].allowed_networks = vec!["skräp\nallow all".into()];
        assert!(!server_config(&n, 0).contains("allow"));
        assert!(problems(&n)[0].contains("inget giltigt nät"));
    }

    #[test]
    fn klienten_tar_bara_adresser() {
        let mut n = node();
        n.ns.ntp_servers = vec!["10.0.0.1".into(), "x\nmakestep 1 -1".into()];
        assert!(has_client(&n));
        let c = client_config(&n);
        assert!(c.contains("server 10.0.0.1 iburst") && c.contains("port 0\n"));
        assert!(!c.contains("makestep"));
        assert_eq!(problems(&n).len(), 1);
        // Med en egen server hamnar adressen i serverns konfiguration.
        n.ns.services = vec![server()];
        assert!(!has_client(&n));
        assert!(server_config(&n, 0).contains("server 10.0.0.1 iburst"));
    }

    #[test]
    fn katalogerna() {
        assert_eq!(client_dir("pc1"), "/run/natlabb/svc/pc1/ntp");
        assert!(dir_ok("/run/natlabb/svc/pc1/ntp"));
        assert!(dir_ok("/run/natlabb/svc/pc1/s0"));
        assert!(!dir_ok("/run/natlabb/svc/../ntp"));
        assert!(!dir_ok("/run/natlabb/svc/pc1/x/ntp"));
        assert!(!dir_ok("/tmp/ntp"));
    }

    #[test]
    fn utskrifterna_tolkas() {
        let s = "MS Name/IP address  Stratum Poll Reach LastRx Last sample\n\
                 ===============================\n\
                 ^* 10.0.0.1          10   2   377     3   +12us[ +15us] +/-  100us\n";
        assert_eq!(selected_source(s), Some("10.0.0.1"));
        assert_eq!(selected_source("^? 10.0.0.1 0 2 0"), None);
        let t = "Reference ID    : 0A000001 (10.0.0.1)\nStratum         : 11\n\
                 System time     : 0.000001 seconds slow of NTP time\n";
        let l = tracking_lines(t);
        assert_eq!(l[0], "Källa: 0A000001 (10.0.0.1)");
        assert_eq!(l[2], "Uppmätt skillnad: 0.000001 sekunder efter källan");
    }

    #[test]
    fn allow_slapper_bara_fram_de_fasta_skripten() {
        use crate::allow::check;
        let mut n = node();
        n.ns.services = vec![server()];
        n.ns.ntp_servers = vec!["10.0.0.1".into()];
        let in_ns = |v: Vec<String>| crate::services::in_ns(&n, v);
        let show = show_argv("ntp1", &client_dir("ntp1"), "sources");
        for c in [
            setup_argv(&n, 0),
            in_ns(start_argv(&n, 0)),
            client_setup_argv(&n),
            in_ns(client_start_argv(&n)),
            client_stop_argv("ntp1"),
            show.clone(),
            show_argv("ntp1", "/run/natlabb/svc/ntp1/s0", "tracking"),
        ] {
            assert_eq!(check(&c), Ok(()), "{c:?}");
        }
        let deny = |line: &str| {
            let a: Vec<String> = line.split(' ').map(String::from).collect();
            assert!(check(&a).is_err(), "{line}");
        };
        // chronyd får bara startas av skriptet, som alltid har -x.
        deny("chronyd");
        deny("ip netns exec ntp1 chronyd -x -f /etc/chrony/chrony.conf");
        deny("ip netns exec ntp1 chronyd -f /etc/chrony/chrony.conf");
        deny("chronyc makestep");
        deny("ip netns exec ntp1 chronyc -h /run/chrony/chronyd.sock makestep");
        let mut bad = in_ns(start_argv(&n, 0));
        bad[6] = bad[6].replace("chronyd -x", "chronyd");
        assert!(check(&bad).is_err());
        let mut bad = show.clone();
        bad[9] = "makestep".into();
        assert!(check(&bad).is_err());
        let mut bad = show;
        bad[8] = "/etc".into();
        assert!(check(&bad).is_err());
        let mut bad = setup_argv(&n, 0);
        bad[4] = "/etc/chrony".into();
        assert!(check(&bad).is_err());
    }

    #[test]
    fn planen_har_klient_och_server_och_river_dem() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        let l = t.add_link(a, b);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        t.node_mut(a).unwrap().ns.services = vec![server()];
        t.node_mut(b).unwrap().ns.ntp_servers = vec!["10.0.0.1".into()];
        let opts = crate::plan::PlanOptions::default();
        let has = |p: &crate::plan::Plan, x: &str| p.cmds().any(|c| c.argv.iter().any(|a| a == x));
        let build = crate::plan::build_plan(&t, &opts);
        assert!(has(&build, START_NAME));
        for c in build.cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
            if c.argv.iter().any(|a| a == SETUP_NAME || a == START_NAME) {
                assert!(c.undo.is_some());
            }
        }
        let down = crate::plan::teardown_plan(&t);
        let pid = client_pid(&t.node(b).unwrap().name);
        assert!(has(&down, &pid));
        for c in down.cmds() {
            assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
        }
        // Ändrade tidsservrar startar bara om klienten, inte noden.
        let mut t2 = t.clone();
        t2.node_mut(b).unwrap().ns.ntp_servers = vec!["10.0.0.9".into()];
        let diff = crate::plan::diff_plan(&t, &t2, &opts);
        assert!(has(&diff, START_NAME) && has(&diff, &pid));
        assert!(!diff.cmds().any(|c| c.argv.join(" ").contains("netns add")));
        // En gammal labbfil utan fältet planeras som förut.
        let json = serde_json::to_string(&Topology::default()).unwrap();
        assert!(!json.contains("ntp_servers"));
    }
}
