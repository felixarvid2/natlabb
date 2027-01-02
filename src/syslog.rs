//! Syslog i labben: en loggserver med rsyslog och noder som skickar dit.
//!
//! Loggservern är en tjänst (`ServiceKind::Syslog`) som tar emot på UDP och
//! TCP 514. Att skicka är en inställning per nod (`ns.syslog_server`): noden
//! får en egen `rsyslogd` som följer nodens tjänsteloggar och gränssnittens
//! händelser (`ip monitor link`) och skickar raderna märkta med nodens namn.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/   (server)  eller .../<nod>/syslog/ (sändare)
//!     service.conf        visas för rsyslogd som /etc/rsyslog.conf
//!     log/natlabb.log     serverns samlade logg (visas som /var/log), högst 1 MB
//!     log/events.log      sändarens gränssnittshändelser
//!     spool/              rsyslogs arbetskatalog (visas som /var/spool)
//!     run/                pid-filen (visas som /run)
//!     service.pid         rsyslogds pid
//!     error.log           utskrifter från startskriptet
//! ```
//!
//! Som hos `crate::ntp` körs rsyslogd i en egen mountnamnrymd, så att Ubuntus
//! AppArmor-profil gäller utan ändringar. Port 514 binds utan extra
//! rättigheter genom `ip_unprivileged_port_start` i nodens namnrymd.
//!
//! Loggraderna kommer från andra noder och är opålitlig text: de rensas från
//! styrtecken och kortas innan de visas.

use std::net::Ipv4Addr;

use crate::model::{Node, Service, ServiceKind};

/// `$0` i skriptet som skriver konfigurationen.
pub const SETUP_NAME: &str = "natlabb-syslog";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-syslog-start";
/// Porten servern lyssnar på.
pub const PORT: u16 = 514;
/// Längsta rad som visas.
const LINE_MAX: usize = 300;

/// Är `s` en loggserver?
pub fn is_syslog(s: &Service) -> bool {
    s.kind == ServiceKind::Syslog
}

/// Adressen noden skickar till, om den är välformad.
pub fn target(n: &Node) -> Option<Ipv4Addr> {
    n.ns.syslog_server.trim().parse().ok()
}

/// Sändarens katalog.
pub fn client_dir(node: &str) -> String {
    format!("{}/syslog", crate::services::node_dir(node))
}

/// Sändarens pid-fil.
pub fn client_pid(node: &str) -> String {
    format!("{}/service.pid", client_dir(node))
}

/// Serverns samlade logg för tjänst `index`.
pub fn log_file(node: &str, index: usize) -> String {
    format!("{}/log/natlabb.log", crate::services::paths(node, index).dir)
}

/// Nodens katalog, om `d` är en katalog för en loggserver eller sändare.
pub fn node_of(d: &str) -> Option<&str> {
    let (node_dir, last) = d.rsplit_once('/')?;
    let node = node_dir
        .strip_prefix(crate::services::RUN_DIR)?
        .strip_prefix('/')?;
    let ok = !node.is_empty()
        && !node.contains('/')
        && node != ".."
        && node != "."
        && (last == "syslog" || crate::services::dir_ok(d));
    ok.then_some(node_dir)
}

const GLOBAL: &str = "global(workDirectory=\"/var/spool/rsyslog\")\n";

/// Serverns `rsyslog.conf`.
pub fn server_config(n: &Node) -> String {
    format!(
        "# Nätlabb: loggserver på {node}.\n{GLOBAL}\
         module(load=\"imudp\")\n\
         module(load=\"imtcp\")\n\
         template(name=\"natlabb\" type=\"string\" string=\"%timegenerated:::date-rfc3339% %hostname% %syslogtag%%msg:::sp-if-no-1st-sp%%msg:::drop-last-lf%\\n\")\n\
         ruleset(name=\"natlabb\") {{\n\
         \x20   action(type=\"omfile\" file=\"/var/log/natlabb.log\" template=\"natlabb\")\n\
         }}\n\
         input(type=\"imudp\" port=\"{PORT}\" ruleset=\"natlabb\")\n\
         input(type=\"imtcp\" port=\"{PORT}\" ruleset=\"natlabb\")\n",
        node = n.name,
    )
}

/// Tjänsteloggarna sändaren följer: etikett och sökväg som rsyslogd ser den
/// (nodens katalog visas som `/var/log/node`). Bind9 loggar utanför katalogen
/// och loggservern skickar inte vidare sin egen samlade logg.
pub fn sources(n: &Node) -> Vec<(String, String)> {
    let root = format!("{}/", crate::services::node_dir(&n.name));
    let mut out = vec![("link".to_string(), "/var/log/events.log".to_string())];
    if crate::gastportal::enabled(n) {
        out.push((
            "gastportal".to_string(),
            "/var/log/node/portal/portal.log".to_string(),
        ));
    }
    // Det Modbusfiltret nekar.
    if n.ns.modbus_filter.is_some() {
        out.push((
            "modbusfilter".to_string(),
            "/var/log/node/modbus-filter/modbus.log".to_string(),
        ));
    }
    for (i, s) in n.ns.services.iter().enumerate() {
        if is_syslog(s) {
            continue;
        }
        for (name, path) in crate::services::log_paths_for(&n.name, s, i) {
            if let Some(rest) = path.strip_prefix(&root) {
                let engine = s.engine.program();
                let name = name.trim_end_matches(".log").trim_end_matches(".json");
                out.push((format!("{engine}-{name}"), format!("/var/log/node/{rest}")));
            }
        }
    }
    out
}

/// Sändarens `rsyslog.conf`.
pub fn client_config(n: &Node, server: Ipv4Addr) -> String {
    let mut c = format!(
        "# Nätlabb: loggsändare på {node}.\n{GLOBAL}\
         module(load=\"imfile\")\n\
         template(name=\"natlabb\" type=\"string\" string=\"<%PRI%>%timestamp% {node} %syslogtag%%msg:::sp-if-no-1st-sp%%msg%\")\n",
        node = n.name,
    );
    for (tag, file) in sources(n) {
        c.push_str(&format!(
            "input(type=\"imfile\" file=\"{file}\" tag=\"{tag}:\")\n"
        ));
    }
    let protocol = if n.ns.syslog_tcp { "tcp" } else { "udp" };
    c.push_str(&format!(
        "action(type=\"omfwd\" target=\"{server}\" port=\"{PORT}\" protocol=\"{protocol}\" template=\"natlabb\")\n"
    ));
    c
}

/// Skriptet som skriver konfigurationen. Argument: katalogen och filen (base64).
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver rsyslogs konfiguration.
set -e
d="$1"
mkdir -p "$d/log/node" "$d/spool" "$d/run"
printf '%s' "$2" | base64 -d > "$d/service.conf"
: > "$d/error.log"
: > "$d/log/natlabb.log"
: > "$d/log/events.log"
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
    setup_for(crate::services::paths(&n.name, index).dir, &server_config(n))
}

/// argv som skriver sändarens konfiguration (tom utan välformad adress).
pub fn client_setup_argv(n: &Node) -> Vec<String> {
    match target(n) {
        Some(a) => setup_for(client_dir(&n.name), &client_config(n, a)),
        None => Vec::new(),
    }
}

/// Skriptet som startar rsyslogd och dess hjälpslinga. Slingan följer
/// gränssnitten (sändaren) eller begränsar loggens storlek (servern) och
/// slutar när rsyslogd har stoppats.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar rsyslogd i tjänstekatalogen.
d="$1"
n="$2"
role="$3"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
rm -f "$d/service.pid" "$d/run/rsyslogd.pid"
if [ "$role" = server ]; then
    sysctl -qw net.ipv4.ip_unprivileged_port_start=514 || exit 1
fi
unshare -m --propagation private sh -c 'mount --bind "$1/service.conf" /etc/rsyslog.conf && mount --bind "$1/log" /var/log && mount --bind "$2" /var/log/node && mount --bind "$1/spool" /var/spool && mkdir -p /var/spool/rsyslog && mount --bind "$1/run" /run && exec rsyslogd -f /etc/rsyslog.conf -i /run/rsyslogd.pid' rsyslogd "$d" "$n" </dev/null >>"$d/error.log" 2>&1
i=0
while [ ! -s "$d/run/rsyslogd.pid" ] && [ "$i" -lt 200 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -s "$d/run/rsyslogd.pid" ]; then
    cat "$d/error.log" >&2
    echo "Nätlabb: rsyslogd startade inte" >&2
    exit 1
fi
cp "$d/run/rsyslogd.pid" "$d/service.pid"
p=$(cat "$d/service.pid")
if [ "$role" = server ]; then
    (
        f="$d/log/natlabb.log"
        while kill -0 "$p" 2>/dev/null; do
            if [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -gt 1048576 ]; then
                tail -c 524288 "$f" > "$f.tmp" && cat "$f.tmp" > "$f"
                rm -f "$f.tmp"
            fi
            sleep 2
        done
    ) </dev/null >/dev/null 2>&1 &
else
    (
        echo "loggsändaren startad" >> "$d/log/events.log"
        ip -o monitor link >> "$d/log/events.log" &
        m=$!
        while kill -0 "$p" 2>/dev/null; do
            sleep 1
        done
        kill "$m"
    ) </dev/null >/dev/null 2>&1 &
fi
"#
}

fn start_for(dir: String, node: &str, role: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        start_script().into(),
        START_NAME.into(),
        dir,
        crate::services::node_dir(node),
        role.into(),
    ]
}

/// argv (utan `ip netns exec`) som startar loggservern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    start_for(crate::services::paths(&n.name, index).dir, &n.name, "server")
}

/// argv (utan `ip netns exec`) som startar sändaren.
pub fn client_start_argv(n: &Node) -> Vec<String> {
    start_for(client_dir(&n.name), &n.name, "sender")
}

/// argv som stoppar sändaren.
pub fn client_stop_argv(node: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        client_pid(node),
    ]
}

/// En rad ur serverloggen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Nodens namn som sändaren angav.
    pub node: String,
    pub text: String,
}

/// Tar bort styrtecken och kortar raden.
pub(crate) fn clean(line: &str) -> String {
    line.chars().filter(|c| !c.is_control()).take(LINE_MAX).collect()
}

/// Raderna i serverloggen (`tid nod etikett: text`).
pub fn parse_log(text: &str) -> Vec<Line> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let text = clean(l);
            let node = text.split_whitespace().nth(1).unwrap_or("?").to_string();
            Line { node, text }
        })
        .collect()
}

/// Varningar för sändarens inställning, till `validate`.
pub fn problems(n: &Node) -> Vec<String> {
    let a = n.ns.syslog_server.trim();
    if !a.is_empty() && target(n).is_none() {
        return vec![format!(
            "Loggservern \"{a}\" i {} är ingen IPv4-adress, så inga loggar skickas.",
            n.name
        )];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceEngine, Topology};

    fn server() -> Service {
        Service {
            kind: ServiceKind::Syslog,
            engine: ServiceEngine::Rsyslog,
            ..Service::default()
        }
    }

    fn lab() -> Topology {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let b = t.add_node(NodeKind::Pc, [1.0, 0.0]);
        let l = t.add_link(a, b);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        t.node_mut(a).unwrap().ns.services = vec![server()];
        let b = t.node_mut(b).unwrap();
        b.ns.syslog_server = "10.0.0.1".into();
        b.ns.services = vec![Service::default()];
        t
    }

    #[test]
    fn sandaren_foljer_tjansternas_loggar_och_markerar_noden() {
        let t = lab();
        let n = &t.nodes[1];
        let c = client_config(n, target(n).unwrap());
        assert!(c.contains(&format!(" {} %syslogtag%", n.name)), "{c}");
        assert!(c.contains("file=\"/var/log/node/s0/access.log\" tag=\"nginx-access:\""));
        assert!(c.contains("/var/log/events.log"));
        assert!(c.contains("target=\"10.0.0.1\"") && c.contains("protocol=\"udp\""));
        let mut n = n.clone();
        n.ns.syslog_tcp = true;
        assert!(client_config(&n, target(&n).unwrap()).contains("protocol=\"tcp\""));
        n.ns.syslog_server = "x\" port=\"1".into();
        assert!(client_setup_argv(&n).is_empty());
        assert_eq!(problems(&n).len(), 1);
    }

    #[test]
    fn serverns_konfiguration_och_rader() {
        let t = lab();
        let c = server_config(&t.nodes[0]);
        assert!(c.contains("input(type=\"imudp\" port=\"514\""));
        assert!(c.contains("input(type=\"imtcp\" port=\"514\""));
        assert!(c.contains("%msg:::drop-last-lf%\\n\")"));
        let l = parse_log("2026-01-01T10:00:00+01:00 pc2 nginx-access: \x1b[31mhej\n\n");
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].node, "pc2");
        assert!(!l[0].text.contains('\x1b'));
        assert_eq!(parse_log(&"x".repeat(1000))[0].text.len(), LINE_MAX);
    }

    #[test]
    fn planen_tillats_och_river_sandaren() {
        let t = lab();
        let opts = crate::plan::PlanOptions::default();
        let build = crate::plan::build_plan(&t, &opts);
        assert!(build.cmds().any(|c| c.argv.iter().any(|a| a == START_NAME)));
        for p in [build, crate::plan::teardown_plan(&t)] {
            for c in p.cmds() {
                assert_eq!(crate::allow::check(&c.argv), Ok(()), "{:?}", c.argv);
                if c.argv.iter().any(|a| a == SETUP_NAME || a == START_NAME) {
                    assert!(c.undo.is_some());
                }
            }
        }
        let pid = client_pid(&t.nodes[1].name);
        assert!(
            crate::plan::teardown_plan(&t)
                .cmds()
                .any(|c| c.argv.contains(&pid))
        );
        let json = serde_json::to_string(&Topology::default()).unwrap();
        assert!(!json.contains("syslog"));
    }

    #[test]
    fn allow_nekar_andra_former() {
        use crate::allow::check;
        let t = lab();
        let n = &t.nodes[1];
        let start = client_start_argv(n);
        assert_eq!(check(&start), Ok(()));
        for (i, v) in [(3, "annat"), (4, "/etc"), (5, "/etc"), (6, "annat")] {
            let mut bad = start.clone();
            bad[i] = v.into();
            assert!(check(&bad).is_err(), "{i} {v}");
        }
        let mut bad = start;
        bad[2].push_str("\nrm -rf /");
        assert!(check(&bad).is_err());
        let a: Vec<String> = ["ip", "netns", "exec", "pc", "rsyslogd", "-f", "/tmp/x"]
            .map(String::from)
            .to_vec();
        assert!(check(&a).is_err());
        assert!(node_of("/run/natlabb/svc/pc1/syslog").is_some());
        assert!(node_of("/run/natlabb/svc/../syslog").is_none());
        assert!(node_of("/run/natlabb/svc/pc1/ntp").is_none());
    }
}
