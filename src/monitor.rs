//! Övervakning i labben: SNMP-agenter (snmpd) och en övervakare som frågar dem.
//!
//! En SNMP-agent (`ServiceKind::Snmp`) svarar på SNMP v2c, bara läsning. En
//! övervakare (`ServiceKind::Monitor`, enhetstypen Övervakning) frågar målen
//! i `targets` med `snmpget` och `snmpwalk` och skriver en statusfil.
//! Nätlabb tolkar filen och larmar när ett mål inte svarar eller ett
//! kabelanslutet gränssnitt är nere (`alarms`).
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf    agentens snmpd.conf
//!     snmp.conf       övervakarens inställningar, med communitysträngen
//!     persist/        snmp-programmens egna filer
//!     status          övervakarens senaste avläsning
//!     service.pid     processen som stoppet läser
//!     error.log       felmeddelanden
//! ```
//!
//! Communitysträngen är en hemlighet: den står bara i konfigurationsfilerna
//! (aldrig i argumenten till programmen), maskeras i förhandsgranskningen och
//! loggen (`plan::cmd_line`) och kommer inte med i labbrapporten. Debians
//! MIB-filer installeras inte, så alla frågor använder numeriska OID:er.

use std::net::Ipv4Addr;

use crate::model::{Node, NodeId, Service, ServiceKind, Topology};

/// `$0` i skriptet som skriver agentens konfiguration.
pub const AGENT_SETUP_NAME: &str = "natlabb-snmp";
/// `$0` i agentens startskript.
pub const AGENT_START_NAME: &str = "natlabb-snmp-start";
/// `$0` i skriptet som skriver övervakarens inställningar.
pub const SETUP_NAME: &str = "natlabb-monitor";
/// `$0` i övervakarens startskript.
pub const START_NAME: &str = "natlabb-monitor-start";
/// Skripten vars sista argument innehåller communitysträngen.
pub const SECRET_SCRIPTS: [&str; 2] = [AGENT_SETUP_NAME, SETUP_NAME];
/// Communitysträngen när ingen har angetts.
pub const DEFAULT_COMMUNITY: &str = "natlabb";
/// Hur gammal en statusfil får vara (sekunder) innan den inte räknas.
pub const STALE_SECS: u64 = 60;

const IF_TABLE: &str = "1.3.6.1.2.1.2.2.1.";

pub fn is_agent(s: &Service) -> bool {
    s.kind == ServiceKind::Snmp
}

pub fn is_monitor(s: &Service) -> bool {
    s.kind == ServiceKind::Monitor
}

/// Är `c` en godtagbar communitysträng (1-32 tecken: bokstäver, siffror,
/// punkt, understreck och bindestreck)?
pub fn community_ok(c: &str) -> bool {
    (1..=32).contains(&c.len())
        && c.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Tjänstens communitysträng, eller standardsträngen.
pub fn community(s: &Service) -> &str {
    let c = s.community.trim();
    if community_ok(c) { c } else { DEFAULT_COMMUNITY }
}

/// De välformade målen (IPv4-adresser).
pub fn targets(s: &Service) -> Vec<Ipv4Addr> {
    s.targets.iter().filter_map(|t| t.trim().parse().ok()).collect()
}

/// Agentens `snmpd.conf`. Inga `extend`- eller `exec`-rader.
pub fn agent_config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let dir = crate::services::paths(&n.name, index).dir;
    let port = if s.port == 0 { 161 } else { s.port };
    format!(
        "# Nätlabb: SNMP-agent på {node}.\n\
         agentaddress udp:{port}\n\
         rocommunity {community}\n\
         sysName {node}\n\
         sysContact natlabb\n\
         sysLocation natlabb\n\
         [snmp] persistentDir {dir}/persist\n",
        node = n.name,
        community = community(s),
    )
}

/// Övervakarens `snmp.conf`.
pub fn monitor_config(n: &Node, index: usize) -> String {
    let dir = crate::services::paths(&n.name, index).dir;
    format!(
        "defVersion 2c\ndefCommunity {}\nmibs :\npersistentDir {dir}/persist\n",
        community(&n.ns.services[index])
    )
}

/// Skriptet som skriver en agents konfiguration. Argument: katalog, fil (base64).
pub fn agent_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver SNMP-agentens konfiguration.
set -e
d="$1"
mkdir -p "$d/persist"
printf '%s' "$2" | base64 -d > "$d/service.conf"
: > "$d/error.log"
chmod 700 "$d"
"#
}

/// Skriptet som skriver övervakarens inställningar.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver övervakarens SNMP-inställningar.
set -e
d="$1"
mkdir -p "$d/persist"
printf '%s' "$2" | base64 -d > "$d/snmp.conf"
: > "$d/error.log"
rm -f "$d/status"
chmod 700 "$d"
"#
}

/// Skriptet som startar `snmpd` med bara vår konfiguration (`-C`).
pub fn agent_start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar snmpd i tjänstekatalogen.
d="$1"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
rm -f "$d/service.pid"
SNMPCONFPATH="$d" SNMP_PERSISTENT_DIR="$d/persist" MIBS="" snmpd -C -c "$d/service.conf" -p "$d/service.pid" -Lf "$d/error.log" -I -smux </dev/null >>"$d/error.log" 2>&1
i=0
while [ ! -s "$d/service.pid" ] && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -s "$d/service.pid" ]; then
    cat "$d/error.log" >&2
    echo "Nätlabb: snmpd startade inte" >&2
    exit 1
fi
"#
}

/// Skriptet som frågar målen om och om igen och skriver `status`. Argument:
/// katalogen och målens adresser.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: frågar SNMP-agenterna och skriver statusfilen.
d="$1"
shift
rm -f "$d/service.pid"
(
    export SNMPCONFPATH="$d" SNMP_PERSISTENT_DIR="$d/persist" MIBS=""
    while :; do
        {
            echo "tid $(date +%s)"
            for a in "$@"; do
                echo "mål $a"
                if up=$(snmpget -r 1 -t 2 -Oqvt "$a" 1.3.6.1.2.1.1.3.0 2>/dev/null); then
                    echo "uptime $up"
                    for col in 2 8; do
                        snmpwalk -r 1 -t 2 -Oqne "$a" 1.3.6.1.2.1.2.2.1.$col 2>/dev/null
                    done
                else
                    echo "tyst"
                fi
            done
        } > "$d/status.tmp"
        mv "$d/status.tmp" "$d/status"
        sleep 3
    done
) </dev/null >/dev/null 2>>"$d/error.log" &
echo $! > "$d/service.pid"
"#
}

fn script(body: &str, name: &str, args: Vec<String>) -> Vec<String> {
    let mut v: Vec<String> = vec!["sh".into(), "-c".into(), body.into(), name.into()];
    v.extend(args);
    v
}

/// argv som skriver tjänstens konfiguration (agent eller övervakare).
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let dir = crate::services::paths(&n.name, index).dir;
    if is_agent(&n.ns.services[index]) {
        let conf = crate::services::base64(&agent_config(n, index));
        script(agent_setup_script(), AGENT_SETUP_NAME, vec![dir, conf])
    } else {
        let conf = crate::services::base64(&monitor_config(n, index));
        script(setup_script(), SETUP_NAME, vec![dir, conf])
    }
}

/// argv (utan `ip netns exec`) som startar agenten eller övervakaren. En
/// övervakare utan mål startar inte.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let dir = crate::services::paths(&n.name, index).dir;
    if is_agent(s) {
        return script(agent_start_script(), AGENT_START_NAME, vec![dir]);
    }
    let t = targets(s);
    if t.is_empty() {
        return Vec::new();
    }
    let mut args = vec![dir];
    args.extend(t.iter().map(Ipv4Addr::to_string));
    script(start_script(), START_NAME, args)
}

/// Övervakarens statusfil.
pub fn status_file(node: &str, index: usize) -> String {
    format!("{}/status", crate::services::paths(node, index).dir)
}

/// Ett gränssnitt hos ett mål.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    /// `ifOperStatus` är `up`.
    pub up: bool,
}

/// Avläsningen av ett mål.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub address: String,
    pub answering: bool,
    /// `sysUpTime`, som agenten skriver den.
    pub uptime: String,
    pub ifaces: Vec<Iface>,
}

/// Hela statusfilen.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// Unix-tiden när filen skrevs.
    pub time: u64,
    pub targets: Vec<Target>,
}

impl Status {
    /// Är avläsningen för gammal för att lita på?
    pub fn stale(&self, now: u64) -> bool {
        now.saturating_sub(self.time) > STALE_SECS
    }
}

/// Tolkar statusfilen. Namnen kommer från en annan nod och rensas.
pub fn parse_status(text: &str) -> Status {
    let mut st = Status::default();
    let mut index: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(t) = line.strip_prefix("tid ") {
            st.time = t.trim().parse().unwrap_or(0);
        } else if let Some(a) = line.strip_prefix("mål ") {
            index.clear();
            st.targets.push(Target {
                address: a.trim().to_string(),
                answering: false,
                uptime: String::new(),
                ifaces: Vec::new(),
            });
        } else if let Some(t) = st.targets.last_mut() {
            if let Some(up) = line.strip_prefix("uptime ") {
                t.answering = true;
                t.uptime = up.trim().chars().take(40).collect();
                continue;
            }
            // `.1.3.6.1.2.1.2.2.1.<kolumn>.<index> <värde>`.
            let Some(rest) = line.trim_start_matches('.').strip_prefix(IF_TABLE) else {
                continue;
            };
            let Some((oid, value)) = rest.split_once(' ') else {
                continue;
            };
            let Some((col, i)) = oid.split_once('.') else {
                continue;
            };
            let value = value.trim().trim_matches('"');
            if col == "2" {
                index.push(i.to_string());
                t.ifaces.push(Iface {
                    name: value.chars().filter(|c| !c.is_control()).take(32).collect(),
                    up: false,
                });
            } else if col == "8"
                && let Some(pos) = index.iter().position(|x| x == i)
            {
                t.ifaces[pos].up = value == "1";
            }
        }
    }
    st
}

/// Enheten i ritningen som har adressen.
pub fn owner(t: &Topology, address: &str) -> Option<NodeId> {
    t.links.iter().flat_map(|l| [&l.a, &l.b]).find_map(|e| {
        e.iface
            .addrs
            .iter()
            .chain(e.iface.vlans.iter().flat_map(|v| v.addrs.iter()))
            .any(|a| a.split('/').next().map(str::trim) == Some(address))
            .then_some(e.node)
    })
}

/// Gränssnitten i enheten som har en kabel.
fn cabled(t: &Topology, id: NodeId) -> Vec<String> {
    t.links_of(id)
        .filter_map(|l| l.ends_for(id))
        .filter_map(|(me, peer)| t.placement(me, peer))
        .map(|p| p.ifname)
        .collect()
}

/// Larmen i en avläsning: (enheten det gäller, texten). `monitor` får larmet
/// när målet inte finns i ritningen.
pub fn alarms(t: &Topology, monitor: NodeId, status: &Status) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for target in &status.targets {
        let owner = owner(t, &target.address);
        let id = owner.unwrap_or(monitor);
        let name = owner
            .and_then(|id| t.node(id))
            .map_or_else(|| target.address.clone(), |n| n.name.clone());
        if !target.answering {
            out.push((id, format!("Larm: {name} ({}) svarar inte", target.address)));
            continue;
        }
        let watched = match owner {
            Some(id) => cabled(t, id),
            None => target
                .ifaces
                .iter()
                .map(|i| i.name.clone())
                .filter(|n| n != "lo")
                .collect(),
        };
        for w in watched {
            if !target.ifaces.iter().any(|i| i.name == w && i.up) {
                out.push((id, format!("Larm: länken {w} på {name} är nere")));
            }
        }
    }
    out
}

/// Varningar för en agent eller övervakare, till `validate`.
pub fn problems(n: &Node, s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let c = s.community.trim();
    if !c.is_empty() && !community_ok(c) {
        out.push(format!(
            "Communitysträngen i {} får bara ha 1-32 bokstäver, siffror, punkt, understreck och \
             bindestreck; standardsträngen används.",
            n.name
        ));
    }
    if is_monitor(s) {
        if targets(s).is_empty() {
            out.push(format!(
                "Övervakningen i {} har inga mål. Ange adresserna till SNMP-agenterna.",
                n.name
            ));
        }
        for t in &s.targets {
            let t = t.trim();
            if !t.is_empty() && t.parse::<Ipv4Addr>().is_err() {
                out.push(format!("Målet \"{t}\" i {} är ingen IPv4-adress.", n.name));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceEngine};

    fn agent(community: &str) -> Service {
        Service {
            kind: ServiceKind::Snmp,
            engine: ServiceEngine::Snmpd,
            community: community.into(),
            ..Service::default()
        }
    }

    fn lab() -> (Topology, NodeId, NodeId) {
        let mut t = Topology::default();
        let m = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let r = t.add_node(NodeKind::Router, [1.0, 0.0]);
        let l = t.add_link(m, r);
        t.link_mut(l).unwrap().a.iface.addrs = vec!["10.0.0.1/24".into()];
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        t.node_mut(m).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Monitor,
            engine: ServiceEngine::Netsnmp,
            targets: vec!["10.0.0.2".into(), "x; rm".into()],
            community: "hemligsnmp".into(),
            ..Service::default()
        }];
        t.node_mut(r).unwrap().ns.services = vec![agent("hemligsnmp")];
        (t, m, r)
    }

    #[test]
    fn konfigurationen_och_hemligheten() {
        let (t, m, r) = lab();
        let (m, r) = (t.node(m).unwrap(), t.node(r).unwrap());
        let c = agent_config(r, 0);
        assert!(c.contains("rocommunity hemligsnmp") && c.contains("agentaddress udp:161"));
        assert!(!c.contains("extend") && !c.contains("exec") && !c.contains("rwcommunity"));
        assert!(monitor_config(m, 0).contains("defCommunity hemligsnmp"));
        assert_eq!(community(&agent("a\nrwcommunity x")), DEFAULT_COMMUNITY);
        let start = start_argv(m, 0);
        assert!(start.ends_with(&["10.0.0.2".to_string()]));
        // Strängen syns varken i klartext eller som base64 i de visade raderna.
        let blob = crate::services::base64(&monitor_config(m, 0));
        for argv in [setup_argv(m, 0), setup_argv(r, 0)] {
            let line = crate::plan::cmd_line(&argv);
            assert!(line.contains("<dolt>"), "{line}");
            assert!(!line.contains("hemligsnmp") && !line.contains(&blob), "{line}");
        }
        let plan = crate::plan::build_plan(&t, &Default::default());
        assert!(
            !crate::preview::preview(None, &t, &Default::default(), None, None)
                .to_text(true)
                .contains(&blob)
        );
        assert!(plan.cmds().any(|c| c.argv.contains(&blob)));
    }

    #[test]
    fn planen_tillats_och_allow_nekar_andra_former() {
        use crate::allow::check;
        let (t, m, _) = lab();
        let opts = crate::plan::PlanOptions::default();
        for p in [crate::plan::build_plan(&t, &opts), crate::plan::teardown_plan(&t)] {
            for c in p.cmds() {
                assert_eq!(check(&c.argv), Ok(()), "{:?}", c.argv);
            }
        }
        let start = start_argv(t.node(m).unwrap(), 0);
        for (i, v) in [(3, "annat"), (4, "/etc"), (5, "-Cc"), (5, "example.com")] {
            let mut bad = start.clone();
            bad[i] = v.into();
            assert!(check(&bad).is_err(), "{i} {v}");
        }
        let mut bad = start;
        bad[2].push_str("\nrm -rf /");
        assert!(check(&bad).is_err());
        for line in [
            "snmpd -f",
            "ip netns exec pc snmpd -c /etc/snmp/snmpd.conf",
            "ip netns exec pc snmpget -v2c -c public 10.0.0.1 1.3.6.1.2.1.1.3.0",
        ] {
            let a: Vec<String> = line.split(' ').map(String::from).collect();
            assert!(check(&a).is_err(), "{line}");
        }
    }

    #[test]
    fn larm_nar_lanken_ar_nere_eller_malet_tiger() {
        let (t, m, r) = lab();
        let text = format!(
            "tid 100\nmål 10.0.0.2\nuptime 123\n.{IF_TABLE}2.1 lo\n.{IF_TABLE}2.2 \"eth0\"\n\
             .{IF_TABLE}8.1 1\n.{IF_TABLE}8.2 1\n"
        );
        let st = parse_status(&text);
        assert_eq!(st.time, 100);
        assert_eq!(st.targets[0].ifaces.len(), 2);
        assert!(alarms(&t, m, &st).is_empty());
        let down = parse_status(&text.replace("8.2 1", "8.2 7"));
        let a = alarms(&t, m, &down);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, r);
        assert!(a[0].1.contains("eth0") && a[0].1.contains("nere"), "{a:?}");
        let quiet = parse_status("tid 100\nmål 10.0.0.2\ntyst\n");
        assert!(alarms(&t, m, &quiet)[0].1.contains("svarar inte"));
        assert!(st.stale(100 + STALE_SECS + 1) && !st.stale(101));
    }
}
