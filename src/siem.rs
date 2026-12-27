//! SIEM: samlad logganalys. Loggar från labbets enheter blir händelser i samma
//! vy, med regler och larm. Det är till för att upptäcka och utreda.
//!
//! - Insamlaren är tjänsten `ServiceKind::Siem` på en dator ([`collector`]).
//!   Den tar emot syslog på UDP och TCP 514.
//! - En enhet skickar dit med sin vanliga inställning `syslog_server`
//!   (tjänsternas loggar går med rsyslog, se `crate::syslog`).
//! - Det rsyslog inte når, brandväggens och access-listornas nekade paket
//!   (nflog) och DHCP-utdelningar, skickar en egen källa per enhet
//!   ([`source`]). Port security på Linuxbryggor läses ur kärnloggen och
//!   lämnas till SIEM:et utanför labbets nät.
//! - Reglerna ([`rules`]) körs i insamlaren.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/   insamlaren: siem.json, service.pid, error.log
//! /run/natlabb/svc/<nod>/siem/        källan: service.pid, error.log
//! ```
//!
//! Syslog är inte inloggad: vem som helst i labbet kan skicka en rad i en
//! annan enhets namn. Allt i händelserna är opålitlig text.

pub mod collector;
pub mod event;
pub mod rules;
pub mod source;
pub mod view;

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, NodeKind, PortSecurityAction, Service, ServiceKind, Topology};
use crate::validate::Severity;

pub use event::{Event, Kind, Source};
pub use rules::{Alarm, Rule, RuleType};

/// Underkommandona som körs i bakgrunden.
pub const COLLECTOR_COMMAND: &str = "siem-samlare";
pub const SOURCE_COMMAND: &str = "siem-kalla";
pub const SWITCH_COMMAND: &str = "siem-switch";
/// Nätlabbs nflog-grupp i nodernas namnrymder.
pub const NFLOG_GROUP: u16 = 71;
/// Insamlarens fil.
pub const DATA_FILE: &str = "siem.json";
const CONFIG_MAX: usize = 32 * 1024;
const PORTS_MAX: usize = 64;

/// Insamlarens inställningar, som argument till processen.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Config {
    pub rules: Vec<Rule>,
}

impl Config {
    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn decode(s: &str) -> Option<Config> {
        if s.len() > CONFIG_MAX {
            return None;
        }
        let c: Config = serde_json::from_str(s).ok()?;
        (c.rules.len() <= rules::RULES_MAX && c.rules.iter().all(|r| rules::problem(r).is_none()))
            .then_some(c)
    }
}

/// Insamlarens fil `siem.json`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    pub time_ms: u64,
    pub started_ms: u64,
    /// Händelser som kastats för att lagret var fullt.
    pub dropped: u64,
    pub events: Vec<Event>,
    pub alarms: Vec<Alarm>,
}

/// Utredningens läge för ett larm.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    New,
    Investigating,
    Closed,
}

impl Status {
    pub const ALL: [Status; 3] = [Status::New, Status::Investigating, Status::Closed];

    pub fn label(self) -> &'static str {
        match self {
            Status::New => "ny",
            Status::Investigating => "under utredning",
            Status::Closed => "stängd",
        }
    }
}

/// Anteckningen om ett larm, sparad i ritningen.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Case {
    /// Larmets [`Alarm::id`].
    pub alarm: String,
    #[serde(default)]
    pub status: Status,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Anteckningar som sparas.
pub const CASES_MAX: usize = 200;

pub fn case<'a>(t: &'a Topology, alarm: &str) -> Option<&'a Case> {
    t.siem_cases.iter().find(|c| c.alarm == alarm)
}

pub fn status(t: &Topology, alarm: &str) -> Status {
    case(t, alarm).map_or(Status::New, |c| c.status)
}

/// Sätter läge och anteckning för ett larm.
pub fn set_case(t: &mut Topology, alarm: &str, status: Status, note: &str) {
    let note: String = note
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(1000)
        .collect();
    t.siem_cases.retain(|c| c.alarm != alarm);
    if status != Status::New || !note.is_empty() {
        t.siem_cases.push(Case {
            alarm: alarm.to_string(),
            status,
            note,
        });
        let over = t.siem_cases.len().saturating_sub(CASES_MAX);
        t.siem_cases.drain(..over);
    }
}

pub fn is_siem(s: &Service) -> bool {
    s.kind == ServiceKind::Siem
}

/// SIEM-tjänsterna i ritningen: (nod, tjänstens nummer).
pub fn servers(t: &Topology) -> Vec<(NodeId, usize)> {
    t.nodes
        .iter()
        .filter(|n| n.netns().is_some())
        .filter_map(|n| Some((n.id, n.ns.services.iter().position(is_siem)?)))
        .collect()
}

/// Reglerna som gäller för tjänsten: de egna, annars de förvalda.
pub fn rules_of(s: &Service) -> Vec<Rule> {
    if s.siem_rules.is_empty() {
        rules::defaults()
    } else {
        s.siem_rules.clone()
    }
}

fn config_of(s: &Service) -> Config {
    Config {
        rules: rules_of(s)
            .into_iter()
            .filter(|r| !r.off && rules::problem(r).is_none())
            .take(rules::RULES_MAX)
            .collect(),
    }
}

/// Inställningarna som visas för tjänsten.
pub fn config_text(s: &Service) -> String {
    serde_json::to_string_pretty(&config_of(s)).unwrap_or_default()
}

/// argv (utan `ip netns exec`) som startar insamlaren.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COLLECTOR_COMMAND.into(),
        crate::services::paths(&n.name, index).dir,
        config_of(&n.ns.services[index]).encode(),
    ]
}

pub fn data_file(node: &str, index: usize) -> String {
    format!("{}/{DATA_FILE}", crate::services::paths(node, index).dir)
}

/// SIEM:et som noden skickar sina loggar till.
pub fn sends(t: &Topology, n: &Node) -> Option<NodeId> {
    if !n.creates_netns() {
        return None;
    }
    let target = IpAddr::V4(crate::syslog::target(n)?);
    let servers = servers(t);
    if target.is_loopback() {
        return servers.iter().find(|(id, _)| *id == n.id).map(|s| s.0);
    }
    servers
        .iter()
        .map(|s| s.0)
        .find(|&id| crate::flode::addresses(t, id).iter().any(|a| a.0 == target))
}

/// Ska nodens brandvägg och access-listor logga till nflog?
pub fn logs_packets(t: &Topology, n: &Node) -> bool {
    sends(t, n).is_some()
}

/// Adressen `from` skickar till för att nå SIEM:et på `siem`.
pub fn address_for(t: &Topology, from: NodeId, siem: NodeId) -> Option<Ipv4Addr> {
    // Samma val av adress som för flödesexporten.
    let f = crate::model::FlowExport::new(siem);
    match crate::flode::collector_address(t, from, &f)? {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    }
}

/// En ändring som "Samla från alla" skulle göra.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub node: NodeId,
    pub name: String,
    pub old: String,
    pub new: String,
}

/// Vad som behöver ändras för att alla enheter som kan logga ska skicka till
/// SIEM:et på `siem`. Enheter som redan gör det utelämnas.
pub fn collect_all(t: &Topology, siem: NodeId) -> Vec<Change> {
    t.nodes
        .iter()
        .filter(|n| n.creates_netns() && !n.kind.is_switch())
        .filter(|n| sends(t, n) != Some(siem))
        .filter_map(|n| {
            Some(Change {
                node: n.id,
                name: n.name.clone(),
                old: n.ns.syslog_server.clone(),
                new: address_for(t, n.id, siem)?.to_string(),
            })
        })
        .collect()
}

pub fn apply(t: &mut Topology, changes: &[Change]) {
    for c in changes {
        if let Some(n) = t.node_mut(c.node) {
            n.ns.syslog_server = c.new.clone();
        }
    }
}

/// Källans eller switchläsarens katalog.
pub fn source_dir(node: &str) -> String {
    format!("{}/siem", crate::services::node_dir(node))
}

/// Ett nodnamn som får stå i en sökväg och peka ut en namnrymd.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceArgs {
    pub dir: String,
    pub node: String,
    pub server: IpAddr,
    pub tcp: bool,
    pub packets: bool,
    pub dhcp: bool,
}

impl SourceArgs {
    pub fn args(&self) -> Vec<String> {
        let flag = |b: bool| if b { "1" } else { "0" }.to_string();
        vec![
            self.dir.clone(),
            self.node.clone(),
            self.server.to_string(),
            if self.tcp { "tcp" } else { "udp" }.into(),
            flag(self.packets),
            flag(self.dhcp),
        ]
    }

    pub fn parse(args: &[String]) -> Option<SourceArgs> {
        let [dir, node, server, protocol, packets, dhcp] = args else {
            return None;
        };
        let flag = |s: &str| match s {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        let server: IpAddr = server.parse().ok()?;
        let a = SourceArgs {
            dir: dir.clone(),
            node: node.clone(),
            server,
            tcp: match protocol.as_str() {
                "tcp" => true,
                "udp" => false,
                _ => return None,
            },
            packets: flag(packets)?,
            dhcp: flag(dhcp)?,
        };
        let ok = name_ok(node)
            && a.dir == source_dir(node)
            && !server.is_unspecified()
            && !server.is_multicast()
            && !matches!(server, IpAddr::V4(v) if v.is_broadcast());
        ok.then_some(a)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SwitchArgs {
    pub dir: String,
    /// SIEM:ets namnrymd.
    pub ns: String,
    pub switch: String,
    pub ports: Vec<String>,
}

impl SwitchArgs {
    pub fn args(&self) -> Vec<String> {
        let mut v = vec![self.dir.clone(), self.ns.clone(), self.switch.clone()];
        v.extend(self.ports.iter().cloned());
        v
    }

    pub fn parse(args: &[String]) -> Option<SwitchArgs> {
        let [dir, ns, switch, ports @ ..] = args else {
            return None;
        };
        let ok = name_ok(ns)
            && name_ok(switch)
            && *dir == source_dir(switch)
            && (1..=PORTS_MAX).contains(&ports.len())
            && ports.iter().all(|p| crate::dot1x::iface_ok(p));
        ok.then(|| SwitchArgs {
            dir: dir.clone(),
            ns: ns.clone(),
            switch: switch.clone(),
            ports: ports.to_vec(),
        })
    }
}

/// Får `allow` köra `natlabb <command> <args>`? `in_ns` = i en namnrymd.
pub fn args_ok(command: &str, args: &[String], in_ns: bool) -> bool {
    match command {
        COLLECTOR_COMMAND => {
            in_ns
                && matches!(args, [dir, config]
                    if crate::services::dir_ok(dir) && Config::decode(config).is_some())
        }
        SOURCE_COMMAND => in_ns && SourceArgs::parse(args).is_some(),
        SWITCH_COMMAND => !in_ns && SwitchArgs::parse(args).is_some(),
        _ => false,
    }
}

/// En källa eller switchläsare som planen startar. Två lika betyder att inget
/// behöver startas om.
#[derive(Clone, Debug, PartialEq)]
pub struct Setup {
    pub node: NodeId,
    pub name: String,
    pub start: Vec<String>,
    /// Namnrymden den startas i.
    pub netns: Option<String>,
}

fn start(command: &str, args: Vec<String>) -> Vec<String> {
    let mut v = vec![crate::rstpd::exe(), command.to_string()];
    v.extend(args);
    v
}

/// Nodens källa eller switchläsare.
pub fn setup(t: &Topology, n: &Node) -> Option<Setup> {
    if !name_ok(&n.name) {
        return None;
    }
    if n.kind == NodeKind::Switch {
        // Switchen har ingen adress: läsaren ligger på samma dator som SIEM:et.
        let (siem, _) = servers(t).into_iter().find(|(id, _)| t.is_here(*id))?;
        let ns = t.node(siem)?.netns()?.to_string();
        let mut ports: Vec<String> = crate::portsecurity::secured_ports(t, n)
            .into_iter()
            .filter(|p| p.cfg.violation != PortSecurityAction::Protect)
            .map(|p| p.ifname.to_string())
            .filter(|p| crate::dot1x::iface_ok(p))
            .collect();
        ports.truncate(PORTS_MAX);
        if ports.is_empty() || !name_ok(&ns) {
            return None;
        }
        let a = SwitchArgs {
            dir: source_dir(&n.name),
            ns,
            switch: n.name.clone(),
            ports,
        };
        return Some(Setup {
            node: n.id,
            name: n.name.clone(),
            start: start(SWITCH_COMMAND, a.args()),
            netns: None,
        });
    }
    sends(t, n)?;
    let packets = !n.ns.firewall_rules.is_empty()
        || !n.ns.firewall_zones.is_empty()
        || !crate::acl::script(t, n).is_empty();
    let dhcp = !n.ns.dhcp_servers.is_empty();
    if !packets && !dhcp {
        return None;
    }
    let a = SourceArgs {
        dir: source_dir(&n.name),
        node: n.name.clone(),
        server: IpAddr::V4(crate::syslog::target(n)?),
        tcp: n.ns.syslog_tcp,
        packets,
        dhcp,
    };
    Some(Setup {
        node: n.id,
        name: n.name.clone(),
        start: start(SOURCE_COMMAND, a.args()),
        netns: Some(n.name.clone()),
    })
}

pub fn setups(t: &Topology) -> Vec<Setup> {
    if servers(t).is_empty() {
        return Vec::new();
    }
    t.nodes
        .iter()
        .filter(|n| t.is_here(n.id))
        .filter_map(|n| setup(t, n))
        .collect()
}

/// Läser det första SIEM:ets fil i det byggda nätet. Ger också nodens namn.
pub fn read(t: &Topology, run: &crate::speedtest::Runner) -> Result<(State, String), String> {
    let (id, index) = *servers(t).first().ok_or("Det finns inget SIEM i ritningen.")?;
    let name = t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    let argv = vec!["cat".to_string(), data_file(&name, index)];
    // Filen skrivs om på plats, så en avläsning kan träffa mitt i.
    let cancel = std::sync::atomic::AtomicBool::new(false);
    for _ in 0..5 {
        let out = run(&argv, std::time::Duration::from_secs(10), &cancel);
        if out.code != Some(0) {
            break;
        }
        if let Ok(s) = serde_json::from_str(&out.stdout) {
            return Ok((s, name));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "SIEM:et på {name} har inte skrivit något. Bygg nätet först."
    ))
}

/// argv som stoppar källan.
pub fn stop_argv(node: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        format!("{}/service.pid", source_dir(node)),
    ]
}

/// Varningar och fel till `validate`.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let siems = n.ns.services.iter().filter(|s| is_siem(s)).count();
        if siems > 1 {
            out.push((
                n.id,
                Severity::Error,
                format!(
                    "{} har två SIEM-tjänster, men port 514 räcker bara till en. Ta bort den ena.",
                    n.name
                ),
            ));
        }
        if siems > 0 && n.ns.services.iter().any(crate::syslog::is_syslog) {
            out.push((
                n.id,
                Severity::Error,
                format!(
                    "{} har både en loggserver och ett SIEM, och båda lyssnar på port 514. Ta bort loggservern.",
                    n.name
                ),
            ));
        }
        for s in n.ns.services.iter().filter(|s| is_siem(s)) {
            for r in &s.siem_rules {
                if let Some(why) = rules::problem(r) {
                    out.push((
                        n.id,
                        Severity::Warning,
                        format!("{}: regeln \"{}\" används inte: {why}.", n.name, r.name),
                    ));
                }
            }
        }
        if siems > 0 && n.machine.is_some() {
            out.push((
                n.id,
                Severity::Error,
                format!(
                    "SIEM:et på {} måste ligga på den här datorn: det läses inte från en annan.",
                    n.name
                ),
            ));
        }
        let Some(id) = sends(t, n) else { continue };
        let Some(siem) = t.node(id) else { continue };
        let address = n.ns.syslog_server.trim();
        if id != n.id
            && !crate::scenario::reaches_port(t, n.id, address, !n.ns.syslog_tcp, crate::syslog::PORT)
        {
            out.push((
                n.id,
                Severity::Warning,
                format!(
                    "Loggarna från {} når inte SIEM:et på {} ({address}). Kontrollera routningen och brandväggen (port 514).",
                    n.name, siem.name
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests;
