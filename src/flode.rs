//! NetFlow, IPFIX och sFlow: routrar och switchar skickar uppgifter om sina
//! flöden till en insamlare i labbet.
//!
//! - Insamlaren är tjänsten `ServiceKind::FlowCollector` på en dator
//!   ([`collector`]). Den tar emot på UDP 2055 (NetFlow v9, IPFIX) och 6343
//!   (sFlow).
//! - En router eller dator med `flow_export` kör Nätlabbs egen exportör
//!   ([`export`]) i sin namnrymd. Den räknar inkommande paket på gränssnitten.
//! - En Linuxbrygga kör samma exportör utanför labbet på bryggans portar och
//!   lämnar datagrammen direkt i insamlarens namnrymd.
//! - Open vSwitch kör sin egen sFlow till en loopbackadress på datorn, och ett
//!   relä lämnar dem vidare till insamlarens namnrymd.
//!
//! En switch har ingen adress, så dess export går alltså utanför labbets nät
//! (som en management-väg). Inget lyssnar på datorns egna nät.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/   insamlaren: floden.json, service.pid, error.log
//! /run/natlabb/svc/<nod>/flode/       exportören eller reläet: status.json, service.pid, error.log
//! ```

pub mod collector;
pub(crate) mod daemon;
pub mod export;
pub mod proto;
pub mod view;

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::model::{FlowExport, Node, NodeId, NodeKind, Service, ServiceKind, Topology};
use crate::validate::Severity;

pub const NETFLOW_PORT: u16 = 2055;
pub const SFLOW_PORT: u16 = 6343;
/// Tidsseriens upplösning.
pub const BUCKET_SECS: u64 = 5;

/// Underkommandona som körs i bakgrunden.
pub const COLLECTOR_COMMAND: &str = "flode-insamlare";
pub const EXPORT_COMMAND: &str = "flode-export";
pub const RELAY_COMMAND: &str = "flode-rela";

/// Gränserna för tiderna (sekunder) och provtakten.
pub const SECS_MAX: u16 = 600;
pub const SAMPLING_MAX: u16 = 1000;
const INTERFACES_MAX: usize = 64;

/// En avsändare som insamlaren har hört.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Exporter {
    pub addr: IpAddr,
    /// NetFlow/IPFIX: observationsdomänen (nodens id). sFlow: underagenten.
    pub domain: u32,
    pub sflow: bool,
    pub datagrams: u64,
    pub records: u64,
    pub bytes: u64,
    /// Poster utan känd mall.
    pub unknown: u64,
    pub last_ms: u64,
}

impl Default for Exporter {
    fn default() -> Self {
        Exporter {
            addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            domain: 0,
            sflow: false,
            datagrams: 0,
            records: 0,
            bytes: 0,
            unknown: 0,
            last_ms: 0,
        }
    }
}

/// Flödet (källa, mål, protokoll, portar, DSCP).
pub type KeyRow = (IpAddr, IpAddr, u8, u16, u16, u8);

/// En hink: starttiden i sekunder och (avsändare, flöde, byte, paket).
pub type Bucket = (u64, Vec<(u16, u32, u64, u64)>);

/// Insamlarens fil `floden.json`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub time_ms: u64,
    pub started_ms: u64,
    pub bad: u64,
    pub overflow: u64,
    pub exporters: Vec<Exporter>,
    pub keys: Vec<KeyRow>,
    pub buckets: Vec<Bucket>,
}

impl Snapshot {
    /// Tolkar filen; index utanför listorna gör den ogiltig.
    pub fn parse(text: &str) -> Option<Snapshot> {
        let s: Snapshot = serde_json::from_str(text).ok()?;
        s.buckets
            .iter()
            .flat_map(|b| &b.1)
            .all(|r| usize::from(r.0) < s.exporters.len() && (r.1 as usize) < s.keys.len())
            .then_some(s)
    }
}

/// argv som läser insamlarens fil.
pub fn read_argv(node: &str, index: usize) -> Vec<String> {
    vec!["cat".into(), data_file(node, index)]
}

/// Läser den första insamlarens tidsserie. Ger också nodens namn.
pub fn read(t: &Topology, run: &crate::speedtest::Runner) -> Result<(Snapshot, String), String> {
    let (id, index) = *collectors(t)
        .first()
        .ok_or("Det finns ingen flödesinsamlare i ritningen.")?;
    let name = t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    let argv = read_argv(&name, index);
    // Filen skrivs om på plats, så en avläsning kan träffa mitt i.
    let cancel = std::sync::atomic::AtomicBool::new(false);
    for _ in 0..5 {
        let out = run(&argv, std::time::Duration::from_secs(10), &cancel);
        if out.code != Some(0) {
            break;
        }
        if let Some(s) = Snapshot::parse(&out.stdout) {
            return Ok((s, name));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "Insamlaren på {name} har inte skrivit något. Bygg nätet först."
    ))
}

pub fn is_collector(s: &Service) -> bool {
    s.kind == ServiceKind::FlowCollector
}

/// Första insamlaren i ritningen: (nod, tjänstens nummer).
pub fn collectors(t: &Topology) -> Vec<(NodeId, usize)> {
    t.nodes
        .iter()
        .filter(|n| n.netns().is_some())
        .filter_map(|n| Some((n.id, n.ns.services.iter().position(is_collector)?)))
        .collect()
}

/// Insamlarens tillstånd.
pub fn data_file(node: &str, index: usize) -> String {
    format!("{}/floden.json", crate::services::paths(node, index).dir)
}

/// Exportörens eller reläets katalog.
pub fn exporter_dir(node: &str) -> String {
    format!("{}/flode", crate::services::node_dir(node))
}

pub fn status_file(node: &str) -> String {
    format!("{}/status.json", exporter_dir(node))
}

fn exporter_dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::services::RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/flode"))
        .is_some_and(name_ok)
}

/// Ett nodnamn som får stå i en sökväg och peka ut en namnrymd.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Får noden exportera flöden?
pub fn can_export(n: &Node) -> bool {
    n.kind.is_switch() || (n.netns().is_some() && n.kind != NodeKind::Container)
}

/// Gränssnitten med kabel (för en switch: portarnas namn).
pub fn link_interfaces(t: &Topology, id: NodeId) -> Vec<String> {
    let mut v: Vec<String> = t
        .links_of(id)
        .filter(|l| !l.is_radio())
        .filter_map(|l| {
            let (me, other) = l.ends_for(id)?;
            Some(t.placement(me, other)?.ifname)
        })
        .filter(|i| !i.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Gränssnitten som mäts.
pub fn interfaces(t: &Topology, n: &Node, f: &FlowExport) -> Vec<String> {
    let chosen: Vec<String> = f
        .interfaces
        .iter()
        .map(|i| i.trim().to_string())
        .filter(|i| crate::dot1x::iface_ok(i))
        .collect();
    let mut v = if chosen.is_empty() {
        link_interfaces(t, n.id)
    } else if n.kind.is_switch() {
        // Exportören för en switch kör på datorn själv. Där finns också datorns egna nätkort, så
        // bara switchens portar får mätas.
        let have = link_interfaces(t, n.id);
        chosen.into_iter().filter(|i| have.contains(i)).collect()
    } else {
        chosen
    };
    v.truncate(INTERFACES_MAX);
    v
}

/// Nodens adresser med prefixlängd (IPv4 först).
pub fn addresses(t: &Topology, id: NodeId) -> Vec<(IpAddr, u8)> {
    let parse = |s: &String| {
        let (a, p) = s.trim().split_once('/')?;
        Some((a.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?))
    };
    let mut v: Vec<(IpAddr, u8)> = Vec::new();
    for l in t.links_of(id) {
        let Some((me, _)) = l.ends_for(id) else { continue };
        v.extend(me.iface.addrs.iter().filter_map(parse));
        v.extend(
            me.iface
                .vlans
                .iter()
                .flat_map(|s| s.addrs.iter().filter_map(parse)),
        );
    }
    v.retain(|a| !matches!(a.0, IpAddr::V6(x) if x.is_unicast_link_local()));
    v.sort_by_key(|a| a.0.is_ipv6());
    v
}

fn same_net(a: IpAddr, b: IpAddr, prefix: u8) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let shift = 32 - u32::from(prefix.min(32));
            u32::from(a).checked_shr(shift).unwrap_or(0) == u32::from(b).checked_shr(shift).unwrap_or(0)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let shift = 128 - u32::from(prefix.min(128));
            u128::from(a).checked_shr(shift).unwrap_or(0) == u128::from(b).checked_shr(shift).unwrap_or(0)
        }
        _ => false,
    }
}

/// Adressen exportören `from` skickar till: den angivna, annars en på samma
/// nät, annars insamlarens första.
pub fn collector_address(t: &Topology, from: NodeId, f: &FlowExport) -> Option<IpAddr> {
    if let Ok(a) = f.address.trim().parse::<IpAddr>() {
        return (!a.is_unspecified() && !a.is_multicast()).then_some(a);
    }
    if f.collector == from {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let theirs = addresses(t, f.collector);
    let mine = addresses(t, from);
    theirs
        .iter()
        .find(|(a, p)| mine.iter().any(|(m, _)| same_net(*a, *m, *p)))
        .or_else(|| theirs.first())
        .map(|a| a.0)
}

/// Loopbackporten för en Open vSwitchs sFlow.
pub fn relay_port(id: NodeId) -> u16 {
    20_000 + (id % 10_000) as u16
}

/// Argumenten till exportören.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportArgs {
    pub dir: String,
    pub id: u32,
    pub version: u16,
    pub active_secs: u16,
    pub inactive_secs: u16,
    pub target: IpAddr,
    /// Insamlarens namnrymd, för en switch.
    pub ns: Option<String>,
    pub vrf: Option<String>,
    pub interfaces: Vec<String>,
}

fn number<T: std::str::FromStr + ToString>(s: &str) -> Option<T> {
    s.parse::<T>().ok().filter(|n| n.to_string() == s)
}

impl ExportArgs {
    pub fn args(&self) -> Vec<String> {
        let mut v = vec![
            self.dir.clone(),
            self.id.to_string(),
            self.version.to_string(),
            self.active_secs.to_string(),
            self.inactive_secs.to_string(),
            self.target.to_string(),
            self.ns.clone().unwrap_or_else(|| "-".into()),
            self.vrf.clone().unwrap_or_else(|| "-".into()),
        ];
        v.extend(self.interfaces.iter().cloned());
        v
    }

    pub fn parse(args: &[String]) -> Option<ExportArgs> {
        let [dir, id, version, active, inactive, target, ns, vrf, ifs @ ..] = args else {
            return None;
        };
        let secs = |s: &str| number::<u16>(s).filter(|n| (1..=SECS_MAX).contains(n));
        let target: IpAddr = target.parse().ok()?;
        let a = ExportArgs {
            dir: dir.clone(),
            id: number(id)?,
            version: number(version).filter(|v| matches!(v, 9 | 10))?,
            active_secs: secs(active)?,
            inactive_secs: secs(inactive)?,
            target,
            ns: (ns != "-").then(|| ns.clone()),
            vrf: (vrf != "-").then(|| vrf.clone()),
            interfaces: ifs.to_vec(),
        };
        let ok = exporter_dir_ok(&a.dir)
            && !target.is_unspecified()
            && !target.is_multicast()
            && !matches!(target, IpAddr::V4(v) if v.is_broadcast())
            && a.ns.as_deref().is_none_or(name_ok)
            && a.vrf.as_deref().is_none_or(crate::dot1x::iface_ok)
            && (1..=INTERFACES_MAX).contains(&ifs.len())
            && ifs.iter().all(|i| crate::dot1x::iface_ok(i));
        ok.then_some(a)
    }
}

/// Argumenten till reläet.
#[derive(Clone, Debug, PartialEq)]
pub struct RelayArgs {
    pub dir: String,
    pub id: u32,
    pub port: u16,
    pub ns: String,
}

impl RelayArgs {
    pub fn args(&self) -> Vec<String> {
        vec![
            self.dir.clone(),
            self.id.to_string(),
            self.port.to_string(),
            self.ns.clone(),
        ]
    }

    pub fn parse(args: &[String]) -> Option<RelayArgs> {
        let [dir, id, port, ns] = args else { return None };
        let a = RelayArgs {
            dir: dir.clone(),
            id: number(id)?,
            port: number(port)?,
            ns: ns.clone(),
        };
        (exporter_dir_ok(dir) && a.port == relay_port(a.id) && name_ok(ns)).then_some(a)
    }
}

/// Får `allow` köra `natlabb <command> <args>`? `in_ns` = i en namnrymd.
pub fn args_ok(command: &str, args: &[String], in_ns: bool) -> bool {
    match command {
        COLLECTOR_COMMAND => in_ns && matches!(args, [dir] if crate::services::dir_ok(dir)),
        EXPORT_COMMAND => ExportArgs::parse(args).is_some_and(|a| a.ns.is_some() != in_ns),
        RELAY_COMMAND => !in_ns && RelayArgs::parse(args).is_some(),
        _ => false,
    }
}

/// Vad planen gör för en exportör. Två lika betyder att inget behöver startas om.
#[derive(Clone, Debug, PartialEq)]
pub struct Setup {
    pub node: NodeId,
    pub name: String,
    /// argv för processen.
    pub start: Vec<String>,
    /// Namnrymden den startas i.
    pub netns: Option<String>,
    /// argv för `ovs-vsctl` som slår på sFlow.
    pub ovs: Option<Vec<String>>,
}

/// `ovs-vsctl` som slår på sFlow på bryggan mot reläets port.
pub fn sflow_argv(bridge: &str, port: u16, sampling: u16) -> Vec<String> {
    [
        "ovs-vsctl",
        "--",
        "--id=@sf",
        "create",
        "sflow",
        "agent=lo",
        &format!("target=\"127.0.0.1:{port}\""),
        "header=128",
        &format!("sampling={}", sampling.clamp(1, SAMPLING_MAX)),
        "polling=30",
        "--",
        "set",
        "bridge",
        bridge,
        "sflow=@sf",
    ]
    .map(String::from)
    .to_vec()
}

/// `ovs-vsctl` som slår av sFlow på bryggan.
pub fn sflow_clear_argv(bridge: &str) -> Vec<String> {
    ["ovs-vsctl", "--if-exists", "clear", "bridge", bridge, "sflow"]
        .map(String::from)
        .to_vec()
}

/// Bryggan, om argumenten till `ovs-vsctl` är [`sflow_argv`] eller
/// [`sflow_clear_argv`] för en brygga med ett godtagbart namn.
pub fn parse_sflow(args: &[String]) -> Option<String> {
    let br = match args {
        [a, b, c, br, d] if a == "--if-exists" && b == "clear" && c == "bridge" && d == "sflow" => br,
        _ if args.len() == 14 => &args[12],
        _ => return None,
    };
    if !crate::dot1x::iface_ok(br) {
        return None;
    }
    if args.len() == 5 {
        return Some(br.clone());
    }
    let port: u16 = args[5]
        .strip_prefix("target=\"127.0.0.1:")?
        .strip_suffix('"')?
        .parse()
        .ok()?;
    let sampling: u16 = args[7].strip_prefix("sampling=")?.parse().ok()?;
    let ok = (20_000..30_000).contains(&port)
        && (1..=SAMPLING_MAX).contains(&sampling)
        && sflow_argv(br, port, sampling)[1..] == *args;
    ok.then(|| br.clone())
}

/// argv som stoppar exportören eller reläet.
pub fn stop_argv(node: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        format!("{}/service.pid", exporter_dir(node)),
    ]
}

/// argv (utan `ip netns exec`) som startar insamlaren.
pub fn collector_start_argv(node: &str, index: usize) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COLLECTOR_COMMAND.into(),
        crate::services::paths(node, index).dir,
    ]
}

/// Nodens export, om den går att sätta upp.
pub fn setup(t: &Topology, n: &Node) -> Option<Setup> {
    let f = n.flow_export.as_ref()?;
    let c = t.node(f.collector)?;
    let cns = c.netns()?;
    let away = n.kind.is_switch() && !t.is_here(f.collector);
    if away || !can_export(n) || !c.ns.services.iter().any(is_collector) || !name_ok(&n.name) {
        return None;
    }
    let start = |command: &str, args: Vec<String>| {
        let mut v = vec![crate::rstpd::exe(), command.to_string()];
        v.extend(args);
        v
    };
    if n.kind == NodeKind::OvsSwitch {
        let a = RelayArgs {
            dir: exporter_dir(&n.name),
            id: n.id,
            port: relay_port(n.id),
            ns: cns.to_string(),
        };
        return Some(Setup {
            node: n.id,
            name: n.name.clone(),
            start: start(RELAY_COMMAND, a.args()),
            netns: None,
            ovs: Some(sflow_argv(&n.name, a.port, f.sampling)),
        });
    }
    let switch = n.kind.is_switch();
    let interfaces = interfaces(t, n, f);
    if interfaces.is_empty() {
        return None;
    }
    let a = ExportArgs {
        dir: exporter_dir(&n.name),
        id: n.id,
        version: f.version.number(),
        active_secs: f.active_secs.clamp(1, SECS_MAX),
        inactive_secs: f.inactive_secs.clamp(1, SECS_MAX),
        target: if switch {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            collector_address(t, n.id, f)?
        },
        ns: switch.then(|| cns.to_string()),
        vrf: Some(f.vrf.trim().to_string()).filter(|v| !switch && crate::dot1x::iface_ok(v)),
        interfaces,
    };
    Some(Setup {
        node: n.id,
        name: n.name.clone(),
        start: start(EXPORT_COMMAND, a.args()),
        netns: (!switch).then(|| n.name.clone()),
        ovs: None,
    })
}

pub fn setups(t: &Topology) -> Vec<Setup> {
    t.nodes
        .iter()
        .filter(|n| t.is_here(n.id))
        .filter_map(|n| setup(t, n))
        .collect()
}

/// Varningar och fel till `validate`.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        if n.ns.services.iter().filter(|s| is_collector(s)).count() > 1 {
            out.push((
                n.id,
                Severity::Error,
                format!(
                    "{} har två flödesinsamlare, men portarna räcker bara till en. Ta bort den ena.",
                    n.name
                ),
            ));
        }
        let Some(f) = &n.flow_export else { continue };
        let mut warn = |message: String| out.push((n.id, Severity::Warning, message));
        if !can_export(n) {
            warn(format!("{} kan inte exportera flöden.", n.name));
            continue;
        }
        let Some(c) = t.node(f.collector) else {
            warn(format!("Insamlaren som {} exporterar till finns inte.", n.name));
            continue;
        };
        if c.netns().is_none() || !c.ns.services.iter().any(is_collector) {
            warn(format!(
                "{} exporterar flöden till {}, som inte har någon flödesinsamlare.",
                n.name, c.name
            ));
            continue;
        }
        let have = link_interfaces(t, n.id);
        for i in &f.interfaces {
            if !have.contains(i) {
                warn(format!(
                    "{}: gränssnittet {i} i flödesexporten finns inte.",
                    n.name
                ));
            }
        }
        if interfaces(t, n, f).is_empty() {
            warn(format!(
                "{} har inget gränssnitt att mäta för flödesexporten.",
                n.name
            ));
            continue;
        }
        if n.kind.is_switch() {
            if c.machine != n.machine {
                warn(format!(
                    "{} och insamlaren {} måste ligga på samma dator.",
                    n.name, c.name
                ));
            }
            continue;
        }
        let Some(address) = collector_address(t, n.id, f) else {
            warn(format!(
                "Insamlaren {} har ingen adress, så {} kan inte skicka dit.",
                c.name, n.name
            ));
            continue;
        };
        if f.collector != n.id
            && !crate::scenario::reaches_port(t, n.id, &address.to_string(), true, NETFLOW_PORT)
        {
            warn(format!(
                "Flödesexporten från {} når inte insamlaren på {address}. Kontrollera routningen och brandväggen (UDP {NETFLOW_PORT}).",
                n.name
            ));
        }
    }
    out
}

/// Adresserna i ritningen och vems de är.
pub fn names(t: &Topology) -> std::collections::HashMap<IpAddr, String> {
    let mut v = std::collections::HashMap::new();
    for n in &t.nodes {
        for (a, _) in addresses(t, n.id) {
            v.entry(a).or_insert_with(|| n.name.clone());
        }
        if let Some(a) = crate::mpls::underlay_loopback(n) {
            v.entry(IpAddr::V4(a)).or_insert_with(|| n.name.clone());
        }
    }
    v
}

#[cfg(test)]
mod tests;
