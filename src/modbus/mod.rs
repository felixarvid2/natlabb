//! Industrinät med Modbus TCP: hur ett styrsystem (OT) hålls åtskilt från
//! kontoret (IT). Allt är en simulering i labbet.
//!
//! - En **styrenhet** (PLC) är en dator med `ns.plc`: programmets egen Modbus
//!   TCP-server med en simulerad process ([`process`]).
//! - En **operatörspanel** (HMI) är en dator med `ns.hmi`: en klient som läser
//!   styrenheterna med jämna mellanrum.
//! - Ett **Modbusfilter** är `ns.modbus_filter` på en router eller dator: en
//!   proxy som bara släpper igenom det reglerna säger ([`decide`]).
//! - **Zoner** (Purdue-modellen) är `ns.purdue` ([`zones`]).
//!
//! Modbus har ingen inloggning och ingen kryptering. Skyddet är att bara rätt
//! datorer når porten.

pub mod agent;
pub mod device;
pub mod process;
pub mod proto;
pub mod state;
pub mod zones;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, NodeKind, Topology};
use proto::Request;

pub const PORT: u16 = 502;
pub const UNIT: u8 = 1;
/// Sekunder mellan panelens avläsningar när inget annat är valt.
pub const INTERVAL_DEFAULT: u32 = 2;
pub const INTERVAL_MAX: u32 = 60;
pub const MAX_TARGETS: usize = 16;
pub const MAX_RULES: usize = 100;

/// Processen som styrenheten styr.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProcessKind {
    #[default]
    Tank,
    Band,
    Varme,
}

impl ProcessKind {
    pub const ALL: [ProcessKind; 3] = [ProcessKind::Tank, ProcessKind::Band, ProcessKind::Varme];

    pub fn label(self) -> &'static str {
        match self {
            ProcessKind::Tank => "Vattentank",
            ProcessKind::Band => "Transportband",
            ProcessKind::Varme => "Värme",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            ProcessKind::Tank => "tank",
            ProcessKind::Band => "band",
            ProcessKind::Varme => "varme",
        }
    }

    pub fn from_word(s: &str) -> Option<ProcessKind> {
        Self::ALL.into_iter().find(|k| k.word() == s.trim())
    }
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// En styrenhets inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PlcConfig {
    #[serde(default)]
    pub process: ProcessKind,
    /// TCP-porten. 0 = 502.
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
    /// Unit id. 0 = 1.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub unit: u8,
}

impl PlcConfig {
    pub fn port(&self) -> u16 {
        if self.port == 0 { PORT } else { self.port }
    }
    pub fn unit(&self) -> u8 {
        if self.unit == 0 { UNIT } else { self.unit }
    }
}

/// En operatörspanels inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct HmiConfig {
    /// Styrenheterna att läsa. Tom lista = alla i ritningen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plcs: Vec<String>,
    /// Enheten med Modbusfiltret att gå genom. Tom = direkt till styrenheten.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub via: String,
    /// Sekunder mellan avläsningarna. 0 = 2.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub interval: u32,
}

impl HmiConfig {
    pub fn interval(&self) -> u32 {
        match self.interval {
            0 => INTERVAL_DEFAULT,
            i => i.min(INTERVAL_MAX),
        }
    }
}

/// En port i filtret och styrenheten den leder till.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct FilterTarget {
    pub port: u16,
    pub plc: String,
}

/// En regel i filtret. Den första som passar avgör.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct FilterRule {
    #[serde(default)]
    pub allow: bool,
    /// Källan: en IPv4-adress eller ett nät (`10.0.0.0/24`). Tom = alla.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Unit id. 0 = alla.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub unit: u8,
    /// Funktionskoder. Tom = alla.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<u8>,
    /// Registeradresserna från och med `first` ...
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub first: u16,
    /// ... till och med `last`. Saknas = alla uppåt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last: Option<u16>,
}

/// Modbusfiltrets inställningar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct FilterConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<FilterTarget>,
    /// Passar ingen regel släpps läsning och skrivning nekas.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<FilterRule>,
}

/// `10.0.0.1` eller `10.0.0.0/24` som (adress, prefixlängd).
pub fn parse_source(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, len) = match s.trim().split_once('/') {
        Some((a, l)) => (a, l.parse::<u8>().ok().filter(|l| *l <= 32)?),
        None => (s.trim(), 32),
    };
    Some((a.parse().ok()?, len))
}

fn in_net(ip: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(ip) & mask == u32::from(net) & mask
}

/// Får förfrågan passera filtret? En tillåtande regel måste täcka hela
/// registerområdet; en nekande räcker det att den överlappar.
pub fn decide(rules: &[FilterRule], source: Ipv4Addr, unit: u8, req: &Request) -> bool {
    let first = u32::from(req.addr());
    let last = first + u32::from(req.count().max(1)) - 1;
    for r in rules {
        let source_ok =
            r.source.trim().is_empty() || parse_source(&r.source).is_some_and(|(n, l)| in_net(source, n, l));
        if !source_ok
            || (r.unit != 0 && r.unit != unit)
            || (!r.functions.is_empty() && !r.functions.contains(&req.fc()))
        {
            continue;
        }
        let (from, to) = (u32::from(r.first), u32::from(r.last.unwrap_or(u16::MAX)));
        let matches = if r.allow {
            first >= from && last <= to
        } else {
            first <= to && last >= from
        };
        if matches {
            return r.allow;
        }
    }
    !proto::is_write(req.fc())
}

/// Finns det någon styrenhet, panel eller filter på enheten?
pub fn on_node(n: &Node) -> bool {
    n.ns.plc.is_some() || n.ns.hmi.is_some() || n.ns.modbus_filter.is_some()
}

pub fn used(t: &Topology) -> bool {
    t.nodes.iter().any(on_node)
}

/// Lyssnar enheten på TCP-porten (styrenhet eller filter)?
pub fn listens(n: &Node, port: u16) -> bool {
    n.ns.plc.as_ref().is_some_and(|c| c.port() == port)
        || n.ns
            .modbus_filter
            .as_ref()
            .is_some_and(|f| f.targets.iter().any(|x| x.port == port))
}

/// Styrenheterna i namnordning.
pub fn plcs(t: &Topology) -> Vec<&Node> {
    let mut v: Vec<&Node> = t.nodes.iter().filter(|n| n.ns.plc.is_some()).collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

pub fn by_name<'a>(t: &'a Topology, name: &str) -> Option<&'a Node> {
    t.nodes.iter().find(|n| n.name == name)
}

/// Enhetens adress sedd från `from`: en i samma nät, annars den första.
pub fn address_for(t: &Topology, from: &Node, to: &Node) -> Option<Ipv4Addr> {
    let mine: Vec<(Ipv4Addr, u8)> = t
        .links_of(from.id)
        .filter_map(|l| l.ends_for(from.id))
        .flat_map(|(me, _)| {
            me.iface
                .addrs
                .iter()
                .chain(me.iface.vlans.iter().flat_map(|v| &v.addrs))
        })
        .filter_map(|a| parse_source(a))
        .collect();
    let theirs = crate::radius::addresses(t, to);
    theirs
        .iter()
        .find(|ip| mine.iter().any(|(n, l)| in_net(**ip, *n, *l)))
        .or_else(|| theirs.first())
        .copied()
}

/// En styrenhet så som en panel når den.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub name: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub unit: u8,
    pub process: ProcessKind,
}

/// Styrenheterna panelen `hmi` läser, och vart den ansluter.
pub fn hmi_targets(t: &Topology, hmi: &Node) -> Vec<Target> {
    let Some(c) = &hmi.ns.hmi else {
        return Vec::new();
    };
    let wanted: Vec<&Node> = if c.plcs.is_empty() {
        plcs(t)
    } else {
        c.plcs
            .iter()
            .filter_map(|n| by_name(t, n))
            .filter(|n| n.ns.plc.is_some())
            .collect()
    };
    wanted
        .into_iter()
        .take(MAX_TARGETS)
        .filter_map(|p| {
            let cfg = p.ns.plc.as_ref()?;
            let (server, port) = if c.via.is_empty() {
                (p, cfg.port())
            } else {
                let f = by_name(t, &c.via)?;
                let route =
                    f.ns.modbus_filter
                        .as_ref()?
                        .targets
                        .iter()
                        .find(|x| x.plc == p.name)?;
                (f, route.port)
            };
            Some(Target {
                name: p.name.clone(),
                ip: address_for(t, hmi, server)?,
                port,
                unit: cfg.unit(),
                process: cfg.process,
            })
        })
        .collect()
}

/// Panelerna som läser `plc`, de som går direkt först (de kan skriva).
pub fn hmis_for<'a>(t: &'a Topology, plc: &str) -> Vec<&'a Node> {
    let mut v: Vec<&Node> = t
        .nodes
        .iter()
        .filter(|n| hmi_targets(t, n).iter().any(|x| x.name == plc))
        .collect();
    v.sort_by_key(|n| {
        (
            n.ns.hmi.as_ref().is_some_and(|h| !h.via.is_empty()),
            n.name.clone(),
        )
    });
    v
}

/// Filtrets vägar: (port, styrenhetens namn, adress och port).
pub fn filter_routes(t: &Topology, f: &Node) -> Vec<(u16, String, Ipv4Addr, u16)> {
    let Some(c) = &f.ns.modbus_filter else {
        return Vec::new();
    };
    c.targets
        .iter()
        .take(MAX_TARGETS)
        .filter_map(|x| {
            let p = by_name(t, &x.plc)?;
            let cfg = p.ns.plc.as_ref()?;
            Some((x.port, p.name.clone(), address_for(t, f, p)?, cfg.port()))
        })
        .filter(|x| x.0 != 0)
        .collect()
}

/// Får datorn `from` ansluta till TCP `port` på `ip` enligt ritningen?
fn reaches(t: &Topology, from: NodeId, ip: Ipv4Addr, port: u16) -> bool {
    crate::scenario::reaches_port(t, from, &ip.to_string(), false, port)
}

/// Problem med styrnätet, för `validate`: (enhet, fel, text).
pub fn problems(t: &Topology) -> Vec<(NodeId, bool, String)> {
    let mut out = Vec::new();
    if !used(t) && !t.nodes.iter().any(|n| n.ns.purdue.is_some()) {
        return out;
    }
    for n in t.nodes.iter().filter(|n| on_node(n)) {
        let mut err = |e: bool, text: String| out.push((n.id, e, text));
        if (n.ns.plc.is_some() || n.ns.hmi.is_some()) && n.kind != NodeKind::Pc {
            err(
                true,
                format!("{}: styrenheter och paneler är datorer (Pc).", n.name),
            );
        }
        if n.ns.modbus_filter.is_some() && !matches!(n.kind, NodeKind::Pc | NodeKind::Router) {
            err(
                true,
                format!("{}: Modbusfiltret körs på en router eller dator.", n.name),
            );
        }
        if on_node(n) && crate::radius::addresses(t, n).is_empty() {
            err(false, format!("{}: Modbus behöver en fast adress.", n.name));
        }
        if let Some(c) = &n.ns.plc {
            if c.unit() > 247 {
                err(true, format!("{}: unit id ska vara 1 till 247.", n.name));
            }
            if n.ns.services.iter().any(|s| {
                let own = if s.port == 0 { s.kind.port() } else { s.port };
                own == c.port()
            }) {
                err(
                    true,
                    format!("{}: en tjänst använder redan port {}.", n.name, c.port()),
                );
            }
        }
        if let Some(h) = &n.ns.hmi {
            if h.interval > INTERVAL_MAX {
                err(
                    true,
                    format!("{}: intervallet ska vara högst 60 sekunder.", n.name),
                );
            }
            for p in &h.plcs {
                if by_name(t, p).is_none_or(|x| x.ns.plc.is_none()) {
                    err(false, format!("{}: det finns ingen styrenhet {p}.", n.name));
                }
            }
            if !h.via.is_empty() && by_name(t, &h.via).is_none_or(|x| x.ns.modbus_filter.is_none()) {
                err(
                    false,
                    format!("{}: det finns inget Modbusfilter på {}.", n.name, h.via),
                );
            } else if hmi_targets(t, n).is_empty() {
                err(
                    false,
                    format!("{}: panelen har ingen styrenhet att läsa.", n.name),
                );
            }
        }
        if let Some(f) = &n.ns.modbus_filter {
            if f.targets.is_empty() {
                err(false, format!("{}: Modbusfiltret har ingen styrenhet.", n.name));
            }
            if f.targets.len() > MAX_TARGETS || f.rules.len() > MAX_RULES {
                err(true, format!("{}: Modbusfiltret har för många rader.", n.name));
            }
            for (i, x) in f.targets.iter().enumerate() {
                if x.port == 0 || f.targets[..i].iter().any(|y| y.port == x.port) {
                    err(
                        true,
                        format!("{}: filtrets portar ska vara olika och inte 0.", n.name),
                    );
                }
                if by_name(t, &x.plc).is_none_or(|p| p.ns.plc.is_none()) {
                    err(false, format!("{}: det finns ingen styrenhet {}.", n.name, x.plc));
                }
            }
            for (i, r) in f.rules.iter().enumerate() {
                let bad = (!r.source.trim().is_empty() && parse_source(&r.source).is_none())
                    || r.functions.iter().any(|x| !matches!(x, 1..=6 | 15 | 16))
                    || r.last.is_some_and(|l| l < r.first);
                if bad {
                    err(true, format!("{}: filterregel {} är ogiltig.", n.name, i + 1));
                }
            }
            if !n.ns.firewall_zones.is_empty() || !n.ns.firewall_rules.is_empty() {
                err(
                    false,
                    format!(
                        "{}: filtrets trafik går inte genom enhetens brandväggsregler för vidarebefordran.",
                        n.name
                    ),
                );
            }
        }
    }
    for (node, text) in blocked(t) {
        out.push((node, false, text));
    }
    for (node, text) in zones::warnings(t) {
        out.push((node, false, text));
    }
    out
}

/// Paneler och filter som inte når det de ska läsa: (enhet, text).
pub fn blocked(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let mine = hmi_targets(t, n).into_iter().map(|x| (x.name, x.ip, x.port));
        let routes = filter_routes(t, n).into_iter().map(|x| (x.1, x.2, x.3));
        for (name, ip, port) in mine.chain(routes) {
            if !reaches(t, n.id, ip, port) {
                out.push((
                    n.id,
                    format!("{}: når inte {name} på TCP {port} genom ritningens nät.", n.name),
                ));
            }
        }
    }
    out
}

/// Ändringar från AI-klienten: zonen (tom = ingen) och de tre rollerna. Ett
/// objekt ersätter rollens inställningar, `false` tar bort den. Ger vad som
/// ändrades.
pub fn apply_settings(
    n: &mut Node,
    zone: Option<&str>,
    plc: Option<&serde_json::Value>,
    hmi: Option<&serde_json::Value>,
    filter: Option<&serde_json::Value>,
) -> Result<Vec<&'static str>, String> {
    fn role<T: serde::de::DeserializeOwned>(v: &serde_json::Value, what: &str) -> Result<Option<T>, String> {
        match v {
            serde_json::Value::Bool(false) => Ok(None),
            serde_json::Value::Bool(true) => serde_json::from_value(serde_json::json!({}))
                .map(Some)
                .map_err(|e| format!("{what}: {e}")),
            _ => serde_json::from_value(v.clone())
                .map(Some)
                .map_err(|e| format!("{what}: {e}")),
        }
    }
    let mut parts = Vec::new();
    if let Some(z) = zone {
        n.ns.purdue = match z.trim() {
            "" => None,
            z => Some(
                zones::Zone::from_word(z)
                    .ok_or_else(|| format!("Okänd zon: {z}. Välj kontor, dmz, drift eller styrning."))?,
            ),
        };
        parts.push("zonen");
    }
    let pc = n.kind == NodeKind::Pc;
    if let Some(v) = plc {
        let c: Option<PlcConfig> = role(v, "plc")?;
        if c.as_ref().is_some_and(|c| c.unit() > 247) {
            return Err("Unit id ska vara 1 till 247.".into());
        }
        if c.is_some() && !pc {
            return Err("En styrenhet är en dator (Pc).".into());
        }
        n.ns.plc = c;
        parts.push("styrenheten");
    }
    if let Some(v) = hmi {
        let c: Option<HmiConfig> = role(v, "hmi")?;
        if c.is_some() && !pc {
            return Err("En operatörspanel är en dator (Pc).".into());
        }
        n.ns.hmi = c;
        parts.push("operatörspanelen");
    }
    if let Some(v) = filter {
        let c: Option<FilterConfig> = role(v, "modbus_filter")?;
        if c.is_some() && !matches!(n.kind, NodeKind::Pc | NodeKind::Router) {
            return Err("Modbusfiltret körs på en router eller dator.".into());
        }
        n.ns.modbus_filter = c;
        parts.push("Modbusfiltret");
    }
    Ok(parts)
}

#[cfg(test)]
mod tests;
