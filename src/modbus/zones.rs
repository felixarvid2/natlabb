//! Zoner enligt Purdue-modellen och vilka flöden mellan dem som ritningens
//! brandväggar och access-listor släpper. Vägen följs med
//! [`crate::scenario::reaches_port`], så svaret är modellens, inte en mätning.

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, NodeKind, ServiceKind, Topology};

/// Zonen en enhet ligger i.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Zone {
    Kontor,
    Dmz,
    Drift,
    Styrning,
}

impl Zone {
    pub const ALL: [Zone; 4] = [Zone::Kontor, Zone::Dmz, Zone::Drift, Zone::Styrning];

    pub fn word(self) -> &'static str {
        match self {
            Zone::Kontor => "kontor",
            Zone::Dmz => "dmz",
            Zone::Drift => "drift",
            Zone::Styrning => "styrning",
        }
    }

    pub fn from_word(s: &str) -> Option<Zone> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|z| z.word() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            Zone::Kontor => "kontorsnät",
            Zone::Dmz => "DMZ",
            Zone::Drift => "driftnät",
            Zone::Styrning => "styrnät",
        }
    }
}

/// Enhetens zon: den egna märkningen, annars den på en switch den sitter i
/// (så märks ett helt segment).
pub fn zone_of(t: &Topology, n: &Node) -> Option<Zone> {
    n.ns.purdue.or_else(|| {
        // Bara vanliga datorer ärver: en router hör till flera nät.
        if n.kind != NodeKind::Pc {
            return None;
        }
        t.links_of(n.id)
            .filter_map(|l| l.ends_for(n.id))
            .filter_map(|(_, other)| t.node(other.node))
            .filter(|x| x.kind.is_switch())
            .find_map(|x| x.ns.purdue)
    })
}

/// Ett flöde mellan två zoner som ritningen släpper igenom.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub from: String,
    pub from_zone: Zone,
    pub to: String,
    pub to_zone: Zone,
    pub port: u16,
    pub service: String,
}

/// Portarna som lyssnar på enheten: (port, namn).
fn ports(n: &Node) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    if let Some(c) = &n.ns.plc {
        out.push((c.port(), "Modbus".to_string()));
    }
    if let Some(f) = &n.ns.modbus_filter {
        out.extend(f.targets.iter().map(|x| (x.port, "Modbusfilter".to_string())));
    }
    for s in &n.ns.services {
        let udp = matches!(
            s.kind,
            ServiceKind::Ntp | ServiceKind::Snmp | ServiceKind::Radius | ServiceKind::Vpn
        );
        let port = if s.port == 0 { s.kind.port() } else { s.port };
        if !udp && port != 0 {
            out.push((port, s.kind.label().to_string()));
        }
    }
    out
}

/// Flödena mellan olika zoner, från datorerna (och filtren) till det som
/// lyssnar i en annan zon.
pub fn flows(t: &Topology) -> Vec<Flow> {
    let mut out = Vec::new();
    let sources: Vec<(&Node, Zone)> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Pc || n.ns.modbus_filter.is_some())
        .filter_map(|n| Some((n, zone_of(t, n)?)))
        .collect();
    for to in &t.nodes {
        let Some(to_zone) = zone_of(t, to) else {
            continue;
        };
        let listening = ports(to);
        if listening.is_empty() {
            continue;
        }
        for (from, from_zone) in &sources {
            if *from_zone == to_zone || from.id == to.id {
                continue;
            }
            let Some(ip) = super::address_for(t, from, to) else {
                continue;
            };
            for (port, service) in &listening {
                if super::reaches(t, from.id, ip, *port) {
                    out.push(Flow {
                        from: from.name.clone(),
                        from_zone: *from_zone,
                        to: to.name.clone(),
                        to_zone,
                        port: *port,
                        service: service.clone(),
                    });
                }
            }
        }
    }
    out.sort_by_key(|f| (f.from_zone, f.to_zone, f.from.clone(), f.to.clone(), f.port));
    out
}

/// Kontorsdatorer som når en styrenhet direkt: (dator, text).
pub fn warnings(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for plc in t.nodes.iter() {
        let Some(c) = &plc.ns.plc else { continue };
        for n in t
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Pc && zone_of(t, n) == Some(Zone::Kontor))
        {
            let Some(ip) = super::address_for(t, n, plc) else {
                continue;
            };
            if super::reaches(t, n.id, ip, c.port()) {
                out.push((
                    n.id,
                    format!(
                        "{}: kontoret når styrenheten {} direkt på TCP {}. Skilj näten åt med en brandvägg.",
                        n.name,
                        plc.name,
                        c.port()
                    ),
                ));
            }
        }
    }
    out
}

/// Avsnittet Zoner som rader: enheterna per zon och flödena som släpps.
pub fn lines(t: &Topology) -> Vec<String> {
    let marked: Vec<(Zone, &Node)> = t
        .nodes
        .iter()
        .filter(|n| !n.kind.is_switch())
        .filter_map(|n| Some((zone_of(t, n)?, n)))
        .collect();
    if marked.is_empty() {
        return vec!["Inga enheter är märkta med en zon.".into()];
    }
    let mut out = Vec::new();
    for z in Zone::ALL {
        let names: Vec<&str> = marked
            .iter()
            .filter(|x| x.0 == z)
            .map(|x| x.1.name.as_str())
            .collect();
        if !names.is_empty() {
            out.push(format!("Zonen {}: {}", z.label(), names.join(", ")));
        }
    }
    let found = flows(t);
    if found.is_empty() {
        out.push("Inga flöden mellan zonerna släpps.".into());
    }
    for f in found {
        out.push(format!(
            "{} till {}: {} når {} ({}, TCP {})",
            f.from_zone.label(),
            f.to_zone.label(),
            f.from,
            f.to,
            f.service,
            f.port
        ));
    }
    out
}
