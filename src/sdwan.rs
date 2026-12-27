//! SD-WAN: kontor med flera förbindelser (underlag) som väljer väg per program
//! efter uppmätt fördröjning, jitter och förlust, genom WireGuard-tunnlar.
//!
//! Varje medlem är en router med 1-4 underlag, vart och ett med en färg (namn
//! på transporten, t.ex. `internet` eller `mpls`). Mellan två medlemmar byggs en
//! tunnel för varje färg som båda har. Med ett nav går kontoren bara till navet,
//! annars har alla tunnlar till alla (högst 8 medlemmar, 4 färger).
//!
//! Trafik till en annan medlems nät märks med nftables efter programklass, och
//! `ip rule` skickar märket till klassens egen tabell, där en agent
//! (`natlabb sdwan-agent`, se [`agent`]) lägger rutten genom den bästa
//! tunneln. Utan agent ligger rutterna kvar, så nätet fungerar ändå.
//!
//! **Märken, tabeller och prioriteter:** märke och tabell 5000-5007 (en per
//! klass), `ip rule` med prioritet 900-907, alltså före route-maps (1000),
//! internetlänkarnas regler (1900-3000) och deras märken (3000, 4000).
//! VRF:er har tabellerna 1000-1999 och WireGuard 51820. Bara trafik till de
//! andra medlemmarnas nät märks, så internetlänkar och policyrouting påverkas
//! inte av annan trafik. Internettrafik går ut lokalt som vanligt.
//!
//! Underlaget: ett underlag kan ha en egen gateway; då läggs en värdrutt till
//! varje annan medlems adress i samma färg genom den.
//!
//! ```text
//! /run/natlabb/sdwan/<nod>/
//!     sdw*.conf    WireGuard:s konfiguration (bara root)
//!     config.json  agentens inställningar
//!     agent.pid    agentens pid
//!     state.json   mätvärdena och valen
//!     log          bytena
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::frr::iface_name_ok;
use crate::model::{Node, NodeId, Topology};
use crate::vpn::Keypair;

pub mod agent;
pub mod show;
#[cfg(test)]
mod tests;

pub const RUN_DIR: &str = "/run/natlabb/sdwan";
/// Argumentet till `natlabb` för agenten.
pub const COMMAND: &str = "sdwan-agent";
pub const WG_SETUP_NAME: &str = "natlabb-sdwan-wg";
pub const START_NAME: &str = "natlabb-sdwan-start";
pub const DOWN_NAME: &str = "natlabb-sdwan-down";
pub const SHOW_NAME: &str = "natlabb-sdwan-show";

/// Första märket och tabellen (en per klass).
pub const BASE: u32 = 5000;
/// Första prioriteten i `ip rule`.
pub const PRIO: u32 = 900;
pub const MAX_MEMBERS: usize = 8;
pub const MAX_COLOURS: usize = 4;
pub const MAX_CLASSES: usize = 8;
pub const MAX_PREFIXES: usize = 16;
/// Första porten för tunnlarna: `PORT + 4 * motpartens plats + färgens`.
pub const PORT: u16 = 51900;
/// Porten som mätpaketen går till, inne i tunneln.
pub const PROBE_PORT: u16 = 7999;
/// Tunnlarnas MTU.
pub const MTU: u16 = 1420;
pub const TABLE: &str = "natlabb_sdwan";

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

/// Ett underlag: en förbindelse ut från medlemmen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Underlay {
    /// Transportens namn. Tunnlar byggs mellan samma färg.
    pub colour: String,
    /// Gränssnittet, t.ex. `eth1`.
    pub iface: String,
    /// Nästa hopp mot de andra medlemmarna. Tomt = vanlig routing.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
}

/// Ett kontor i SD-WAN-nätet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Member {
    pub node: NodeId,
    #[serde(default)]
    pub underlays: Vec<Underlay>,
    /// Näten bakom kontoret. Tomt = routerns egna nät utom underlagen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prefixes: Vec<String>,
}

/// En programklass med sina krav. Tomma villkor matchar allt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Class {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dscp: Option<u8>,
    /// `tcp`, `udp`, `icmp` eller tomt.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    /// Port (käll- eller målport), 0 = alla.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port_to: u16,
    /// Nät som källan eller målet ska ligga i.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub net: String,
    /// Högsta förlust i procent.
    pub loss: u16,
    /// Högsta fördröjning i ett håll (ms).
    pub latency: u16,
    /// Högsta jitter (ms).
    pub jitter: u16,
    /// Den färg som föredras. Tom = den första.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefer: String,
    /// Dela lasten mellan alla vägar som uppfyller kraven.
    #[serde(default, skip_serializing_if = "is_false")]
    pub share: bool,
}

/// SD-WAN-nätet i ritningen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Sdwan {
    #[serde(default)]
    pub members: Vec<Member>,
    /// Navet. Utan nav har alla tunnlar till alla.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<NodeId>,
    /// Klasserna i ordning; den sista fångar resten. Tomt = standardklasserna.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<Class>,
}

fn class(name: &str, dscp: Option<u8>, loss: u16, latency: u16, jitter: u16) -> Class {
    Class {
        name: name.into(),
        dscp,
        loss,
        latency,
        jitter,
        ..Class::default()
    }
}

/// Standardklasserna: samtal (EF), video (AF41), affärssystem (AF21) och resten.
pub fn default_classes() -> Vec<Class> {
    vec![
        class("Samtal", Some(46), 1, 150, 30),
        class("Video", Some(34), 2, 200, 50),
        class("Affärssystem", Some(18), 2, 200, 100),
        class("Övrigt", None, 5, 400, 200),
    ]
}

impl Sdwan {
    /// Klasserna som gäller.
    pub fn classes(&self) -> Vec<Class> {
        if self.classes.is_empty() {
            default_classes()
        } else {
            self.classes.iter().take(MAX_CLASSES).cloned().collect()
        }
    }

    pub fn member(&self, node: NodeId) -> Option<&Member> {
        self.members.iter().find(|m| m.node == node)
    }

    /// Tar bort en nod ur nätet.
    pub fn forget(&mut self, node: NodeId) {
        self.members.retain(|m| m.node != node);
        if self.hub == Some(node) {
            self.hub = None;
        }
    }
}

/// Klassen som ett paket får: `(tcp/udp/icmp, käll- och målport, DSCP, källa, mål)`.
pub fn classify(
    classes: &[Class],
    proto: &str,
    ports: (Option<u16>, Option<u16>),
    dscp: Option<u8>,
    src: Option<Ipv4Addr>,
    dst: Ipv4Addr,
) -> usize {
    let within =
        |net: &str, ip: Ipv4Addr| crate::gre::parse_cidr(net).is_some_and(|(n, len)| in_net((n, len), ip));
    classes
        .iter()
        .position(|c| {
            c.dscp.is_none_or(|d| dscp == Some(d))
                && (c.proto.is_empty() || c.proto == proto)
                && (c.port == 0 || {
                    let last = c.port_to.max(c.port);
                    [ports.0, ports.1]
                        .into_iter()
                        .flatten()
                        .any(|p| (c.port..=last).contains(&p))
                })
                && (c.net.is_empty() || within(&c.net, dst) || src.is_some_and(|s| within(&c.net, s)))
        })
        .unwrap_or(classes.len().saturating_sub(1))
}

pub fn in_net((net, len): (Ipv4Addr, u8), ip: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(net) & mask == u32::from(ip) & mask
}

fn overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let len = a.1.min(b.1);
    in_net((a.0, len), b.0)
}

// ------------------------------------------------------------ det byggda

/// Ett underlag som går att bygga.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Under {
    /// Färgens plats i [`Built::colours`].
    pub colour: usize,
    pub iface: String,
    pub local: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Office {
    pub node: NodeId,
    pub name: String,
    pub unders: Vec<Under>,
    pub prefixes: Vec<(Ipv4Addr, u8)>,
}

/// Ena änden av en tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct End {
    /// Medlemmens plats i [`Built::offices`].
    pub office: usize,
    /// Adressen i underlaget.
    pub underlay: Ipv4Addr,
    /// Adressen inne i tunneln (`/31`).
    pub inner: Ipv4Addr,
    pub iface: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tun {
    pub colour: usize,
    pub a: End,
    pub b: End,
}

/// Nätet så som det byggs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub colours: Vec<String>,
    pub offices: Vec<Office>,
    pub hub: Option<usize>,
    pub classes: Vec<Class>,
    pub tunnels: Vec<Tun>,
}

/// En tunnel sedd från en medlem: motparten, färgen och de båda ändarna.
#[derive(Clone, Copy, Debug)]
pub struct Side<'a> {
    pub peer: usize,
    pub colour: usize,
    pub own: &'a End,
    pub other: &'a End,
}

impl Built {
    pub fn office_of(&self, node: NodeId) -> Option<usize> {
        self.offices.iter().position(|o| o.node == node)
    }

    /// Medlemmens tunnlar, i ordning efter motpart och färg.
    pub fn sides(&self, office: usize) -> Vec<Side<'_>> {
        let mut out: Vec<Side> = self
            .tunnels
            .iter()
            .filter_map(|t| {
                let (own, other) = if t.a.office == office {
                    (&t.a, &t.b)
                } else if t.b.office == office {
                    (&t.b, &t.a)
                } else {
                    return None;
                };
                Some(Side {
                    peer: other.office,
                    colour: t.colour,
                    own,
                    other,
                })
            })
            .collect();
        out.sort_by_key(|s| (s.peer, s.colour));
        out
    }

    /// De motparter medlemmen har tunnlar till.
    pub fn peers(&self, office: usize) -> Vec<usize> {
        let mut p: Vec<usize> = self.sides(office).iter().map(|s| s.peer).collect();
        p.dedup();
        p
    }

    /// Näten som nås genom motparten `peer`: hos navet och i ett fullt nät
    /// motpartens, hos ett kontor alla andras.
    pub fn behind(&self, office: usize, peer: usize) -> Vec<(Ipv4Addr, u8)> {
        let spoke = self.hub.is_some_and(|h| h != office);
        self.offices
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != office && (spoke || *i == peer))
            .flat_map(|(_, o)| o.prefixes.iter().copied())
            .collect()
    }

    /// Färgen som klassen föredrar.
    pub fn preferred(&self, class: usize) -> usize {
        self.classes
            .get(class)
            .and_then(|c| self.colours.iter().position(|x| *x == c.prefer.trim()))
            .unwrap_or(0)
    }

    /// Tunneln mot `peer` som används när inget är mätt: den föredragna färgen
    /// om den finns, annars den första.
    pub fn default_side(&self, office: usize, peer: usize, class: usize) -> Option<Side<'_>> {
        let prefer = self.preferred(class);
        let sides = self.sides(office);
        sides
            .iter()
            .find(|s| s.peer == peer && s.colour == prefer)
            .or_else(|| sides.iter().find(|s| s.peer == peer))
            .copied()
    }
}

/// Adresserna och näten på routerns kablar (och VLAN-undergränssnitt).
fn lan_prefixes(t: &Topology, n: &Node, unders: &[Under]) -> Vec<(Ipv4Addr, u8)> {
    let mut out = BTreeSet::new();
    for (name, _, addrs) in crate::vrf::ifaces(t, n) {
        if unders.iter().any(|u| u.iface == name) {
            continue;
        }
        for a in addrs {
            if let Some((ip, len)) = crate::gre::parse_cidr(&a)
                && len < 32
            {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                out.insert((Ipv4Addr::from(u32::from(ip) & mask), len));
            }
        }
    }
    out.into_iter().take(MAX_PREFIXES).collect()
}

/// Kan noden vara medlem?
pub fn capable(n: &Node) -> bool {
    n.kind == crate::model::NodeKind::Router && n.creates_netns()
}

/// Det som går att bygga. `None` när nätet saknas eller har för få medlemmar.
pub fn build(t: &Topology) -> Option<Built> {
    let s = t.sdwan.as_ref()?;
    // Delade labb byggs inte alls: tunnlarnas nycklar kan inte delas.
    if crate::machines::used(t) || t.here.is_some() {
        return None;
    }
    let mut colours: Vec<String> = Vec::new();
    let mut offices: Vec<Office> = Vec::new();
    for m in &s.members {
        let Some(n) = t.node(m.node).filter(|n| capable(n)) else {
            continue;
        };
        if offices.len() == MAX_MEMBERS || offices.iter().any(|o| o.node == n.id) {
            continue;
        }
        let mut unders: Vec<Under> = Vec::new();
        for u in &m.underlays {
            let colour = u.colour.trim();
            if !colour_ok(colour) || unders.len() == MAX_COLOURS {
                continue;
            }
            let Some((iface, local)) = crate::gre::underlay(t, n, &u.iface) else {
                continue;
            };
            let index = match colours.iter().position(|c| c == colour) {
                Some(i) => i,
                None if colours.len() < MAX_COLOURS => {
                    colours.push(colour.to_string());
                    colours.len() - 1
                }
                None => continue,
            };
            if unders.iter().any(|x| x.colour == index || x.local == local) {
                continue;
            }
            unders.push(Under {
                colour: index,
                iface,
                local,
                gateway: u.gateway.trim().parse().ok(),
            });
        }
        if unders.is_empty() {
            continue;
        }
        let prefixes = if m.prefixes.is_empty() {
            lan_prefixes(t, n, &unders)
        } else {
            m.prefixes
                .iter()
                .filter_map(|p| crate::gre::parse_cidr(p))
                .map(|(ip, len)| {
                    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                    (Ipv4Addr::from(u32::from(ip) & mask), len)
                })
                .take(MAX_PREFIXES)
                .collect()
        };
        offices.push(Office {
            node: n.id,
            name: n.name.clone(),
            unders,
            prefixes,
        });
    }
    if offices.len() < 2 {
        return None;
    }
    let hub = s.hub.and_then(|h| offices.iter().position(|o| o.node == h));
    let mut tunnels = Vec::new();
    let mut pair = 0u8;
    for i in 0..offices.len() {
        for j in i + 1..offices.len() {
            if hub.is_some_and(|h| h != i && h != j) {
                continue;
            }
            for (c, _) in colours.iter().enumerate() {
                let find = |o: &Office| o.unders.iter().find(|u| u.colour == c).map(|u| u.local);
                let (Some(la), Some(lb)) = (find(&offices[i]), find(&offices[j])) else {
                    continue;
                };
                // Samma adress i båda ändar går inte.
                if la == lb {
                    continue;
                }
                let end = |me: usize, other: usize, local, low: u8| End {
                    office: me,
                    underlay: local,
                    inner: Ipv4Addr::new(100, 100, c as u8, pair * 2 + low),
                    // Eget kontor först: wireguard-go delar styrsocket
                    // mellan namnrymderna, så namnet får inte finnas i två routrar.
                    iface: format!("sdw{me}{other}{c}"),
                    port: PORT + 4 * other as u16 + c as u16,
                };
                tunnels.push(Tun {
                    colour: c,
                    a: end(i, j, la, 0),
                    b: end(j, i, lb, 1),
                });
            }
            pair += 1;
        }
    }
    if tunnels.is_empty() {
        return None;
    }
    Some(Built {
        colours,
        offices,
        hub,
        classes: s.classes(),
        tunnels,
    })
}

/// Ett namn på en färg: bokstäver, siffror, `-` och `_`.
pub fn colour_ok(c: &str) -> bool {
    !c.is_empty() && c.len() <= 16 && c.chars().all(|x| x.is_alphanumeric() || x == '-' || x == '_')
}

/// Klassnamnet får stå i utskrifter och loggar.
pub fn class_name_ok(c: &str) -> bool {
    !c.is_empty() && c.chars().count() <= 24 && c.chars().all(|x| x.is_alphanumeric() || " -_".contains(x))
}

// ------------------------------------------------------------ kontroll

/// Problem i ritningen: `(fel, nod, text)`.
pub fn problems(t: &Topology) -> Vec<(bool, Option<NodeId>, String)> {
    let Some(s) = &t.sdwan else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if crate::machines::used(t) {
        out.push((
            true,
            None,
            "SD-WAN stöds inte i delade labb (flera datorer): tunnlarnas nycklar kan inte delas. Inget SD-WAN byggs."
                .to_string(),
        ));
        return out;
    }
    let name = |id: NodeId| t.node(id).map_or_else(|| "?".to_string(), |n| n.name.clone());
    let mut members = 0;
    for m in &s.members {
        let Some(n) = t.node(m.node) else {
            out.push((false, None, "SD-WAN har en medlem som inte finns längre.".into()));
            continue;
        };
        let nm = &n.name;
        if !capable(n) {
            out.push((
                false,
                Some(n.id),
                format!("{nm} är ingen router, så den kan inte vara med i SD-WAN."),
            ));
            continue;
        }
        members += 1;
        if !n.ns.forwarding {
            out.push((
                false,
                Some(n.id),
                format!(
                    "{nm} är med i SD-WAN men vidarebefordrar inte IP-trafik, så näten bakom den nås inte."
                ),
            ));
        }
        if m.underlays.is_empty() {
            out.push((
                false,
                Some(n.id),
                format!("{nm} har inget underlag i SD-WAN. Lägg till en förbindelse."),
            ));
        }
        if m.underlays.len() > MAX_COLOURS {
            out.push((
                false,
                Some(n.id),
                format!("{nm} har fler än {MAX_COLOURS} underlag; bara de första byggs."),
            ));
        }
        let mut seen = BTreeSet::new();
        for u in &m.underlays {
            let colour = u.colour.trim();
            if !colour_ok(colour) {
                out.push((
                    false,
                    Some(n.id),
                    format!("Färgen \"{colour}\" i {nm} ska vara högst 16 bokstäver, siffror, - eller _."),
                ));
                continue;
            }
            if !seen.insert(colour.to_string()) {
                out.push((
                    false,
                    Some(n.id),
                    format!("{nm} har två underlag med färgen {colour}."),
                ));
            }
            if crate::gre::underlay(t, n, &u.iface).is_none() {
                out.push((
                    false,
                    Some(n.id),
                    format!(
                        "Underlaget {colour} i {nm} behöver ett gränssnitt med en fast IPv4-adress (\"{}\" har ingen).",
                        u.iface
                    ),
                ));
            }
            if !u.gateway.trim().is_empty() && u.gateway.trim().parse::<Ipv4Addr>().is_err() {
                out.push((
                    false,
                    Some(n.id),
                    format!("Gatewayen för {colour} i {nm} är ingen IPv4-adress."),
                ));
            }
        }
        for p in &m.prefixes {
            if crate::gre::parse_cidr(p).is_none() {
                out.push((
                    false,
                    Some(n.id),
                    format!("\"{p}\" i {nm} är inget nät (t.ex. 10.1.0.0/24)."),
                ));
            }
        }
        if !n.ns.routing.is_empty() {
            out.push((
                false,
                Some(n.id),
                format!(
                    "{nm} kör routingprotokoll. SD-WAN:s klassrutter går före för trafik till de andra \
                     kontorens nät."
                ),
            ));
        }
        if !crate::vrf::tables(n).is_empty() || crate::evpn::of(n).is_some() || crate::mpls::of(n).is_some() {
            out.push((
                true,
                Some(n.id),
                format!(
                    "{nm} har VRF, EVPN eller MPLS, som inte går att kombinera med SD-WAN i samma router."
                ),
            ));
        }
    }
    if s.members.len() > MAX_MEMBERS {
        out.push((
            false,
            None,
            format!("SD-WAN har fler än {MAX_MEMBERS} medlemmar; bara de första byggs."),
        ));
    }
    if members < 2 {
        out.push((false, None, "SD-WAN behöver minst två routrar.".into()));
    }
    if let Some(h) = s.hub
        && s.member(h).is_none()
    {
        out.push((
            false,
            None,
            format!(
                "Navet {} är inte med i SD-WAN, så alla får tunnlar till alla.",
                name(h)
            ),
        ));
    }
    let classes = s.classes();
    let mut names = BTreeSet::new();
    for c in &classes {
        if !class_name_ok(&c.name) || !names.insert(c.name.clone()) {
            out.push((
                false,
                None,
                format!(
                    "Klassnamnet \"{}\" är tomt, för långt eller används två gånger.",
                    c.name
                ),
            ));
        }
        if !matches!(c.proto.as_str(), "" | "tcp" | "udp" | "icmp") {
            out.push((
                false,
                None,
                format!(
                    "Klassen {}: protokollet ska vara tcp, udp, icmp eller tomt.",
                    c.name
                ),
            ));
        }
        if c.port != 0 && !matches!(c.proto.as_str(), "tcp" | "udp") {
            out.push((
                false,
                None,
                format!("Klassen {}: en port kräver protokollet tcp eller udp.", c.name),
            ));
        }
        if c.dscp.is_some_and(|d| d > 63) || (!c.net.is_empty() && crate::gre::parse_cidr(&c.net).is_none()) {
            out.push((
                false,
                None,
                format!(
                    "Klassen {}: DSCP är 0-63 och nätet skrivs som 10.0.0.0/24.",
                    c.name
                ),
            ));
        }
    }
    if let Some(last) = classes.last()
        && (last.dscp.is_some() || !last.proto.is_empty() || !last.net.is_empty())
    {
        out.push((
            false,
            None,
            format!(
                "Den sista klassen ({}) ska vara utan villkor: den fångar resten.",
                last.name
            ),
        ));
    }
    let Some(b) = build(t) else {
        if members >= 2 {
            out.push((
                false,
                None,
                "Inga SD-WAN-tunnlar kan byggas: kontoren behöver underlag med samma färg.".into(),
            ));
        }
        return out;
    };
    for c in &classes {
        if !c.prefer.trim().is_empty() && !b.colours.iter().any(|x| x == c.prefer.trim()) {
            out.push((
                false,
                None,
                format!(
                    "Klassen {} föredrar {} men inget underlag heter så.",
                    c.name, c.prefer
                ),
            ));
        }
    }
    // Färger som bara en ände har, och kontor utan tunnel.
    for (i, o) in b.offices.iter().enumerate() {
        for u in &o.unders {
            let colour = &b.colours[u.colour];
            let lonely = !b.sides(i).iter().any(|s| s.colour == u.colour);
            if lonely {
                out.push((
                    false,
                    Some(o.node),
                    format!(
                        "Underlaget {colour} i {} har ingen motpart med samma färg.",
                        o.name
                    ),
                ));
            }
        }
        if b.sides(i).is_empty() {
            out.push((
                false,
                Some(o.node),
                format!("{} får ingen SD-WAN-tunnel.", o.name),
            ));
        }
        if o.prefixes.is_empty() {
            out.push((
                false,
                Some(o.node),
                format!("{} har inga nät bakom sig att nå.", o.name),
            ));
        }
        if let Some(n) = t.node(o.node)
            && n.ns.policy.iter().any(|r| r.enabled)
        {
            out.push((
                false,
                Some(o.node),
                format!(
                    "{} har policyregler. SD-WAN går före dem för trafik till de andra kontorens nät.",
                    o.name
                ),
            ));
        }
    }
    // Överlappande nät.
    for i in 0..b.offices.len() {
        for j in i + 1..b.offices.len() {
            for &p in &b.offices[i].prefixes {
                if let Some(q) = b.offices[j].prefixes.iter().find(|&&q| overlap(p, q)) {
                    out.push((
                        true,
                        Some(b.offices[j].node),
                        format!(
                            "Näten {}/{} i {} och {}/{} i {} överlappar, så trafiken går inte att styra.",
                            p.0, p.1, b.offices[i].name, q.0, q.1, b.offices[j].name
                        ),
                    ));
                }
            }
        }
    }
    let tunnel_net = (Ipv4Addr::new(100, 100, 0, 0), 16);
    for o in &b.offices {
        if o.prefixes.iter().any(|&p| overlap(p, tunnel_net)) {
            out.push((
                true,
                Some(o.node),
                format!(
                    "Näten i {} överlappar tunnlarnas adresser 100.100.0.0/16.",
                    o.name
                ),
            ));
        }
        for u in &o.unders {
            for other in &b.offices {
                if other.prefixes.iter().any(|&p| in_net(p, u.local)) {
                    out.push((
                        true,
                        Some(o.node),
                        format!(
                            "Underlagets adress {} i {} ligger i ett nät bakom {}: tunneln skulle gå genom sig själv.",
                            u.local, o.name, other.name
                        ),
                    ));
                }
            }
        }
    }
    // Underlag som inte nås: olika delnät utan gateway och utan rutt.
    for tun in &b.tunnels {
        for (from, to) in [(&tun.a, &tun.b), (&tun.b, &tun.a)] {
            let office = &b.offices[from.office];
            let Some(n) = t.node(office.node) else { continue };
            let Some(u) = office.unders.iter().find(|u| u.colour == tun.colour) else {
                continue;
            };
            let direct = crate::vrf::ifaces(t, n)
                .into_iter()
                .filter(|x| x.0 == u.iface)
                .flat_map(|x| x.2)
                .filter_map(|a| crate::gre::parse_cidr(&a))
                .any(|net| in_net(net, to.underlay));
            let routed =
                n.ns.routes
                    .iter()
                    .any(|r| crate::gre::parse_cidr(&r.dest).is_some_and(|net| in_net(net, to.underlay)));
            let other_means =
                !n.ns.gateway.trim().is_empty() || !n.ns.routing.is_empty() || crate::wan::enabled(n);
            if u.gateway.is_none() && !direct && !routed && !other_means {
                out.push((
                    false,
                    Some(n.id),
                    format!(
                        "{} når inte {} i underlaget {}. Ange en gateway för underlaget eller en rutt.",
                        n.name, to.underlay, b.colours[tun.colour]
                    ),
                ));
            }
        }
    }
    let missing = |p: &str| crate::deps::find_in_path(p).is_none();
    if missing("wg") {
        out.push((
            false,
            None,
            "wireguard-tools är inte installerat på den här datorn, så inga SD-WAN-tunnlar kan byggas."
                .into(),
        ));
    }
    out
}

// ------------------------------------------------------------ planen

fn words(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` en nods katalog?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Är `s` namnet på en tunnel (`sdwKMF`: kontor, motpart, färg)?
pub fn iface_ok(s: &str) -> bool {
    s.strip_prefix("sdw")
        .is_some_and(|r| r.len() == 3 && r.bytes().all(|b| b.is_ascii_digit()))
}

/// `$1` katalogen, `$2` konfigurationen (base64), `$3` gränssnittet, `$4` adressen.
pub fn wg_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: en SD-WAN-tunnel (WireGuard).
set -e
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
# Filen har den privata nyckeln och behövs bara tills tunneln är inställd.
trap 'r=$?; rm -f "$d/$3.conf"; [ "$r" = 0 ] || rmdir "$d" "${d%/*}" 2>/dev/null; exit "$r"' EXIT
(umask 077; printf '%s' "$2" | base64 -d > "$d/$3.conf")
ip link add dev "$3" type wireguard 2>/dev/null || wireguard-go "$3"
wg setconf "$3" "$d/$3.conf"
ip addr add "$4" dev "$3"
ip link set dev "$3" mtu 1420 up
"#
}

/// `$1` katalogen, `$2` programmet, `$3` inställningarna (base64).
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar SD-WAN-agenten i routerns namnrymd.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
printf '%s' "$3" | base64 -d > "$d/config.json"
rm -f "$d/agent.pid" "$d/state.json"
setsid "$2" sdwan-agent "$d" < "$d/config.json" >> "$d/log" 2>&1 &
i=0
while [ ! -s "$d/agent.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: SD-WAN-agenten startade inte" >&2
        exit 1
    fi
    sleep 0.1
done
"#
}

/// Stoppar agenten och tar bort tunnlarna, reglerna och tabellerna. `$1` katalogen.
pub fn down_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: river SD-WAN i routerns namnrymd.
d="$1"
pid=$(cat "$d/agent.pid" 2>/dev/null)
case "$pid" in
    ""|*[!0-9]*) ;;
    *)
        if tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q " sdwan-agent $d "; then
            kill -TERM "$pid" 2>/dev/null
            i=0
            while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 50 ]; do
                i=$((i + 1))
                sleep 0.1
            done
        fi
        ;;
esac
for i in 0 1 2 3 4 5 6 7; do
    ip rule del priority $((900 + i)) 2>/dev/null
    ip route flush table $((5000 + i)) 2>/dev/null
done
nft delete table inet natlabb_sdwan 2>/dev/null
for l in $(ls /sys/class/net 2>/dev/null) $(ip -o link show type wireguard 2>/dev/null | cut -d: -f2); do
    case "$l" in
        sdw[0-9][0-9][0-9]) ip link del dev "$l" 2>/dev/null ;;
    esac
done
rm -rf "$d"
rmdir "${d%/*}" 2>/dev/null
exit 0
"#
}

/// `$1` katalogen.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser SD-WAN-agentens läge.
d="$1"
cat "$d/state.json" 2>/dev/null
echo
echo "--- logg ---"
tail -n 40 "$d/log" 2>/dev/null || true
"#
}

fn script_argv(script: &str, name: &str, args: &[String]) -> Vec<String> {
    let mut a = words(&["sh", "-c", script, name]);
    a.extend(args.iter().cloned());
    a
}

pub fn down_argv(node: &str) -> Vec<String> {
    script_argv(down_script(), DOWN_NAME, &[node_dir(node)])
}

pub fn show_argv(node: &str) -> Vec<String> {
    script_argv(show_script(), SHOW_NAME, &[node_dir(node)])
}

/// nftables: märker trafik till de andra kontorens nät efter klass.
pub fn nft_script(b: &Built, office: usize) -> String {
    let mut remote = BTreeSet::new();
    for p in b.peers(office) {
        remote.extend(b.behind(office, p));
    }
    let set = remote
        .iter()
        .map(|(a, l)| format!("{a}/{l}"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut s = format!("add table inet {TABLE}\nflush table inet {TABLE}\ntable inet {TABLE} {{\n");
    s.push_str(&format!(
        "  set remote {{\n    type ipv4_addr\n    flags interval\n    auto-merge\n    elements = {{ {set} }}\n  }}\n"
    ));
    s.push_str("  chain classify {\n");
    for (i, c) in b.classes.iter().enumerate() {
        let mark = BASE + i as u32;
        let mut base = Vec::new();
        if let Some(d) = c.dscp.filter(|d| *d <= 63) {
            base.push(format!("ip dscp {d}"));
        }
        let ports = (c.port != 0 && matches!(c.proto.as_str(), "tcp" | "udp")).then(|| {
            if c.port_to > c.port {
                format!("{}-{}", c.port, c.port_to)
            } else {
                c.port.to_string()
            }
        });
        if ports.is_none() && matches!(c.proto.as_str(), "tcp" | "udp" | "icmp") {
            base.push(format!("meta l4proto {}", c.proto));
        }
        let port_alts: Vec<String> = match &ports {
            Some(p) => vec![format!("{} sport {p}", c.proto), format!("{} dport {p}", c.proto)],
            None => vec![String::new()],
        };
        let net_alts: Vec<String> = match crate::gre::parse_cidr(&c.net) {
            Some((a, l)) => vec![format!("ip saddr {a}/{l}"), format!("ip daddr {a}/{l}")],
            None => vec![String::new()],
        };
        for port in &port_alts {
            for net in &net_alts {
                let mut cond = base.clone();
                cond.extend([port, net].into_iter().filter(|x| !x.is_empty()).cloned());
                let cond = cond.join(" ");
                let sep = if cond.is_empty() { "" } else { " " };
                s.push_str(&format!("    {cond}{sep}meta mark set {mark} return\n"));
            }
        }
    }
    s.push_str("  }\n");
    for (chain, hook) in [
        ("prerouting", "type filter hook prerouting priority -130"),
        ("output", "type route hook output priority -130"),
    ] {
        s.push_str(&format!(
            "  chain {chain} {{\n    {hook}; policy accept;\n    ip daddr @remote jump classify\n  }}\n"
        ));
    }
    s.push_str(
        "  chain forward {\n    type filter hook forward priority mangle; policy accept;\n    \
         oifname \"sdw*\" tcp flags syn tcp option maxseg size set rt mtu\n  }\n}\n",
    );
    s
}

/// Argumentet till agenten för medlemmen `office`.
pub fn agent_config(b: &Built, office: usize) -> agent::Config {
    let peers: Vec<agent::Peer> = b
        .peers(office)
        .into_iter()
        .map(|p| agent::Peer {
            name: b.offices[p].name.clone(),
            prefixes: b
                .behind(office, p)
                .iter()
                .map(|(a, l)| format!("{a}/{l}"))
                .collect(),
            tunnels: b
                .sides(office)
                .iter()
                .filter(|s| s.peer == p)
                .map(|s| agent::TunnelConf {
                    colour: b.colours[s.colour].clone(),
                    iface: s.own.iface.clone(),
                    local: s.own.inner,
                    remote: s.other.inner,
                })
                .collect(),
        })
        .collect();
    agent::Config {
        node: b.offices[office].name.clone(),
        peers,
        classes: b
            .classes
            .iter()
            .map(|c| agent::ClassConf {
                name: c.name.clone(),
                loss: c.loss,
                latency: c.latency,
                jitter: c.jitter,
                prefer: c.prefer.trim().to_string(),
                share: c.share,
            })
            .collect(),
    }
}

/// Nycklar för alla medlemmar; `None` utan wireguard-tools.
pub fn keys(b: &Built) -> Option<BTreeMap<usize, Keypair>> {
    (0..b.offices.len())
        .map(|i| Some((i, crate::vpn::keypair()?)))
        .collect()
}

fn wg_conf(private: &str, port: u16, public: &str, endpoint: String) -> String {
    format!(
        "[Interface]\nPrivateKey = {private}\nListenPort = {port}\n\n[Peer]\nPublicKey = {public}\n\
         Endpoint = {endpoint}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"
    )
}

/// Kommandona (utan `ip netns exec`) för medlemmen `office`. `exe` är
/// programmet självt, som startar agenten.
pub fn plan_argv(b: &Built, office: usize, keys: &BTreeMap<usize, Keypair>, exe: &str) -> Vec<Vec<String>> {
    let sides = b.sides(office);
    if sides.is_empty() {
        return Vec::new();
    }
    let dir = node_dir(&b.offices[office].name);
    let mut out = vec![words(&[
        "sysctl",
        "-w",
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.default.rp_filter=0",
        "net.ipv4.fib_multipath_hash_policy=1",
    ])];
    // Värdrutter till de andra ändarna genom underlagets gateway.
    for s in &sides {
        let under = b.offices[office].unders.iter().find(|u| u.colour == s.colour);
        if let Some((u, gw)) = under.and_then(|u| Some((u, u.gateway?))) {
            out.push(words(&[
                "ip",
                "route",
                "replace",
                &format!("{}/32", s.other.underlay),
                "via",
                &gw.to_string(),
                "dev",
                &u.iface,
            ]));
        }
    }
    for s in &sides {
        let (Some(own), Some(peer)) = (keys.get(&office), keys.get(&s.peer)) else {
            continue;
        };
        let conf = wg_conf(
            &own.private,
            s.own.port,
            &peer.public,
            format!("{}:{}", s.other.underlay, s.other.port),
        );
        out.push(script_argv(
            wg_setup_script(),
            WG_SETUP_NAME,
            &[
                dir.clone(),
                crate::services::base64(&conf),
                s.own.iface.clone(),
                format!("{}/31", s.own.inner),
            ],
        ));
    }
    out.push(words(&["nft", &nft_script(b, office)]));
    for (class, _) in b.classes.iter().enumerate() {
        let table = (BASE + class as u32).to_string();
        for p in b.peers(office) {
            let Some(side) = b.default_side(office, p, class) else {
                continue;
            };
            for (a, l) in b.behind(office, p) {
                out.push(words(&[
                    "ip",
                    "route",
                    "replace",
                    &format!("{a}/{l}"),
                    "dev",
                    &side.own.iface,
                    "table",
                    &table,
                ]));
            }
        }
        out.push(words(&[
            "ip",
            "rule",
            "add",
            "priority",
            &(PRIO + class as u32).to_string(),
            "fwmark",
            &table,
            "table",
            &table,
        ]));
    }
    let config = serde_json::to_string(&agent_config(b, office)).unwrap_or_default();
    out.push(script_argv(
        start_script(),
        START_NAME,
        &[dir, exe.to_string(), crate::services::base64(&config)],
    ));
    out
}

/// Raden förhandsgranskningen visar när agenten startas.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == start_script() => {
            Some(format!("startar SD-WAN-agenten på {ns}"))
        }
        _ => None,
    }
}

/// Har ritningen ett SD-WAN som går att bygga på den här noden?
pub fn member_node(t: &Topology, id: NodeId) -> bool {
    t.sdwan.as_ref().is_some_and(|s| s.member(id).is_some())
}
