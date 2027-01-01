//! Redundant gateway med HSRP (Cisco), version 1 och 2, IPv4.
//!
//! FRR och keepalived har inte HSRP, så Nätlabb kör en egen liten tjänst,
//! `natlabb hsrp-vakt` ([`daemon`]), en per router. Den pratar HSRP med vanliga
//! UDP-uttag (port 1985, 224.0.0.2 för version 1 och 224.0.0.102 för version 2,
//! TTL 1). Den virtuella MAC-adressen (`0000.0c07.acXX` eller `0000.0c9f.fXXX`)
//! sitter på ett macvlan-gränssnitt `hsrpN` som planen skapar. Bara den aktiva
//! routern har gränssnittet påslaget med den virtuella adressen; kärnan
//! annonserar den då själv (`arp_notify`).
//!
//! ```text
//! /run/natlabb/hsrp/<nod>/
//!     config.json   grupperna
//!     pid           tjänstens pid
//!     state.json    läget, för liveinfon
//!     log           tillståndsbyten och fel
//! ```
//!
//! Brandväggsregler som väljer på gränssnittet ser trafiken till den virtuella
//! adressen komma in på `hsrpN`, inte på det riktiga gränssnittet.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::frr::{iface_name_ok, interfaces};
use crate::model::{Node, NodeId, Topology};
use crate::services::base64;

pub mod daemon;
pub mod proto;

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "hsrp-vakt";
/// Mappen för nodernas kataloger.
pub const RUN_DIR: &str = "/run/natlabb/hsrp";
/// `$0` i skriptet som skriver konfigurationen. Den kan ha lösenord och visas
/// därför aldrig.
pub const SETUP_NAME: &str = "natlabb-hsrp-hemlig";
pub const DEFAULT_PRIORITY: u8 = 100;
pub const DEFAULT_HELLO: u16 = 3;
pub const DEFAULT_HOLD: u16 = 10;
/// Standardlösenordet i HSRP, i klartext.
pub const DEFAULT_AUTH: &str = "cisco";
pub const DEFAULT_DECREMENT: u8 = 10;
/// Högst så många grupper i en nod.
pub const MAX_GROUPS: usize = 32;
pub const MAX_TRACKS: usize = 8;

fn no(v: &bool) -> bool {
    !*v
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

fn default_priority() -> u8 {
    DEFAULT_PRIORITY
}

fn default_decrement() -> u8 {
    DEFAULT_DECREMENT
}

/// En HSRP-grupp på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct HsrpGroup {
    /// Gränssnittet, t.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// Gruppnumret: 0-255 i version 1, 0-4095 i version 2.
    pub group: u16,
    /// Version 2 i stället för 1.
    #[serde(skip_serializing_if = "no")]
    pub v2: bool,
    /// Den virtuella adressen med prefix, t.ex. `10.0.0.254/24`.
    pub address: String,
    /// 0-255, högst vinner.
    pub priority: u8,
    /// Ta över från en aktiv router med lägre prioritet.
    #[serde(skip_serializing_if = "no")]
    pub preempt: bool,
    /// Sekunder innan en router tar över med `preempt`.
    #[serde(skip_serializing_if = "is_zero")]
    pub preempt_delay: u16,
    /// Sekunder mellan hello. 0 = 3.
    #[serde(skip_serializing_if = "is_zero")]
    pub hello: u16,
    /// Sekunder utan hello innan grannen räknas borta. 0 = 10.
    #[serde(skip_serializing_if = "is_zero")]
    pub hold: u16,
    /// Lösenord i klartext, högst 8 tecken. Tomt = `cisco`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// Gränssnitt att bevaka.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub track: Vec<Track>,
}

/// Ett bevakat gränssnitt: går det ner sjunker prioriteten.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Track {
    pub iface: String,
    #[serde(default = "default_decrement")]
    pub decrement: u8,
}

impl Default for HsrpGroup {
    fn default() -> Self {
        HsrpGroup {
            iface: "eth0".into(),
            group: 0,
            v2: false,
            address: String::new(),
            priority: default_priority(),
            preempt: false,
            preempt_delay: 0,
            hello: 0,
            hold: 0,
            password: String::new(),
            track: Vec::new(),
        }
    }
}

impl HsrpGroup {
    pub fn hello_secs(&self) -> u16 {
        if self.hello == 0 {
            DEFAULT_HELLO
        } else {
            self.hello
        }
    }

    pub fn hold_secs(&self) -> u16 {
        if self.hold == 0 { DEFAULT_HOLD } else { self.hold }
    }

    pub fn auth(&self) -> &str {
        if self.password.is_empty() {
            DEFAULT_AUTH
        } else {
            &self.password
        }
    }

    pub fn max_group(&self) -> u16 {
        if self.v2 { 4095 } else { 255 }
    }

    /// Den virtuella MAC-adressen.
    pub fn mac(&self) -> [u8; 6] {
        virtual_mac(self.v2, self.group)
    }
}

/// `00:00:0c:07:ac:XX` (version 1) eller `00:00:0c:9f:fX:XX` (version 2).
pub fn virtual_mac(v2: bool, group: u16) -> [u8; 6] {
    if v2 {
        let [hi, lo] = (0xf000 | (group & 0x0fff)).to_be_bytes();
        [0, 0, 0x0c, 0x9f, hi, lo]
    } else {
        [0, 0, 0x0c, 0x07, 0xac, group as u8]
    }
}

pub fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

/// Adressen och prefixet, om fältet är en användbar virtuell IPv4-adress.
pub fn parse_address(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok().filter(|l| (1..=32).contains(l))?;
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback())
        .then_some((ip, len))
}

/// Får lösenordet stå i paketet? Högst 8 synliga ASCII-tecken.
pub fn password_ok(s: &str) -> bool {
    s.len() <= 8 && s.chars().all(|c| c.is_ascii_graphic())
}

/// Går gruppen att köra? Felet är en mening på svenska.
pub fn check(g: &HsrpGroup) -> Result<(), String> {
    let iface = g.iface.trim();
    if !iface_name_ok(iface) {
        return Err(format!(
            "\"{iface}\" är inget giltigt gränssnittsnamn (t.ex. eth0)."
        ));
    }
    if g.group > g.max_group() {
        return Err(format!(
            "HSRP-gruppen ska vara 0-{} i den här versionen.",
            g.max_group()
        ));
    }
    if parse_address(&g.address).is_none() {
        return Err(format!(
            "\"{}\" är ingen virtuell IPv4-adress med prefix, t.ex. 10.0.0.254/24.",
            g.address.trim()
        ));
    }
    if g.hello_secs() > 254 || g.hold_secs() > 255 || g.hold_secs() <= g.hello_secs() {
        return Err("HSRP-tiderna ska vara hello 1-254 s och hold längre än hello, högst 255 s.".into());
    }
    if g.preempt_delay > 3600 {
        return Err("Fördröjningen för preempt ska vara högst 3600 sekunder.".into());
    }
    if !password_ok(&g.password) {
        return Err("HSRP-lösenordet får ha högst 8 synliga tecken utan blanksteg.".into());
    }
    if g.track.len() > MAX_TRACKS {
        return Err("För många bevakade gränssnitt.".into());
    }
    for t in &g.track {
        let name = t.iface.trim();
        if !iface_name_ok(name) {
            return Err(format!("\"{name}\" är inget giltigt gränssnittsnamn att bevaka."));
        }
    }
    Ok(())
}

/// Grupperna som går att köra, med namnet på macvlan-gränssnittet.
pub fn groups(n: &Node) -> Vec<(String, &HsrpGroup)> {
    n.ns.hsrp
        .iter()
        .filter(|g| check(g).is_ok())
        .take(MAX_GROUPS)
        .enumerate()
        .map(|(i, g)| (format!("hsrp{i}"), g))
        .collect()
}

/// Kör noden HSRP?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns() && !groups(n).is_empty()
}

/// De virtuella adresserna som nodens `iface` kan få.
pub fn virtual_addrs(n: &Node, iface: &str) -> Vec<(std::net::IpAddr, u8)> {
    n.ns.hsrp
        .iter()
        .filter(|g| g.iface.trim() == iface && check(g).is_ok())
        .filter_map(|g| parse_address(&g.address))
        .map(|(ip, len)| (ip.into(), len))
        .collect()
}

/// Alla virtuella adresser i noden.
pub fn virtual_addrs_all(n: &Node) -> impl Iterator<Item = (std::net::IpAddr, u8)> {
    n.ns.hsrp
        .iter()
        .filter(|g| check(g).is_ok())
        .filter_map(|g| parse_address(&g.address))
        .map(|(ip, len)| (ip.into(), len))
}

/// Den virtuella MAC-adressen för `ip`, om noden har den som virtuell adress.
pub fn mac_of(n: &Node, ip: std::net::IpAddr) -> Option<String> {
    n.ns.hsrp
        .iter()
        .find(|g| check(g).is_ok() && parse_address(&g.address).is_some_and(|a| ip == a.0))
        .map(|g| mac_text(g.mac()))
}

// ---------------------------------------------------------------- plan

/// En grupp som tjänsten får den.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub vif: String,
    pub group: HsrpGroup,
}

/// `config.json`. Bara prövade grupper skrivs.
pub fn conf(n: &Node) -> String {
    let list: Vec<Config> = groups(n)
        .into_iter()
        .map(|(vif, g)| {
            let mut group = g.clone();
            group.iface = group.iface.trim().to_string();
            group.address = group.address.trim().to_string();
            for t in &mut group.track {
                t.iface = t.iface.trim().to_string();
            }
            Config { vif, group }
        })
        .collect();
    serde_json::to_string(&list).unwrap_or_default()
}

pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` katalogen för en nod (`RUN_DIR/<nod>`)? Används av `allow` och tjänsten.
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| iface_name_ok(node) && node != "." && node != "..")
}

/// Skriptet som skriver konfigurationen: `$1` är katalogen, `$2` den
/// base64-kodade konfigurationen.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver nodens HSRP-konfiguration.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
# Konfigurationen kan ha lösenord: bara root får läsa den.
(umask 077; printf '%s' "$2" | base64 -d > "$d/config.json")
chmod 600 "$d/config.json"
"#
}

/// argv som skriver konfigurationen. Tom = ingen HSRP.
pub fn setup_argv(n: &Node) -> Vec<String> {
    if !enabled(n) {
        return Vec::new();
    }
    [
        "sh",
        "-c",
        setup_script(),
        SETUP_NAME,
        &node_dir(&n.name),
        &base64(&conf(n)),
    ]
    .map(String::from)
    .to_vec()
}

/// Filtret på macvlan-kortet, före namnet på det riktiga gränssnittet.
pub const REDIRECT: [&str; 18] = [
    "ingress",
    "protocol",
    "ip",
    "matchall",
    "action",
    "pedit",
    "ex",
    "munge",
    "eth",
    "dst",
    "set",
    "02:00:00:00:00:00",
    "pipe",
    "action",
    "mirred",
    "ingress",
    "redirect",
    "dev",
];

/// argv (i nodens namnrymd) som skapar macvlan-gränssnitten, avstängda.
pub fn link_argv(n: &Node) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for (vif, g) in groups(n) {
        let parent = g.iface.trim();
        let mac = mac_text(g.mac());
        out.push(
            [
                "ip", "link", "add", "link", parent, "name", &vif, "address", &mac, "type", "macvlan",
                "mode", "bridge",
            ]
            .map(String::from)
            .to_vec(),
        );
        // Varje gränssnitt svarar bara på ARP för sina egna adresser, så att
        // den virtuella adressen alltid får den virtuella MAC-adressen.
        let mut sysctl: Vec<String> = ["sysctl", "-w"].map(String::from).to_vec();
        for key in [
            format!("net/ipv4/conf/{parent}/arp_ignore=1"),
            format!("net/ipv4/conf/{parent}/arp_announce=2"),
            format!("net/ipv4/conf/{vif}/arp_ignore=1"),
            format!("net/ipv4/conf/{vif}/arp_announce=2"),
            format!("net/ipv4/conf/{vif}/arp_notify=1"),
            // Lös kontroll av avsändaren: svaren går ut på det riktiga kortet.
            format!("net/ipv4/conf/{vif}/rp_filter=2"),
        ] {
            sysctl.push(key);
        }
        out.push(sysctl);
        // IP-trafik till den virtuella MAC-adressen går in som på det riktiga
        // kortet, så att access-listor, brandväggens zoner och policyregler för
        // det gäller. ARP stannar på macvlan-kortet. MAC-adressen byts först,
        // annars tar macvlan tillbaka paketet.
        out.push(
            ["tc", "qdisc", "add", "dev", &vif, "clsact"]
                .map(String::from)
                .to_vec(),
        );
        let mut filter = ["tc", "filter", "add", "dev", &vif].map(String::from).to_vec();
        filter.extend(REDIRECT.map(String::from));
        filter.push(parent.to_string());
        out.push(filter);
    }
    out
}

/// argv som startar tjänsten (körs i nodens namnrymd).
pub fn start_argv(node: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.to_string(),
        "start".to_string(),
        node_dir(node),
    ]
}

/// argv som stoppar tjänsten. Den lämnar över innan den går.
pub fn stop_argv(node: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.to_string(),
        "stop".to_string(),
        node_dir(node),
    ]
}

/// argv för feltestet: tjänsten dör utan avsked.
pub fn crash_argv(node: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.to_string(),
        "crash".to_string(),
        node_dir(node),
    ]
}

/// Argumenten efter `natlabb hsrp-vakt`: `start`, `stop` eller `crash` och katalogen.
pub fn args_ok(args: &[String]) -> bool {
    matches!(args, [a, d] if (a == "start" || a == "stop" || a == "crash") && dir_ok(d))
}

/// argv som läser läget.
pub fn show_argv(node: &str) -> Vec<String> {
    ["cat".to_string(), format!("{}/state.json", node_dir(node))].to_vec()
}

/// Raden för förhandsgranskningen.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, _, c, "start", _] if *c == COMMAND => {
            Some(format!("startar redundant gateway (HSRP) på {ns}"))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- läget

/// Tillståndet enligt RFC 2281.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Initial,
    Learn,
    Listen,
    Speak,
    Standby,
    Active,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Initial => "Initial",
            State::Learn => "Learn",
            State::Listen => "Listen",
            State::Speak => "Speak",
            State::Standby => "Standby",
            State::Active => "Active",
        }
    }
}

/// En grupps läge i det byggda nätet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GroupStatus {
    pub iface: String,
    pub group: u16,
    pub version: u8,
    pub state: State,
    /// Prioriteten just nu, efter bevakade gränssnitt.
    pub priority: u8,
    pub preempt: bool,
    pub vip: String,
    pub mac: String,
    /// Den aktiva routerns adress, `local` när det är den egna.
    #[serde(default)]
    pub active: String,
    #[serde(default)]
    pub standby: String,
}

/// Tolkar [`show_argv`]. Tom lista = tjänsten har inget läge.
pub fn parse_status(out: &str) -> Vec<GroupStatus> {
    serde_json::from_str(out.trim()).unwrap_or_default()
}

// ---------------------------------------------------------------- kontroll

struct Member<'a> {
    node: &'a Node,
    g: &'a HsrpGroup,
    vip: Ipv4Addr,
}

/// Varningarna om HSRP.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    let segs = crate::addressing::l2_segments(t);
    let mut seg_of: BTreeMap<(NodeId, String), usize> = BTreeMap::new();
    for (nr, s) in segs.iter().enumerate() {
        for &(link, node, vid) in &s.ends {
            let Some(l) = t.link(link) else { continue };
            let Some((me, other)) = l.ends_for(node) else {
                continue;
            };
            let Some(p) = t.placement(me, other) else { continue };
            let name = match vid {
                None => p.ifname.clone(),
                Some(v) => match me.iface.vlans.iter().find(|s| s.vid == v) {
                    Some(s) => s.name(&p.ifname),
                    None => continue,
                },
            };
            seg_of.insert((node, name), nr);
        }
    }
    let real: Vec<(Ipv4Addr, &str)> = t
        .nodes
        .iter()
        .flat_map(|n| {
            interfaces(t, n)
                .into_iter()
                .flat_map(|(_, a)| a)
                .filter_map(|a| parse_address(&a))
                .map(|(ip, _)| (ip, n.name.as_str()))
        })
        .collect();

    let mut members: BTreeMap<usize, Vec<Member>> = BTreeMap::new();
    for n in t.nodes.iter().filter(|n| !n.ns.hsrp.is_empty()) {
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "HSRP kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör HSRP men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
        if n.ns.hsrp.len() > MAX_GROUPS {
            warn(format!("{name} har för många HSRP-grupper (högst {MAX_GROUPS})."));
        }
        let own = n.ns.nft.to_ascii_lowercase();
        if own.contains("hook input") && own.contains("policy drop") && !own.contains("1985") {
            warn(format!(
                "Brandväggsreglerna i {name} stoppar inkommande trafik. Släpp in UDP-port 1985, annars blir alla aktiva."
            ));
        }
        let have = interfaces(t, n);
        for (nr, g) in n.ns.hsrp.iter().enumerate() {
            if let Err(e) = check(g) {
                warn(format!("HSRP {} i {name} utelämnas: {e}", nr + 1));
                continue;
            }
            let iface = g.iface.trim();
            let Some((vip, len)) = parse_address(&g.address) else {
                continue;
            };
            if n.ns.hsrp[..nr]
                .iter()
                .any(|o| o.iface.trim() == iface && o.group == g.group)
            {
                warn(format!(
                    "{name} har HSRP-grupp {} två gånger på {iface}.",
                    g.group
                ));
            }
            if n.ns.hsrp[..nr]
                .iter()
                .any(|o| o.iface.trim() == iface && o.v2 != g.v2)
            {
                warn(format!("{name} har båda HSRP-versionerna på {iface}. Välj en."));
            }
            if n.ns.vrrp.iter().any(|v| v.iface.trim() == iface) {
                warn(format!(
                    "{name} kör både VRRP och HSRP på {iface}. Välj en av dem."
                ));
            }
            for tr in &g.track {
                let track = tr.iface.trim();
                if !have.iter().any(|(x, _)| x == track) {
                    warn(format!(
                        "HSRP i {name} bevakar gränssnittet \"{track}\", som inte finns."
                    ));
                }
            }
            let Some((_, addrs)) = have.iter().find(|(x, _)| x == iface) else {
                warn(format!(
                    "HSRP i {name} pekar på gränssnittet \"{iface}\", som inte finns."
                ));
                continue;
            };
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            let inside = addrs
                .iter()
                .filter_map(|a| parse_address(a))
                .any(|(ip, l)| l == len && u32::from(ip) & mask == u32::from(vip) & mask);
            if !inside {
                warn(format!(
                    "Den virtuella adressen {vip}/{len} ligger inte i samma nät (med samma prefix) som {iface} i {name}."
                ));
            }
            if let Some((_, owner)) = real.iter().find(|(ip, _)| *ip == vip) {
                warn(format!(
                    "Den virtuella adressen {vip} i {name} används redan av {owner}. Välj en ledig adress."
                ));
            }
            if let Some(&seg) = seg_of.get(&(n.id, iface.to_string())) {
                members.entry(seg).or_default().push(Member { node: n, g, vip });
            }
        }
    }

    for list in members.values() {
        let mut seen = std::collections::BTreeSet::new();
        for (nr, m) in list.iter().enumerate() {
            let (name, id) = (&m.node.name, m.g.group);
            if let Some(o) = list[..nr].iter().find(|o| o.vip == m.vip && o.g.group != id) {
                out.push((
                    m.node.id,
                    format!(
                        "{} och {name} har adressen {} i olika HSRP-grupper ({} och {id}).",
                        o.node.name, m.vip, o.g.group
                    ),
                ));
            }
            if !seen.insert(id) {
                continue;
            }
            let group: Vec<&Member> = list.iter().filter(|o| o.g.group == id).collect();
            if group.iter().all(|o| o.node.id == m.node.id) {
                out.push((
                    m.node.id,
                    format!("{name} är ensam i HSRP-grupp {id}, så ingen tar över om den går ner."),
                ));
                continue;
            }
            let first = group[0];
            for o in group.iter().skip(1) {
                let (a, b) = (&first.node.name, &o.node.name);
                if o.vip != first.vip {
                    out.push((
                        o.node.id,
                        format!(
                            "{a} och {b} har HSRP-grupp {id} men olika virtuella adresser ({} och {}).",
                            first.vip, o.vip
                        ),
                    ));
                }
                if o.g.v2 != first.g.v2 {
                    out.push((
                        o.node.id,
                        format!("{a} och {b} kör olika HSRP-versioner i grupp {id}, så båda blir aktiva."),
                    ));
                }
                if o.g.auth() != first.g.auth() {
                    out.push((
                        o.node.id,
                        format!("{a} och {b} har olika HSRP-lösenord i grupp {id}, så båda blir aktiva."),
                    ));
                }
                if (o.g.hello_secs(), o.g.hold_secs()) != (first.g.hello_secs(), first.g.hold_secs()) {
                    out.push((
                        o.node.id,
                        format!("{a} och {b} har olika HSRP-tider i grupp {id}."),
                    ));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
