//! EIGRP (RFC 7868), IPv4 med klassisk metrik.
//!
//! FRR:s `eigrpd` klarar inte omkoppling, så Nätlabb kör en egen liten tjänst,
//! `natlabb eigrp-vakt` ([`daemon`]), en per router i routerns namnrymd. Den
//! pratar EIGRP (IP-protokoll 88, 224.0.0.10) och lägger in rutterna i kärnan
//! med `proto eigrp` (192). Protokollet utan nät finns i [`router`] och
//! [`dual`]; [`sim`] kör flera routrar i minnet för tester och för vägen som
//! räknas ut utan att nätet är byggt.
//!
//! Kärnan väljer på metriken mellan rutter till samma nät: anslutna och
//! statiska (0) går före intern EIGRP (19), som går före FRR:s rutter (20,
//! OSPF, RIP och BGP), som går före extern EIGRP (21). Det motsvarar Ciscos
//! administrativa avstånd 90, 110 och 170, utom att Cisco låter eBGP (20) gå
//! före intern EIGRP.
//!
//! Autentisering (MD5) stöds inte: RFC 7868 säger inte vad summan räknas över.
//!
//! ```text
//! /run/natlabb/eigrp/<nod>/
//!     config.json   inställningarna
//!     pid           tjänstens pid
//!     state.json    grannar och topologi, för liveinfon
//!     log           grannar och fel
//! ```

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::frr::{iface_name_ok, interfaces};
use crate::model::{Node, NodeId, Topology};
use crate::services::base64;

pub mod daemon;
pub mod dual;
pub mod proto;
pub mod router;
pub mod sim;

pub use router::Status;

/// Underkommandot i `natlabb`.
pub const COMMAND: &str = "eigrp-vakt";
/// Mappen för nodernas kataloger.
pub const RUN_DIR: &str = "/run/natlabb/eigrp";
/// `$0` i skriptet som skriver konfigurationen.
pub const SETUP_NAME: &str = "natlabb-eigrp";
/// Ruttprotokollet i kärnan (`eigrp` i iproute2).
pub const KERNEL_PROTO: u8 = 192;
/// Kärnans metrik för interna och externa rutter.
pub const METRIC_INTERNAL: u32 = 19;
pub const METRIC_EXTERNAL: u32 = 21;
/// Som FRR och Ciscos FastEthernet.
pub const DEFAULT_BANDWIDTH: u32 = 100_000;
/// Tiotals mikrosekunder.
pub const DEFAULT_DELAY: u32 = 10;
pub const DEFAULT_HELLO: u16 = 5;
pub const DEFAULT_HOLD: u16 = 15;
pub const DEFAULT_ACTIVE: u16 = 180;
pub const DEFAULT_K: [u8; 5] = [1, 0, 1, 0, 0];
pub const MAX_NETWORKS: usize = 64;

fn no(v: &bool) -> bool {
    !*v
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// EIGRP på en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Eigrp {
    /// AS-numret, 1-65535. Grannar måste ha samma.
    pub asn: u16,
    /// `eigrp router-id`. Tomt = den högsta adressen.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub router_id: String,
    /// `network`: `10.0.0.0/24`, `10.0.0.0 0.0.0.255` eller ett klassnät
    /// (`10.0.0.0`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// `passive-interface`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub passive: Vec<String>,
    /// Värden per gränssnitt.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ifaces: Vec<EigrpIface>,
    #[serde(skip_serializing_if = "no")]
    pub redistribute_connected: bool,
    #[serde(skip_serializing_if = "no")]
    pub redistribute_static: bool,
    /// `variance`. 0 = 1 (bara lika dyra vägar).
    #[serde(skip_serializing_if = "is_zero_u8")]
    pub variance: u8,
    /// `maximum-paths`. 0 = 4.
    #[serde(skip_serializing_if = "is_zero_u8")]
    pub maximum_paths: u8,
    /// `metric weights`: K1-K5. `None` = 1 0 1 0 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k: Option<[u8; 5]>,
    /// Sekunder en rutt får vara aktiv innan grannskapet startas om. 0 = 180.
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub active_time: u16,
}

/// Värden för ett gränssnitt. 0 = standard.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct EigrpIface {
    pub iface: String,
    /// `bandwidth` i kbit/s, för metriken (ändrar inte länken).
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub bandwidth: u32,
    /// `delay` i tiotals mikrosekunder.
    #[serde(skip_serializing_if = "is_zero_u32")]
    pub delay: u32,
    /// `ip hello-interval eigrp`, sekunder.
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub hello: u16,
    /// `ip hold-time eigrp`, sekunder.
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub hold: u16,
}

impl EigrpIface {
    pub fn hello_secs(&self) -> u16 {
        if self.hello == 0 { DEFAULT_HELLO } else { self.hello }
    }

    pub fn hold_secs(&self) -> u16 {
        if self.hold == 0 {
            DEFAULT_HOLD
        } else {
            self.hold
        }
    }
}

impl Eigrp {
    pub fn k_values(&self) -> [u8; 5] {
        self.k.unwrap_or(DEFAULT_K)
    }

    pub fn iface(&self, name: &str) -> EigrpIface {
        self.ifaces
            .iter()
            .find(|i| i.iface.trim() == name)
            .cloned()
            .unwrap_or_else(|| EigrpIface {
                iface: name.to_string(),
                ..EigrpIface::default()
            })
    }

    /// Värdena för gränssnittet, som går att ändra.
    pub fn iface_mut(&mut self, name: &str) -> &mut EigrpIface {
        let i = match self.ifaces.iter().position(|i| i.iface.trim() == name) {
            Some(i) => i,
            None => {
                self.ifaces.push(EigrpIface {
                    iface: name.to_string(),
                    ..EigrpIface::default()
                });
                self.ifaces.len() - 1
            }
        };
        &mut self.ifaces[i]
    }

    /// Faller någon av adresserna (`a.b.c.d/len`) inom ett `network`?
    pub fn covers(&self, addrs: &[String]) -> bool {
        let nets: Vec<(Ipv4Addr, Ipv4Addr)> =
            self.networks.iter().filter_map(|n| parse_network(n)).collect();
        addrs
            .iter()
            .filter_map(|a| a.split('/').next()?.trim().parse::<Ipv4Addr>().ok())
            .any(|ip| {
                nets.iter()
                    .any(|(a, w)| u32::from(ip) & !u32::from(*w) == u32::from(*a) & !u32::from(*w))
            })
    }

    pub fn is_passive(&self, iface: &str) -> bool {
        self.passive.iter().any(|p| p.trim() == iface)
    }
}

/// `network` som (adress, wildcard). Utan wildcard gäller klassnätet.
pub fn parse_network(s: &str) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let s = s.trim();
    let (ip, wild) = if let Some((ip, len)) = s.split_once('/') {
        let len: u8 = len.trim().parse().ok().filter(|l| *l <= 32)?;
        (ip.trim().parse::<Ipv4Addr>().ok()?, !proto::mask(len))
    } else {
        let mut words = s.split_whitespace();
        let ip: Ipv4Addr = words.next()?.parse().ok()?;
        let wild = match words.next() {
            Some(w) => u32::from(w.parse::<Ipv4Addr>().ok()?),
            None => match ip.octets()[0] {
                0..=127 => 0x00ff_ffff,
                128..=191 => 0x0000_ffff,
                _ => 0x0000_00ff,
            },
        };
        if words.next().is_some() {
            return None;
        }
        (ip, wild)
    };
    let wild = Ipv4Addr::from(wild);
    let ip = Ipv4Addr::from(u32::from(ip) & !u32::from(wild));
    Some((ip, wild))
}

/// Går inställningarna att köra? Felet är en mening på svenska.
pub fn check(e: &Eigrp) -> Result<(), String> {
    if e.asn == 0 {
        return Err("EIGRP-AS ska vara 1-65535.".into());
    }
    if e.networks.len() > MAX_NETWORKS {
        return Err("EIGRP har för många nät.".into());
    }
    for n in &e.networks {
        if parse_network(n).is_none() {
            return Err(format!(
                "\"{}\" är inget EIGRP-nät, t.ex. 10.0.0.0/24 eller 10.0.0.0 0.0.0.255.",
                n.trim()
            ));
        }
    }
    let id = e.router_id.trim();
    if !id.is_empty()
        && id
            .parse::<Ipv4Addr>()
            .ok()
            .is_none_or(|a| a.is_unspecified() || a.is_broadcast())
    {
        return Err(format!("\"{id}\" är inget giltigt router-id."));
    }
    let k = e.k_values();
    if (k[0] == 0 && k[2] == 0) || k.contains(&255) {
        return Err("EIGRP:s K-värden ska vara 0-254, och K1 eller K3 större än 0.".into());
    }
    for i in e.passive.iter().chain(e.ifaces.iter().map(|i| &i.iface)) {
        if !iface_name_ok(i.trim()) {
            return Err(format!("\"{}\" är inget giltigt gränssnittsnamn.", i.trim()));
        }
    }
    for i in &e.ifaces {
        if i.hold_secs() <= i.hello_secs() {
            return Err("EIGRP:s hold-tid ska vara längre än hello.".into());
        }
        if i.bandwidth > 10_000_000 || i.delay > 16_000_000 {
            return Err("EIGRP: bandwidth är högst 10000000 kbit/s och delay högst 16000000.".into());
        }
    }
    if e.maximum_paths > 32 || e.variance > 128 {
        return Err("EIGRP: maximum-paths är högst 32 och variance högst 128.".into());
    }
    Ok(())
}

/// Kör noden EIGRP?
pub fn enabled(n: &Node) -> bool {
    n.creates_netns() && n.ns.eigrp.as_ref().is_some_and(|e| check(e).is_ok())
}

/// Nodens IPv4-adresser per gränssnitt.
fn addresses(t: &Topology, n: &Node) -> Vec<(String, Vec<(Ipv4Addr, u8)>)> {
    interfaces(t, n)
        .into_iter()
        .map(|(name, a)| {
            let a = a
                .iter()
                .filter_map(|a| {
                    let (ip, len) = a.trim().split_once('/')?;
                    Some((ip.parse().ok()?, len.parse::<u8>().ok().filter(|l| *l <= 32)?))
                })
                .collect();
            (name, a)
        })
        .collect()
}

/// De statiska IPv4-rutterna i ritningen, med standardrutten.
fn statics(n: &Node) -> Vec<proto::Prefix> {
    let mut out: Vec<proto::Prefix> = n
        .ns
        .routes
        .iter()
        .filter(|r| r.vrf.is_empty())
        .filter_map(|r| {
            let d = r.dest.trim();
            if d == "default" {
                return Some(proto::Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
            }
            let (ip, len) = d.split_once('/').unwrap_or((d, "32"));
            Some(proto::Prefix::new(ip.parse().ok()?, len.parse().ok()?))
        })
        .collect();
    if n.ns.gateway.trim().parse::<Ipv4Addr>().is_ok() {
        out.push(proto::Prefix::new(Ipv4Addr::UNSPECIFIED, 0));
    }
    out.sort();
    out.dedup();
    out
}

/// Router-id: det angivna, annars den högsta adressen.
pub fn router_id(t: &Topology, n: &Node) -> Ipv4Addr {
    let given = n
        .ns
        .eigrp
        .as_ref()
        .and_then(|e| e.router_id.trim().parse().ok());
    given
        .or_else(|| {
            addresses(t, n)
                .into_iter()
                .flat_map(|(_, a)| a)
                .map(|a| a.0)
                .max()
        })
        .unwrap_or_else(|| crate::frr::derived_router_id(n))
}

/// Inställningarna som tjänsten får. `None` om noden inte kör EIGRP.
pub fn settings(t: &Topology, n: &Node) -> Option<router::Settings> {
    let e = n.ns.eigrp.as_ref().filter(|_| enabled(n))?;
    let iface = |name: String| {
        let c = e.iface(&name);
        // Som en loopback på Cisco: snabb men med lång fördröjning.
        let (bw, delay) = if name == "lo" {
            (8_000_000, 500)
        } else {
            (DEFAULT_BANDWIDTH, DEFAULT_DELAY)
        };
        router::Interface {
            bandwidth: if c.bandwidth == 0 { bw } else { c.bandwidth },
            delay: if c.delay == 0 { delay } else { c.delay },
            hello: c.hello_secs(),
            hold: c.hold_secs(),
            passive: name == "lo" || e.is_passive(&name),
            name,
        }
    };
    // Gränssnitt i en VRF ligger i en annan tabell: de tas inte med.
    let vrf: Vec<String> = crate::vrf::ifaces(t, n)
        .into_iter()
        .map(|x| x.0)
        .filter(|x| !crate::vrf::of_iface(t, n, x).is_empty())
        .collect();
    let mut names: Vec<String> = interfaces(t, n)
        .into_iter()
        .map(|x| x.0)
        .filter(|x| iface_name_ok(x) && !vrf.contains(x))
        .collect();
    names.push("lo".into());
    names.dedup();
    Some(router::Settings {
        asn: e.asn,
        router_id: router_id(t, n),
        k: e.k_values(),
        variance: e.variance.max(1),
        maximum_paths: if e.maximum_paths == 0 { 4 } else { e.maximum_paths },
        active_time: if e.active_time == 0 {
            DEFAULT_ACTIVE
        } else {
            e.active_time
        },
        networks: e.networks.iter().filter_map(|n| parse_network(n)).collect(),
        redistribute_connected: e.redistribute_connected,
        redistribute_static: e.redistribute_static,
        statics: statics(n),
        interfaces: names.into_iter().map(iface).collect(),
    })
}

// ---------------------------------------------------------------- plan

/// `config.json`. Tom = ingen EIGRP.
pub fn conf(t: &Topology, n: &Node) -> String {
    settings(t, n)
        .and_then(|s| serde_json::to_string(&s).ok())
        .unwrap_or_default()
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
# Nätlabb: skriver nodens EIGRP-konfiguration.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "${d%/*/*}" "${d%/*}" "$d"
printf '%s' "$2" | base64 -d > "$d/config.json"
chmod 644 "$d/config.json"
"#
}

/// argv som skriver konfigurationen. Tom = ingen EIGRP.
pub fn setup_argv(t: &Topology, n: &Node) -> Vec<String> {
    let conf = conf(t, n);
    if conf.is_empty() {
        return Vec::new();
    }
    [
        "sh",
        "-c",
        setup_script(),
        SETUP_NAME,
        &node_dir(&n.name),
        &base64(&conf),
    ]
    .map(String::from)
    .to_vec()
}

fn daemon_argv(action: &str, node: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.to_string(),
        action.to_string(),
        node_dir(node),
    ]
}

/// argv som startar tjänsten (körs i nodens namnrymd).
pub fn start_argv(node: &str) -> Vec<String> {
    daemon_argv("start", node)
}

/// argv som stoppar tjänsten. Den säger adjö och tar bort sina rutter.
pub fn stop_argv(node: &str) -> Vec<String> {
    daemon_argv("stop", node)
}

/// argv för feltestet: tjänsten dör utan avsked.
pub fn crash_argv(node: &str) -> Vec<String> {
    daemon_argv("crash", node)
}

/// Argumenten efter `natlabb eigrp-vakt`: `start`, `stop` eller `crash` och
/// katalogen.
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
            Some(format!("startar EIGRP på {ns}"))
        }
        _ => None,
    }
}

/// Tolkar [`show_argv`]. `None` = tjänsten har inget läge.
pub fn parse_status(out: &str) -> Option<Status> {
    serde_json::from_str(out.trim()).ok()
}

// ---------------------------------------------------------------- kontroll

/// Ett EIGRP-gränssnitt i ett L2-segment.
struct Member<'a> {
    node: &'a Node,
    e: &'a Eigrp,
    iface: String,
}

/// Varningarna om EIGRP.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    if t.nodes.iter().all(|n| n.ns.eigrp.is_none()) {
        return out;
    }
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
    let mut members: BTreeMap<usize, Vec<Member>> = BTreeMap::new();
    for n in &t.nodes {
        let Some(e) = &n.ns.eigrp else { continue };
        let name = &n.name;
        let mut warn = |m: String| out.push((n.id, m));
        if !n.creates_netns() {
            warn(format!(
                "EIGRP kan bara köras på en dator, router eller värd med egen namnrymd, inte på `{name}`."
            ));
            continue;
        }
        if let Err(err) = check(e) {
            warn(format!("EIGRP i {name} startas inte: {err}"));
            continue;
        }
        if e.networks.is_empty() && !e.redistribute_connected && !e.redistribute_static {
            warn(format!("EIGRP i {name} har inget nät (network)."));
        }
        if !n.ns.forwarding {
            warn(format!(
                "{name} kör EIGRP men vidarebefordrar inte trafik. Slå på vidarebefordran."
            ));
        }
        let own = n.ns.nft.to_ascii_lowercase();
        if own.contains("hook input") && own.contains("policy drop") && !own.contains("88") {
            warn(format!(
                "Brandväggsreglerna i {name} stoppar inkommande trafik. Släpp in IP-protokoll 88, annars blir det inga EIGRP-grannar."
            ));
        }
        let have = addresses(t, n);
        for x in e.passive.iter().chain(e.ifaces.iter().map(|i| &i.iface)) {
            if !have.iter().any(|(i, _)| i == x.trim()) {
                warn(format!(
                    "EIGRP i {name} pekar på gränssnittet \"{}\", som inte finns.",
                    x.trim()
                ));
            }
        }
        let nets: Vec<(Ipv4Addr, Ipv4Addr)> = e.networks.iter().filter_map(|x| parse_network(x)).collect();
        for (iface, addrs) in &have {
            let on = addrs.iter().any(|(ip, _)| {
                nets.iter()
                    .any(|(a, w)| u32::from(*ip) & !u32::from(*w) == u32::from(*a))
            });
            if on
                && !e.is_passive(iface)
                && let Some(&seg) = seg_of.get(&(n.id, iface.clone()))
            {
                members.entry(seg).or_default().push(Member {
                    node: n,
                    e,
                    iface: iface.clone(),
                });
            }
        }
    }
    let mut paired = std::collections::BTreeSet::new();
    for list in members.values() {
        for (i, a) in list.iter().enumerate() {
            for b in &list[i + 1..] {
                if a.node.id == b.node.id {
                    continue;
                }
                let (x, y) = (&a.node.name, &b.node.name);
                if a.e.asn != b.e.asn {
                    out.push((
                        b.node.id,
                        format!(
                            "{x} och {y} har olika EIGRP-AS ({} och {}) och blir inte grannar.",
                            a.e.asn, b.e.asn
                        ),
                    ));
                    continue;
                }
                if a.e.k_values() != b.e.k_values() {
                    out.push((
                        b.node.id,
                        format!("{x} och {y} har olika K-värden och blir inte grannar."),
                    ));
                    continue;
                }
                paired.insert(a.node.id);
                paired.insert(b.node.id);
                let (ta, tb) = (a.e.iface(&a.iface), b.e.iface(&b.iface));
                if ta.hold_secs() <= tb.hello_secs() || tb.hold_secs() <= ta.hello_secs() {
                    out.push((
                        b.node.id,
                        format!("{x} och {y}: den enes EIGRP-hold är inte längre än den andres hello."),
                    ));
                }
            }
        }
    }
    // En router utan gemensamt nät med en annan får inga grannar.
    let routers = t.nodes.iter().filter(|n| enabled(n)).count();
    for n in t.nodes.iter().filter(|n| enabled(n)) {
        if routers > 1 && !paired.contains(&n.id) {
            out.push((
                n.id,
                format!(
                    "{} har inget gemensamt nät med en annan EIGRP-router och får inga grannar. Kontrollera network, AS och passive-interface.",
                    n.name
                ),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests;
