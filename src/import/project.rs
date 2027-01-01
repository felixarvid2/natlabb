//! Gemensamt för projekt ur GNS3 och EVE-NG: enheter, portar och kablar, som görs till en
//! ritning med samma tolkar och samma byggare som konfigurationsimporten. Kablarna är
//! projektets egna: ingenting gissas.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use super::device;
use super::parse::{self, Neighbor};
use super::{Import, Report, Vendor, build, detect, junos_map, routeros};
use crate::model::{ContainerConfig, NodeKind, Topology};

pub(super) const MAX_NODES: usize = 200;
pub(super) const MAX_LINKS: usize = 500;
const MAX_CONFIG: usize = 512 * 1024;
const MAX_LINES_OUT: usize = 400;

/// Slaget av enhet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(super) enum Kind {
    #[default]
    Router,
    Switch,
    Pc,
    Container,
    /// Moln, NAT eller management: en fristående switch, aldrig datorns eget nät.
    Cloud,
}

/// VLAN på en port i en switch utan egen inställning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PortVlan {
    pub vlan: u16,
    pub trunk: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Node {
    pub name: String,
    pub kind: Kind,
    pub pos: (f64, f64),
    /// Inställningsfilens text.
    pub config: Option<String>,
    /// VPCS `startup.vpc`.
    pub vpcs: Option<String>,
    /// Portarnas VLAN, per portnamn så som det står i kablarna.
    pub vlans: BTreeMap<String, PortVlan>,
    /// Avbildens namn (container).
    pub image: String,
}

/// En kabel: (enhet, port) i var ände.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Cable {
    pub a: (usize, String),
    pub b: (usize, String),
}

#[derive(Default, Debug)]
pub(super) struct Project {
    pub nodes: Vec<Node>,
    pub cables: Vec<Cable>,
    pub skipped: Vec<String>,
    pub assumed: Vec<String>,
}

impl Project {
    pub fn skip(&mut self, line: impl Into<String>) {
        if self.skipped.len() < MAX_LINES_OUT {
            self.skipped.push(line.into());
        }
    }

    pub fn assume(&mut self, line: impl Into<String>) {
        if self.assumed.len() < MAX_LINES_OUT {
            self.assumed.push(line.into());
        }
    }

    /// Lägger till en enhet. `None` när gränsen är nådd.
    pub fn add(&mut self, node: Node) -> Option<usize> {
        if self.nodes.len() >= MAX_NODES {
            self.skip(format!(
                "{}: togs inte med (högst {MAX_NODES} enheter)",
                node.name
            ));
            return None;
        }
        self.nodes.push(node);
        Some(self.nodes.len() - 1)
    }

    pub fn cable(&mut self, a: (usize, String), b: (usize, String)) {
        if self.cables.len() >= MAX_LINKS {
            self.skip(format!("En kabel togs inte med (högst {MAX_LINKS})."));
            return;
        }
        self.cables.push(Cable { a, b });
    }

    /// Slår ihop ett projekt till, till höger om det första.
    pub fn append(&mut self, mut other: Project) {
        let right = self.nodes.iter().map(|n| n.pos.0).fold(f64::MIN, f64::max);
        let left = other.nodes.iter().map(|n| n.pos.0).fold(f64::MAX, f64::min);
        let shift = if self.nodes.is_empty() || other.nodes.is_empty() {
            0.0
        } else {
            right - left + 300.0
        };
        let base = self.nodes.len();
        let room = MAX_NODES.saturating_sub(base);
        if other.nodes.len() > room {
            self.skip(format!("Enheter utöver {MAX_NODES} togs inte med."));
            other.nodes.truncate(room);
        }
        for mut n in other.nodes {
            n.pos.0 += shift;
            self.nodes.push(n);
        }
        for c in other.cables {
            let (a, b) = (c.a.0 + base, c.b.0 + base);
            if a < self.nodes.len() && b < self.nodes.len() {
                self.cable((a, c.a.1), (b, c.b.1));
            }
        }
        for s in other.skipped {
            self.skip(s);
        }
        for s in other.assumed {
            self.assume(s);
        }
    }
}

/// Text ur filen utan styrtecken, avkortad.
pub(super) fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// `e0`, `f0/0`, `Gi0/1`, `eth0` i importens gemensamma form.
pub(super) fn port_name(raw: &str) -> Option<String> {
    let s: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let at = s.find(|c: char| c.is_ascii_digit())?;
    let (word, number) = s.split_at(at);
    let word = match word {
        "f" => "fa",
        "g" => "gi",
        "s" => "se",
        "adapter" | "port" | "ens" | "eno" | "enp" => "ethernet",
        w => w,
    };
    parse::canon(&format!("{word}{number}"))
}

/// Ett enhetsnamn som ingen annan har.
fn unique(name: &str, taken: &mut BTreeSet<String>) -> String {
    let base: String = clean(name, 40).split_whitespace().collect::<Vec<_>>().join("-");
    let base = if base.is_empty() {
        "enhet".to_string()
    } else {
        base
    };
    let mut out = base.clone();
    let mut i = 2;
    while !taken.insert(out.to_ascii_lowercase()) {
        out = format!("{base}-{i}");
        i += 1;
    }
    out
}

/// VPCS `startup.vpc`: (adress/prefix, gateway, DHCP).
pub(super) fn vpcs(text: &str) -> (Option<(Ipv4Addr, u8)>, Option<Ipv4Addr>, bool) {
    let (mut addr, mut gw, mut dhcp) = (None, None, false);
    for line in text.lines().take(200) {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["dhcp", ..] | ["ip", "dhcp", ..] => dhcp = true,
            ["ip", first, rest @ ..] => {
                let (a, len) = match first.split_once('/') {
                    Some((a, l)) => (a, l.parse::<u8>().ok().filter(|l| *l <= 32)),
                    None => (*first, None),
                };
                let Ok(a) = a.parse::<Ipv4Addr>() else { continue };
                let mut len = len;
                for r in rest {
                    if let Ok(x) = r.parse::<Ipv4Addr>() {
                        let bits = u32::from(x);
                        if bits >= 0x8000_0000 && bits.leading_ones() + bits.trailing_zeros() == 32 {
                            len = Some(bits.leading_ones() as u8);
                        } else {
                            gw = Some(x);
                        }
                    } else if let Ok(l) = r.parse::<u8>()
                        && l <= 32
                    {
                        len = Some(l);
                    }
                }
                addr = Some((a, len.unwrap_or(24)));
            }
            _ => {}
        }
    }
    (addr, gw, dhcp)
}

/// Inställningen tolkad med det språk den är skriven på.
enum Config {
    Cisco(Box<parse::Parsed>),
    Other(Box<(device::Device, BTreeMap<&'static str, usize>)>),
    Unknown,
}

fn read_config(name: &str, text: &str) -> Config {
    if text.len() > MAX_CONFIG {
        return Config::Unknown;
    }
    let has = |p: &str| text.lines().take(5000).any(|l| l.trim_start().starts_with(p));
    match detect(text) {
        // Cisco är gissningen för okänt innehåll: kräv något som ser ut som Cisco.
        Vendor::Cisco => {
            if !has("hostname ") && !has("interface ") {
                return Config::Unknown;
            }
            let mut parsed = parse::Parsed::default();
            let text = if has("hostname ") {
                text.to_string()
            } else {
                format!("hostname router\n{text}")
            };
            parse::file(&mut parsed, name, &text);
            if parsed.devices.is_empty() {
                Config::Unknown
            } else {
                Config::Cisco(Box::new(parsed))
            }
        }
        Vendor::Junos => Config::Other(Box::new(junos_map::parse(name, text))),
        Vendor::RouterOs => match routeros::parse(name, text).into_iter().next() {
            Some(d) => Config::Other(Box::new(d)),
            None => Config::Unknown,
        },
    }
}

/// Byter kablarnas portnamn till inställningens när inget stämmer: en QEMU-router kallar ofta
/// portarna `e0`, `e1` medan inställningen säger `GigabitEthernet0/0`.
fn match_ports(node: usize, have: &[String], cables: &mut [(usize, String, usize, String)]) -> bool {
    let mine: BTreeSet<String> = cables
        .iter()
        .flat_map(|c| [(c.0, &c.1), (c.2, &c.3)])
        .filter(|e| e.0 == node)
        .map(|e| e.1.clone())
        .collect();
    if mine.is_empty() || have.is_empty() || mine.iter().any(|m| have.contains(m)) {
        return false;
    }
    let number = |p: &str| p.strip_prefix("ethernet").and_then(|n| n.parse::<usize>().ok());
    let mut changed = false;
    for c in cables {
        for (n, port) in [(c.0, &mut c.1), (c.2, &mut c.3)] {
            if n == node
                && let Some(new) = number(port).and_then(|i| have.get(i))
            {
                port.clone_from(new);
                changed = true;
            }
        }
    }
    changed
}

/// Skalar projektets koordinater till ritytan.
fn positions(nodes: &[Node]) -> Vec<[f32; 2]> {
    let finite = |v: f64| if v.is_finite() { v.clamp(-1e6, 1e6) } else { 0.0 };
    let p: Vec<(f64, f64)> = nodes.iter().map(|n| (finite(n.pos.0), finite(n.pos.1))).collect();
    let min = |f: fn(&(f64, f64)) -> f64| p.iter().map(f).fold(f64::MAX, f64::min);
    let max = |f: fn(&(f64, f64)) -> f64| p.iter().map(f).fold(f64::MIN, f64::max);
    if p.is_empty() {
        return Vec::new();
    }
    let (x0, y0) = (min(|a| a.0), min(|a| a.1));
    let (w, h) = (max(|a| a.0) - x0, max(|a| a.1) - y0);
    let mut near = f64::MAX;
    for (i, a) in p.iter().enumerate() {
        for b in &p[i + 1..] {
            let d = (a.0 - b.0).hypot(a.1 - b.1);
            if d > 1.0 {
                near = near.min(d);
            }
        }
    }
    let mut scale: f64 = if near < f64::MAX {
        (160.0 / near).clamp(1.0, 4.0)
    } else {
        1.0
    };
    if w * scale > 3000.0 {
        scale = 3000.0 / w;
    }
    if h * scale > 2000.0 {
        scale = scale.min(2000.0 / h);
    }
    p.iter()
        .map(|a| {
            [
                ((a.0 - x0) * scale + 100.0) as f32,
                ((a.1 - y0) * scale + 100.0) as f32,
            ]
        })
        .collect()
}

/// Gör ritningen.
pub(super) fn convert(mut project: Project, title: &str) -> anyhow::Result<Import> {
    if project.nodes.is_empty() {
        anyhow::bail!("Projektet har inga enheter som går att importera.");
    }
    let mut taken = BTreeSet::new();
    for n in &mut project.nodes {
        n.name = unique(&n.name, &mut taken);
    }
    // Kablarnas portnamn i gemensam form. Ett namn som inte känns igen får ett eget.
    let mut cables: Vec<(usize, String, usize, String)> = Vec::new();
    let mut renamed = 0;
    let mut vlans: BTreeMap<(usize, String), PortVlan> = BTreeMap::new();
    for c in std::mem::take(&mut project.cables) {
        let mut end = |e: &(usize, String)| {
            let port = port_name(&e.1).unwrap_or_else(|| {
                renamed += 1;
                format!("ethernet{}", 900 + renamed)
            });
            if let Some(v) = project.nodes[e.0].vlans.get(&e.1) {
                vlans.insert((e.0, port.clone()), *v);
            }
            port
        };
        let (a, b) = (end(&c.a), end(&c.b));
        cables.push((c.a.0, a, c.b.0, b));
    }

    let mut parsed = parse::Parsed {
        exact: true,
        ..Default::default()
    };
    let mut others: Vec<device::Device> = Vec::new();
    // Vilken av projektets enheter som blev vilken, i byggarens ordning.
    let (mut cisco_at, mut other_at) = (Vec::new(), Vec::new());
    let mut known_vlans: BTreeSet<u16> = BTreeSet::from([1]);
    known_vlans.extend(vlans.values().map(|v| v.vlan));
    let mut gateways: Vec<(usize, Ipv4Addr)> = Vec::new();
    for i in 0..project.nodes.len() {
        let node = project.nodes[i].clone();
        let name = node.name.clone();
        let kind = match node.kind {
            Kind::Router => None,
            Kind::Switch | Kind::Cloud => Some(NodeKind::Switch),
            Kind::Pc => Some(NodeKind::Pc),
            Kind::Container => Some(NodeKind::Container),
        };
        if let Some(k) = kind {
            parsed.kinds.insert(name.clone(), k);
        }
        let config = match (&node.config, node.kind) {
            (Some(text), Kind::Router | Kind::Switch) if !text.trim().is_empty() => {
                let c = read_config(&name, text);
                if matches!(c, Config::Unknown) {
                    project.skip(format!(
                        "{name}: inställningsfilen känns inte igen (Cisco, Junos och RouterOS går att läsa) och togs inte med."
                    ));
                }
                c
            }
            (Some(text), _) if !text.trim().is_empty() => {
                project.skip(format!("{name}: startfilen körs aldrig och togs inte med."));
                Config::Unknown
            }
            _ => Config::Unknown,
        };
        let (mut dev, have) = match config {
            Config::Cisco(mut p) => {
                for ((_, what), n) in std::mem::take(&mut p.secrets) {
                    *parsed.secrets.entry((name.clone(), what)).or_default() += n;
                }
                parsed.skipped.append(&mut p.skipped);
                let mut d = p.devices.remove(0);
                d.name = name.clone();
                d.file = name.clone();
                let have: Vec<String> = d
                    .blocks
                    .iter()
                    .filter_map(|b| parse::canon(b.head.text.strip_prefix("interface ")?))
                    .filter(|c| c.contains("ethernet") && !c.contains('.'))
                    .collect();
                parsed.devices.push(d);
                cisco_at.push(i);
                (None, have)
            }
            Config::Other(found) => {
                let (mut d, secrets) = *found;
                for (what, n) in secrets {
                    *parsed.secrets.entry((name.clone(), what)).or_default() += n;
                }
                d.src.name = name.clone();
                d.src.file = name.clone();
                let have = d
                    .ifs
                    .iter()
                    .filter(|i| i.is_physical())
                    .map(|i| i.canon.clone())
                    .collect();
                (Some(d), have)
            }
            Config::Unknown => {
                let mut d = device::Device::new(&name);
                d.src.name = name.clone();
                (Some(d), Vec::new())
            }
        };
        if match_ports(i, &have, &mut cables) {
            project.assume(format!(
                "{name}: kablarnas portar matchades i ordning mot inställningens gränssnitt."
            ));
        }
        if node.config.is_none()
            && let Some(d) = &mut dev
        {
            let linked: BTreeSet<String> = cables
                .iter()
                .flat_map(|c| [(c.0, &c.1), (c.2, &c.3)])
                .filter(|e| e.0 == i)
                .map(|e| e.1.clone())
                .collect();
            let plain = linked
                .iter()
                .all(|p| vlans.get(&(i, p.clone())).is_none_or(|v| !v.trunk && v.vlan == 1));
            for port in &linked {
                let Some(iface) = d.iface(port, port, 0) else {
                    continue;
                };
                if node.kind == Kind::Switch && !plain {
                    let v = vlans.get(&(i, port.clone())).copied().unwrap_or(PortVlan {
                        vlan: 1,
                        trunk: false,
                    });
                    iface.switchport = true;
                    if v.trunk {
                        iface.trunk = true;
                        iface.native = Some(v.vlan);
                        iface.allowed = Some(known_vlans.iter().copied().collect());
                    } else {
                        iface.access = Some(v.vlan);
                        iface.explicit_access = true;
                    }
                }
            }
            if node.kind == Kind::Pc
                && let Some(text) = &node.vpcs
            {
                let (addr, gw, dhcp) = vpcs(text);
                if let Some(first) = linked.iter().next()
                    && let Some(iface) = d.iface(first, first, 0)
                {
                    iface.ips.extend(addr);
                    iface.dhcp = dhcp && addr.is_none();
                } else if addr.is_some() || dhcp {
                    project.skip(format!("{name}: adressen togs inte med, datorn har ingen kabel."));
                }
                if let Some(gw) = gw {
                    gateways.push((i, gw));
                }
            }
        }
        if let Some(d) = dev {
            others.push(d);
            other_at.push(i);
        }
    }
    for (a, ap, b, bp) in &cables {
        for (me, my, peer, their) in [(a, ap, b, bp), (b, bp, a, ap)] {
            parsed.neighbors.push(Neighbor {
                owner: project.nodes[*me].name.clone(),
                local: my.clone(),
                device: project.nodes[*peer].name.clone(),
                port: their.clone(),
                ..Default::default()
            });
        }
    }

    let mut report = Report::default();
    for ((device, kind), n) in &parsed.secrets {
        report.secrets.push(format!(
            "{device}: {kind}, {n} {}",
            if *n == 1 { "rad" } else { "rader" }
        ));
    }
    report.skipped = std::mem::take(&mut project.skipped);
    report.assumed = std::mem::take(&mut project.assumed);
    let mut out = build::build(&parsed, others, report, true, title);

    let order: Vec<usize> = cisco_at.into_iter().chain(other_at).collect();
    let pos = positions(&project.nodes);
    let names = out.report.devices.clone();
    for (k, &i) in order.iter().enumerate() {
        let (Some(node), Some(name)) = (project.nodes.get(i), names.get(k)) else {
            continue;
        };
        finish_node(&mut out.topo, node, name, pos[i]);
        if node.kind == Kind::Pc
            && let Some((_, gw)) = gateways.iter().find(|g| g.0 == i)
            && let Some(n) = out.topo.nodes.iter_mut().find(|n| n.name == *name)
        {
            n.ns.gateway = gw.to_string();
        }
    }
    switch_loops(&mut out.topo);
    Ok(out)
}

fn finish_node(t: &mut Topology, node: &Node, name: &str, pos: [f32; 2]) {
    let router = crate::l3switch::fit(name, "-l3");
    for n in &mut t.nodes {
        if n.name == router && n.name != name {
            n.pos = [pos[0], pos[1] - 100.0];
        }
        if n.name != name {
            continue;
        }
        n.pos = pos;
        match node.kind {
            Kind::Pc => n.ns.forwarding = false,
            Kind::Container => {
                n.ns.forwarding = false;
                n.container = ContainerConfig {
                    image: node.image.clone(),
                    ..Default::default()
                };
            }
            _ => {}
        }
    }
}

/// Slår på spanning tree på switcharna om de bildar en slinga (annars går ramar runt för evigt).
fn switch_loops(t: &mut Topology) {
    let mut group: BTreeMap<crate::model::NodeId, crate::model::NodeId> = t
        .nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .map(|n| (n.id, n.id))
        .collect();
    let mut looped = false;
    for l in &t.links {
        let (Some(&a), Some(&b)) = (group.get(&l.a.node), group.get(&l.b.node)) else {
            continue;
        };
        if a == b {
            looped = true;
        }
        for g in group.values_mut() {
            if *g == b {
                *g = a;
            }
        }
    }
    if looped {
        for n in t.nodes.iter_mut().filter(|n| n.kind.is_switch()) {
            n.switch.stp = true;
        }
    }
}
