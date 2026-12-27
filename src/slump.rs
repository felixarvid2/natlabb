//! Slumpade felsökningsuppdrag: ett fungerande nät (en mall eller användarens ritning), ett eller
//! flera fel ur en bred katalog, och mål som var uppfyllda före felet men inte efter.
//!
//! Samma frö och svårighet ger samma uppdrag: valet styrs av `scenario::Rng` (splitmix64), och
//! listorna går i fast ordning. Felen i `scenario` återanvänds, och de som saknas där (kabel i fel
//! port, DHCP, MTU, port security, spärrad port, tjänst på fel port) finns här.
//!
//! Ett fel sparas som skillnaden mellan det fungerande och det trasiga nätet (`Patch`), så att
//! flera fel kan läggas ovanpå varandra och tas bort ett i taget. På **svår** bryter varje fel för
//! sig samma mål, så att de döljer varandra: att rätta ett räcker inte.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use serde_json::Value;

use crate::model::{ForwardProto, NodeKind, PortSecurity, ServiceKind, Topology};
use crate::scenario::{self, FaultKind, Rng};
use crate::templates;
use crate::uppdrag::{self, Check, Exercise, Proto, Task};

/// Mallarna som slumpen bygger på, i fast ordning.
pub const BASES: [&str; 11] = [
    "01a",
    "01b",
    "02a",
    "webbserver",
    "stp",
    "ospf",
    "bgp",
    "vrrp",
    "brandvagg",
    "dhcp",
    "foretagsnat",
];

/// Datat i ping-målet för stora paket.
const BIG: u16 = 1400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Latt,
    Medel,
    Svar,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Latt, Level::Medel, Level::Svar];

    pub fn label(self) -> &'static str {
        match self {
            Level::Latt => "lätt",
            Level::Medel => "medel",
            Level::Svar => "svår",
        }
    }

    /// `latt`, `medel` eller `svar` (även med å, ä).
    pub fn parse(s: &str) -> Option<Level> {
        match s.to_lowercase().as_str() {
            "latt" | "lätt" => Some(Level::Latt),
            "medel" => Some(Level::Medel),
            "svar" | "svår" => Some(Level::Svar),
            _ => None,
        }
    }

    fn kinds(self) -> Vec<Fault> {
        use FaultKind as K;
        let easy = [
            K::IfaceDown,
            K::ForwardingOff,
            K::MissingDefaultRoute,
            K::MaskWrong,
            K::WrongGateway,
            K::VlanWrong,
        ]
        .map(Fault::Known);
        let harder = [
            Fault::Known(K::MaskWrong),
            Fault::Known(K::WrongGateway),
            Fault::Known(K::VlanWrong),
            Fault::Known(K::NatWrong),
            Fault::Known(K::DnsWrong),
            Fault::Known(K::Loop),
            Fault::Known(K::OspfArea),
            Fault::Known(K::BgpAs),
            Fault::Known(K::PassiveIface),
            Fault::Known(K::FirewallBlock),
            Fault::Known(K::VxlanWrong),
            Fault::Cable,
            Fault::Dhcp,
            Fault::Mtu,
            Fault::PortSecurity,
            Fault::PortBlocked,
            Fault::ServicePort,
        ];
        match self {
            Level::Latt => easy.to_vec(),
            Level::Medel => harder.to_vec(),
            Level::Svar => {
                let mut v = harder.to_vec();
                v.extend([K::IfaceDown, K::ForwardingOff, K::MissingDefaultRoute].map(Fault::Known));
                v
            }
        }
    }
}

/// Ett slags fel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Known(FaultKind),
    /// Två kablar sitter i varandras portar.
    Cable,
    /// DHCP-serverns pool eller gateway.
    Dhcp,
    /// För liten MTU på en port.
    Mtu,
    /// Port security som bara släpper in en annan dator.
    PortSecurity,
    /// En nft-regel som stoppar en tjänsts port.
    PortBlocked,
    /// Tjänsten lyssnar på fel port.
    ServicePort,
}

impl Fault {
    pub fn label(self) -> &'static str {
        match self {
            Fault::Known(k) => k.label(),
            Fault::Cable => "Kabel i fel port",
            Fault::Dhcp => "Fel DHCP",
            Fault::Mtu => "Fel MTU",
            Fault::PortSecurity => "Port security",
            Fault::PortBlocked => "Spärrad port",
            Fault::ServicePort => "Tjänst på fel port",
        }
    }

    /// Den vagaste ledtråden: var man ska börja leta.
    fn area(self) -> &'static str {
        use FaultKind as K;
        match self {
            Fault::Known(K::VlanWrong | K::Loop) | Fault::Cable | Fault::PortSecurity => {
                "Börja på lager 2: kablarna, switcharna och deras portar."
            }
            Fault::Known(
                K::MaskWrong | K::WrongGateway | K::MissingDefaultRoute | K::ForwardingOff | K::IfaceDown,
            )
            | Fault::Mtu => "Börja på lager 3: gränssnitten, adresserna och rutterna.",
            Fault::Known(K::OspfArea | K::BgpAs | K::PassiveIface) => {
                "Titta på vilka rutter routrarna har lärt sig av varandra."
            }
            Fault::Known(K::DnsWrong) | Fault::Dhcp | Fault::ServicePort => {
                "Titta på tjänsterna: vem svarar med vad?"
            }
            Fault::Known(K::FirewallBlock | K::NatWrong) | Fault::PortBlocked => {
                "Titta på det som släpper, stoppar eller skriver om trafik."
            }
            Fault::Known(K::VxlanWrong) => "Titta på tunneln mellan värdarna.",
        }
    }
}

/// Ett framslumpat uppdrag med facit.
#[derive(Clone, Debug, PartialEq)]
pub struct Generated {
    pub exercise: Exercise,
    /// Det fungerande nätet.
    pub base: Topology,
    /// Felen som lagts in: slaget och hur det rättas.
    pub faults: Vec<(Fault, String)>,
    pub level: Level,
    pub seed: u64,
    /// Mallens id, eller `egen`.
    pub template: String,
    /// Det trasiga nätet med bara felet `i` borttaget.
    pub without: Vec<Topology>,
}

// ---------------------------------------------------------------- skillnader

#[derive(Clone, Debug, PartialEq)]
enum Seg {
    Key(String),
    Index(usize),
}

#[derive(Clone, Debug, PartialEq)]
enum Op {
    /// Sätt (eller ta bort, `None`) värdet.
    Set(Option<Value>),
    /// Lägg till sist i en lista.
    Append(Vec<Value>),
}

type Patch = Vec<(Vec<Seg>, Op)>;

fn diff(a: &Value, b: &Value, path: &mut Vec<Seg>, out: &mut Patch) {
    if a == b {
        return;
    }
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                path.push(Seg::Key(k.clone()));
                match (x.get(k), y.get(k)) {
                    (Some(a), Some(b)) => diff(a, b, path, out),
                    (_, new) => out.push((path.clone(), Op::Set(new.cloned()))),
                }
                path.pop();
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (a, b)) in x.iter().zip(y).enumerate() {
                path.push(Seg::Index(i));
                diff(a, b, path, out);
                path.pop();
            }
        }
        (Value::Array(x), Value::Array(y)) if y.len() > x.len() && y[..x.len()] == x[..] => {
            out.push((path.clone(), Op::Append(y[x.len()..].to_vec())));
        }
        _ => out.push((path.clone(), Op::Set(Some(b.clone())))),
    }
}

/// Rör de två ändringarna samma sak?
fn overlap(a: &Patch, b: &Patch) -> bool {
    a.iter().any(|(pa, oa)| {
        b.iter().any(|(pb, ob)| {
            let n = pa.len().min(pb.len());
            if pa[..n] != pb[..n] {
                return false;
            }
            // Ett tillägg sist i en lista krockar inte med en ändring av ett befintligt element.
            let append_beside = |short: &[Seg], long: &[Seg], op: &Op| {
                matches!(op, Op::Append(_)) && long.len() > short.len()
            };
            !(append_beside(pa, pb, oa) || append_beside(pb, pa, ob))
        })
    })
}

fn apply(base: &Value, patches: &[&Patch]) -> Option<Topology> {
    let mut v = base.clone();
    for (path, op) in patches.iter().flat_map(|p| p.iter()) {
        let (last, parents) = path.split_last()?;
        let mut at = &mut v;
        for s in parents {
            at = match s {
                Seg::Key(k) => at.get_mut(k)?,
                Seg::Index(i) => at.get_mut(*i)?,
            };
        }
        match (last, op) {
            (Seg::Key(k), Op::Set(Some(x))) => {
                at.as_object_mut()?.insert(k.clone(), x.clone());
            }
            (Seg::Key(k), Op::Set(None)) => {
                at.as_object_mut()?.remove(k);
            }
            (Seg::Index(i), Op::Set(Some(x))) => *at.get_mut(*i)? = x.clone(),
            (Seg::Key(k), Op::Append(x)) => at.get_mut(k)?.as_array_mut()?.extend(x.clone()),
            _ => return None,
        }
    }
    serde_json::from_value(v).ok()
}

// ---------------------------------------------------------------- mål

fn failing(t: &Topology, goals: &[Check]) -> Vec<usize> {
    goals
        .iter()
        .enumerate()
        .filter(|(_, g)| uppdrag::check_drawing(t, g).is_err())
        .map(|(i, _)| i)
        .collect()
}

/// Mål som nätet uppfyller: några ping, ett med stora paket, tjänsternas portar och ett namn.
fn goals(t: &Topology, rng: &mut Rng) -> Vec<Check> {
    let holds = |c: &Check| uppdrag::check_drawing(t, c).is_ok();
    let clients: Vec<&str> = t
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Pc)
        .map(|n| n.name.as_str())
        .collect();
    // Mål för trafiken: datorer och servrar med en fast adress.
    let targets: Vec<&str> = clients
        .iter()
        .copied()
        .filter(|c| uppdrag::fixed_address(t, c))
        .collect();
    let mut pairs: Vec<(&str, &str)> = clients
        .iter()
        .flat_map(|a| targets.iter().filter(move |b| *b != a).map(move |b| (*a, *b)))
        .collect();
    rng.shuffle(&mut pairs);
    let mut out: Vec<Check> = Vec::new();
    let mut used: Vec<&str> = Vec::new();
    for (a, b) in &pairs {
        // Olika avsändare och mottagare i första hand.
        if out.len() < 3 && !used.contains(a) && !used.contains(b) && holds(&Check::reach(a, b)) {
            out.push(Check::reach(a, b));
            used.extend([*a, *b]);
        }
    }
    if out.len() < 2 {
        for (a, b) in &pairs {
            let c = Check::reach(a, b);
            if out.len() < 2 && !out.contains(&c) && holds(&c) {
                out.push(c);
            }
        }
    }
    if let Some(Check::Nar { fran, till, .. }) = out.first().cloned() {
        let big = Check::Nar {
            fran,
            till,
            port: None,
            proto: Proto::Tcp,
            byte: Some(BIG),
            ska: true,
        };
        if holds(&big) {
            out.push(big);
        }
    }
    // En tjänst per server, från en dator.
    let mut ports = 0;
    for n in &t.nodes {
        let Some(s) = n.ns.services.iter().find(|s| {
            matches!(
                s.kind,
                ServiceKind::Web | ServiceKind::Balancer | ServiceKind::Database | ServiceKind::Proxy
            )
        }) else {
            continue;
        };
        let port = if s.port == 0 { s.kind.port() } else { s.port };
        let found = pairs.iter().filter(|p| p.1 == n.name).find_map(|(a, b)| {
            let c = Check::Nar {
                fran: (*a).into(),
                till: (*b).into(),
                port: Some(port),
                proto: Proto::Tcp,
                byte: None,
                ska: true,
            };
            holds(&c).then_some(c)
        });
        if let Some(c) = found
            && ports < 2
        {
            out.push(c);
            ports += 1;
        }
    }
    // Ett namn som slås upp hos en DNS-server i labbet.
    let names: Vec<String> = t
        .nodes
        .iter()
        .flat_map(|n| &n.ns.services)
        .filter(|s| s.kind == ServiceKind::Dns)
        .flat_map(|s| &s.zones)
        .flat_map(|z| {
            z.records
                .iter()
                .filter(|r| r.kind == crate::model::DnsRecordKind::A)
                .map(|r| {
                    let zone = z.name.trim_end_matches('.');
                    match r.name.trim() {
                        "" | "@" => zone.to_string(),
                        n => format!("{n}.{zone}"),
                    }
                })
        })
        .collect();
    'name: for a in &clients {
        let Some(id) = t.nodes.iter().find(|n| n.name == *a).map(|n| n.id) else {
            continue;
        };
        for name in &names {
            if let Some(ip) = scenario::resolve_name(t, id, name) {
                out.push(Check::Namn {
                    fran: (*a).into(),
                    namn: name.clone(),
                    ip: ip.to_string(),
                });
                break 'name;
            }
        }
    }
    out
}

// ---------------------------------------------------------------- felen

struct Cand {
    broken: Topology,
    hint: String,
    answer: String,
}

fn name_of(t: &Topology, id: u32) -> String {
    t.node(id).map(|n| n.name.clone()).unwrap_or_default()
}

/// Kablar mellan en switch och en dator: (kabel, datorns ände är b).
fn pc_cables(t: &Topology) -> Vec<(usize, bool)> {
    let pc = |id| t.node(id).is_some_and(|n| n.kind == NodeKind::Pc);
    let sw = |id| t.node(id).is_some_and(|n| n.kind.is_switch());
    t.links
        .iter()
        .enumerate()
        .filter(|(_, l)| l.bond.is_none())
        .filter_map(|(i, l)| {
            if pc(l.a.node) && sw(l.b.node) {
                Some((i, false))
            } else if pc(l.b.node) && sw(l.a.node) {
                Some((i, true))
            } else {
                None
            }
        })
        .collect()
}

fn cable_cands(t: &Topology) -> Vec<Cand> {
    let cables = pc_cables(t);
    let mut out = Vec::new();
    for (k, &(i, ib)) in cables.iter().enumerate() {
        for &(j, jb) in &cables[k + 1..] {
            let end = |t: &Topology, l: usize, b: bool| {
                let l = &t.links[l];
                if b { l.b.clone() } else { l.a.clone() }
            };
            let (x, y) = (end(t, i, ib), end(t, j, jb));
            if x.node == y.node {
                continue;
            }
            let mut broken = t.clone();
            if ib {
                broken.links[i].b = y.clone();
            } else {
                broken.links[i].a = y.clone();
            }
            if jb {
                broken.links[j].b = x.clone();
            } else {
                broken.links[j].a = x.clone();
            }
            let (a, b) = (name_of(t, x.node), name_of(t, y.node));
            out.push(Cand {
                broken,
                hint: "Kontrollera att varje dator sitter i rätt port på switchen.".into(),
                answer: format!("Kablarna till {a} och {b} sitter i varandras portar. Byt tillbaka."),
            });
        }
    }
    out
}

fn dhcp_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    // Nästa nät: tredje oktetten plus ett.
    let shift = |s: &str| -> Option<String> {
        let mut o = s.trim().parse::<std::net::Ipv4Addr>().ok()?.octets();
        o[2] = o[2].wrapping_add(1);
        Some(std::net::Ipv4Addr::from(o).to_string())
    };
    for n in &t.nodes {
        for (k, s) in n.ns.dhcp_servers.iter().enumerate() {
            let hint = format!(
                "Titta på DHCP-serverns inställningar i {}. I ett byggt nät behåller klienterna det gamla lånet tills nätet rivs och byggs om.",
                n.name
            );
            if let (Some(a), Some(b)) = (shift(&s.pool_start), shift(&s.pool_end)) {
                let mut broken = t.clone();
                if let Some(x) = broken.node_mut(n.id) {
                    x.ns.dhcp_servers[k].pool_start = a;
                    x.ns.dhcp_servers[k].pool_end = b;
                }
                out.push(Cand {
                    broken,
                    hint: hint.clone(),
                    answer: format!(
                        "DHCP-poolen i {} ligger i fel nät. Den ska vara {} till {}.",
                        n.name, s.pool_start, s.pool_end
                    ),
                });
            }
            if let Some(g) = shift(&s.gateway) {
                let mut broken = t.clone();
                if let Some(x) = broken.node_mut(n.id) {
                    x.ns.dhcp_servers[k].gateway = g;
                }
                out.push(Cand {
                    broken,
                    hint: hint.clone(),
                    answer: format!(
                        "DHCP-servern i {} delar ut fel gateway. Den ska vara {}.",
                        n.name, s.gateway
                    ),
                });
            }
        }
    }
    out
}

fn mtu_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for (i, l) in t.links.iter().enumerate() {
        for b in [false, true] {
            let ep = if b { &l.b } else { &l.a };
            let Some(n) = t.node(ep.node) else { continue };
            if !(n.kind.is_switch() || n.kind == NodeKind::Router) || l.bond.is_some() {
                continue;
            }
            let mut broken = t.clone();
            let x = &mut broken.links[i];
            let iface = if b { &mut x.b.iface } else { &mut x.a.iface };
            iface.mtu = Some(1000);
            out.push(Cand {
                broken,
                hint: format!(
                    "Små paket går fram men inte stora. Jämför MTU på portarna, börja i {}.",
                    n.name
                ),
                answer: format!(
                    "Porten {} på {} har MTU 1000. Ta bort den inställningen.",
                    ep.iface.name, n.name
                ),
            });
        }
    }
    out
}

fn port_security_cands(t: &Topology) -> Vec<Cand> {
    let mut out = Vec::new();
    for (i, pc_is_b) in pc_cables(t) {
        let l = &t.links[i];
        let (sw, pc) = if pc_is_b { (&l.a, &l.b) } else { (&l.b, &l.a) };
        if sw.iface.port_security.is_some() || sw.iface.dot1x {
            continue;
        }
        let mut broken = t.clone();
        let x = &mut broken.links[i];
        let iface = if pc_is_b { &mut x.a.iface } else { &mut x.b.iface };
        iface.port_security = Some(PortSecurity {
            allowed: vec!["02:00:00:00:00:99".into()],
            ..PortSecurity::default()
        });
        let (s, p) = (name_of(t, sw.node), name_of(t, pc.node));
        out.push(Cand {
            broken,
            hint: format!("Titta på port security på portarna i {s}."),
            answer: format!(
                "Porten {} på {s} släpper bara in en annan MAC-adress än den {p} har. Stäng av port security på den.",
                sw.iface.name
            ),
        });
    }
    out
}

/// En nft-regel i enheten `node` som släpper TCP till porten.
fn block(t: &Topology, node: u32, hook: &str, rule: &str) -> Topology {
    let mut broken = t.clone();
    if let Some(n) = broken.node_mut(node) {
        if !n.ns.nft.is_empty() && !n.ns.nft.ends_with('\n') {
            n.ns.nft.push('\n');
        }
        n.ns.nft.push_str(&format!(
            "table inet labfilter {{\n  chain {hook} {{\n    type filter hook {hook} priority -10; policy accept;\n    {rule}\n  }}\n}}\n"
        ));
    }
    broken
}

fn port_block_cands(t: &Topology, goals: &[Check]) -> Vec<Cand> {
    let mut out = Vec::new();
    for g in goals {
        let Check::Nar {
            till,
            port: Some(port),
            ..
        } = g
        else {
            continue;
        };
        let rule = format!("tcp dport {port} drop");
        for n in &t.nodes {
            // Servern själv (input), och routrarna (forward). Zonbrandväggar har egna regler.
            let hook = if &n.name == till {
                "input"
            } else if n.kind == NodeKind::Router && n.ns.firewall_zones.is_empty() {
                "forward"
            } else {
                continue;
            };
            out.push(Cand {
                broken: block(t, n.id, hook, &rule),
                hint: format!(
                    "Ping går men inte tjänsten. Titta på brandväggsreglerna (nft) i {}.",
                    n.name
                ),
                answer: format!("{} har en regel i kedjan {hook}: `{rule}`. Ta bort den.", n.name),
            });
        }
    }
    out
}

fn service_port_cands(t: &Topology, goals: &[Check]) -> Vec<Cand> {
    let mut out = Vec::new();
    for g in goals {
        let Check::Nar {
            till,
            port: Some(port),
            ..
        } = g
        else {
            continue;
        };
        let Some(n) = t.nodes.iter().find(|n| &n.name == till) else {
            continue;
        };
        for (k, s) in n.ns.services.iter().enumerate() {
            let own = if s.port == 0 { s.kind.port() } else { s.port };
            let forwarded =
                n.ns.forwards
                    .iter()
                    .any(|f| f.proto == ForwardProto::Tcp && f.external == *port);
            if own != *port || forwarded {
                continue;
            }
            let wrong = if *port < 1000 { *port + 8000 } else { *port + 1 };
            let mut broken = t.clone();
            if let Some(x) = broken.node_mut(n.id) {
                x.ns.services[k].port = wrong;
            }
            out.push(Cand {
                broken,
                hint: format!("Vilken port lyssnar tjänsten i {till} på?"),
                answer: format!(
                    "{} i {till} lyssnar på port {wrong}. Sätt porten till {port}.",
                    s.kind.label()
                ),
            });
        }
    }
    out
}

fn cands(t: &Topology, fault: Fault, goals: &[Check], pairs: &[(u32, u32)], rng: &mut Rng) -> Vec<Cand> {
    match fault {
        Fault::Known(k) => scenario::candidates(t, k, pairs, rng)
            .into_iter()
            .map(|c| Cand {
                broken: c.broken,
                hint: c.h2,
                answer: c.solution,
            })
            .collect(),
        Fault::Cable => cable_cands(t),
        Fault::Dhcp => dhcp_cands(t),
        Fault::Mtu => mtu_cands(t),
        Fault::PortSecurity => port_security_cands(t),
        Fault::PortBlocked => port_block_cands(t, goals),
        Fault::ServicePort => service_port_cands(t, goals),
    }
}

// ---------------------------------------------------------------- generatorn

struct Injected {
    fault: Fault,
    patch: Patch,
    hint: String,
    answer: String,
}

struct Lab<'a> {
    base: &'a Topology,
    json: Value,
    goals: Vec<Check>,
    errors: std::collections::BTreeSet<String>,
    pairs: Vec<(u32, u32)>,
}

impl Lab<'_> {
    fn new_errors(&self, t: &Topology) -> bool {
        scenario::error_messages(t)
            .iter()
            .any(|m| !self.errors.contains(m))
    }

    /// Ett fel av slaget som bryter målet `must` (eller något mål) och kan läggas till `have`.
    fn find(&self, fault: Fault, must: Option<usize>, have: &[Injected], rng: &mut Rng) -> Option<Injected> {
        let mut all = cands(self.base, fault, &self.goals, &self.pairs, rng);
        rng.shuffle(&mut all);
        for c in all {
            let broken = failing(&c.broken, &self.goals);
            if must.map_or(broken.is_empty(), |g| !broken.contains(&g)) || self.new_errors(&c.broken) {
                continue;
            }
            let mut patch = Patch::new();
            diff(
                &self.json,
                &serde_json::to_value(&c.broken).ok()?,
                &mut Vec::new(),
                &mut patch,
            );
            if patch.is_empty() || have.iter().any(|h| overlap(&h.patch, &patch)) {
                continue;
            }
            return Some(Injected {
                fault,
                patch,
                hint: c.hint,
                answer: c.answer,
            });
        }
        None
    }

    fn net(&self, faults: &[&Injected]) -> Option<Topology> {
        let p: Vec<&Patch> = faults.iter().map(|f| &f.patch).collect();
        apply(&self.json, &p)
    }

    /// Fel till svårighetsgraden, eller `None` om det inte går i det här nätet.
    fn inject(&self, level: Level, rng: &mut Rng) -> Option<Vec<Injected>> {
        let mut kinds = level.kinds();
        rng.shuffle(&mut kinds);
        let first = kinds.iter().find_map(|k| self.find(*k, None, &[], rng))?;
        if level != Level::Svar {
            return Some(vec![first]);
        }
        let mut shared = failing(&self.net(&[&first])?, &self.goals);
        rng.shuffle(&mut shared);
        let count = if rng.below(3) == 0 { 3 } else { 2 };
        for goal in shared {
            let mut list = vec![Injected {
                patch: first.patch.clone(),
                hint: first.hint.clone(),
                answer: first.answer.clone(),
                ..first
            }];
            rng.shuffle(&mut kinds);
            for &k in kinds.iter().filter(|&&k| k != first.fault) {
                if list.len() == count {
                    break;
                }
                if list.iter().any(|x| x.fault == k) {
                    continue;
                }
                let Some(next) = self.find(k, Some(goal), &list, rng) else {
                    continue;
                };
                list.push(next);
                // Alla tillsammans ska bryta målet, och inget fel får vara onödigt.
                let all: Vec<&Injected> = list.iter().collect();
                let ok = self
                    .net(&all)
                    .is_some_and(|t| !self.new_errors(&t) && failing(&t, &self.goals).contains(&goal))
                    && (0..list.len()).all(|i| {
                        let rest: Vec<&Injected> = list
                            .iter()
                            .enumerate()
                            .filter(|(j, _)| *j != i)
                            .map(|(_, f)| f)
                            .collect();
                        self.net(&rest)
                            .is_some_and(|t| !failing(&t, &self.goals).is_empty())
                    });
                if !ok {
                    list.pop();
                }
            }
            if list.len() >= 2 {
                return Some(list);
            }
        }
        None
    }
}

/// Utan namn och anteckningar (de beskriver det fungerande nätet) och utan slumpade mappnamn.
fn neutral(mut t: Topology) -> Topology {
    t.name = "Slumpat uppdrag".into();
    t.notes.clear();
    for s in t.nodes.iter_mut().flat_map(|n| &mut n.ns.services) {
        s.data_id.clear();
    }
    t
}

fn build(template: &str, base: &Topology, level: Level, seed: u64, rng: &mut Rng) -> Option<Generated> {
    let errors = scenario::error_messages(base);
    if !errors.is_empty() {
        return None;
    }
    let goals = goals(base, rng);
    if goals.is_empty() {
        return None;
    }
    let lab = Lab {
        base,
        json: serde_json::to_value(base).ok()?,
        errors,
        pairs: scenario::reach_pairs(base),
        goals,
    };
    let faults = lab.inject(level, rng)?;
    let all: Vec<&Injected> = faults.iter().collect();
    let broken = lab.net(&all)?;
    let without = (0..faults.len())
        .map(|i| {
            let rest: Vec<&Injected> = faults
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, f)| f)
                .collect();
            lab.net(&rest)
        })
        .collect::<Option<Vec<_>>>()?;
    let mut hints = BTreeMap::new();
    for f in &faults {
        hints.insert((0, f.fault.area().to_string()), ());
    }
    let mut hints: Vec<String> = hints.into_keys().map(|k| k.1).collect();
    hints.extend(faults.iter().map(|f| f.hint.clone()));
    hints.extend(faults.iter().map(|f| f.answer.clone()));
    hints.truncate(uppdrag::MAX_HINTS);
    let mut exercise = Exercise::new(&format!("Slumpat fel ({}), frö {seed}", level.label()));
    exercise.tasks.push(Task {
        title: "Felsökning".into(),
        instructions: format!(
            "Nätet fungerade, men nu har {} smugit sig in. Hitta och rätta så att alla mål är uppfyllda. \
             Alla sätt som når målen räknas.",
            if level == Level::Svar {
                "flera fel"
            } else {
                "ett fel"
            }
        ),
        start: broken,
        goals: lab.goals.clone(),
        hints,
        points: match level {
            Level::Latt => 10,
            Level::Medel => 20,
            Level::Svar => 30,
        },
        ..Task::default()
    });
    exercise.verify().ok()?;
    Some(Generated {
        exercise,
        base: base.clone(),
        faults: faults.into_iter().map(|f| (f.fault, f.answer)).collect(),
        level,
        seed,
        template: template.into(),
        without,
    })
}

/// Ett nytt frö av klockan, kort nog att skriva av.
pub fn random_seed() -> u64 {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64);
    Rng(n).next_u64() % 1_000_000
}

fn template(id: &str) -> Option<Topology> {
    templates::all()
        .into_iter()
        .find(|t| t.id == id)
        .map(|t| neutral((t.build)()))
}

/// Ett uppdrag på mallen som fröet väljer.
pub fn generate(level: Level, seed: u64) -> Result<Generated> {
    // Egen ström per svårighet, så att samma frö inte ger samma nät på alla tre.
    let mut rng = Rng(seed ^ (level as u64 + 1).wrapping_mul(0xA076_1D64_78BD_642F));
    let start = rng.below(BASES.len());
    for i in 0..BASES.len() {
        let id = BASES[(start + i) % BASES.len()];
        if let Some(base) = template(id)
            && let Some(g) = build(id, &base, level, seed, &mut rng)
        {
            return Ok(g);
        }
    }
    bail!("Det gick inte att göra ett uppdrag av någon mall.")
}

/// Ett uppdrag på mallen `id`, eller på `own` (användarens ritning).
pub fn generate_on(level: Level, seed: u64, id: &str, own: Option<&Topology>) -> Result<Generated> {
    let mut rng = Rng(seed ^ (level as u64 + 1).wrapping_mul(0xA076_1D64_78BD_642F));
    let base = match own {
        Some(t) => neutral(t.clone()),
        None => match template(id) {
            Some(t) => t,
            None => bail!("Mallen {id} finns inte."),
        },
    };
    if !scenario::error_messages(&base).is_empty() {
        bail!("Nätet har fel. Rätta dem först (Kontrollera).");
    }
    let name = if own.is_some() { "egen" } else { id };
    match build(name, &base, level, seed, &mut rng) {
        Some(g) => Ok(g),
        None => bail!(
            "Det går inte att göra ett {} uppdrag av det här nätet. Det behöver minst två datorer \
             som når varandra, och delar som går att förstöra.",
            match level {
                Level::Latt => "lätt",
                Level::Medel => "medelsvårt",
                Level::Svar => "svårt",
            }
        ),
    }
}

#[cfg(test)]
#[path = "slump/tests.rs"]
mod tests;
