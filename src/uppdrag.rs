//! Egna uppdrag och prov: en delbar fil (`.natuppdrag`, JSON med version) med uppgifter,
//! startnät, mål, ledtrådar och eventuell tidsgräns, och rättningen av dem.
//!
//! **Filen är opålitlig.** `parse` begränsar storleken, antalet och längden på allt, tillåter
//! inga okända fält i uppdragsdelen och nekar det i startnätet som rör själva datorn
//! (befintliga gränssnitt, värden som är datorn, Azure, egna diskfiler och QEMU-argument,
//! redan befintliga containrar). Ingenting körs när filen öppnas: startnätet byggs först när
//! användaren trycker Bygg, genom samma `allow`-regler som en vanlig labbfil. `contents`
//! räknar upp det som körs vid ett bygge, så att det visas före.
//!
//! **Målen** (`Check`) rättas mot ritningen (`grade`), och i det byggda nätet med ett fast
//! litet urval läsande kommandon (`probe`): ping, `nc -z`, `ss` och `dig`. Nya slag av mål
//! läggs till som en variant i `Check` med en rad i `text`, `check_drawing` och vid behov `probe`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::academy::{self, Goal, GoalStatus};
use crate::model::{NodeKind, ServiceKind, Topology};
use crate::{pathtrace, scenario, validate};

pub const VERSION: u32 = 1;
/// Filändelsen, utan punkt.
pub const EXTENSION: &str = "natuppdrag";
pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_TASKS: usize = 20;
pub const MAX_GOALS: usize = 30;
pub const MAX_HINTS: usize = 10;
pub const MAX_NODES: usize = 100;
pub const MAX_LINKS: usize = 200;
pub const MAX_MINUTES: u32 = 600;
pub const MAX_POINTS: u32 = 1000;
pub const MAX_TITLE: usize = 120;
pub const MAX_TEXT: usize = 8000;
pub const MAX_HINT: usize = 1000;
/// Namn i ett mål (enheter, portar, nät).
const MAX_NAME: usize = 64;

/// En fil: ett uppdrag (en uppgift) eller ett prov (flera, `exam`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Exercise {
    pub version: u32,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Prov: inga ledtrådar, ingen AI och ingen felsökningshjälp medan det pågår.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exam: bool,
    /// Tidsgräns för hela filen. `None` = ingen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    pub tasks: Vec<Task>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instructions: String,
    /// Nätet som uppgiften börjar med.
    pub start: Topology,
    pub goals: Vec<Check>,
    /// Ledtrådar, en i taget, från vag till tydlig. Visas aldrig i ett prov.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hints: Vec<String>,
    #[serde(default = "ten")]
    pub points: u32,
}

fn ten() -> u32 {
    10
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "TCP",
            Proto::Udp => "UDP",
        }
    }
}

/// Ett mål som programmet kan rätta själv.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "typ", rename_all = "snake_case", deny_unknown_fields)]
pub enum Check {
    /// `fran` når `till` (nodnamn eller adress), eller når inte (`ska = false`).
    Nar {
        fran: String,
        till: String,
        /// Med port: en anslutning dit, annars ping.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default)]
        proto: Proto,
        /// Ping med så här många byte data utan uppdelning (MTU).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        byte: Option<u16>,
        #[serde(default = "yes", skip_serializing_if = "is_true")]
        ska: bool,
    },
    /// Namnet ger adressen hos datorn.
    Namn { fran: String, namn: String, ip: String },
    /// Gränssnittet har en adress i nätet (`10.0.0.0/24`).
    Adress {
        enhet: String,
        granssnitt: String,
        nat: String,
    },
    /// Porten är accessport i VLAN:et.
    Vlan { enhet: String, port: String, vlan: u16 },
    /// Porten är en trunk som bär alla VLAN:en.
    Trunk {
        enhet: String,
        port: String,
        vlan: Vec<u16>,
    },
    /// Rutt till `mal` via `via`.
    Rutt { enhet: String, mal: String, via: String },
    /// Enheten har tjänsten, och i det byggda nätet lyssnar den.
    Tjanst { enhet: String, tjanst: ServiceKind },
    /// Minst så många enheter av slaget.
    Enhet { slag: NodeKind, antal: u32 },
    /// Kontrollera hittar inga fel i ritningen.
    UtanFel,
}

impl Check {
    pub fn reach(from: &str, to: &str) -> Check {
        Check::Nar {
            fran: from.into(),
            till: to.into(),
            port: None,
            proto: Proto::Tcp,
            byte: None,
            ska: true,
        }
    }

    /// Målet i klartext.
    pub fn text(&self) -> String {
        match self {
            Check::Nar {
                fran,
                till,
                port,
                proto,
                byte,
                ska,
            } => {
                let inte = if *ska { "" } else { "INTE " };
                let how = match (port, byte) {
                    (Some(p), _) => format!(" på {} port {p}", proto.label()),
                    (None, Some(b)) => format!(" med stora paket ({b} byte)"),
                    (None, None) => String::new(),
                };
                format!("{fran} ska {inte}nå {till}{how}.")
            }
            Check::Namn { fran, namn, ip } => format!("{fran} ska få {ip} för namnet {namn}."),
            Check::Adress {
                enhet,
                granssnitt,
                nat,
            } => format!("{enhet}:{granssnitt} ska ha en adress i {nat}."),
            Check::Vlan { enhet, port, vlan } => {
                format!("Porten {port} på {enhet} ska vara accessport i VLAN {vlan}.")
            }
            Check::Trunk { enhet, port, vlan } => {
                let v: Vec<String> = vlan.iter().map(u16::to_string).collect();
                format!(
                    "Porten {port} på {enhet} ska vara trunk för VLAN {}.",
                    v.join(", ")
                )
            }
            Check::Rutt { enhet, mal, via } => format!("{enhet} ska ha rutten {mal} via {via}."),
            Check::Tjanst { enhet, tjanst } => format!("{} ska köra på {enhet}.", capital(tjanst.label())),
            Check::Enhet { slag, antal } => {
                format!("Nätet ska ha minst {antal} av typen {}.", slag.label())
            }
            Check::UtanFel => "Kontrollen av ritningen ska inte hitta några fel.".into(),
        }
    }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

// ---------------------------------------------------------------- rättning mot ritningen

fn node<'a>(t: &'a Topology, name: &str) -> Option<&'a crate::model::Node> {
    t.nodes.iter().find(|n| n.name == name)
}

/// Kan ett paket på `size` byte data gå från `from` till `to` utan att delas upp? Alla kablar
/// på vägen måste ha en MTU som räcker i båda ändar.
fn mtu_fits(t: &Topology, from: crate::model::NodeId, to: &str, size: u16) -> bool {
    let Ok(tr) = pathtrace::trace(t, from, to, None) else {
        return false;
    };
    tr.hops
        .iter()
        .flat_map(|h| &h.links)
        .filter_map(|l| t.link(*l))
        .flat_map(|l| [&l.a.iface, &l.b.iface])
        .all(|i| i.mtu.unwrap_or(1500) >= u32::from(size) + 28)
}

/// Spärrar port security ändens dator? Modellen vet inte datorers MAC-adresser (de får nya vid
/// varje bygge), så en port vars lista är full av andra adresser räknas som stängd för den.
fn locked_out(t: &Topology, name: &str) -> bool {
    let Some(n) = node(t, name) else {
        return false;
    };
    if !matches!(n.kind, NodeKind::Pc | NodeKind::Router) {
        return false;
    }
    t.links_of(n.id).any(|l| {
        let Some((_, peer)) = l.ends_for(n.id) else {
            return false;
        };
        peer.iface
            .port_security
            .as_ref()
            .is_some_and(|p| !p.allowed.is_empty() && p.allowed.len() >= usize::from(p.max_macs.max(1)))
    })
}

fn yes_no(t: &Topology, c: &Check) -> Result<(), String> {
    let Check::Nar {
        fran,
        till,
        port,
        proto,
        byte,
        ska,
    } = c
    else {
        return Ok(());
    };
    let Some(f) = node(t, fran).map(|n| n.id) else {
        return Err(format!("Enheten {fran} finns inte i ritningen."));
    };
    if node(t, till).is_none() && till.parse::<std::net::IpAddr>().is_err() {
        return Err(format!("Enheten {till} finns inte i ritningen."));
    }
    let reaches = !locked_out(t, fran)
        && !locked_out(t, till)
        && match (port, byte) {
            (Some(p), _) => scenario::reaches_port(t, f, till, *proto == Proto::Udp, *p),
            (None, Some(b)) => scenario::reaches(t, f, till) && mtu_fits(t, f, till, *b),
            (None, None) => scenario::reaches(t, f, till),
        };
    match (reaches, ska) {
        (true, true) | (false, false) => Ok(()),
        (false, true) => Err(format!("{fran} når inte {till} än.")),
        (true, false) => Err(format!("{fran} når fortfarande {till}.")),
    }
}

fn from_goal(t: &Topology, g: Goal) -> Result<(), String> {
    match academy::evaluate(&g, t, None) {
        GoalStatus::Done => Ok(()),
        GoalStatus::NotYet(m) => Err(m),
        GoalStatus::NeedsLive => Ok(()),
    }
}

/// Är målet uppfyllt enligt ritningen? Annars en förklaring.
pub fn check_drawing(t: &Topology, c: &Check) -> Result<(), String> {
    match c {
        Check::Nar { .. } => yes_no(t, c),
        Check::Namn { fran, namn, ip } => from_goal(
            t,
            Goal::Resolves {
                from: fran.clone(),
                name: namn.clone(),
                ip: ip.clone(),
            },
        ),
        Check::Adress {
            enhet,
            granssnitt,
            nat,
        } => from_goal(
            t,
            Goal::HasAddress {
                node: enhet.clone(),
                iface: granssnitt.clone(),
                in_subnet: nat.clone(),
            },
        ),
        Check::Vlan { enhet, port, vlan } => from_goal(
            t,
            Goal::HasVlan {
                node: enhet.clone(),
                iface: port.clone(),
                vlan: *vlan,
            },
        ),
        Check::Trunk { enhet, port, vlan } => from_goal(
            t,
            Goal::HasTrunk {
                node: enhet.clone(),
                iface: port.clone(),
                vids: vlan.clone(),
            },
        ),
        Check::Rutt { enhet, mal, via } => from_goal(
            t,
            Goal::HasRoute {
                node: enhet.clone(),
                dest: mal.clone(),
                via: via.clone(),
            },
        ),
        Check::Tjanst { enhet, tjanst } => from_goal(
            t,
            Goal::HasService {
                node: enhet.clone(),
                kind: *tjanst,
            },
        ),
        Check::Enhet { slag, antal } => {
            let n = t.nodes.iter().filter(|n| n.kind == *slag).count();
            if n >= *antal as usize {
                Ok(())
            } else {
                Err(format!("Det finns {n} av {antal}."))
            }
        }
        Check::UtanFel => {
            if validate::has_errors(&validate::validate(t)) {
                Err("Kontrollen av ritningen hittar fel.".into())
            } else {
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------- det byggda nätet

/// Ett läsande kommando som prövar ett mål i det byggda nätet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub argv: Vec<String>,
    expect: Expect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Expect {
    /// Lyckas kommandot ska målet vara uppfyllt (eller tvärtom).
    Exit(bool),
    /// Någon lyssnar på porten enligt `ss -Hlntu`.
    Listens(u16),
    /// `dig +short` ger adressen.
    Answer(String),
}

impl Probe {
    /// Är målet uppfyllt? `output` är `None` om kommandot misslyckades, annars stdout.
    pub fn passed(&self, output: Option<&str>) -> bool {
        match &self.expect {
            Expect::Exit(want) => output.is_some() == *want,
            Expect::Listens(port) => output.is_some_and(|o| {
                let end = format!(":{port}");
                o.lines()
                    .any(|l| l.split_whitespace().nth(4).is_some_and(|a| a.ends_with(&end)))
            }),
            Expect::Answer(ip) => output.is_some_and(|o| o.lines().any(|l| l.trim() == ip)),
        }
    }
}

/// Har `to` en fast adress? En DHCP-klients adress vet bara lånet, så den går inte att pinga
/// efter ritningen.
pub(crate) fn fixed_address(t: &Topology, to: &str) -> bool {
    let Some(n) = node(t, to) else {
        return to.parse::<std::net::IpAddr>().is_ok();
    };
    t.links_of(n.id).filter_map(|l| l.ends_for(n.id)).any(|(e, _)| {
        !e.iface.dhcp && (!e.iface.addrs.is_empty() || e.iface.vlans.iter().any(|v| !v.addrs.is_empty()))
    })
}

/// Kommandot som prövar målet i nätet `built`, om det går att pröva där. UDP-portar och
/// inställningar (adresser, VLAN, rutter) rättas bara mot ritningen.
pub fn probe(built: &Topology, c: &Check) -> Option<Probe> {
    let in_ns = |name: &str, argv: &[&str]| -> Option<Vec<String>> {
        let n = node(built, name)?;
        let ns = built.node_ns(n.id)?;
        let mut v: Vec<String> = ["ip", "netns", "exec", &ns].map(String::from).to_vec();
        v.extend(argv.iter().map(|s| s.to_string()));
        Some(v)
    };
    let ip_of = |to: &str| pathtrace::resolve_target(built, to).ok().map(|r| r.0);
    match c {
        Check::Nar {
            fran,
            till,
            port,
            proto,
            byte,
            ska,
        } => {
            let ip = ip_of(till).filter(|_| fixed_address(built, till))?;
            let argv = match (port, byte) {
                (Some(_), _) if *proto == Proto::Udp => return None,
                (Some(p), _) => in_ns(fran, &["nc", "-z", "-w", "2", &ip, &p.to_string()])?,
                (None, Some(b)) => in_ns(
                    fran,
                    &[
                        "ping",
                        "-c",
                        "2",
                        "-W",
                        "1",
                        "-M",
                        "do",
                        "-s",
                        &b.to_string(),
                        &ip,
                    ],
                )?,
                (None, None) => in_ns(fran, &["ping", "-c", "2", "-W", "1", &ip])?,
            };
            Some(Probe {
                argv,
                expect: Expect::Exit(*ska),
            })
        }
        Check::Namn { fran, namn, ip } => Some(Probe {
            argv: in_ns(fran, &["dig", "+short", "+time=2", "+tries=1", namn])?,
            expect: Expect::Answer(ip.clone()),
        }),
        Check::Tjanst { enhet, tjanst } => {
            let n = node(built, enhet)?;
            let s = n.ns.services.iter().find(|s| s.kind == *tjanst)?;
            let port = if s.port == 0 { tjanst.port() } else { s.port };
            // IDS och övervakaren lyssnar inte på någon port, och VPN kan vara en kärntunnel.
            if port == 0 || *tjanst == ServiceKind::Vpn {
                return None;
            }
            Some(Probe {
                argv: in_ns(enhet, &["ss", "-Hlntu"])?,
                expect: Expect::Listens(port),
            })
        }
        _ => None,
    }
}

/// Alla mål i uppgiften som går att pröva i det byggda nätet: (målets nummer, kommandot).
pub fn probes(built: &Topology, task: &Task) -> Vec<(usize, Probe)> {
    task.goals
        .iter()
        .enumerate()
        .filter_map(|(i, c)| probe(built, c).map(|p| (i, p)))
        .collect()
}

/// Ett mål efter rättningen.
#[derive(Clone, Debug, PartialEq)]
pub struct Graded {
    pub text: String,
    pub ok: bool,
    /// Varför det inte är uppfyllt.
    pub why: String,
}

/// Rättar uppgiftens mål mot ritningen, och mot det byggda nätet för de mål som har ett svar i
/// `live` (målets nummer -> uppfyllt). Ett mål måste hålla i båda.
pub fn grade(task: &Task, t: &Topology, live: &BTreeMap<usize, bool>) -> Vec<Graded> {
    task.goals
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let why = match check_drawing(t, c) {
                Err(m) => m,
                Ok(()) if live.get(&i) == Some(&false) => "Det byggda nätet visar något annat.".into(),
                Ok(()) => String::new(),
            };
            Graded {
                text: c.text(),
                ok: why.is_empty(),
                why,
            }
        })
        .collect()
}

pub fn passed(graded: &[Graded]) -> bool {
    !graded.is_empty() && graded.iter().all(|g| g.ok)
}

// ---------------------------------------------------------------- filen

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && !s.starts_with('-')
        && s.chars().all(|c| c.is_alphanumeric() || "._:/-".contains(c))
}

fn text_ok(what: &str, s: &str, max: usize) -> Result<()> {
    if s.chars().count() > max {
        bail!("{what} är för lång (högst {max} tecken).");
    }
    if s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        bail!("{what} innehåller styrtecken.");
    }
    Ok(())
}

fn check_ok(c: &Check) -> Result<()> {
    let names: Vec<&str> = match c {
        Check::Nar { fran, till, .. } => vec![fran, till],
        Check::Namn { fran, namn, ip } => vec![fran, namn, ip],
        Check::Adress {
            enhet,
            granssnitt,
            nat,
        } => vec![enhet, if granssnitt == "*" { "alla" } else { granssnitt }, nat],
        Check::Vlan { enhet, port, .. } => vec![enhet, port],
        Check::Trunk { enhet, port, vlan } => {
            if vlan.is_empty() || vlan.len() > 64 {
                bail!("Ett trunk-mål ska ha 1 till 64 VLAN.");
            }
            vec![enhet, port]
        }
        Check::Rutt { enhet, mal, via } => vec![enhet, mal, via],
        Check::Tjanst { enhet, .. } => vec![enhet],
        Check::Enhet { antal, .. } => {
            if *antal == 0 || *antal as usize > MAX_NODES {
                bail!("Antalet enheter i ett mål ska vara 1 till {MAX_NODES}.");
            }
            vec![]
        }
        Check::UtanFel => vec![],
    };
    if let Some(bad) = names.into_iter().find(|n| !name_ok(n)) {
        bail!("Ogiltigt namn i ett mål: {bad:?}");
    }
    Ok(())
}

/// Det i ett startnät som en delad fil aldrig får innehålla, eftersom det rör datorn utanför
/// labbet.
fn forbidden(t: &Topology) -> Result<()> {
    for n in &t.nodes {
        let what = match n.kind {
            NodeKind::External => Some("ett av datorns egna gränssnitt"),
            NodeKind::Azure => Some("en Azure-VM"),
            NodeKind::Vm if !n.vm.disk.trim().is_empty() => Some("en egen diskfil till en VM"),
            NodeKind::Vm if !n.vm.extra_args.trim().is_empty() => Some("egna argument till QEMU"),
            NodeKind::Container if n.container.existing => Some("en redan befintlig container"),
            _ if n.ns.in_root => Some("en värd som är datorn själv"),
            _ => None,
        };
        if let Some(w) = what {
            bail!(
                "Enheten {} använder {w}. Det tillåts inte i en uppdragsfil.",
                n.name
            );
        }
    }
    Ok(())
}

fn topology_ok(t: &Topology) -> Result<()> {
    if t.nodes.len() > MAX_NODES || t.links.len() > MAX_LINKS {
        bail!("Startnätet är för stort (högst {MAX_NODES} enheter och {MAX_LINKS} kablar).");
    }
    let ids: BTreeSet<u32> = t.nodes.iter().map(|n| n.id).collect();
    let links: BTreeSet<u32> = t.links.iter().map(|l| l.id).collect();
    if ids.len() != t.nodes.len() || links.len() != t.links.len() {
        bail!("Startnätet har dubbla id.");
    }
    if t.links
        .iter()
        .any(|l| !ids.contains(&l.a.node) || !ids.contains(&l.b.node))
    {
        bail!("Startnätet har en kabel till en enhet som inte finns.");
    }
    let mut names = BTreeSet::new();
    for n in &t.nodes {
        if !name_ok(&n.name) || n.name.contains(['/', ':']) || !names.insert(&n.name) {
            bail!("Ogiltigt eller dubbelt enhetsnamn: {:?}", n.name);
        }
    }
    forbidden(t)
}

impl Exercise {
    pub fn new(title: &str) -> Exercise {
        Exercise {
            version: VERSION,
            title: title.into(),
            ..Exercise::default()
        }
    }

    pub fn max_points(&self) -> u32 {
        self.tasks.iter().map(|t| t.points).sum()
    }

    /// Alla gränser och förbud. Körs både när en fil öppnas och innan den sparas.
    pub fn verify(&self) -> Result<()> {
        if self.version != VERSION {
            bail!(
                "Filen har version {}, men den här versionen av Nätlabb läser version {VERSION}.",
                self.version
            );
        }
        if self.title.trim().is_empty() {
            bail!("Uppdraget saknar titel.");
        }
        text_ok("Titeln", &self.title, MAX_TITLE)?;
        text_ok("Beskrivningen", &self.description, MAX_TEXT)?;
        if self.minutes.is_some_and(|m| m == 0 || m > MAX_MINUTES) {
            bail!("Tidsgränsen ska vara 1 till {MAX_MINUTES} minuter.");
        }
        if self.tasks.is_empty() || self.tasks.len() > MAX_TASKS {
            bail!("Filen ska ha 1 till {MAX_TASKS} uppgifter.");
        }
        for (i, t) in self.tasks.iter().enumerate() {
            let at = || format!("Uppgift {}", i + 1);
            text_ok("Uppgiftens titel", &t.title, MAX_TITLE).with_context(at)?;
            text_ok("Instruktionen", &t.instructions, MAX_TEXT).with_context(at)?;
            if t.goals.is_empty() || t.goals.len() > MAX_GOALS {
                bail!("Uppgift {}: ange 1 till {MAX_GOALS} mål.", i + 1);
            }
            if t.hints.len() > MAX_HINTS {
                bail!("Uppgift {}: högst {MAX_HINTS} ledtrådar.", i + 1);
            }
            for h in &t.hints {
                text_ok("En ledtråd", h, MAX_HINT).with_context(at)?;
            }
            if t.points > MAX_POINTS {
                bail!("Uppgift {}: högst {MAX_POINTS} poäng.", i + 1);
            }
            t.goals.iter().try_for_each(check_ok).with_context(at)?;
            topology_ok(&t.start).with_context(at)?;
        }
        Ok(())
    }

    pub fn parse(text: &str) -> Result<Exercise> {
        if text.len() > MAX_BYTES {
            bail!("Filen är för stor (högst {} kB).", MAX_BYTES / 1024);
        }
        let e: Exercise = serde_json::from_str(text).context("Filen är inte ett uppdrag")?;
        e.verify()?;
        Ok(e)
    }

    pub fn load(path: &Path) -> Result<Exercise> {
        let f = std::fs::File::open(path).with_context(|| format!("kunde inte läsa {}", path.display()))?;
        if !f.metadata()?.is_file() {
            bail!("{} är inte en vanlig fil.", path.display());
        }
        let mut text = String::new();
        f.take(MAX_BYTES as u64 + 1).read_to_string(&mut text)?;
        Exercise::parse(&text)
    }

    pub fn to_json(&self) -> Result<String> {
        // Mappar för sparade filer och brev hör till den här datorn och följer inte med.
        let mut e = self.clone();
        for s in e
            .tasks
            .iter_mut()
            .flat_map(|t| &mut t.start.nodes)
            .flat_map(|n| &mut n.ns.services)
        {
            s.data_id.clear();
        }
        e.verify()?;
        let text = serde_json::to_string_pretty(&e)?;
        if text.len() > MAX_BYTES {
            bail!("Filen blir för stor (högst {} kB).", MAX_BYTES / 1024);
        }
        Ok(text + "\n")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = self.to_json()?;
        std::fs::write(path, text).with_context(|| format!("kunde inte skriva {}", path.display()))
    }
}

impl Task {
    /// Startnätet som det läggs i ritningen: egna mappar för tjänsternas filer.
    pub fn start_topology(&self) -> Topology {
        let mut t = self.start.clone();
        for s in t.nodes.iter_mut().flat_map(|n| &mut n.ns.services) {
            if matches!(s.kind, ServiceKind::Mail | ServiceKind::Fileserver) {
                s.data_id = crate::svcdata::new_id();
            }
        }
        t
    }
}

/// Vad ett bygge av filens nät kör utöver att skapa enheter och kablar. Visas innan filen
/// öppnas. Ingenting av det körs förrän användaren bygger nätet.
pub fn contents(e: &Exercise) -> Vec<String> {
    let mut out = Vec::new();
    for (i, task) in e.tasks.iter().enumerate() {
        let t = &task.start;
        let mut add = |s: String| out.push(format!("Uppgift {}: {s}", i + 1));
        add(format!("{} enheter och {} kablar.", t.nodes.len(), t.links.len()));
        for n in &t.nodes {
            let name = &n.name;
            if n.kind == NodeKind::Container {
                let cmd = n.container.command.join(" ");
                add(format!(
                    "{name} är en container av avbilden \"{}\" ({}){}. Avbilden hämtas från nätet och körs.",
                    n.container.image,
                    n.container.engine.label(),
                    if cmd.is_empty() {
                        String::new()
                    } else {
                        format!(" med kommandot \"{cmd}\"")
                    }
                ));
            }
            if n.kind == NodeKind::Vm && !n.vm.image.is_empty() {
                add(format!("{name} är en virtuell maskin ({}).", n.vm.image));
            }
            if !n.ns.nft.trim().is_empty() {
                add(format!("{name} har egna nft-regler."));
            }
            for s in &n.ns.services {
                let extra = if s.sql.is_empty() { "" } else { " med egen SQL" };
                add(format!("{name} kör {}{extra}.", s.kind.label()));
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "uppdrag/tests.rs"]
mod tests;
