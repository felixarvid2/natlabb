//! Nätlabb Academy: övningar med steg för steg, där programmet kontrollerar om uppgiften är löst.
//!
//! En kurs (`Course`) har lektioner (`Lesson`) och en lektion har uppgifter (`Task`). Varje
//! uppgift har ett mål (`Goal`) som `evaluate` kontrollerar mot den aktuella ritningen:
//!
//! - Det mesta kontrolleras i modellen: `Reach`/`NotReach` med `pathtrace::trace`, adresser,
//!   gateway, VLAN, rutter.
//! - Brandvägg: `Blocked` använder `scenario::firewall_block`, en lös tolkning av nft-texten
//!   (`ip saddr/daddr`, `iifname/oifname`, drop/accept/policy). Den är inte en riktig nft.
//! - NAT (masquerade) går inte att bevisa i modellen: `NftHas` letar bara efter orden i
//!   reglerna, och sedan visas det på riktigt med `LivePing` i det byggda nätet.
//! - `Built` och `LivePing` behöver det byggda nätet. `evaluate` svarar `NeedsLive`; appen läser
//!   av nätet (`LiveState`), kör pingen som root och lämnar svaret i `Env::pings`.
//! - OSPF, RIP och BGP räknas i modellen (se `crate::routing`): `Learns` kräver att rutten
//!   kommer från protokollet och inte har lagts för hand.
//!
//! Klara uppgifter ligger kvar i `Progress` (appen sparar den), även om ritningen ändras efteråt.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::firewall;
use crate::inspect::LiveState;
use crate::model::{
    FirewallAction, FirewallProto, Iface, NodeId, NodeKind, ServiceKind, SubIface, Topology, VlanMode,
};
use crate::pathtrace;
use crate::scenario::{self, FaultKind, Rng, Scenario};
use crate::templates;

// ---------------------------------------------------------------- typer

pub struct Course {
    pub id: String,
    pub title: String,
    pub summary: String,
    /// Kursen finns inte än: visas grå med "kommer senare" och går inte att öppna.
    pub coming_soon: bool,
    pub lessons: Vec<Lesson>,
}

/// Hur en lektions ritning ser ut när den laddas.
#[derive(Clone, Debug)]
pub enum Start {
    /// Ett färdigt labb (`templates::all()`, id).
    Template(&'static str),
    /// En ritning byggd av en funktion.
    Build(fn() -> Topology),
    /// Ett felsökningsuppdrag: ritningen är nätet med felet.
    Scenario {
        template: &'static str,
        kind: FaultKind,
        seed: u64,
    },
}

pub struct Lesson {
    pub id: String,
    pub title: String,
    /// Kort undervisningstext.
    pub intro: String,
    pub start: Start,
    pub tasks: Vec<Task>,
}

pub struct Task {
    pub id: String,
    pub text: String,
    pub hint: String,
    pub goal: Goal,
    /// Lösningen i klartext ("Visa lösning").
    pub solution_text: String,
    /// Lösningen som ändring av startritningen. `None` för quiz och uppdrag (se `apply_solution`).
    pub solution: Option<fn(&mut Topology)>,
}

/// Vad som ska vara sant. Namn är enheternas namn i ritningen.
#[derive(Clone, Debug, PartialEq)]
pub enum Goal {
    /// `from` når `to` (nodnamn eller adress), enligt `pathtrace` och brandväggsreglerna.
    Reach {
        from: String,
        to: String,
    },
    /// `from` kan (`open`) eller kan inte ansluta till TCP-porten `port` på
    /// enheten `to`, enligt ritningens vägar och brandväggar.
    Port {
        from: String,
        to: String,
        port: u16,
        open: bool,
    },
    /// `from` når inte `to` (t.ex. isolerade VLAN). Kräver att `from` finns.
    NotReach {
        from: String,
        to: String,
    },
    /// Gränssnittet har en adress i `in_subnet` (`192.168.1.0/24`) med samma prefix.
    /// Undergränssnitt heter `eth0.10`.
    HasAddress {
        node: String,
        iface: String,
        in_subnet: String,
    },
    HasGateway {
        node: String,
        gateway: String,
    },
    /// Accessport (på en switch eller en dators kabel) i VLAN `vlan`.
    HasVlan {
        node: String,
        iface: String,
        vlan: u16,
    },
    /// Trunk som bär alla `vids`.
    HasTrunk {
        node: String,
        iface: String,
        vids: Vec<u16>,
    },
    /// Rutt till `dest` via `via` (en standardgateway på `via` räknas också).
    HasRoute {
        node: String,
        dest: String,
        via: String,
    },
    /// nft-texten i enheten innehåller alla orden (utan hänsyn till blanksteg, skiftläge och kommentarer).
    NftHas {
        node: String,
        needles: Vec<String>,
    },
    /// Rutten till `dest` i `node` kommer från `proto` (`ospf`, `rip`, `bgp`),
    /// och går till `via` om det anges.
    Learns {
        node: String,
        dest: String,
        proto: String,
        via: Option<String>,
    },
    /// Vägen finns men en brandväggsregel i modellen stoppar `from` -> `to`.
    Blocked {
        from: String,
        to: String,
    },
    /// Ett frågesvar. Kontrolleras med `check_quiz_answer`, inte av `evaluate`.
    SubnetQuiz {
        question: String,
        answer: String,
    },
    /// Nätet är byggt (kräver `LiveState`).
    Built,
    /// Kör ping i det byggda nätet. `expect` = ska den lyckas. Appen kör den som root och lämnar
    /// svaret i `Env::pings` (nyckel `ping_key(from, to)`, värde = pingen lyckades).
    LivePing {
        from: String,
        to: String,
        expect: bool,
    },
    /// Felsökningsuppdraget (mall, sort, frö) är löst (`scenario::check_solved`).
    ScenarioSolved {
        template: String,
        kind: FaultKind,
        seed: u64,
    },
    /// Enheten har en tjänst av slaget. En VPN-tjänst ska också ha tunneladress och nät.
    HasService {
        node: String,
        kind: ServiceKind,
    },
    /// KällNAT ut genom det gränssnitt som har en adress i `net`.
    NatOnNet {
        node: String,
        net: String,
    },
    /// Portvidarebefordran av `port` till adressen `to`.
    PortForward {
        node: String,
        port: u16,
        to: String,
    },
    /// Zonbrandväggen i `node` tillåter (eller nekar, `allow = false`) ett paket från `src`
    /// till `dst`. Gränssnitten är de vars nät adresserna ligger i.
    Firewall {
        node: String,
        src: String,
        dst: String,
        proto: FirewallProto,
        port: u16,
        allow: bool,
    },
    /// Webbrandväggen i `node` stoppar fortfarande (läget Blockera) och har
    /// stängt av just regeln `rule`, ingen annan.
    WafRule {
        node: String,
        rule: u32,
    },
    /// Lastbalanseraren i `node` delar trafiken mellan alla `backends`.
    Balances {
        node: String,
        backends: Vec<String>,
    },
    /// `from` slår upp `name` hos sin namnserver och får `ip`.
    Resolves {
        from: String,
        name: String,
        ip: String,
    },
    /// DHCP snooping och ARP-inspektion på `switch`, med `trusted` betrodd och `untrusted`
    /// kvar på switchen men inte betrodd.
    SnoopingOn {
        switch: String,
        trusted: String,
        untrusted: String,
    },
    /// Port security på porten med högst en adress, och den är `mac`.
    PortLocked {
        switch: String,
        port: String,
        mac: String,
    },
    /// I det byggda nätet har `client` standardgatewayen `gateway` (kräver `live_check`).
    LiveGateway {
        client: String,
        gateway: String,
    },
    /// I det byggda nätet har `client` MAC-adressen hos `owner` för adressen `ip`.
    LiveArp {
        client: String,
        ip: String,
        owner: String,
    },
    /// Routern `node` får ett delegerat prefix med ett /64 till varje LAN-port.
    PrefixForAll {
        node: String,
    },
    AllOf(Vec<Goal>),
    AnyOf(Vec<Goal>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum GoalStatus {
    Done,
    /// Inte än, med en förklaring på svenska.
    NotYet(String),
    /// Måste kontrolleras i det byggda nätet.
    NeedsLive,
}

/// Det en kontroll får veta om nätet.
pub struct Env<'a> {
    pub topo: &'a Topology,
    pub live: Option<&'a LiveState>,
    /// Svar på `LivePing`, nyckel `ping_key`.
    pub pings: &'a BTreeMap<String, bool>,
}

pub fn ping_key(from: &str, to: &str) -> String {
    format!("{from}>{to}")
}

/// Det appen sparar (t.ex. i prefs).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Progress {
    /// Id för klara uppgifter.
    #[serde(default)]
    pub done: BTreeSet<String>,
    /// Id för lektioner som är upplåsta (utöver den första i varje kurs).
    #[serde(default)]
    pub unlocked: BTreeSet<String>,
    /// Tidigare provförsök, äldst först.
    #[serde(default)]
    pub exams: Vec<crate::exam::ExamResult>,
    /// Inlämningar per uppdrag (uppdragets SHA-256), för gränsen för antal försök.
    #[serde(default)]
    pub klass_attempts: BTreeMap<String, u32>,
    /// Ritningen (som JSON) när ett steg i "Bygg företagsnätet" senast gick framåt.
    #[serde(default)]
    pub network: String,
}

impl Progress {
    pub fn is_done(&self, task_id: &str) -> bool {
        self.done.contains(task_id)
    }

    /// (klara, alla) uppgifter i lektionen.
    pub fn lesson_counts(&self, l: &Lesson) -> (usize, usize) {
        (
            l.tasks.iter().filter(|t| self.is_done(&t.id)).count(),
            l.tasks.len(),
        )
    }

    pub fn lesson_complete(&self, l: &Lesson) -> bool {
        let (d, n) = self.lesson_counts(l);
        n > 0 && d == n
    }

    /// 0.0..=1.0 för kursen.
    pub fn course_fraction(&self, c: &Course) -> f32 {
        let (d, n) = c.lessons.iter().fold((0, 0), |a, l| {
            let (d, n) = self.lesson_counts(l);
            (a.0 + d, a.1 + n)
        });
        if n == 0 { 0.0 } else { d as f32 / n as f32 }
    }

    /// Kan lektion `idx` i kursen öppnas? Den första alltid, sedan en i taget när den förra är klar.
    pub fn lesson_unlocked(&self, c: &Course, idx: usize) -> bool {
        if c.coming_soon {
            return false;
        }
        idx == 0 || self.unlocked.contains(&c.lessons[idx].id) || self.lesson_complete(&c.lessons[idx - 1])
    }

    /// Skriver in nya upplåsningar i `unlocked` (så att de består om uppgifterna senare ändras).
    pub fn refresh_unlocks(&mut self, courses: &[Course]) {
        for c in courses {
            for i in 1..c.lessons.len() {
                if !c.coming_soon && self.lesson_complete(&c.lessons[i - 1]) {
                    self.unlocked.insert(c.lessons[i].id.clone());
                }
            }
        }
    }

    /// Svarar på en quiz-uppgift. Rätt svar markerar uppgiften som klar.
    pub fn answer_quiz(&mut self, task: &Task, answer: &str) -> bool {
        let Goal::SubnetQuiz { answer: want, .. } = &task.goal else {
            return false;
        };
        let ok = check_quiz_answer(want, answer);
        if ok {
            self.done.insert(task.id.clone());
        }
        ok
    }
}

// ---------------------------------------------------------------- utvärdering

/// Kontrollerar ett mål mot ritningen. `LivePing` ger `NeedsLive` och `SubnetQuiz` `NotYet`
/// (svaret hör till `Progress::answer_quiz`); använd `evaluate_env` för pingsvar.
pub fn evaluate(goal: &Goal, topo: &Topology, live: Option<&LiveState>) -> GoalStatus {
    let pings = BTreeMap::new();
    evaluate_env(
        goal,
        &Env {
            topo,
            live,
            pings: &pings,
        },
    )
}

fn node_id(t: &Topology, name: &str) -> Option<NodeId> {
    t.nodes.iter().find(|n| n.name == name).map(|n| n.id)
}

fn missing(name: &str) -> GoalStatus {
    GoalStatus::NotYet(format!("Enheten {name} finns inte i ritningen."))
}

/// Varför `from` inte når `to`, med första verifierade fyndet från `pathtrace`.
fn why_not(t: &Topology, from: NodeId, to: &str) -> String {
    match crate::pathtrace::trace(t, from, to, None) {
        Err(e) => e.to_string(),
        Ok(tr) => {
            if let Some(f) = tr
                .findings
                .iter()
                .find(|f| f.certainty == crate::pathtrace::Certainty::Verified)
            {
                f.message.clone()
            } else if let Some(b) = scenario::firewall_block(t, from, to) {
                format!(
                    "En brandväggsregel i {} stoppar trafiken.",
                    t.node(b.node).map(|n| n.name.as_str()).unwrap_or("?")
                )
            } else {
                "Paketet kommer inte fram.".into()
            }
        }
    }
}

fn iface_of<'a>(t: &'a Topology, node: &str, ifname: &str) -> Option<&'a Iface> {
    let id = node_id(t, node)?;
    for l in &t.links {
        for ep in [&l.a, &l.b] {
            if ep.node == id && ep.iface.name == ifname {
                return Some(&ep.iface);
            }
        }
    }
    None
}

/// Nodens gränssnitt som har en adress i nätet (för `/32`: vars nät innehåller adressen).
fn ifaces_in(t: &Topology, node: NodeId, (net, len): (std::net::Ipv4Addr, u8)) -> Vec<String> {
    scenario::all_addrs(t)
        .into_iter()
        .filter(|a| a.0 == node && scenario::in_net(a.2, net, len.min(a.3)))
        .map(|a| a.1)
        .collect()
}

fn norm_nft(s: &str) -> String {
    s.lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_net(s: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    Some((
        ip.trim().parse().ok()?,
        len.trim().parse().ok().filter(|l| *l <= 32)?,
    ))
}

pub fn evaluate_env(goal: &Goal, env: &Env) -> GoalStatus {
    let t = env.topo;
    match goal {
        Goal::Reach { from, to } => {
            let Some(f) = node_id(t, from) else {
                return missing(from);
            };
            if scenario::reaches(t, f, to) {
                GoalStatus::Done
            } else {
                GoalStatus::NotYet(format!("{from} når inte {to} än. {}", why_not(t, f, to)))
            }
        }
        Goal::Port { from, to, port, open } => {
            let Some(f) = node_id(t, from).and_then(|i| t.node(i)) else {
                return missing(from);
            };
            let Some(dst) = node_id(t, to).and_then(|i| t.node(i)) else {
                return missing(to);
            };
            let Some(ip) = crate::modbus::address_for(t, f, dst) else {
                return GoalStatus::NotYet(format!("{to} har ingen adress."));
            };
            // Att ta bort det som lyssnar räknas inte som att stänga vägen.
            if !open && !crate::modbus::listens(dst, *port) {
                return GoalStatus::NotYet(format!("{to} lyssnar inte längre på TCP {port}."));
            }
            let reached = scenario::reaches_port(t, f.id, &ip.to_string(), false, *port);
            match (*open, reached) {
                (true, true) | (false, false) => GoalStatus::Done,
                (true, false) => GoalStatus::NotYet(format!("{from} når inte {to} på TCP {port}.")),
                (false, true) => GoalStatus::NotYet(format!("{from} når fortfarande {to} på TCP {port}.")),
            }
        }
        Goal::NotReach { from, to } => {
            let Some(f) = node_id(t, from) else {
                return missing(from);
            };
            if node_id(t, to).is_none() && to.parse::<std::net::Ipv4Addr>().is_err() {
                return missing(to);
            }
            if scenario::reaches(t, f, to) {
                GoalStatus::NotYet(format!("{from} når fortfarande {to}."))
            } else {
                GoalStatus::Done
            }
        }
        Goal::HasAddress {
            node,
            iface,
            in_subnet,
        } => {
            let Some(id) = node_id(t, node) else {
                return missing(node);
            };
            let Some((net, len)) = parse_net(in_subnet) else {
                return GoalStatus::NotYet(format!("Ogiltigt nät i uppgiften: {in_subnet}"));
            };
            let addrs: Vec<_> = scenario::all_addrs(t)
                .into_iter()
                // "*" = vilket gränssnitt som helst.
                .filter(|a| a.0 == id && (iface == "*" || a.1 == *iface))
                .collect();
            let port = if iface == "*" {
                node.clone()
            } else {
                format!("{node}:{iface}")
            };
            if addrs.is_empty() {
                return GoalStatus::NotYet(format!("{port} har ingen adress än."));
            }
            if addrs
                .iter()
                .any(|a| a.3 == len && scenario::in_net(a.2, net, len))
            {
                GoalStatus::Done
            } else {
                let have: Vec<String> = addrs.iter().map(|a| format!("{}/{}", a.2, a.3)).collect();
                GoalStatus::NotYet(format!(
                    "{port} har {}, men ska ligga i {in_subnet}.",
                    have.join(", ")
                ))
            }
        }
        Goal::WafRule { node, rule } => {
            let waf = env
                .topo
                .nodes
                .iter()
                .find(|n| n.name == *node)
                .and_then(|n| n.ns.services.iter().find(|s| crate::waf::is_waf(s)))
                .map(crate::waf::config_of);
            match waf {
                None => GoalStatus::NotYet(format!("{node} har ingen webbrandvägg.")),
                Some(c) if c.mode != crate::waf::WafMode::Block => {
                    GoalStatus::NotYet("Webbrandväggen ska fortsätta att blockera.".into())
                }
                Some(c) if c.disabled == [*rule] => GoalStatus::Done,
                Some(c) if c.disabled.contains(rule) => {
                    GoalStatus::NotYet("Stäng bara av den regel som gav falsklarmet.".into())
                }
                Some(_) => GoalStatus::NotYet("Regeln som ger falsklarmet är fortfarande på.".into()),
            }
        }
        Goal::HasGateway { node, gateway } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let have = n.ns.gateway.trim();
            if have == gateway {
                GoalStatus::Done
            } else if have.is_empty() {
                GoalStatus::NotYet(format!("{node} har ingen standardgateway än."))
            } else {
                GoalStatus::NotYet(format!(
                    "{node} har standardgateway {have}, men ska ha {gateway}."
                ))
            }
        }
        Goal::HasVlan { node, iface, vlan } => match iface_of(t, node, iface) {
            None => GoalStatus::NotYet(format!("Hittar inte porten {iface} på {node}.")),
            Some(i) if i.vlan == VlanMode::Access(*vlan) => GoalStatus::Done,
            Some(i) => GoalStatus::NotYet(format!(
                "Porten {iface} på {node} är inte accessport i VLAN {vlan} än (nu: {:?}).",
                i.vlan
            )),
        },
        Goal::HasTrunk { node, iface, vids } => match iface_of(t, node, iface) {
            None => GoalStatus::NotYet(format!("Hittar inte porten {iface} på {node}.")),
            Some(i) => match &i.vlan {
                VlanMode::Trunk(have) if vids.iter().all(|v| have.contains(v)) => GoalStatus::Done,
                VlanMode::Trunk(_) => GoalStatus::NotYet(format!(
                    "Trunken {iface} på {node} saknar något av VLAN {vids:?}."
                )),
                _ => GoalStatus::NotYet(format!("Porten {iface} på {node} är inte en trunk än.")),
            },
        },
        Goal::HasRoute { node, dest, via } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let hit =
                n.ns.routes
                    .iter()
                    .any(|r| r.dest.trim() == dest && r.via.trim() == via)
                    || n.ns.gateway.trim() == via;
            if hit {
                GoalStatus::Done
            } else {
                GoalStatus::NotYet(format!("{node} saknar en rutt till {dest} via {via}."))
            }
        }
        Goal::NftHas { node, needles } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let text = norm_nft(&n.ns.nft);
            if text.is_empty() {
                return GoalStatus::NotYet(format!("{node} har inga brandväggsregler (nft) än."));
            }
            match needles.iter().find(|w| !text.contains(&w.to_lowercase())) {
                None => GoalStatus::Done,
                Some(w) => GoalStatus::NotYet(format!("Reglerna i {node} innehåller inte \"{w}\" än.")),
            }
        }
        Goal::Learns {
            node,
            dest,
            proto,
            via,
        } => {
            let Some(id) = node_id(t, node) else {
                return missing(node);
            };
            let name = proto.to_ascii_uppercase();
            let routes = pathtrace::model_routes(t, id);
            let found: Vec<_> = routes.iter().filter(|r| &r.dst == dest).collect();
            if found.is_empty() {
                GoalStatus::NotYet(format!("{node} har ingen rutt till {dest} än."))
            } else if found.iter().any(|r| &r.proto != proto) {
                GoalStatus::NotYet(format!("Rutten till {dest} i {node} kommer inte från {name}."))
            } else if via.as_ref().is_some_and(|v| found.iter().any(|r| &r.via != v)) {
                GoalStatus::NotYet(format!(
                    "{node} går via {} till {dest}, inte dit uppgiften säger.",
                    found[0].via
                ))
            } else {
                GoalStatus::Done
            }
        }
        Goal::Blocked { from, to } => {
            let Some(f) = node_id(t, from) else {
                return missing(from);
            };
            match crate::pathtrace::trace(t, f, to, None) {
                Err(e) => GoalStatus::NotYet(e.to_string()),
                Ok(tr) if tr.outcome != crate::pathtrace::Outcome::Reached => GoalStatus::NotYet(format!(
                    "Vägen från {from} till {to} fungerar inte ens utan regler: {}",
                    why_not(t, f, to)
                )),
                Ok(_) => match scenario::firewall_block(t, f, to) {
                    Some(_) => GoalStatus::Done,
                    None => GoalStatus::NotYet(format!("Ingen regel stoppar {from} från att nå {to} än.")),
                },
            }
        }
        Goal::SubnetQuiz { .. } => GoalStatus::NotYet("Svara på frågan.".into()),
        Goal::Built => match env.live {
            None => GoalStatus::NeedsLive,
            Some(l) if !l.missing_ns.is_empty() => GoalStatus::NotYet(format!(
                "Nätet är inte byggt: namnrymderna {} saknas. Tryck på Bygg.",
                l.missing_ns.join(", ")
            )),
            Some(l) if l.ns.is_empty() => GoalStatus::NotYet("Nätet är inte byggt än. Tryck på Bygg.".into()),
            Some(_) => GoalStatus::Done,
        },
        Goal::SnoopingOn {
            switch,
            trusted,
            untrusted,
        } => snooping_on(t, switch, trusted, untrusted),
        Goal::PortLocked { switch, port, mac } => port_locked(t, switch, port, mac),
        Goal::PrefixForAll { node } => prefix_for_all(t, node),
        Goal::LiveGateway { client, gateway } => match env.pings.get(&live_key(goal)) {
            None => GoalStatus::NeedsLive,
            Some(true) => GoalStatus::Done,
            Some(false) => GoalStatus::NotYet(format!(
                "{client} har inte gatewayen {gateway} i det byggda nätet."
            )),
        },
        Goal::LiveArp { client, ip, owner } => match env.pings.get(&live_key(goal)) {
            None => GoalStatus::NeedsLive,
            Some(true) => GoalStatus::Done,
            Some(false) => GoalStatus::NotYet(format!(
                "{client} har inte MAC-adressen till {owner} för {ip} i det byggda nätet."
            )),
        },
        Goal::LivePing { from, to, expect } => match env.pings.get(&ping_key(from, to)) {
            None => GoalStatus::NeedsLive,
            Some(r) if r == expect => GoalStatus::Done,
            Some(true) => GoalStatus::NotYet(format!(
                "Pingen från {from} till {to} gick fram, men den ska stoppas."
            )),
            Some(false) => GoalStatus::NotYet(format!(
                "Pingen från {from} till {to} gick inte fram, men den ska göra det."
            )),
        },
        Goal::ScenarioSolved { template, kind, seed } => {
            let Some(s) = scenario_for(template, *kind, *seed) else {
                return GoalStatus::NotYet("Uppdraget kunde inte skapas.".into());
            };
            let r = scenario::check_solved(&s, t);
            if r.solved {
                GoalStatus::Done
            } else {
                GoalStatus::NotYet(r.message)
            }
        }
        Goal::HasService { node, kind } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let ok = n.ns.services.iter().any(|s| {
                s.kind == *kind
                    && (*kind != ServiceKind::Vpn
                        || (!s.vpn_address.trim().is_empty() && !s.vpn_networks.is_empty()))
            });
            if ok {
                GoalStatus::Done
            } else if *kind == ServiceKind::Vpn {
                GoalStatus::NotYet(format!("{node} behöver en VPN-tjänst med tunneladress och nät."))
            } else {
                GoalStatus::NotYet(format!("{node} saknar {}.", kind.label()))
            }
        }
        Goal::NatOnNet { node, net } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            if parse_net(net).is_some_and(|x| ifaces_in(t, n.id, x).contains(&n.ns.nat_iface)) {
                GoalStatus::Done
            } else {
                GoalStatus::NotYet(format!("{node} har ingen NAT ut mot {net} än."))
            }
        }
        Goal::PortForward { node, port, to } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            if n.ns
                .forwards
                .iter()
                .any(|f| f.external == *port && f.to.trim() == to)
            {
                GoalStatus::Done
            } else {
                GoalStatus::NotYet(format!("{node} vidarebefordrar inte port {port} till {to} än."))
            }
        }
        Goal::Firewall {
            node,
            src,
            dst,
            proto,
            port,
            allow,
        } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let (Ok(s), Ok(d)) = (
                src.parse::<std::net::Ipv4Addr>(),
                dst.parse::<std::net::Ipv4Addr>(),
            ) else {
                return GoalStatus::NotYet("Ogiltig adress i uppgiften.".into());
            };
            let iface = |ip| ifaces_in(t, n.id, (ip, 32)).into_iter().next();
            let (Some(i), Some(o)) = (iface(s), iface(d)) else {
                return GoalStatus::NotYet(format!(
                    "{node} har inte ett gränssnitt i näten för {src} och {dst} än."
                ));
            };
            match firewall::decide(n, &i, &o, s.into(), d.into(), *proto, *port) {
                None => GoalStatus::NotYet(format!("{node} har ingen brandvägg med zoner än.")),
                Some(v) if (v.action == FirewallAction::Allow) == *allow => GoalStatus::Done,
                Some(v) => GoalStatus::NotYet(format!(
                    "Från {src} till {dst} port {port}: {}, men trafiken ska {}.",
                    v.label(),
                    if *allow { "tillåtas" } else { "nekas" }
                )),
            }
        }
        Goal::Balances { node, backends } => {
            let Some(n) = node_id(t, node).and_then(|i| t.node(i)) else {
                return missing(node);
            };
            let have: Vec<&str> =
                n.ns.services
                    .iter()
                    .filter(|s| s.kind == ServiceKind::Balancer)
                    .flat_map(|s| &s.backends)
                    .map(|b| b.address.trim())
                    .collect();
            match backends.iter().find(|b| !have.contains(&b.as_str())) {
                None => GoalStatus::Done,
                Some(b) => GoalStatus::NotYet(format!("Lastbalanseraren {node} saknar servern {b}.")),
            }
        }
        Goal::Resolves { from, name, ip } => {
            let Some(f) = node_id(t, from) else {
                return missing(from);
            };
            match scenario::resolve_name(t, f, name) {
                Some(got) if got.to_string() == *ip => GoalStatus::Done,
                Some(got) => GoalStatus::NotYet(format!("{name} ger {got} på {from}, men ska ge {ip}.")),
                None => GoalStatus::NotYet(format!("{from} får inget svar på {name} än.")),
            }
        }
        Goal::AllOf(gs) => {
            let mut live = false;
            for g in gs {
                match evaluate_env(g, env) {
                    GoalStatus::Done => {}
                    GoalStatus::NeedsLive => live = true,
                    n @ GoalStatus::NotYet(_) => return n,
                }
            }
            if live {
                GoalStatus::NeedsLive
            } else {
                GoalStatus::Done
            }
        }
        Goal::AnyOf(gs) => {
            let mut first: Option<GoalStatus> = None;
            let mut live = false;
            for g in gs {
                match evaluate_env(g, env) {
                    GoalStatus::Done => return GoalStatus::Done,
                    GoalStatus::NeedsLive => live = true,
                    n => {
                        first.get_or_insert(n);
                    }
                }
            }
            if live {
                GoalStatus::NeedsLive
            } else {
                first.unwrap_or(GoalStatus::NotYet("Inget mål.".into()))
            }
        }
    }
}

fn snooping_on(t: &Topology, switch: &str, trusted: &str, untrusted: &str) -> GoalStatus {
    let Some(n) = node_id(t, switch).and_then(|id| t.node(id)) else {
        return missing(switch);
    };
    let Some(s) = n.switch.snooping.as_ref().filter(|s| s.ipv4) else {
        return GoalStatus::NotYet(format!("DHCP snooping är inte påslaget på {switch}."));
    };
    let ports = crate::span::switch_ports(t, n);
    let name = |p: &str| crate::span::find(&ports, p).map(|p| p.name.clone());
    let Some(untrusted_name) = name(untrusted) else {
        return GoalStatus::NotYet(format!(
            "Porten {untrusted} finns inte längre. Koppla in enheten igen: porten ska skyddas."
        ));
    };
    let is_trusted: Vec<String> = s.trusted.iter().filter_map(|p| name(p)).collect();
    if !name(trusted).is_some_and(|p| is_trusted.contains(&p)) {
        return GoalStatus::NotYet("Porten mot den riktiga servern är inte betrodd.".into());
    }
    if is_trusted.contains(&untrusted_name) {
        return GoalStatus::NotYet(format!("Porten {untrusted} ska inte vara betrodd."));
    }
    GoalStatus::Done
}

fn port_locked(t: &Topology, switch: &str, port: &str, mac: &str) -> GoalStatus {
    let Some(id) = node_id(t, switch) else {
        return missing(switch);
    };
    let found = t
        .links_of(id)
        .filter_map(|l| l.ends_for(id))
        .find(|(me, _)| me.iface.name == port);
    let Some((me, _)) = found else {
        return GoalStatus::NotYet(format!(
            "Porten {port} finns inte längre. Koppla in enheten igen: porten ska skyddas."
        ));
    };
    let want = crate::model::mac_normalized(mac);
    match &me.iface.port_security {
        Some(p) if p.max_macs == 1 && p.allowed.iter().any(|a| crate::model::mac_normalized(a) == want) => {
            GoalStatus::Done
        }
        Some(_) => GoalStatus::NotYet(format!(
            "Port security på {port} ska tillåta högst en adress: skrivarens."
        )),
        None => GoalStatus::NotYet(format!("Porten {port} har ingen port security.")),
    }
}

/// Nyckeln i `Env::pings` för ett levande mål som inte är en ping.
pub fn live_key(goal: &Goal) -> String {
    format!("{goal:?}")
}

/// De levande mål i `goal` som `live_check` avgör (pingarna har `pings_needed`).
pub fn live_needed(goal: &Goal, out: &mut Vec<Goal>) {
    match goal {
        Goal::LiveGateway { .. } | Goal::LiveArp { .. } => out.push(goal.clone()),
        Goal::AllOf(g) | Goal::AnyOf(g) => g.iter().for_each(|g| live_needed(g, out)),
        _ => {}
    }
}

/// Avgör ett levande mål i det byggda nätet. `run` kör ett läsande kommando som root och ger
/// dess utdata, `None` om det misslyckades.
pub fn live_check(goal: &Goal, built: &Topology, run: &dyn Fn(Vec<String>) -> Option<String>) -> bool {
    // Kommandot i enhetens namnrymd, och gränssnittet på dess första kabel.
    let end = |name: &str| -> Option<(String, String)> {
        let id = node_id(built, name)?;
        let ns = built.node_ns(id)?;
        let (me, _) = built.links_of(id).next()?.ends_for(id)?;
        Some((ns, me.iface.name.clone()))
    };
    let in_ns = |ns: &str, argv: &[&str]| -> Option<String> {
        let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
        v.extend(argv.iter().map(|s| s.to_string()));
        run(v)
    };
    let word_after = |text: &str, key: &str| -> Option<String> {
        let mut w = text.split_whitespace();
        w.find(|x| *x == key)?;
        w.next().map(str::to_lowercase)
    };
    let check = || -> Option<bool> {
        match goal {
            Goal::LiveGateway { client, gateway } => {
                let (ns, _) = end(client)?;
                let out = in_ns(&ns, &["ip", "-4", "route", "show", "default"])?;
                let via: Vec<String> = out.lines().filter_map(|l| word_after(l, "via")).collect();
                Some(!via.is_empty() && via.iter().all(|v| v == gateway))
            }
            Goal::LiveArp { client, ip, owner } => {
                let (ns, iface) = end(client)?;
                let (owner_ns, owner_if) = end(owner)?;
                let link = in_ns(&owner_ns, &["ip", "-o", "link", "show", "dev", &owner_if])?;
                let mac = word_after(&link, "link/ether")?;
                // Glöm det gamla svaret och fråga igen.
                let _ = in_ns(&ns, &["ip", "neigh", "flush", "dev", &iface]);
                let _ = in_ns(&ns, &["ping", "-c", "2", "-W", "2", ip]);
                let seen = in_ns(&ns, &["ip", "neigh", "show", ip])?;
                Some(word_after(&seen, "lladdr") == Some(mac))
            }
            _ => None,
        }
    };
    check().unwrap_or(false)
}

/// Vilka pingar (från, till) som behöver köras i det byggda nätet för att avgöra `goal`.
pub fn pings_needed(goal: &Goal, out: &mut Vec<(String, String)>) {
    match goal {
        Goal::LivePing { from, to, .. } => out.push((from.clone(), to.clone())),
        Goal::AllOf(g) | Goal::AnyOf(g) => g.iter().for_each(|g| pings_needed(g, out)),
        _ => {}
    }
}

/// Kontrollerar alla uppgifter i en lektion, markerar nya klara i `progress` och låser upp nästa
/// lektion. Klara uppgifter förblir klara. Returnerar status per uppgift (id, status).
pub fn check_lesson(
    lesson: &Lesson,
    topo: &Topology,
    live: Option<&LiveState>,
    pings: &BTreeMap<String, bool>,
    progress: &mut Progress,
) -> Vec<(String, GoalStatus)> {
    let env = Env { topo, live, pings };
    let mut out = Vec::new();
    for t in &lesson.tasks {
        let st = if progress.is_done(&t.id) {
            GoalStatus::Done
        } else {
            let st = evaluate_env(&t.goal, &env);
            if st == GoalStatus::Done {
                progress.done.insert(t.id.clone());
            }
            st
        };
        out.push((t.id.clone(), st));
    }
    out
}

/// Gör lösningen på ritningen: uppgiftens egen ändring, eller det fungerande nätet för ett uppdrag.
/// Returnerar false om uppgiften inte har någon (t.ex. en fråga).
pub fn apply_solution(topo: &mut Topology, task: &Task) -> bool {
    if let Goal::ScenarioSolved { template, kind, seed } = &task.goal {
        if let Some(s) = scenario_for(template, *kind, *seed) {
            *topo = s.base.clone();
            return true;
        }
        return false;
    }
    match task.solution {
        Some(f) => {
            f(topo);
            true
        }
        None => false,
    }
}

type ScenarioKey = (String, FaultKind, u64);
type ScenarioCache = Mutex<HashMap<ScenarioKey, Option<Scenario>>>;

/// Uppdraget för (mall, sort, frö). Sparas så att kontroller inte genererar om det varje gång.
pub fn scenario_for(template: &str, kind: FaultKind, seed: u64) -> Option<Scenario> {
    static CACHE: OnceLock<ScenarioCache> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let key = (template.to_string(), kind, seed);
    if let Some(s) = cache.lock().ok()?.get(&key) {
        return s.clone();
    }
    let s = templates::all()
        .into_iter()
        .find(|t| t.id == template)
        .and_then(|t| scenario::generate(&(t.build)(), Some(kind), seed).ok());
    cache.lock().ok()?.insert(key, s.clone());
    s
}

impl Lesson {
    /// Ritningen som lektionen börjar med.
    pub fn start_topology(&self) -> Topology {
        match &self.start {
            Start::Template(id) => templates::all()
                .into_iter()
                .find(|t| t.id == *id)
                .map(|t| (t.build)())
                .unwrap_or_default(),
            Start::Build(f) => f(),
            Start::Scenario { template, kind, seed } => scenario_for(template, *kind, *seed)
                .map(|s| s.broken)
                .unwrap_or_default(),
        }
    }

    /// Uppdraget, om lektionen är ett felsökningsuppdrag.
    pub fn scenario(&self) -> Option<Scenario> {
        match &self.start {
            Start::Scenario { template, kind, seed } => scenario_for(template, *kind, *seed),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------- frågor om subnät

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuizKind {
    UsableHosts,
    NetworkAddress,
    Broadcast,
    PrefixToMask,
    MaskToPrefix,
}

fn mask_u32(len: u32) -> u32 {
    if len == 0 { 0 } else { u32::MAX << (32 - len) }
}

fn random_ip(rng: &mut Rng) -> std::net::Ipv4Addr {
    let (a, b) = match rng.below(3) {
        0 => (10, rng.below(256) as u8),
        1 => (172, 16 + rng.below(16) as u8),
        _ => (192, 168),
    };
    std::net::Ipv4Addr::new(a, b, rng.below(256) as u8, 1 + rng.below(254) as u8)
}

/// En fråga och dess rätta svar, bestämda av fröet (samma frö ger samma fråga).
pub fn quiz(seed: u64, kind: QuizKind) -> (String, String) {
    let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ kind as u64);
    let ip = random_ip(&mut rng);
    match kind {
        QuizKind::UsableHosts => {
            let p = 22 + rng.below(8) as u32;
            let net = std::net::Ipv4Addr::from(u32::from(ip) & mask_u32(p));
            (
                format!("Hur många användbara adresser (för datorer) har nätet {net}/{p}?"),
                ((1u64 << (32 - p)) - 2).to_string(),
            )
        }
        QuizKind::NetworkAddress => {
            let p = 20 + rng.below(9) as u32;
            // Prefixet sätts så att värdadressen verkligen skiljer sig från nätadressen.
            let net = std::net::Ipv4Addr::from(u32::from(ip) & mask_u32(p));
            let ip = if ip == net {
                std::net::Ipv4Addr::from(u32::from(ip) + 1)
            } else {
                ip
            };
            (format!("Vilken nätadress har datorn {ip}/{p}?"), net.to_string())
        }
        QuizKind::Broadcast => {
            let p = 20 + rng.below(9) as u32;
            let bc = std::net::Ipv4Addr::from(u32::from(ip) | !mask_u32(p));
            let ip = if ip == bc {
                std::net::Ipv4Addr::from(u32::from(ip) - 1)
            } else {
                ip
            };
            (
                format!("Vilken broadcastadress har datorn {ip}/{p}?"),
                bc.to_string(),
            )
        }
        QuizKind::PrefixToMask => {
            let p = 17 + rng.below(14) as u32;
            (
                format!("Vilken nätmask (punktnotation) motsvarar /{p}?"),
                std::net::Ipv4Addr::from(mask_u32(p)).to_string(),
            )
        }
        QuizKind::MaskToPrefix => {
            let p = 17 + rng.below(14) as u32;
            (
                format!(
                    "Hur många bitar (prefixlängd, t.ex. /24) har nätmasken {}?",
                    std::net::Ipv4Addr::from(mask_u32(p))
                ),
                format!("/{p}"),
            )
        }
    }
}

fn norm_answer(s: &str) -> String {
    s.trim()
        .to_lowercase()
        .replace(' ', "")
        .trim_start_matches('/')
        .trim_end_matches('.')
        .to_string()
}

/// Är svaret rätt? Tolerant mot blanksteg, inledande `/` och en trailing punkt, och mot ett
/// svar som börjar med rätt ord ("62 adresser").
pub fn check_quiz_answer(want: &str, got: &str) -> bool {
    let w = norm_answer(want);
    if w.is_empty() {
        return false;
    }
    norm_answer(got) == w || got.split_whitespace().next().is_some_and(|f| norm_answer(f) == w)
}

// ---------------------------------------------------------------- ritningar

pub(crate) fn node(t: &mut Topology, kind: NodeKind, name: &str, pos: [f32; 2]) -> NodeId {
    let id = t.add_node(kind, pos);
    t.node_mut(id).unwrap().name = name.into();
    id
}

/// Kabel med gränssnittsnamn och (valfria) adresser i båda ändar.
pub(crate) fn cable(t: &mut Topology, a: (NodeId, &str, Option<&str>), b: (NodeId, &str, Option<&str>)) {
    let l = t.add_link(a.0, b.0);
    let link = t.link_mut(l).unwrap();
    for (ep, (_, name, addr)) in [(&mut link.a, a), (&mut link.b, b)] {
        ep.iface.name = name.into();
        ep.iface.addrs = addr.map(|x| vec![x.to_string()]).unwrap_or_default();
    }
}

pub(crate) fn gw(t: &mut Topology, node: &str, gateway: &str) {
    if let Some(n) = t.nodes.iter_mut().find(|n| n.name == node) {
        n.ns.gateway = gateway.into();
    }
}

fn iface_mut<'a>(t: &'a mut Topology, node: &str, ifname: &str) -> Option<&'a mut Iface> {
    let id = node_id(t, node)?;
    t.links.iter_mut().find_map(|l| {
        if l.a.node == id && l.a.iface.name == ifname {
            Some(&mut l.a.iface)
        } else if l.b.node == id && l.b.iface.name == ifname {
            Some(&mut l.b.iface)
        } else {
            None
        }
    })
}

fn set_addr(t: &mut Topology, node: &str, ifname: &str, addr: &str) {
    if let Some(i) = iface_mut(t, node, ifname) {
        i.addrs = vec![addr.into()];
    }
}

fn set_vlan(t: &mut Topology, node: &str, ifname: &str, v: VlanMode) {
    if let Some(i) = iface_mut(t, node, ifname) {
        i.vlan = v;
    }
}

fn set_nft(t: &mut Topology, node: &str, nft: &str) {
    if let Some(n) = t.nodes.iter_mut().find(|n| n.name == node) {
        n.ns.nft = nft.into();
    }
}

pub(crate) fn named(mut t: Topology, name: &str, notes: &str) -> Topology {
    t.name = name.into();
    t.notes = notes.into();
    t
}

/// Två datorer på en switch, utan adresser.
fn two_pcs() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [200.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [600.0, 340.0]);
    cable(&mut t, (sw, "v-pc1", None), (a, "eth0", None));
    cable(&mut t, (sw, "v-pc2", None), (b, "eth0", None));
    named(
        t,
        "Academy: Ge datorerna adresser",
        "Ge pc1 och pc2 adresser i samma nät.",
    )
}

/// Open vSwitch med två datorer i samma nät och inga VLAN.
fn vlan_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "sw0", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [200.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [600.0, 340.0]);
    cable(&mut t, (sw, "v-pc1", None), (a, "eth0", Some("10.0.0.1/24")));
    cable(&mut t, (sw, "v-pc2", None), (b, "eth0", Some("10.0.0.2/24")));
    named(
        t,
        "Academy: Isolera med VLAN",
        "pc1 och pc2 sitter i samma nät utan VLAN. Lägg dem i varsitt VLAN.",
    )
}

/// Router på en pinne: switch, två datorer i varsitt VLAN och en router med en kabel.
fn trunk_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::OvsSwitch, "sw0", [400.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "pc10", [150.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "pc20", [650.0, 340.0]);
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 380.0]);
    cable(
        &mut t,
        (sw, "v-pc10", None),
        (a, "eth0", Some("192.168.10.10/24")),
    );
    cable(
        &mut t,
        (sw, "v-pc20", None),
        (b, "eth0", Some("192.168.20.10/24")),
    );
    cable(&mut t, (sw, "v-r", None), (r, "eth0", None));
    set_vlan(&mut t, "sw0", "v-pc10", VlanMode::Access(10));
    set_vlan(&mut t, "sw0", "v-pc20", VlanMode::Access(20));
    gw(&mut t, "pc10", "192.168.10.1");
    gw(&mut t, "pc20", "192.168.20.1");
    named(
        t,
        "Academy: Trunk till en router",
        "pc10 (VLAN 10) och pc20 (VLAN 20) ska nå varandra via routern r, som har en enda kabel till switchen.",
    )
}

/// pc1 - r - pc2 med adresser på routern men utan gateways.
fn gateway_start() -> Topology {
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, "pc1", [120.0, 250.0]);
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 250.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [680.0, 250.0]);
    cable(
        &mut t,
        (a, "eth0", Some("10.0.1.10/24")),
        (r, "eth0", Some("10.0.1.1/24")),
    );
    cable(
        &mut t,
        (b, "eth0", Some("10.0.2.10/24")),
        (r, "eth1", Some("10.0.2.1/24")),
    );
    named(
        t,
        "Academy: Standardgateway",
        "pc1 och pc2 sitter i olika nät med routern r emellan. De saknar standardgateway.",
    )
}

/// pc1 - r1 - r2 - pc2 utan rutter mellan routrarna.
fn static_routes_start() -> Topology {
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, "pc1", [60.0, 250.0]);
    let r1 = node(&mut t, NodeKind::Router, "r1", [260.0, 250.0]);
    let r2 = node(&mut t, NodeKind::Router, "r2", [540.0, 250.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [740.0, 250.0]);
    cable(
        &mut t,
        (a, "eth0", Some("10.0.1.10/24")),
        (r1, "eth0", Some("10.0.1.1/24")),
    );
    cable(
        &mut t,
        (r1, "eth1", Some("10.0.12.1/30")),
        (r2, "eth0", Some("10.0.12.2/30")),
    );
    cable(
        &mut t,
        (r2, "eth1", Some("10.0.2.1/24")),
        (b, "eth0", Some("10.0.2.10/24")),
    );
    gw(&mut t, "pc1", "10.0.1.1");
    gw(&mut t, "pc2", "10.0.2.1");
    named(
        t,
        "Academy: Statiska rutter",
        "Varje router känner bara sina egna nät. Lär dem nätet på andra sidan.",
    )
}

/// Två datorer och en server bakom en router, redo för brandväggsregler.
fn firewall_start() -> Topology {
    let mut t = Topology::default();
    let sw = node(&mut t, NodeKind::Switch, "br0", [180.0, 120.0]);
    let a = node(&mut t, NodeKind::Pc, "pc1", [60.0, 340.0]);
    let b = node(&mut t, NodeKind::Pc, "pc2", [300.0, 340.0]);
    let r = node(&mut t, NodeKind::Router, "r", [420.0, 120.0]);
    let s = node(&mut t, NodeKind::Pc, "srv", [680.0, 120.0]);
    cable(&mut t, (sw, "v-pc1", None), (a, "eth0", Some("10.0.1.10/24")));
    cable(&mut t, (sw, "v-pc2", None), (b, "eth0", Some("10.0.1.11/24")));
    cable(&mut t, (sw, "v-r", None), (r, "eth0", Some("10.0.1.1/24")));
    cable(
        &mut t,
        (r, "eth1", Some("10.0.2.1/24")),
        (s, "eth0", Some("10.0.2.10/24")),
    );
    gw(&mut t, "pc1", "10.0.1.1");
    gw(&mut t, "pc2", "10.0.1.1");
    gw(&mut t, "srv", "10.0.2.1");
    named(
        t,
        "Academy: Brandvägg",
        "pc1 och pc2 når servern srv genom routern r. Brandväggen byggs som nft-regler i r.",
    )
}

/// Ett privat nät bakom en router mot ett "internet" som inte känner till det.
fn nat_start() -> Topology {
    let mut t = Topology::default();
    let a = node(&mut t, NodeKind::Pc, "pc1", [100.0, 250.0]);
    let r = node(&mut t, NodeKind::Router, "r", [400.0, 250.0]);
    let s = node(&mut t, NodeKind::Pc, "inet", [700.0, 250.0]);
    cable(
        &mut t,
        (a, "eth0", Some("192.168.1.10/24")),
        (r, "eth0", Some("192.168.1.1/24")),
    );
    cable(
        &mut t,
        (r, "eth1", Some("203.0.113.1/24")),
        (s, "eth0", Some("203.0.113.10/24")),
    );
    gw(&mut t, "pc1", "192.168.1.1");
    named(
        t,
        "Academy: NAT",
        "inet är ett \"internet\" som inte har någon rutt till 192.168.1.0/24. Med NAT i r ser pc1 ut som r.",
    )
}

const FW_BLOCK: &str = "table inet filter {\n  chain forward {\n    type filter hook forward priority 0; policy accept;\n    ip saddr 10.0.1.10 ip daddr 10.0.2.10 drop\n  }\n}\n";
const NAT_RULES: &str = "table ip nat {\n  chain postrouting {\n    type nat hook postrouting priority 100; policy accept;\n    oifname \"eth1\" masquerade\n  }\n}\n";

// ---------------------------------------------------------------- kurserna

fn task(
    id: &str,
    text: &str,
    hint: &str,
    goal: Goal,
    sol_text: &str,
    sol: Option<fn(&mut Topology)>,
) -> Task {
    Task {
        id: id.into(),
        text: text.into(),
        hint: hint.into(),
        goal,
        solution_text: sol_text.into(),
        solution: sol,
    }
}

fn quiz_task(id: &str, seed: u64, kind: QuizKind, hint: &str) -> Task {
    let (q, a) = quiz(seed, kind);
    Task {
        id: id.into(),
        text: q.clone(),
        hint: hint.into(),
        solution_text: format!("Svar: {a}"),
        goal: Goal::SubnetQuiz {
            question: q,
            answer: a,
        },
        solution: None,
    }
}

fn reach(from: &str, to: &str) -> Goal {
    Goal::Reach {
        from: from.into(),
        to: to.into(),
    }
}

fn addr_goal(node: &str, iface: &str, net: &str) -> Goal {
    Goal::HasAddress {
        node: node.into(),
        iface: iface.into(),
        in_subnet: net.into(),
    }
}

fn lesson(id: &str, title: &str, intro: &str, start: Start, tasks: Vec<Task>) -> Lesson {
    Lesson {
        id: id.into(),
        title: title.into(),
        intro: intro.into(),
        start,
        tasks,
    }
}

fn scenario_lesson(
    id: &str,
    title: &str,
    intro: &str,
    template: &'static str,
    kind: FaultKind,
    seed: u64,
) -> Lesson {
    let goal = Goal::ScenarioSolved {
        template: template.into(),
        kind,
        seed,
    };
    let sol = scenario_for(template, kind, seed)
        .map(|s| {
            format!(
                "{} Det fungerande nätet laddas när du visar lösningen.",
                s.solution
            )
        })
        .unwrap_or_default();
    lesson(
        id,
        title,
        intro,
        Start::Scenario { template, kind, seed },
        vec![task(
            &format!("{id}.t1"),
            "Hitta och rätta felet så att datorn når fram igen.",
            "Följ vägen med Felsök och använd ledtrådarna i uppdraget om du kör fast.",
            goal,
            &sol,
            None,
        )],
    )
}

pub fn courses() -> Vec<Course> {
    vec![
        Course {
            id: "ip".into(),
            title: "1. IP-adresser och subnät".into(),
            summary: "Nätadress, mask, broadcast och att ge datorer adresser så att de når varandra.".into(),
            coming_soon: false,
            lessons: vec![
                lesson(
                    "ip-1",
                    "Subnät och masker",
                    "En IPv4-adress har 32 bitar. Prefixet (/24) säger hur många av dem som är nätdelen; resten är värddelen. \
                     Nätadressen har alla värdbitar 0, broadcastadressen alla 1, och de två går inte att använda för datorer: \
                     användbara adresser = 2^(32 - prefix) - 2. /24 är maskerna 255.255.255.0, /26 är 255.255.255.192.",
                    Start::Build(two_pcs),
                    vec![
                        quiz_task(
                            "ip-1.q1",
                            11,
                            QuizKind::UsableHosts,
                            "2^(32 - prefix) - 2. Vid /26 är det 2^6 - 2.",
                        ),
                        quiz_task(
                            "ip-1.q2",
                            12,
                            QuizKind::NetworkAddress,
                            "Nollställ alla värdbitar. Räkna blockstorleken (256 - maskens sista oktett).",
                        ),
                        quiz_task(
                            "ip-1.q3",
                            13,
                            QuizKind::Broadcast,
                            "Sätt alla värdbitar till 1: nästa nät minus ett.",
                        ),
                        quiz_task(
                            "ip-1.q4",
                            14,
                            QuizKind::PrefixToMask,
                            "Varje oktett är 8 bitar: /26 = 8+8+8+2 bitar.",
                        ),
                        quiz_task(
                            "ip-1.q5",
                            15,
                            QuizKind::MaskToPrefix,
                            "Räkna ettorna i masken. 255 = 8 bitar, 192 = 2 bitar.",
                        ),
                    ],
                ),
                lesson(
                    "ip-2",
                    "Ge datorerna adresser",
                    "Två datorer når varandra direkt (utan router) om de ligger i samma nät: samma nätadress och samma prefix. \
                     Välj till exempel 192.168.1.0/24 och ge varje dator en egen adress i det nätet. Markera datorn i ritningen \
                     och skriv adressen på gränssnittet eth0.",
                    Start::Build(two_pcs),
                    vec![
                        task(
                            "ip-2.t1",
                            "Ge pc1 en adress i 192.168.1.0/24 (med prefix /24) på eth0.",
                            "Skriv till exempel 192.168.1.10/24 som adress.",
                            addr_goal("pc1", "eth0", "192.168.1.0/24"),
                            "Sätt pc1:eth0 till 192.168.1.10/24.",
                            Some(|t| set_addr(t, "pc1", "eth0", "192.168.1.10/24")),
                        ),
                        task(
                            "ip-2.t2",
                            "Ge pc2 en annan adress i samma nät (192.168.1.0/24).",
                            "Adressen får inte vara samma som pc1:s. Prova 192.168.1.11/24.",
                            addr_goal("pc2", "eth0", "192.168.1.0/24"),
                            "Sätt pc2:eth0 till 192.168.1.11/24.",
                            Some(|t| set_addr(t, "pc2", "eth0", "192.168.1.11/24")),
                        ),
                        task(
                            "ip-2.t3",
                            "pc1 ska nå pc2.",
                            "Båda datorerna behöver adress i samma nät. Kontrollera prefixet.",
                            reach("pc1", "pc2"),
                            "Ge båda datorerna adresser i 192.168.1.0/24, t.ex. .10 och .11 med /24.",
                            Some(|t| {
                                set_addr(t, "pc1", "eth0", "192.168.1.10/24");
                                set_addr(t, "pc2", "eth0", "192.168.1.11/24");
                            }),
                        ),
                    ],
                ),
            ],
        },
        Course {
            id: "vlan".into(),
            title: "2. VLAN och trunkar".into(),
            summary: "Dela upp en switch i flera nät och koppla ihop dem med en router på en pinne.".into(),
            coming_soon: false,
            lessons: vec![
                lesson(
                    "vlan-1",
                    "Isolera med accessportar",
                    "Ett VLAN är ett eget lager 2-nät i samma switch. En accessport tillhör ett VLAN och skickar ramar otaggade \
                     till datorn. Datorer i olika VLAN når inte varandra, även om adresserna ligger i samma nät. \
                     Markera switchen och ställ in VLAN på portarna.",
                    Start::Build(vlan_start),
                    vec![
                        task(
                            "vlan-1.t1",
                            "Lägg pc1:s port (v-pc1) i VLAN 10 och pc2:s port (v-pc2) i VLAN 20, så att de inte når varandra.",
                            "Välj sw0, port v-pc1: accessport VLAN 10. Port v-pc2: accessport VLAN 20.",
                            Goal::AllOf(vec![
                                Goal::HasVlan {
                                    node: "sw0".into(),
                                    iface: "v-pc1".into(),
                                    vlan: 10,
                                },
                                Goal::HasVlan {
                                    node: "sw0".into(),
                                    iface: "v-pc2".into(),
                                    vlan: 20,
                                },
                                Goal::NotReach {
                                    from: "pc1".into(),
                                    to: "pc2".into(),
                                },
                            ]),
                            "v-pc1: accessport i VLAN 10, v-pc2: accessport i VLAN 20.",
                            Some(|t| {
                                set_vlan(t, "sw0", "v-pc1", VlanMode::Access(10));
                                set_vlan(t, "sw0", "v-pc2", VlanMode::Access(20));
                            }),
                        ),
                        task(
                            "vlan-1.t2",
                            "Lägg båda portarna i VLAN 10 så att pc1 och pc2 når varandra igen.",
                            "Samma VLAN på båda portarna.",
                            Goal::AllOf(vec![
                                Goal::HasVlan {
                                    node: "sw0".into(),
                                    iface: "v-pc1".into(),
                                    vlan: 10,
                                },
                                Goal::HasVlan {
                                    node: "sw0".into(),
                                    iface: "v-pc2".into(),
                                    vlan: 10,
                                },
                                reach("pc1", "pc2"),
                            ]),
                            "v-pc1 och v-pc2: accessport i VLAN 10.",
                            Some(|t| {
                                set_vlan(t, "sw0", "v-pc1", VlanMode::Access(10));
                                set_vlan(t, "sw0", "v-pc2", VlanMode::Access(10));
                            }),
                        ),
                    ],
                ),
                lesson(
                    "vlan-2",
                    "Trunk och router på en pinne",
                    "En trunk bär flera VLAN på en kabel genom att tagga ramarna (802.1Q). För att två VLAN ska nå varandra behövs \
                     en router. Med en enda kabel (router på en pinne) får routern ett undergränssnitt per VLAN, \
                     t.ex. eth0.10 och eth0.20, och varje undergränssnitt är gateway för sitt VLAN.",
                    Start::Build(trunk_start),
                    vec![
                        task(
                            "vlan-2.t1",
                            "Gör porten v-r på sw0 till en trunk för VLAN 10 och 20.",
                            "Välj sw0, port v-r, läget Trunk och skriv VLAN 10,20.",
                            Goal::HasTrunk {
                                node: "sw0".into(),
                                iface: "v-r".into(),
                                vids: vec![10, 20],
                            },
                            "v-r på sw0: trunk för VLAN 10 och 20.",
                            Some(|t| set_vlan(t, "sw0", "v-r", VlanMode::Trunk(vec![10, 20]))),
                        ),
                        task(
                            "vlan-2.t2",
                            "Lägg undergränssnitten 10 och 20 på routerns eth0 med adresserna 192.168.10.1/24 och 192.168.20.1/24.",
                            "Markera r, gränssnittet eth0, och lägg till VLAN-undergränssnitt (VLAN 10 och 20) med adresserna.",
                            Goal::AllOf(vec![
                                addr_goal("r", "eth0.10", "192.168.10.0/24"),
                                addr_goal("r", "eth0.20", "192.168.20.0/24"),
                            ]),
                            "r:eth0 får undergränssnitt 10 (192.168.10.1/24) och 20 (192.168.20.1/24).",
                            Some(set_router_subifs),
                        ),
                        task(
                            "vlan-2.t3",
                            "pc10 ska nå pc20 genom routern.",
                            "Trunken och undergränssnitten måste båda vara rätt. Följ vägen med Felsök.",
                            reach("pc10", "pc20"),
                            "Trunk på v-r och undergränssnitten på r:eth0.",
                            Some(|t| {
                                set_vlan(t, "sw0", "v-r", VlanMode::Trunk(vec![10, 20]));
                                set_router_subifs(t);
                            }),
                        ),
                    ],
                ),
            ],
        },
        Course {
            id: "route".into(),
            title: "3. Routing och default gateway".into(),
            summary: "Standardgateway och statiska rutter mellan nät.".into(),
            coming_soon: false,
            lessons: vec![
                lesson(
                    "route-1",
                    "Standardgateway",
                    "En dator skickar trafik till andra nät till sin standardgateway: en router i det egna nätet. \
                     Gatewayen måste ha en adress i datorns eget nät. Routern själv måste ha vidarebefordran (ip_forward) påslagen.",
                    Start::Build(gateway_start),
                    vec![
                        task(
                            "route-1.t1",
                            "Ge pc1 standardgateway 10.0.1.1.",
                            "Routerns adress i pc1:s nät. Sätts på enheten pc1.",
                            Goal::HasGateway {
                                node: "pc1".into(),
                                gateway: "10.0.1.1".into(),
                            },
                            "pc1: standardgateway 10.0.1.1.",
                            Some(|t| gw(t, "pc1", "10.0.1.1")),
                        ),
                        task(
                            "route-1.t2",
                            "Ge pc2 standardgateway 10.0.2.1.",
                            "Routerns adress i pc2:s nät.",
                            Goal::HasGateway {
                                node: "pc2".into(),
                                gateway: "10.0.2.1".into(),
                            },
                            "pc2: standardgateway 10.0.2.1.",
                            Some(|t| gw(t, "pc2", "10.0.2.1")),
                        ),
                        task(
                            "route-1.t3",
                            "pc1 ska nå pc2.",
                            "Båda datorerna behöver en gateway, annars hittar svaret inte tillbaka.",
                            reach("pc1", "pc2"),
                            "Sätt gateway på båda datorerna.",
                            Some(|t| {
                                gw(t, "pc1", "10.0.1.1");
                                gw(t, "pc2", "10.0.2.1");
                            }),
                        ),
                    ],
                ),
                lesson(
                    "route-2",
                    "Statiska rutter mellan routrar",
                    "En router känner bara näten den är direkt ansluten till. Nät längre bort lär man den med en statisk rutt: \
                     mål (nätet), nästa hopp (via) som är en granne i ett anslutet nät. Rutten behövs åt båda hållen, \
                     annars hittar svaret inte tillbaka.",
                    Start::Build(static_routes_start),
                    vec![
                        task(
                            "route-2.t1",
                            "Lägg en rutt i r1 till 10.0.2.0/24 via 10.0.12.2.",
                            "Nästa hopp är r2:s adress på länknätet mellan routrarna.",
                            Goal::HasRoute {
                                node: "r1".into(),
                                dest: "10.0.2.0/24".into(),
                                via: "10.0.12.2".into(),
                            },
                            "r1: rutt 10.0.2.0/24 via 10.0.12.2.",
                            Some(|t| add_route(t, "r1", "10.0.2.0/24", "10.0.12.2")),
                        ),
                        task(
                            "route-2.t2",
                            "Lägg en rutt i r2 till 10.0.1.0/24 via 10.0.12.1.",
                            "Åt andra hållet: nästa hopp är r1.",
                            Goal::HasRoute {
                                node: "r2".into(),
                                dest: "10.0.1.0/24".into(),
                                via: "10.0.12.1".into(),
                            },
                            "r2: rutt 10.0.1.0/24 via 10.0.12.1.",
                            Some(|t| add_route(t, "r2", "10.0.1.0/24", "10.0.12.1")),
                        ),
                        task(
                            "route-2.t3",
                            "pc1 ska nå pc2.",
                            "Båda routrarna behöver sin rutt.",
                            reach("pc1", "pc2"),
                            "Rutterna i r1 och r2.",
                            Some(|t| {
                                add_route(t, "r1", "10.0.2.0/24", "10.0.12.2");
                                add_route(t, "r2", "10.0.1.0/24", "10.0.12.1");
                            }),
                        ),
                    ],
                ),
                lesson(
                    "route-srv6",
                    "SRv6 och VPN",
                    "Med SRv6 skrivs vägen genom operatörens nät som IPv6-adresser (SID) i paketet. Kunden har VRF:en kund \
                     i pe1 och pe2, och den delas bara om båda routrarna kryssar i den under SRv6.",
                    Start::Build(srv6_unshared),
                    vec![task(
                        "route-srv6.t1",
                        "kund1 ska nå kund2.",
                        "Jämför SRv6-inställningarna i pe1 och pe2, och titta på deras tabeller.",
                        reach("kund1", "kund2"),
                        "Kryssa i VRF:en kund under SRv6 i pe2.",
                        Some(|t| set_srv6_vrfs(t, "pe2", &["kund"])),
                    )],
                ),
                lesson(
                    "route-pd",
                    "Prefix från leverantören",
                    "Med prefixdelegering (DHCPv6-PD, IA_PD) får kundens router ett helt nät av leverantören och delar upp \
                     det på sina LAN-portar. Varje LAN behöver ett /64. Ett /56 räcker till 256 LAN, ett /64 till ett enda.",
                    Start::Build(pd_too_small),
                    vec![task(
                        "route-pd.t1",
                        "Båda LAN-portarna i cpe ska få ett eget /64.",
                        "Vilken längd delegerar leverantören?",
                        Goal::PrefixForAll { node: "cpe".into() },
                        "Sätt delegerad längd till 56 i isp.",
                        Some(|t| set_pd_len(t, 56)),
                    )],
                ),
            ],
        },
        Course {
            id: "nat".into(),
            title: "4. NAT och brandväggar".into(),
            summary: "Regler i nftables: blockera trafik och dölj privata adresser med masquerade.".into(),
            coming_soon: false,
            lessons: vec![
                lesson(
                    "fw-1",
                    "Brandvägg med nft",
                    "Brandväggsregler skrivs i nftables och läggs i en router (fältet nft på enheten). En kedja med hook forward \
                     ser trafik som routern skickar vidare. Regler läses uppifrån; första träffen avgör (accept, drop). \
                     Nätlabb kan kontrollera enkla regler (ip saddr/daddr, drop/accept) i ritningen, men bara det byggda nätet \
                     visar hur nft verkligen beter sig, så sista steget är en riktig ping.",
                    Start::Build(firewall_start),
                    vec![
                        task(
                            "fw-1.t1",
                            "Skriv en regel i r som blockerar pc1 (10.0.1.10) från att nå srv (10.0.2.10), men inte pc2.",
                            "En tabell med en kedja forward (hook forward) och regeln: ip saddr 10.0.1.10 ip daddr 10.0.2.10 drop",
                            Goal::AllOf(vec![
                                Goal::Blocked {
                                    from: "pc1".into(),
                                    to: "srv".into(),
                                },
                                reach("pc2", "srv"),
                            ]),
                            "Lägg nft-texten (se nedan) i r: en forward-kedja med en drop-regel för pc1 -> srv.",
                            Some(|t| set_nft(t, "r", FW_BLOCK)),
                        ),
                        task(
                            "fw-1.t2",
                            "Bygg nätet så att reglerna laddas på riktigt.",
                            "Tryck på Bygg i verktygsfältet. Kräver root-hjälparen.",
                            Goal::Built,
                            "Tryck på Bygg.",
                            None,
                        ),
                        task(
                            "fw-1.t3",
                            "Kontrollera i det byggda nätet: ping från pc1 till srv ska stoppas, från pc2 ska den gå fram.",
                            "Tryck på Kontrollera: programmet kör pingarna åt dig.",
                            Goal::AllOf(vec![
                                Goal::LivePing {
                                    from: "pc1".into(),
                                    to: "srv".into(),
                                    expect: false,
                                },
                                Goal::LivePing {
                                    from: "pc2".into(),
                                    to: "srv".into(),
                                    expect: true,
                                },
                            ]),
                            "Bygg nätet och kör ping pc1 -> srv (ska tystna) och pc2 -> srv (ska svara).",
                            None,
                        ),
                    ],
                ),
                lesson(
                    "nat-1",
                    "NAT med masquerade",
                    "Privata adresser (192.168.x.x) routas inte på internet. Med NAT byter routern ut avsändaradressen mot sin \
                     egen, så svaren hittar tillbaka. I nftables görs det i en tabell av typen ip med en kedja postrouting \
                     (hook postrouting, type nat) och regeln masquerade på utgående gränssnitt. \
                     Nätlabbs ritning förstår inte NAT, så här kontrolleras bara att reglerna finns och sedan att pingen går fram på riktigt.",
                    Start::Build(nat_start),
                    vec![
                        task(
                            "nat-1.t1",
                            "Lägg en masquerade-regel för gränssnittet eth1 (utåt) i r.",
                            "table ip nat { chain postrouting { type nat hook postrouting priority 100; oifname \"eth1\" masquerade } }",
                            Goal::NftHas {
                                node: "r".into(),
                                needles: vec!["postrouting".into(), "masquerade".into()],
                            },
                            "Lägg tabellen ip nat med kedjan postrouting och oifname \"eth1\" masquerade i r.",
                            Some(|t| set_nft(t, "r", NAT_RULES)),
                        ),
                        task(
                            "nat-1.t2",
                            "Bygg nätet.",
                            "Tryck på Bygg.",
                            Goal::Built,
                            "Tryck på Bygg.",
                            None,
                        ),
                        task(
                            "nat-1.t3",
                            "Kontrollera i det byggda nätet att pc1 når inet.",
                            "Tryck på Kontrollera: programmet kör pingen. Utan masquerade svarar inet till en adress det inte har rutt till.",
                            Goal::LivePing {
                                from: "pc1".into(),
                                to: "inet".into(),
                                expect: true,
                            },
                            "Bygg nätet med masquerade i r och ping inet från pc1.",
                            None,
                        ),
                    ],
                ),
            ],
        },
        Course {
            id: "fel".into(),
            title: "5. Felsökning".into(),
            summary: "Nätet har ett fel som programmet har stoppat in. Hitta det och rätta det.".into(),
            coming_soon: false,
            lessons: vec![
                scenario_lesson(
                    "fel-1",
                    "Uppdrag 1: lätt",
                    "Ett gränssnitt är avstängt. Följ vägen, leta efter det som inte ser ut som det ska och slå på det.",
                    "01b",
                    FaultKind::IfaceDown,
                    3,
                ),
                scenario_lesson(
                    "fel-2",
                    "Uppdrag 2: medel",
                    "Något i adresseringen är fel. Jämför adresser, masker och gatewayer mot nätet de ska sitta i.",
                    "01b",
                    FaultKind::MaskWrong,
                    4,
                ),
                scenario_lesson(
                    "fel-3",
                    "Uppdrag 3: svårt",
                    "Alla kablar och adresser stämmer. En regel någonstans på vägen stoppar trafiken.",
                    "nordvik",
                    FaultKind::FirewallBlock,
                    5,
                ),
            ],
        },
        crate::company::course(),
        Course {
            id: "ospf".into(),
            title: "6. Dynamisk routing".into(),
            summary: "Låt routrarna lära sig näten själva med OSPF, BGP och RIP.".into(),
            coming_soon: false,
            lessons: vec![
                lesson(
                    "ospf-1",
                    "OSPF: grannar",
                    "Med dynamisk routing berättar routrarna för varandra vilka nät de har. I OSPF blir två routrar \
                     grannar när de kör OSPF på var sin ände av samma nät, i samma area. Sedan räknar var och en ut \
                     kortaste vägen. r1 kör redan OSPF. Markera r2 och kryssa i OSPF under Dynamisk routing.",
                    Start::Build(ospf_neighbor_start),
                    vec![
                        task(
                            "ospf-1.t1",
                            "r1 ska lära sig nätet 10.2.0.0/24 med OSPF.",
                            "Slå på OSPF på r2. Gränssnitten mot r1 och pc2 ska delta.",
                            learns("r1", "10.2.0.0/24", "ospf", None),
                            "Kryssa i OSPF på r2.",
                            Some(|t| enable_ospf(t, "r2")),
                        ),
                        task(
                            "ospf-1.t2",
                            "pc1 ska nå pc2 utan några statiska rutter i routrarna.",
                            "Båda routrarna behöver lära sig näten av varandra.",
                            reach("pc1", "pc2"),
                            "Kryssa i OSPF på r2.",
                            Some(|t| enable_ospf(t, "r2")),
                        ),
                    ],
                ),
                lesson(
                    "ospf-2",
                    "OSPF: areor",
                    "OSPF delar ett stort nät i areor, och area 0 binder ihop de andra. Båda ändarna av en länk \
                     måste vara i samma area, annars blir routrarna inte grannar. Här går trafiken från r1 omvägen \
                     genom r3, fast det finns en direkt kabel till r2.",
                    Start::Build(ospf_area_start),
                    vec![task(
                        "ospf-2.t1",
                        "r1 ska nå 10.2.0.0/24 direkt genom r2 (10.0.12.2).",
                        "Jämför arean på eth1 i r1 och i r2.",
                        learns("r1", "10.2.0.0/24", "ospf", Some("10.0.12.2")),
                        "Sätt arean på r2:s eth1 till 0.",
                        Some(|t| ospf_iface(t, "r2", "eth1", |i| i.area = String::new())),
                    )],
                ),
                lesson(
                    "ospf-3",
                    "OSPF: kostnad",
                    "OSPF väljer vägen med lägst sammanlagd kostnad. Varje gränssnitt har en kostnad för trafik \
                     som skickas ut genom det (10 här om inget anges). Riktningarna räknas var för sig, så vägen \
                     tillbaka kan bli en annan.",
                    Start::Template("ospf"),
                    vec![
                        task(
                            "ospf-3.t1",
                            "Få r1 att skicka trafiken till 10.2.0.0/24 genom r3 (10.0.13.2) med en högre kostnad.",
                            "Höj kostnaden på r1:s eth1 till mer än kostnaden för omvägen (10 + 10 + 10).",
                            learns("r1", "10.2.0.0/24", "ospf", Some("10.0.13.2")),
                            "Sätt kostnaden på r1:s eth1 till 100.",
                            Some(|t| ospf_iface(t, "r1", "eth1", |i| i.cost = 100)),
                        ),
                        task(
                            "ospf-3.t2",
                            "Få även svaren att gå genom r3: r2 ska nå 10.1.0.0/24 via 10.0.23.2.",
                            "Kostnaden gäller bara utgående trafik, så r2 har sin egen.",
                            learns("r2", "10.1.0.0/24", "ospf", Some("10.0.23.2")),
                            "Sätt kostnaden på r2:s eth1 till 100.",
                            Some(|t| ospf_iface(t, "r2", "eth1", |i| i.cost = 100)),
                        ),
                    ],
                ),
                lesson(
                    "bgp-1",
                    "BGP mellan två AS",
                    "BGP kopplar ihop autonoma system, nät med varsin ägare och varsitt AS-nummer. Grannarna anges \
                     för hand på båda sidor, med grannens adress och AS. Varje router säger också vilka nät den \
                     annonserar. r1 (AS 65001) är färdig; r2 (AS 65002) har BGP påslaget men varken granne eller nät.",
                    Start::Build(bgp_start),
                    vec![
                        task(
                            "bgp-1.t1",
                            "r1 ska lära sig 10.2.0.0/24 med BGP.",
                            "Lägg i r2 till grannen 10.0.12.1 med AS 65001, och annonsera nätet 10.2.0.0/24.",
                            learns("r1", "10.2.0.0/24", "bgp", None),
                            "r2: granne 10.0.12.1 AS 65001, annonsera 10.2.0.0/24.",
                            Some(bgp_solution),
                        ),
                        task(
                            "bgp-1.t2",
                            "pc1 ska nå pc2.",
                            "r2 lär sig r1:s nät när sessionen är uppe.",
                            reach("pc1", "pc2"),
                            "r2: granne 10.0.12.1 AS 65001, annonsera 10.2.0.0/24.",
                            Some(bgp_solution),
                        ),
                    ],
                ),
                lesson(
                    "rip-1",
                    "RIP mot OSPF",
                    "RIP räknar bara antalet routrar på vägen, medan OSPF räknar kostnader. Kör en router båda \
                     vinner OSPF, eftersom dess administrativa avstånd är lägre (110 mot 120).",
                    Start::Build(rip_start),
                    vec![
                        task(
                            "rip-1.t1",
                            "Slå på RIP på alla tre routrarna så att r1 lär sig 10.2.0.0/24 direkt av r2 (10.0.12.2).",
                            "Kryssa i RIP på r1, r2 och r3.",
                            learns("r1", "10.2.0.0/24", "rip", Some("10.0.12.2")),
                            "Kryssa i RIP på r1, r2 och r3.",
                            Some(enable_rip),
                        ),
                        task(
                            "rip-1.t2",
                            "Slå även på OSPF på alla tre, och gör kabeln r1-r2 dyr så att r1 går genom r3 (10.0.13.2).",
                            "Sätt kostnaden 100 på r1:s eth1. RIP skulle fortfarande välja den direkta vägen.",
                            learns("r1", "10.2.0.0/24", "ospf", Some("10.0.13.2")),
                            "Kryssa i OSPF på r1, r2 och r3 och sätt kostnaden på r1:s eth1 till 100.",
                            Some(|t| {
                                enable_rip(t);
                                for r in ["r1", "r2", "r3"] {
                                    enable_ospf(t, r);
                                }
                                ospf_iface(t, "r1", "eth1", |i| i.cost = 100);
                            }),
                        ),
                    ],
                ),
                lesson(
                    "isis-1",
                    "IS-IS: grannar och areor",
                    "IS-IS liknar OSPF men delar nätet i nivå 1 (inom en area) och nivå 2 (mellan areor). \
                     Routrar i olika areor blir grannar bara på nivå 2, och en router på bara nivå 1 når resten \
                     genom en standardrutt. r1 (area 49.0001) kör redan IS-IS. Markera r2, kryssa i IS-IS och \
                     sätt arean 49.0002.",
                    Start::Build(isis_start),
                    vec![
                        task(
                            "isis-1.t1",
                            "r1 ska lära sig nätet 10.2.0.0/24 med IS-IS.",
                            "Slå på IS-IS på r2, på båda nivåerna.",
                            learns("r1", "10.2.0.0/24", "isis", None),
                            "Kryssa i IS-IS på r2.",
                            Some(enable_isis),
                        ),
                        task(
                            "isis-1.t2",
                            "pc1 ska nå pc2 utan några statiska rutter i routrarna.",
                            "Båda routrarna behöver lära sig näten av varandra.",
                            reach("pc1", "pc2"),
                            "Kryssa i IS-IS på r2.",
                            Some(enable_isis),
                        ),
                    ],
                ),
            ],
        },
        crate::academy_sakerhet::course(),
        crate::academy_industri::course(),
    ]
}

/// Räcker leverantörens delegerade prefix till alla LAN-portar i `node`?
fn prefix_for_all(t: &Topology, node: &str) -> GoalStatus {
    let not = |s: String| GoalStatus::NotYet(s);
    let Some(c) = t
        .nodes
        .iter()
        .find(|n| n.name == node)
        .and_then(crate::pd::client_of)
    else {
        return not(format!("{node} begär inget prefix."));
    };
    let Some(s) = t.nodes.iter().find_map(crate::pd::server_of) else {
        return not("Ingen leverantör delar ut prefix.".into());
    };
    if c.lans.len() < 2 {
        return not(format!("{node} ska dela prefixet på båda sina LAN-portar."));
    }
    if crate::pd::nets_in(s.delegated()) < c.lans.len() as u64 {
        return not(format!(
            "Ett /{} räcker inte till ett /64 för varje LAN-port.",
            s.delegated()
        ));
    }
    GoalStatus::Done
}

/// Mallen `prefixdelegering` där leverantören delar ut för små prefix.
fn pd_too_small() -> Topology {
    let mut t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "prefixdelegering")
        .map(|x| (x.build)())
        .unwrap_or_default();
    set_pd_len(&mut t, 64);
    t.name = "Prefixdelegering: bara ett LAN får adress".into();
    t.notes.clear();
    t
}

fn set_pd_len(t: &mut Topology, len: u8) {
    for s in t.nodes.iter_mut().filter_map(|n| n.ns.pd_server.as_mut()) {
        s.len = len;
    }
}

fn set_srv6_vrfs(t: &mut Topology, node: &str, vrfs: &[&str]) {
    let srv6 = t.nodes.iter_mut().find(|n| n.name == node);
    if let Some(s) = srv6.and_then(|n| n.ns.routing.srv6.as_mut()) {
        s.vrfs = vrfs.iter().map(|v| v.to_string()).collect();
    }
}

/// Mallen `srv6` där pe2 inte delar kundens VRF.
fn srv6_unshared() -> Topology {
    let mut t = crate::templates::all()
        .into_iter()
        .find(|x| x.id == "srv6")
        .map(|x| (x.build)())
        .unwrap_or_default();
    set_srv6_vrfs(&mut t, "pe2", &[]);
    if let Some(s) = t
        .nodes
        .iter_mut()
        .find(|n| n.name == "pe2")
        .and_then(|n| n.ns.routing.srv6.as_mut())
    {
        s.policies.clear();
    }
    t.name = "SRv6: kunden når inte fram".into();
    t.notes.clear();
    t
}

fn learns(node: &str, dest: &str, proto: &str, via: Option<&str>) -> Goal {
    Goal::Learns {
        node: node.into(),
        dest: dest.into(),
        proto: proto.into(),
        via: via.map(String::from),
    }
}

/// Mallen `id` utan routing, med nya anteckningar.
fn routing_template(id: &str) -> Topology {
    templates::all()
        .into_iter()
        .find(|t| t.id == id)
        .map(|t| (t.build)())
        .unwrap_or_default()
}

fn ospf_neighbor_start() -> Topology {
    let mut t = routing_template("bgp");
    for n in &mut t.nodes {
        n.ns.routing = Default::default();
    }
    enable_ospf(&mut t, "r1");
    named(t, "OSPF: grannar", "Slå på OSPF på r2.")
}

fn ospf_area_start() -> Topology {
    let mut t = routing_template("ospf");
    ospf_iface(&mut t, "r2", "eth1", |i| i.area = "1".into());
    named(t, "OSPF: areor", "Trafiken går omvägen genom r3. Varför?")
}

fn isis_start() -> Topology {
    let mut t = routing_template("isis");
    if let Some(n) = node_mut(&mut t, "r2") {
        n.ns.routing = Default::default();
    }
    named(t, "IS-IS: grannar och areor", "Slå på IS-IS på r2.")
}

fn enable_isis(t: &mut Topology) {
    let Some(id) = node_id(t, "r2") else { return };
    let Some(mut i) = t.node(id).map(|n| crate::isis::defaults(t, n)) else {
        return;
    };
    i.area = "49.0002".into();
    i.hello = 1;
    if let Some(n) = t.node_mut(id) {
        n.ns.forwarding = true;
        n.ns.routing.isis = Some(i);
    }
}

fn bgp_start() -> Topology {
    let mut t = routing_template("bgp");
    if let Some(b) = node_mut(&mut t, "r2").and_then(|n| n.ns.routing.bgp.as_mut()) {
        b.neighbors.clear();
        b.networks.clear();
    }
    named(t, "BGP mellan två AS", "Gör färdigt BGP i r2.")
}

fn rip_start() -> Topology {
    let mut t = routing_template("ospf");
    for n in &mut t.nodes {
        n.ns.routing = Default::default();
    }
    named(t, "RIP mot OSPF", "Routrarna har ingen routing än.")
}

fn node_mut<'a>(t: &'a mut Topology, name: &str) -> Option<&'a mut crate::model::Node> {
    t.nodes.iter_mut().find(|n| n.name == name)
}

/// OSPF på alla gränssnitt, med datornätet passivt.
fn enable_ospf(t: &mut Topology, name: &str) {
    let Some(id) = node_id(t, name) else { return };
    let Some(mut o) = t.node(id).map(|n| crate::frr::defaults(t, n)) else {
        return;
    };
    for i in o.ifaces.iter_mut().filter(|i| i.iface == "eth0") {
        i.passive = true;
    }
    if let Some(n) = t.node_mut(id) {
        n.ns.forwarding = true;
        n.ns.routing.ospf = Some(o);
    }
}

fn enable_rip(t: &mut Topology) {
    for name in ["r1", "r2", "r3"] {
        let Some(id) = node_id(t, name) else { continue };
        let Some(r) = t.node(id).map(|n| crate::frr::rip_defaults(t, n)) else {
            continue;
        };
        if let Some(n) = t.node_mut(id) {
            n.ns.forwarding = true;
            n.ns.routing.rip = Some(r);
        }
    }
}

fn ospf_iface(t: &mut Topology, node: &str, iface: &str, change: fn(&mut crate::frr::OspfIface)) {
    if let Some(i) = node_mut(t, node)
        .and_then(|n| n.ns.routing.ospf.as_mut())
        .and_then(|o| o.ifaces.iter_mut().find(|i| i.iface == iface))
    {
        change(i);
    }
}

fn bgp_solution(t: &mut Topology) {
    if let Some(b) = node_mut(t, "r2").and_then(|n| n.ns.routing.bgp.as_mut()) {
        b.neighbors = vec![crate::frr::BgpNeighbor {
            address: "10.0.12.1".into(),
            remote_as: 65001,
            next_hop_self: false,
            ..crate::frr::BgpNeighbor::default()
        }];
        b.networks = vec!["10.2.0.0/24".into()];
    }
}

fn set_router_subifs(t: &mut Topology) {
    if let Some(i) = iface_mut(t, "r", "eth0") {
        i.vlans = vec![
            SubIface {
                down: false,
                vid: 10,
                addrs: vec!["192.168.10.1/24".into()],
                mtu: None,
                vrf: String::new(),
            },
            SubIface {
                down: false,
                vid: 20,
                addrs: vec!["192.168.20.1/24".into()],
                mtu: None,
                vrf: String::new(),
            },
        ];
    }
}

fn add_route(t: &mut Topology, node: &str, dest: &str, via: &str) {
    if let Some(n) = t.nodes.iter_mut().find(|n| n.name == node) {
        n.ns.routes.push(crate::model::Route {
            dest: dest.into(),
            via: via.into(),
            dev: String::new(),
            vrf: String::new(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate;

    fn all_tasks(cs: &[Course]) -> impl Iterator<Item = (&Lesson, &Task)> {
        cs.iter()
            .flat_map(|c| &c.lessons)
            .flat_map(|l| l.tasks.iter().map(move |t| (l, t)))
    }

    #[test]
    fn structure() {
        let cs = courses();
        assert!(cs.len() >= 6);
        assert!(
            cs.iter()
                .all(|c| !c.coming_soon && c.lessons.iter().all(|l| !l.tasks.is_empty()))
        );
        let mut ids = BTreeSet::new();
        for (_, t) in all_tasks(&cs) {
            assert!(ids.insert(t.id.clone()), "dubblett {}", t.id);
            assert!(!t.text.is_empty() && !t.hint.is_empty() && !t.solution_text.is_empty());
        }
        let mut lids = BTreeSet::new();
        for l in cs.iter().flat_map(|c| &c.lessons) {
            assert!(lids.insert(l.id.clone()));
        }
        assert_eq!(cs[4].lessons.len(), 3);
        for l in &cs[4].lessons {
            assert!(l.scenario().is_some(), "{}", l.id);
        }
    }

    #[test]
    fn start_topologies_validate_and_fit() {
        for c in courses().iter().filter(|c| !c.coming_soon) {
            for l in &c.lessons {
                let t = l.start_topology();
                assert!(!t.nodes.is_empty(), "{}", l.id);
                let errs: Vec<_> = validate::validate(&t)
                    .into_iter()
                    .filter(|p| p.severity == validate::Severity::Error)
                    .collect();
                assert!(errs.is_empty(), "{}: {errs:?}", l.id);
                for n in &t.nodes {
                    assert!(
                        (0.0..=800.0).contains(&n.pos[0]) && (0.0..=500.0).contains(&n.pos[1]),
                        "{} {}",
                        l.id,
                        n.name
                    );
                }
            }
        }
    }

    #[test]
    fn tasks_open_at_start_and_done_after_solution() {
        let cs = courses();
        for (l, t) in all_tasks(&cs) {
            let start = l.start_topology();
            let before = evaluate(&t.goal, &start, None);
            assert_ne!(
                before,
                GoalStatus::Done,
                "{} ska inte vara klar från början",
                t.id
            );
            match &t.goal {
                Goal::SubnetQuiz { answer, .. } => {
                    let mut p = Progress::default();
                    assert!(!p.answer_quiz(t, "fel"));
                    assert!(p.answer_quiz(t, answer));
                    assert!(p.is_done(&t.id));
                    continue;
                }
                Goal::Built
                | Goal::LivePing { .. }
                | Goal::LiveGateway { .. }
                | Goal::LiveArp { .. }
                | Goal::AllOf(_)
                    if t.solution.is_none() =>
                {
                    // Kräver det byggda nätet: kontrolleras nedan med påhittade svar.
                    continue;
                }
                _ => {}
            }
            let mut sol = start.clone();
            assert!(apply_solution(&mut sol, t), "{} saknar lösning", t.id);
            let after = evaluate(&t.goal, &sol, None);
            assert_eq!(after, GoalStatus::Done, "{}: {:?}", t.id, after);
            let errs = validate::validate(&sol)
                .into_iter()
                .filter(|p| p.severity == validate::Severity::Error)
                .count();
            assert_eq!(errs, 0, "{}", t.id);
        }
    }

    #[test]
    fn live_goals() {
        let cs = courses();
        let fw = cs
            .iter()
            .flat_map(|c| &c.lessons)
            .find(|l| l.id == "fw-1")
            .unwrap();
        let mut sol = fw.start_topology();
        set_nft(&mut sol, "r", FW_BLOCK);
        let built = LiveState {
            ns: [("r".to_string(), Default::default())].into(),
            ..Default::default()
        };
        let not_built = LiveState {
            missing_ns: vec!["r".into()],
            ..Default::default()
        };
        assert_eq!(evaluate(&Goal::Built, &sol, None), GoalStatus::NeedsLive);
        assert_eq!(evaluate(&Goal::Built, &sol, Some(&built)), GoalStatus::Done);
        assert!(matches!(
            evaluate(&Goal::Built, &sol, Some(&not_built)),
            GoalStatus::NotYet(_)
        ));
        let goal = &fw.tasks[2].goal;
        assert_eq!(evaluate(goal, &sol, None), GoalStatus::NeedsLive);
        let mut pings = BTreeMap::new();
        pings.insert(ping_key("pc1", "srv"), false);
        pings.insert(ping_key("pc2", "srv"), true);
        let env = Env {
            topo: &sol,
            live: Some(&built),
            pings: &pings,
        };
        assert_eq!(evaluate_env(goal, &env), GoalStatus::Done);
        pings.insert(ping_key("pc1", "srv"), true);
        let env = Env {
            topo: &sol,
            live: Some(&built),
            pings: &pings,
        };
        assert!(matches!(evaluate_env(goal, &env), GoalStatus::NotYet(_)));
        let mut need = Vec::new();
        pings_needed(goal, &mut need);
        assert_eq!(need.len(), 2);
    }

    #[test]
    fn nat_lesson_is_honest() {
        let cs = courses();
        let nat = cs
            .iter()
            .flat_map(|c| &c.lessons)
            .find(|l| l.id == "nat-1")
            .unwrap();
        // Modellen bevisar inget om NAT: pc1 -> inet "når inte" varken före eller efter reglerna.
        let mut t = nat.start_topology();
        assert!(!scenario::reaches(&t, node_id(&t, "pc1").unwrap(), "inet"));
        set_nft(&mut t, "r", NAT_RULES);
        assert_eq!(evaluate(&nat.tasks[0].goal, &t, None), GoalStatus::Done);
        assert_eq!(evaluate(&nat.tasks[2].goal, &t, None), GoalStatus::NeedsLive);
    }

    #[test]
    fn quiz_is_deterministic_and_correct() {
        assert_eq!(quiz(11, QuizKind::UsableHosts), quiz(11, QuizKind::UsableHosts));
        for seed in 0..40 {
            for k in [
                QuizKind::UsableHosts,
                QuizKind::NetworkAddress,
                QuizKind::Broadcast,
                QuizKind::PrefixToMask,
                QuizKind::MaskToPrefix,
            ] {
                let (q, a) = quiz(seed, k);
                assert!(!q.is_empty() && !a.is_empty());
            }
        }
        // Handräknade exempel via samma funktioner.
        assert_eq!(((1u64 << (32 - 26)) - 2).to_string(), "62");
        assert_eq!(
            std::net::Ipv4Addr::from(mask_u32(26)).to_string(),
            "255.255.255.192"
        );
        let (q, a) = quiz(1, QuizKind::NetworkAddress);
        let ip_p = q.split_whitespace().nth(4).unwrap().trim_end_matches('?');
        let (ip, p) = ip_p.split_once('/').unwrap();
        let ip: std::net::Ipv4Addr = ip.parse().unwrap();
        let p: u32 = p.parse().unwrap();
        assert_eq!(
            std::net::Ipv4Addr::from(u32::from(ip) & mask_u32(p)).to_string(),
            a
        );
        assert_ne!(ip.to_string(), a);
        let (q, a) = quiz(2, QuizKind::Broadcast);
        let ip_p = q.split_whitespace().nth(4).unwrap().trim_end_matches('?');
        let (ip, p) = ip_p.split_once('/').unwrap();
        let ip: std::net::Ipv4Addr = ip.parse().unwrap();
        let p: u32 = p.parse().unwrap();
        assert_eq!(
            std::net::Ipv4Addr::from(u32::from(ip) | !mask_u32(p)).to_string(),
            a
        );
    }

    #[test]
    fn quiz_answers_are_forgiving() {
        assert!(check_quiz_answer("62", " 62 "));
        assert!(check_quiz_answer("62", "62 adresser"));
        assert!(!check_quiz_answer("62", "64"));
        assert!(check_quiz_answer("/26", "26"));
        assert!(check_quiz_answer("/26", "/26"));
        assert!(check_quiz_answer("192.168.1.0", "192.168.1.0."));
        assert!(!check_quiz_answer("", ""));
    }

    #[test]
    fn progress_unlocks_and_roundtrips() {
        let cs = courses();
        let mut p = Progress::default();
        let ip = &cs[0];
        assert!(p.lesson_unlocked(ip, 0));
        assert!(!p.lesson_unlocked(ip, 1));
        for t in &ip.lessons[0].tasks {
            let Goal::SubnetQuiz { answer, .. } = &t.goal else {
                panic!()
            };
            assert!(p.answer_quiz(t, answer));
        }
        assert!(p.lesson_unlocked(ip, 1));
        p.refresh_unlocks(&cs);
        assert!(p.unlocked.contains("ip-2"));
        assert!(p.course_fraction(ip) > 0.5);
        assert!(!p.lesson_unlocked(cs.last().unwrap(), 1));
        let s = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<Progress>(&s).unwrap(), p);
        assert_eq!(
            serde_json::from_str::<Progress>("{}").unwrap(),
            Progress::default()
        );
    }

    #[test]
    fn check_lesson_latches_done() {
        let cs = courses();
        let l = &cs[0].lessons[1];
        let mut t = l.start_topology();
        let mut p = Progress::default();
        let pings = BTreeMap::new();
        let r = check_lesson(l, &t, None, &pings, &mut p);
        assert!(r.iter().all(|(_, s)| matches!(s, GoalStatus::NotYet(_))));
        l.tasks[0].solution.unwrap()(&mut t);
        let r = check_lesson(l, &t, None, &pings, &mut p);
        assert_eq!(r[0].1, GoalStatus::Done);
        assert!(p.is_done("ip-2.t1"));
        // Ändras ritningen tillbaka är uppgiften ändå klar.
        let r = check_lesson(l, &l.start_topology(), None, &pings, &mut p);
        assert_eq!(r[0].1, GoalStatus::Done);
    }

    #[test]
    fn reach_reason_mentions_cause() {
        let cs = courses();
        let l = cs
            .iter()
            .flat_map(|c| &c.lessons)
            .find(|l| l.id == "route-1")
            .unwrap();
        let GoalStatus::NotYet(why) = evaluate(&reach("pc1", "pc2"), &l.start_topology(), None) else {
            panic!()
        };
        assert!(why.starts_with("pc1 når inte pc2 än."));
        assert!(why.len() > 25);
    }

    #[test]
    fn goals_handle_missing_nodes() {
        let t = Topology::default();
        for g in [
            reach("a", "b"),
            Goal::NotReach {
                from: "a".into(),
                to: "b".into(),
            },
            Goal::HasGateway {
                node: "a".into(),
                gateway: "1.1.1.1".into(),
            },
            Goal::Blocked {
                from: "a".into(),
                to: "b".into(),
            },
        ] {
            assert!(matches!(evaluate(&g, &t, None), GoalStatus::NotYet(_)));
        }
    }

    #[test]
    fn scenario_lessons_are_solved_by_base() {
        let cs = courses();
        for l in &cs[4].lessons {
            let s = l.scenario().unwrap();
            let t = &l.tasks[0];
            assert!(matches!(
                evaluate(&t.goal, &l.start_topology(), None),
                GoalStatus::NotYet(_)
            ));
            let mut topo = l.start_topology();
            assert!(apply_solution(&mut topo, t));
            assert_eq!(topo, s.base);
            assert_eq!(evaluate(&t.goal, &topo, None), GoalStatus::Done);
        }
        // Svårigheten ökar.
        let d: Vec<u8> = cs[4]
            .lessons
            .iter()
            .map(|l| l.scenario().unwrap().fault.difficulty())
            .collect();
        assert!(d.windows(2).all(|w| w[0] <= w[1]), "{d:?}");
    }
}
