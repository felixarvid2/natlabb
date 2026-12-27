//! Korrelationen: händelser mot reglerna ger larm. Ett larm per regel och
//! avsändare så länge det fortsätter; efter en tyst period kan det larma igen.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::event::{Event, Kind, Severity, clean};

/// Händelser som följer med ett larm.
pub const ALARM_EVENTS: usize = 20;
pub const ALARMS_MAX: usize = 100;
pub const RULES_MAX: usize = 32;
/// Gränser för reglernas tal.
pub const COUNT_MAX: u32 = 10_000;
pub const SECONDS_MAX: u32 = 86_400;
pub const MEGABYTES_MAX: u32 = 1_000_000;
/// Händelser som minns per regel och avsändare.
const MEMORY: usize = 200;
/// Avsändare som minns per regel.
const KEYS_MAX: usize = 2000;

/// Slaget av regel.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum RuleType {
    /// N händelser från samma källa inom T sekunder.
    #[default]
    Threshold,
    /// N händelser av en typ följda av en av en annan, från samma källa.
    Sequence,
    /// En MAC eller adress som inte har setts förut.
    FirstSeen,
    /// Mer än X MB till en ny mottagare (kräver en flödesinsamlare).
    Outflow,
}

impl RuleType {
    pub const ALL: [RuleType; 4] = [
        RuleType::Threshold,
        RuleType::Sequence,
        RuleType::FirstSeen,
        RuleType::Outflow,
    ];

    pub fn label(self) -> &'static str {
        match self {
            RuleType::Threshold => "tröskel",
            RuleType::Sequence => "följd",
            RuleType::FirstSeen => "ny i nätet",
            RuleType::Outflow => "stort utflöde",
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// En regel.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Rule {
    pub name: String,
    pub rule: RuleType,
    /// Händelsetypen som räknas.
    pub on: Kind,
    /// Följden: händelsen som ska komma efter.
    pub then: Kind,
    pub count: u32,
    pub seconds: u32,
    /// Räkna olika målportar i stället för händelser.
    #[serde(skip_serializing_if = "is_false")]
    pub ports: bool,
    /// Följden får komma i vilken ordning som helst.
    #[serde(skip_serializing_if = "is_false")]
    pub any_order: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub megabytes: u32,
    pub severity: Severity,
    #[serde(skip_serializing_if = "is_false")]
    pub off: bool,
}

impl Default for Rule {
    fn default() -> Self {
        Rule {
            name: String::new(),
            rule: RuleType::Threshold,
            on: Kind::Denied,
            then: Kind::Allowed,
            count: 5,
            seconds: 60,
            ports: false,
            any_order: false,
            megabytes: 0,
            severity: Severity::Medium,
            off: false,
        }
    }
}

/// Reglerna som gäller när ritningen inte har några egna.
pub fn defaults() -> Vec<Rule> {
    let r = |name: &str, f: fn(&mut Rule)| {
        let mut r = Rule {
            name: name.to_string(),
            ..Rule::default()
        };
        f(&mut r);
        r
    };
    vec![
        r("Portskanning", |r| {
            (r.count, r.seconds, r.ports) = (8, 60, true);
        }),
        r("Gissade lösenord", |r| {
            r.rule = RuleType::Sequence;
            (r.on, r.then) = (Kind::LoginFailed, Kind::LoginOk);
            (r.count, r.seconds, r.severity) = (3, 300, Severity::High);
        }),
        r("IDS-larm och tillåten anslutning", |r| {
            r.rule = RuleType::Sequence;
            (r.on, r.then) = (Kind::Alert, Kind::Allowed);
            (r.count, r.seconds, r.severity, r.any_order) = (1, 60, Severity::High, true);
        }),
        r("Säkerhetsbrott på port", |r| {
            r.on = Kind::PortViolation;
            (r.count, r.seconds) = (1, 300);
        }),
        r("Stort utflöde till ny mottagare", |r| {
            r.rule = RuleType::Outflow;
            (r.megabytes, r.seconds) = (10, 60);
        }),
        r("Ny enhet i nätet", |r| {
            r.rule = RuleType::FirstSeen;
            r.on = Kind::Lease;
            (r.seconds, r.severity, r.off) = (120, Severity::Low, true);
        }),
    ]
}

/// Varför regeln inte går att använda.
pub fn problem(r: &Rule) -> Option<&'static str> {
    if r.name.trim().is_empty() || r.name.chars().count() > 64 || r.name != clean(&r.name, 64) {
        Some("namnet ska vara 1 till 64 tecken")
    } else if !(1..=COUNT_MAX).contains(&r.count) {
        Some("antalet ska vara 1 till 10000")
    } else if !(1..=SECONDS_MAX).contains(&r.seconds) {
        Some("tiden ska vara 1 till 86400 sekunder")
    } else if r.rule == RuleType::Outflow && !(1..=MEGABYTES_MAX).contains(&r.megabytes) {
        Some("ange antalet MB")
    } else {
        None
    }
}

/// Ett larm.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Alarm {
    /// Regelns namn, källan och tiden då det började. Ärendet i ritningen
    /// hänger ihop med larmet genom den.
    pub id: String,
    pub rule: String,
    pub kind: RuleType,
    pub on: Kind,
    pub then: Kind,
    pub severity: Severity,
    pub first_ms: u64,
    pub last_ms: u64,
    /// Källan larmet räknas på.
    pub who: String,
    /// Händelser sammanlagt.
    pub count: u64,
    /// De första händelserna larmet bygger på.
    pub events: Vec<Event>,
}

impl Alarm {
    fn add(&mut self, e: &Event) {
        self.last_ms = self.last_ms.max(e.ms);
        self.count += 1;
        if self.events.len() < ALARM_EVENTS {
            self.events.push(e.clone());
        }
    }

    /// Enheterna som händelserna nämner, och adresserna.
    pub fn involved(&self) -> (Vec<&str>, Vec<IpAddr>) {
        let mut devices = Vec::new();
        let mut addrs = Vec::new();
        for e in &self.events {
            if !devices.contains(&e.device.as_str()) {
                devices.push(e.device.as_str());
            }
            for a in [&e.src, &e.dst].into_iter().filter_map(|a| a.parse().ok()) {
                if !addrs.contains(&a) {
                    addrs.push(a);
                }
            }
        }
        (devices, addrs)
    }
}

#[derive(Default)]
pub struct Engine {
    pub rules: Vec<Rule>,
    started_ms: u64,
    /// (regel, källa) till händelserna inom fönstret.
    memory: HashMap<(usize, String), VecDeque<Event>>,
    /// (regel, källa) till larmet som fortfarande fylls på.
    open: HashMap<(usize, String), String>,
    seen: HashSet<(usize, String)>,
    pub alarms: Vec<Alarm>,
}

impl Engine {
    pub fn new(rules: Vec<Rule>, started_ms: u64) -> Engine {
        let rules = rules
            .into_iter()
            .filter(|r| !r.off && problem(r).is_none())
            .take(RULES_MAX)
            .collect();
        Engine {
            rules,
            started_ms,
            ..Engine::default()
        }
    }

    /// Lägger händelserna i larmet för (regel, källa), eller skapar det.
    fn raise(&mut self, rule: usize, who: &str, events: &[Event]) {
        let r = &self.rules[rule];
        let Some(first) = events.first() else { return };
        let id = format!("{}|{who}|{}", r.name, first.ms);
        let mut alarm = Alarm {
            id: id.clone(),
            rule: r.name.clone(),
            kind: r.rule,
            on: r.on,
            then: r.then,
            severity: r.severity,
            first_ms: first.ms,
            last_ms: first.ms,
            who: who.to_string(),
            count: 0,
            events: Vec::new(),
        };
        events.iter().for_each(|e| alarm.add(e));
        self.open.insert((rule, who.to_string()), id);
        self.alarms.push(alarm);
        if self.alarms.len() > ALARMS_MAX {
            self.alarms.remove(0);
        }
    }

    /// Fyller på ett öppet larm. `false` = inget larm är öppet.
    fn extend(&mut self, rule: usize, who: &str, e: &Event) -> bool {
        let key = (rule, who.to_string());
        let quiet = u64::from(self.rules[rule].seconds) * 1000;
        let Some(id) = self.open.get(&key) else {
            return false;
        };
        let found = self
            .alarms
            .iter_mut()
            .find(|a| &a.id == id && e.ms.saturating_sub(a.last_ms) <= quiet);
        match found {
            Some(a) => {
                a.add(e);
                true
            }
            None => {
                self.open.remove(&key);
                false
            }
        }
    }

    fn remember(&mut self, rule: usize, who: &str, e: &Event) -> &mut VecDeque<Event> {
        let window = u64::from(self.rules[rule].seconds) * 1000;
        if self.memory.len() >= KEYS_MAX {
            let now = e.ms;
            self.memory
                .retain(|_, v| v.back().is_some_and(|l| now.saturating_sub(l.ms) <= window));
            if self.memory.len() >= KEYS_MAX {
                self.memory.clear();
            }
        }
        let v = self.memory.entry((rule, who.to_string())).or_default();
        v.push_back(e.clone());
        while v.len() > MEMORY || v.front().is_some_and(|f| e.ms.saturating_sub(f.ms) > window) {
            v.pop_front();
        }
        v
    }

    pub fn event(&mut self, e: &Event) {
        let who = e.who().to_string();
        if who.is_empty() {
            return;
        }
        for i in 0..self.rules.len() {
            let r = self.rules[i].clone();
            match r.rule {
                RuleType::Threshold if e.kind == r.on => {
                    if self.extend(i, &who, e) {
                        continue;
                    }
                    let v = self.remember(i, &who, e);
                    let n = if r.ports {
                        v.iter().map(|e| e.dport).collect::<HashSet<_>>().len()
                    } else {
                        v.len()
                    };
                    if n >= r.count as usize {
                        let events: Vec<Event> = v.drain(..).collect();
                        self.raise(i, &who, &events);
                    }
                }
                RuleType::Sequence if e.kind == r.on || e.kind == r.then => {
                    if self.extend(i, &who, e) {
                        continue;
                    }
                    let v = self.remember(i, &who, e);
                    let firsts = v.iter().filter(|x| x.kind == r.on).count();
                    let has_then = if r.any_order {
                        v.iter().any(|x| x.kind == r.then)
                    } else {
                        e.kind == r.then && e.kind != r.on
                    };
                    if firsts >= r.count as usize && has_then {
                        let events: Vec<Event> = v.drain(..).collect();
                        self.raise(i, &who, &events);
                    }
                }
                RuleType::FirstSeen if e.kind == r.on => {
                    let value = if e.mac.is_empty() { &e.src } else { &e.mac };
                    let known = self.seen.len() >= KEYS_MAX || !self.seen.insert((i, value.clone()));
                    let learning = e.ms.saturating_sub(self.started_ms) <= u64::from(r.seconds) * 1000;
                    if !value.is_empty() && !known && !learning {
                        self.raise(i, &who, std::slice::from_ref(e));
                    }
                }
                _ => {}
            }
        }
    }

    /// Flödena ur insamlaren: (källa, mål) till (byte inom fönstret, tiden då
    /// målet först sågs).
    pub fn flows(&mut self, flow: &crate::flode::Snapshot, now_ms: u64) {
        for i in 0..self.rules.len() {
            let r = self.rules[i].clone();
            if r.rule != RuleType::Outflow {
                continue;
            }
            let window = u64::from(r.seconds);
            let now = now_ms / 1000;
            // Insamlaren måste ha kört längre än fönstret för att veta vad
            // som är nytt.
            if now.saturating_sub(flow.started_ms / 1000) <= window {
                continue;
            }
            for (src, dst, bytes) in new_receivers(flow, now.saturating_sub(window)) {
                if bytes < u64::from(r.megabytes) * 1_000_000 {
                    continue;
                }
                let who = src.to_string();
                if !self.seen.insert((i, format!("{who}>{dst}"))) {
                    continue;
                }
                let e = Event {
                    ms: now_ms,
                    device: "flöden".into(),
                    source: super::event::Source::System,
                    kind: Kind::Other,
                    severity: r.severity,
                    src: who.clone(),
                    dst: dst.to_string(),
                    text: format!(
                        "{} MB till den nya mottagaren {dst} på {window} sekunder",
                        bytes / 1_000_000
                    ),
                    ..Event::default()
                };
                self.raise(i, &who, &[e]);
            }
        }
    }
}

/// Byte per (källa, mål) sedan `since` (sekunder), för mål som inte sågs före det.
fn new_receivers(flow: &crate::flode::Snapshot, since: u64) -> Vec<(IpAddr, IpAddr, u64)> {
    let mut old: HashSet<IpAddr> = HashSet::new();
    // Samma paket kan ses av flera avsändare: den som sett mest räknas.
    let mut sums: BTreeMap<(IpAddr, IpAddr), BTreeMap<u16, u64>> = BTreeMap::new();
    for (start, rows) in &flow.buckets {
        for &(exporter, key, bytes, _) in rows {
            let Some(k) = flow.keys.get(key as usize) else {
                continue;
            };
            if *start < since {
                old.insert(k.1);
            } else {
                *sums.entry((k.0, k.1)).or_default().entry(exporter).or_default() += bytes;
            }
        }
    }
    sums.into_iter()
        .filter(|((_, dst), _)| !old.contains(dst) && !dst.is_multicast())
        .map(|((src, dst), per)| (src, dst, per.into_values().max().unwrap_or(0)))
        .collect()
}
