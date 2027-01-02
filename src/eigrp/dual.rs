//! DUAL (RFC 7868 avsnitt 3): topologitabellen och tillståndsmaskinen, utan
//! nät och utan paket. Grannar är nummer; det som ska skickas samlas i
//! [`Dual::out`].
//!
//! Tillståndsmaskinen följer RFC:ns regler, men håller reda på de fyra
//! "QUERY origin flags" som två värden: om efterföljaren frågade oss
//! (`reply_to`) och om något hänt mot efterföljaren medan rutten var aktiv
//! (`changed`). Alla meddelanden skickas till en granne i taget.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::proto::{External, Metric, Prefix, ROUTE_ACTIVE, Route, UNREACHABLE};

/// Så många nät tabellen högst har.
pub const MAX_PREFIXES: usize = 2000;
/// Rutter med så många hopp räknas inte (Cisco: `maximum-hops` 100).
pub const MAX_HOPS: u8 = 100;
pub const INF: u64 = u64::MAX;

/// Ett gränssnitts värden för metriken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// kbit/s.
    pub bandwidth: u32,
    /// Tiotals mikrosekunder.
    pub delay: u32,
    pub mtu: u32,
}

impl Link {
    fn scaled_bandwidth(&self) -> u32 {
        (10_000_000 / self.bandwidth.max(1)).saturating_mul(256).max(1)
    }

    fn scaled_delay(&self) -> u32 {
        self.delay.max(1).saturating_mul(256).min(UNREACHABLE - 1)
    }

    /// Mätvärdena för ett anslutet nät.
    pub fn local_metric(&self) -> Metric {
        Metric {
            delay: self.scaled_delay(),
            bandwidth: self.scaled_bandwidth(),
            mtu: self.mtu,
            hops: 0,
            reliability: 255,
            load: 1,
            tag: 0,
            flags: 0,
        }
    }

    /// Mätvärdena för en rutt som går ut genom gränssnittet.
    pub fn add(&self, m: &Metric) -> Metric {
        if !m.reachable() || m.hops >= MAX_HOPS {
            return Metric::INFINITY;
        }
        Metric {
            delay: m.delay.saturating_add(self.scaled_delay()),
            bandwidth: m.bandwidth.max(self.scaled_bandwidth()),
            mtu: if m.mtu == 0 { self.mtu } else { m.mtu.min(self.mtu) },
            hops: m.hops + 1,
            flags: 0,
            ..*m
        }
    }
}

/// Den sammansatta metriken (RFC 7868 avsnitt 5.6.1).
pub fn composite(k: [u8; 5], m: &Metric) -> u64 {
    if !m.reachable() {
        return INF;
    }
    let [k1, k2, k3, k4, k5] = k.map(u64::from);
    let bw = u64::from(m.bandwidth);
    let mut v = k1 * bw + k2 * bw / (256 - u64::from(m.load)) + k3 * u64::from(m.delay);
    if k5 != 0 {
        v = v * k5 / (u64::from(m.reliability) + k4).max(1);
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Update,
    Query,
    Reply,
    SiaQuery,
    SiaReply,
}

/// Ett meddelande till en granne.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub to: u32,
    pub kind: Kind,
    pub route: Route,
}

#[derive(Clone, Copy, Debug)]
struct Neighbor {
    iface: usize,
    link: Link,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Advert {
    metric: Metric,
    external: Option<External>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    /// En SIA-Query är skickad.
    asked: bool,
    /// Grannen har svarat att den fortfarande räknar.
    answered: bool,
}

#[derive(Clone, Debug)]
struct Active {
    pending: BTreeMap<u32, Pending>,
    /// Efterföljaren som frågade och väntar på svar.
    reply_to: Option<u32>,
    /// Något hände mot efterföljaren medan rutten var aktiv.
    changed: bool,
    /// Mätvärdet som står fast så länge rutten är aktiv.
    frozen: (Metric, Option<External>),
    next: Instant,
    rounds: u8,
}

#[derive(Debug, Default)]
struct Entry {
    vias: BTreeMap<u32, Advert>,
    local: Option<Advert>,
    fd: Option<u64>,
    successors: Vec<u32>,
    active: Option<Active>,
    /// Det grannarna senast fick höra, och vilka gränssnitt som fick "oändligt".
    told: Option<(Metric, Option<External>, BTreeSet<usize>)>,
}

impl Entry {
    fn fd(&self) -> u64 {
        self.fd.unwrap_or(INF)
    }
}

/// En väg till ett nät, för rutterna i kärnan och för visningen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub neighbor: u32,
    /// Avståndet genom grannen och det grannen själv uppgav.
    pub distance: u64,
    pub reported: u64,
    pub successor: bool,
    pub feasible: bool,
}

/// En rad i topologitabellen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    pub prefix: Prefix,
    pub active: bool,
    pub local: bool,
    pub external: bool,
    pub fd: u64,
    pub paths: Vec<Path>,
}

/// Ett nät att annonsera: värdet och gränssnitten där det ska sägas vara borta.
type Advertised = (Prefix, (Metric, Option<External>), BTreeSet<usize>);

pub struct Dual {
    pub k: [u8; 5],
    pub variance: u64,
    pub max_paths: usize,
    pub active_time: Duration,
    neighbors: BTreeMap<u32, Neighbor>,
    table: BTreeMap<Prefix, Entry>,
    /// Det som ska skickas.
    pub out: Vec<Message>,
}

/// Varför en rutt räknas om.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cause {
    /// Något eget: ett gränssnitt eller en granne försvann.
    Local,
    Update(u32),
    Query(u32),
}

impl Dual {
    pub fn new(k: [u8; 5]) -> Dual {
        Dual {
            k,
            variance: 1,
            max_paths: 4,
            active_time: Duration::from_secs(180),
            neighbors: BTreeMap::new(),
            table: BTreeMap::new(),
            out: Vec::new(),
        }
    }

    fn iface_of(&self, id: u32) -> Option<usize> {
        self.neighbors.get(&id).map(|n| n.iface)
    }

    /// (avstånd, uppgivet avstånd) genom grannen.
    fn distance(&self, id: u32, a: &Advert) -> (u64, u64) {
        let Some(n) = self.neighbors.get(&id) else {
            return (INF, INF);
        };
        (
            composite(self.k, &n.link.add(&a.metric)),
            composite(self.k, &a.metric),
        )
    }

    fn best(&self, e: &Entry) -> u64 {
        match &e.local {
            Some(l) => composite(self.k, &l.metric),
            None => e
                .vias
                .iter()
                .map(|(id, a)| self.distance(*id, a).0)
                .min()
                .unwrap_or(INF),
        }
    }

    /// Efterföljarna om FD är `fd`: de billigaste som uppfyller villkoret, och
    /// med `variance` även dyrare möjliga efterföljare.
    fn successors(&self, e: &Entry, best: u64, fd: u64) -> Vec<u32> {
        let limit = best.saturating_mul(self.variance.max(1));
        let mut list: Vec<(u64, u32)> = e
            .vias
            .iter()
            .filter_map(|(id, a)| {
                let (cd, rd) = self.distance(*id, a);
                (cd != INF && rd < fd && cd <= limit).then_some((cd, *id))
            })
            .collect();
        list.sort();
        list.truncate(self.max_paths.max(1));
        list.into_iter().map(|x| x.1).collect()
    }

    /// Mätvärdet vi annonserar för en rutt i viloläge.
    fn current(&self, e: &Entry) -> (Metric, Option<External>) {
        if let Some(l) = &e.local {
            return (l.metric, l.external);
        }
        e.successors
            .first()
            .and_then(|id| {
                let a = e.vias.get(id)?;
                Some((self.neighbors.get(id)?.link.add(&a.metric), a.external))
            })
            .unwrap_or((Metric::INFINITY, None))
    }

    fn successor_ifaces(&self, e: &Entry) -> BTreeSet<usize> {
        e.successors.iter().filter_map(|id| self.iface_of(*id)).collect()
    }

    /// Ett meddelande till `to`, med "oändligt" på efterföljarens gränssnitt.
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        to: u32,
        kind: Kind,
        prefix: Prefix,
        value: (Metric, Option<External>),
        poisoned: &BTreeSet<usize>,
        flags: u8,
    ) {
        let Some(iface) = self.iface_of(to) else {
            return;
        };
        let mut metric = if poisoned.contains(&iface) {
            Metric::INFINITY
        } else {
            value.0
        };
        metric.flags |= flags;
        self.out.push(Message {
            to,
            kind,
            route: Route {
                next_hop: Ipv4Addr::UNSPECIFIED,
                prefix,
                metric,
                external: value.1,
            },
        });
    }

    /// Skickar en uppdatering till alla om det vi sagt inte längre stämmer.
    fn advertise(&mut self, p: Prefix) {
        let Some(e) = self.table.get(&p) else { return };
        let now = self.current(e);
        let poisoned = self.successor_ifaces(e);
        let same = match &e.told {
            Some((m, x, i)) => (*m, *x) == now && *i == poisoned,
            None => !now.0.reachable(),
        };
        if same {
            return;
        }
        let ids: Vec<u32> = self.neighbors.keys().copied().collect();
        for id in ids {
            self.push(id, Kind::Update, p, now, &poisoned, 0);
        }
        if let Some(e) = self.table.get_mut(&p) {
            e.told = now.0.reachable().then_some((now.0, now.1, poisoned));
        }
    }

    /// Ta bort en rad som inte längre leder någonstans.
    fn forget(&mut self, p: Prefix) {
        let Some(e) = self.table.get(&p) else { return };
        if e.active.is_none() && e.local.is_none() && e.successors.is_empty() && self.best(e) == INF {
            self.table.remove(&p);
        }
    }

    /// Räknar om en rutt i viloläge efter en händelse.
    fn evaluate(&mut self, p: Prefix, cause: Cause, now: Instant) {
        let Some(e) = self.table.get(&p) else { return };
        let best = self.best(e);
        if e.local.is_some() {
            let e = self.table.get_mut(&p).expect("raden finns");
            e.successors.clear();
            e.fd = Some(best);
            self.advertise(p);
            return;
        }
        let had = !e.successors.is_empty() || e.told.is_some();
        let fd = e.fd();
        let feasible = best != INF
            && e.vias.iter().any(|(id, a)| {
                let (cd, rd) = self.distance(*id, a);
                cd == best && rd < fd
            });
        if feasible {
            let fd = fd.min(best);
            let list = self.successors(e, best, fd);
            let e = self.table.get_mut(&p).expect("raden finns");
            e.successors = list;
            e.fd = Some(fd);
            self.advertise(p);
        } else if had {
            self.go_active(p, cause, now);
        } else {
            let e = self.table.get_mut(&p).expect("raden finns");
            e.successors.clear();
            self.forget(p);
        }
    }

    /// Fryser rutten och frågar grannarna.
    fn go_active(&mut self, p: Prefix, cause: Cause, now: Instant) {
        let Some(e) = self.table.get(&p) else { return };
        let successors = e.successors.clone();
        let poisoned = self.successor_ifaces(e);
        let frozen = self.current(e);
        let (from, reply_to) = match cause {
            Cause::Query(id) if successors.contains(&id) => (Some(id), Some(id)),
            Cause::Update(id) if successors.contains(&id) => (Some(id), None),
            _ => (None, None),
        };
        // Frågan går inte ut på det gränssnitt den kom in på.
        let except = from.and_then(|id| self.iface_of(id));
        let targets: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, n)| Some(n.iface) != except)
            .map(|(id, _)| *id)
            .collect();
        for &id in &targets {
            self.push(id, Kind::Query, p, frozen, &poisoned, ROUTE_ACTIVE);
        }
        let half = self.active_time / 2;
        let e = self.table.get_mut(&p).expect("raden finns");
        e.fd = Some(composite(self.k, &frozen.0));
        e.told = frozen.0.reachable().then_some((frozen.0, frozen.1, poisoned));
        e.active = Some(Active {
            pending: targets.iter().map(|id| (*id, Pending::default())).collect(),
            reply_to,
            changed: false,
            frozen,
            next: now + half,
            rounds: 0,
        });
        if targets.is_empty() {
            self.resolve(p, now);
        }
    }

    /// Alla svar har kommit (eller rutten behövs inte längre).
    fn resolve(&mut self, p: Prefix, now: Instant) {
        let Some(e) = self.table.get(&p) else { return };
        let Some(a) = &e.active else { return };
        let best = self.best(e);
        let (changed, reply_to, old_fd) = (a.changed, a.reply_to, e.fd());
        // Något hände medan vi väntade: svaren kan vara gamla. Duger inte den
        // bästa vägen mot det gamla FD frågar vi en gång till.
        if changed
            && e.local.is_none()
            && best != INF
            && !e.vias.iter().any(|(id, v)| {
                let (cd, rd) = self.distance(*id, v);
                cd == best && rd < old_fd
            })
        {
            let frozen = self.current(e);
            let poisoned = self.successor_ifaces(e);
            let ids: Vec<u32> = self.neighbors.keys().copied().collect();
            for &id in &ids {
                self.push(id, Kind::Query, p, frozen, &poisoned, ROUTE_ACTIVE);
            }
            let half = self.active_time / 2;
            let e = self.table.get_mut(&p).expect("raden finns");
            e.told = frozen.0.reachable().then_some((frozen.0, frozen.1, poisoned));
            e.active = Some(Active {
                pending: ids.iter().map(|id| (*id, Pending::default())).collect(),
                reply_to,
                changed: false,
                frozen,
                next: now + half,
                rounds: 0,
            });
            if !ids.is_empty() {
                return;
            }
        }
        let e = &self.table[&p];
        let list = if e.local.is_some() {
            Vec::new()
        } else {
            self.successors(e, best, best)
        };
        let e = self.table.get_mut(&p).expect("raden finns");
        e.active = None;
        e.fd = (best != INF).then_some(best);
        e.successors = list;
        if let Some(id) = reply_to {
            let e = &self.table[&p];
            let value = self.current(e);
            let poisoned = self.successor_ifaces(e);
            self.push(id, Kind::Reply, p, value, &poisoned, 0);
        }
        self.advertise(p);
        self.forget(p);
    }

    fn reply(&mut self, to: u32, p: Prefix, value: (Metric, Option<External>)) {
        let poisoned = self
            .table
            .get(&p)
            .map(|e| self.successor_ifaces(e))
            .unwrap_or_default();
        self.push(to, Kind::Reply, p, value, &poisoned, 0);
    }

    /// En ny granne. Skicka sedan tabellen med [`Dual::full_table`].
    pub fn add_neighbor(&mut self, id: u32, iface: usize, link: Link) {
        self.neighbors.insert(id, Neighbor { iface, link });
    }

    /// Hela tabellen till en ny granne.
    pub fn full_table(&mut self, id: u32) {
        let list: Vec<Advertised> = self
            .table
            .iter()
            .filter_map(|(p, e)| {
                let value = match &e.active {
                    Some(a) => a.frozen,
                    None => self.current(e),
                };
                value.0.reachable().then(|| (*p, value, self.successor_ifaces(e)))
            })
            .collect();
        for (p, value, poisoned) in list {
            self.push(id, Kind::Update, p, value, &poisoned, 0);
        }
    }

    /// Grannen är borta.
    pub fn remove_neighbor(&mut self, id: u32, now: Instant) {
        if self.neighbors.remove(&id).is_none() {
            return;
        }
        self.out.retain(|m| m.to != id);
        let list: Vec<Prefix> = self.table.keys().copied().collect();
        for p in list {
            let Some(e) = self.table.get_mut(&p) else {
                continue;
            };
            let had = e.vias.remove(&id).is_some();
            let was_successor = e.successors.contains(&id);
            e.successors.retain(|s| *s != id);
            if let Some(a) = &mut e.active {
                a.pending.remove(&id);
                if was_successor {
                    a.changed = true;
                }
                if a.reply_to == Some(id) {
                    a.reply_to = None;
                }
                if a.pending.is_empty() {
                    self.resolve(p, now);
                }
            } else if had || was_successor {
                self.evaluate(p, Cause::Local, now);
            }
        }
    }

    /// Gränssnittets värden har ändrats.
    pub fn set_link(&mut self, iface: usize, link: Link, now: Instant) {
        let ids: Vec<u32> = self
            .neighbors
            .iter_mut()
            .filter(|(_, n)| n.iface == iface && n.link != link)
            .map(|(id, n)| {
                n.link = link;
                *id
            })
            .collect();
        if ids.is_empty() {
            return;
        }
        let list: Vec<Prefix> = self.table.keys().copied().collect();
        for p in list {
            let Some(e) = self.table.get_mut(&p) else {
                continue;
            };
            if !ids.iter().any(|id| e.vias.contains_key(id)) {
                continue;
            }
            match &mut e.active {
                Some(a) => {
                    if e.successors.iter().any(|s| ids.contains(s)) {
                        a.changed = true;
                    }
                }
                None => self.evaluate(p, Cause::Local, now),
            }
        }
    }

    /// De egna näten: anslutna och omfördelade. Ersätter den förra listan.
    pub fn set_local(&mut self, list: &BTreeMap<Prefix, (Metric, Option<External>)>, now: Instant) {
        let gone: Vec<Prefix> = self
            .table
            .iter()
            .filter(|(p, e)| e.local.is_some() && !list.contains_key(p))
            .map(|(p, _)| *p)
            .collect();
        for p in gone {
            let Some(e) = self.table.get_mut(&p) else {
                continue;
            };
            // Det egna nätet var efterföljaren: FD står kvar.
            let metric = e.local.take().map(|l| composite(self.k, &l.metric));
            e.fd = metric;
            if e.active.is_none() {
                self.evaluate(p, Cause::Local, now);
            }
        }
        for (p, (metric, external)) in list {
            if !self.table.contains_key(p) && self.table.len() >= MAX_PREFIXES {
                continue;
            }
            let new = Advert {
                metric: *metric,
                external: *external,
            };
            let e = self.table.entry(*p).or_default();
            if e.local == Some(new) {
                continue;
            }
            e.local = Some(new);
            if e.active.is_some() {
                // Det egna nätet vinner: sluta fråga.
                e.successors.clear();
                if let Some(a) = &mut e.active {
                    a.pending.clear();
                    a.changed = false;
                }
                self.resolve(*p, now);
            } else {
                self.evaluate(*p, Cause::Local, now);
            }
        }
    }

    /// Ett meddelande från grannen.
    pub fn receive(&mut self, from: u32, kind: Kind, route: &Route, now: Instant) {
        if !self.neighbors.contains_key(&from) || !route.prefix.usable() {
            return;
        }
        let p = route.prefix;
        let mut metric = route.metric;
        let active_flag = metric.flags & ROUTE_ACTIVE != 0;
        metric.flags = 0;
        if metric.hops >= MAX_HOPS {
            metric = Metric::INFINITY;
        }
        let known = self.table.contains_key(&p);
        if !known {
            let reachable = metric.reachable() && self.table.len() < MAX_PREFIXES;
            if matches!(kind, Kind::Query | Kind::SiaQuery) {
                // Ett okänt nät: svara att vi inte når det.
                self.reply(from, p, (Metric::INFINITY, route.external));
            }
            if !reachable || matches!(kind, Kind::SiaReply) {
                return;
            }
        }
        let e = self.table.entry(p).or_default();
        if kind != Kind::SiaReply {
            if metric.reachable() {
                e.vias.insert(
                    from,
                    Advert {
                        metric,
                        external: route.external,
                    },
                );
            } else {
                e.vias.remove(&from);
            }
        }
        let was_successor = e.successors.contains(&from);
        match kind {
            Kind::Update => {
                if e.active.is_none() {
                    self.evaluate(p, Cause::Update(from), now);
                }
            }
            Kind::Query | Kind::SiaQuery => match &mut e.active {
                Some(a) => {
                    if kind == Kind::SiaQuery {
                        if was_successor {
                            a.reply_to = Some(from);
                        }
                        let value = a.frozen;
                        let poisoned = self.successor_ifaces(&self.table[&p]);
                        self.push(from, Kind::SiaReply, p, value, &poisoned, ROUTE_ACTIVE);
                    } else if was_successor {
                        a.reply_to = Some(from);
                        a.changed = true;
                    } else {
                        let value = a.frozen;
                        self.reply(from, p, value);
                    }
                }
                None => {
                    if !known {
                        self.evaluate(p, Cause::Local, now);
                        return;
                    }
                    self.evaluate(p, Cause::Query(from), now);
                    // Står rutten i viloläge svarar vi direkt; annars när den
                    // blivit klar (eller nu, om frågan inte kom från
                    // efterföljaren). En redan klar beräkning kan ha svarat.
                    let answered = self
                        .out
                        .iter()
                        .any(|m| m.to == from && m.kind == Kind::Reply && m.route.prefix == p);
                    if answered {
                        return;
                    }
                    match self.table.get(&p) {
                        None => self.reply(from, p, (Metric::INFINITY, route.external)),
                        Some(e) => match &e.active {
                            Some(a) if a.reply_to == Some(from) => {}
                            Some(a) => {
                                let value = a.frozen;
                                self.reply(from, p, value);
                            }
                            None => {
                                let value = self.current(e);
                                self.reply(from, p, value);
                            }
                        },
                    }
                }
            },
            Kind::Reply => match &mut e.active {
                Some(a) => {
                    a.pending.remove(&from);
                    if a.pending.is_empty() {
                        self.resolve(p, now);
                    }
                }
                None => self.evaluate(p, Cause::Update(from), now),
            },
            Kind::SiaReply => {
                if let Some(a) = &mut e.active {
                    if active_flag {
                        if let Some(x) = a.pending.get_mut(&from) {
                            x.answered = true;
                        }
                    } else {
                        a.pending.remove(&from);
                        if a.pending.is_empty() {
                            self.resolve(p, now);
                        }
                    }
                }
            }
        }
    }

    /// Stuck-in-active: efter halva tiden frågar vi igen, och den som inte
    /// svarar (eller svarat tre gånger utan resultat) ska kastas ut.
    pub fn tick(&mut self, now: Instant) -> BTreeSet<u32> {
        let mut stuck = BTreeSet::new();
        let mut ask = Vec::new();
        for (p, e) in &mut self.table {
            let Some(a) = &mut e.active else { continue };
            if now < a.next {
                continue;
            }
            a.next = now + self.active_time / 2;
            a.rounds += 1;
            for (id, x) in &mut a.pending {
                if (x.asked && !x.answered) || a.rounds > 3 {
                    stuck.insert(*id);
                } else {
                    x.asked = true;
                    x.answered = false;
                    ask.push((*id, *p, a.frozen));
                }
            }
        }
        for (id, p, value) in ask {
            if !stuck.contains(&id) {
                let poisoned = self.successor_ifaces(&self.table[&p]);
                self.push(id, Kind::SiaQuery, p, value, &poisoned, ROUTE_ACTIVE);
            }
        }
        stuck
    }

    /// Topologitabellen.
    pub fn view(&self) -> Vec<View> {
        self.table
            .iter()
            .map(|(p, e)| {
                let mut paths: Vec<Path> = e
                    .vias
                    .iter()
                    .map(|(id, a)| {
                        let (distance, reported) = self.distance(*id, a);
                        Path {
                            neighbor: *id,
                            distance,
                            reported,
                            successor: e.successors.contains(id),
                            feasible: reported < e.fd(),
                        }
                    })
                    .collect();
                paths.sort_by_key(|x| (x.distance, x.neighbor));
                View {
                    prefix: *p,
                    active: e.active.is_some(),
                    local: e.local.is_some(),
                    external: match &e.local {
                        Some(l) => l.external.is_some(),
                        None => e
                            .successors
                            .first()
                            .and_then(|id| e.vias.get(id))
                            .is_some_and(|a| a.external.is_some()),
                    },
                    fd: e.fd(),
                    paths,
                }
            })
            .collect()
    }
}
