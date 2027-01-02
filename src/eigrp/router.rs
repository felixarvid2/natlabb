//! En EIGRP-router utan nät: grannarna, den pålitliga leveransen (RTP) och
//! de egna näten runt [`Dual`]. Tjänsten matar in paket och gränssnittens
//! läge och skickar det som samlas i kön; testerna och den uträknade vägen
//! ([`super::sim`]) gör samma sak i minnet.
//!
//! Allt som ska kvitteras skickas till en granne i taget (unicast), ett paket
//! åt gången, så multicast med "conditional receive" behövs inte för att
//! skicka. Paket från grannar som använder det tas emot enligt RFC 7868.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::dual::{Dual, Kind, Link, MAX_PREFIXES};
use super::proto::{
    self, EXT_CONNECTED, EXT_STATIC, External, FLAG_CR, FLAG_EOT, FLAG_INIT, Metric, OPC_HELLO, OPC_QUERY,
    OPC_REPLY, OPC_SIA_QUERY, OPC_SIA_REPLY, OPC_UPDATE, Packet, Prefix, ROUTES_PER_PACKET, Tlv,
};

pub const MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 10);
/// Så många grannar tas högst emot på ett gränssnitt.
pub const MAX_NEIGHBORS: usize = 32;
/// Så många paket får högst vänta på en granne.
const MAX_QUEUE: usize = 1024;
/// Så många gånger skickas ett paket om innan grannskapet startas om.
const MAX_RETRIES: u32 = 16;
const RTO_FIRST: Duration = Duration::from_millis(500);
const RTO_MAX: Duration = Duration::from_secs(5);
/// Så länge efter att en granne kommit upp räknas ett nytt INIT inte som en
/// omstart.
const SETTLE: Duration = Duration::from_secs(3);
/// Så många loggrader hålls innan de hämtas.
const MAX_EVENTS: usize = 64;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub bandwidth: u32,
    pub delay: u32,
    pub hello: u16,
    pub hold: u16,
    pub passive: bool,
}

/// Inställningarna som tjänsten får (`config.json`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub asn: u16,
    pub router_id: Ipv4Addr,
    pub k: [u8; 5],
    pub variance: u8,
    pub maximum_paths: u8,
    /// Sekunder en rutt får vara aktiv.
    pub active_time: u16,
    /// `network`: adress och wildcard.
    pub networks: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub redistribute_connected: bool,
    pub redistribute_static: bool,
    /// De statiska rutterna i ritningen.
    pub statics: Vec<Prefix>,
    pub interfaces: Vec<Interface>,
}

/// Det som ska skickas ut.
#[derive(Clone, Debug)]
pub struct Send {
    pub iface: usize,
    pub to: Ipv4Addr,
    pub bytes: Vec<u8>,
}

struct Inflight {
    seq: u32,
    bytes: Vec<u8>,
    init: bool,
    at: Instant,
    rto: Duration,
    tries: u32,
}

struct Neighbor {
    addr: Ipv4Addr,
    iface: usize,
    up: bool,
    since: Instant,
    hold: Duration,
    expires: Instant,
    queue: VecDeque<Packet>,
    inflight: Option<Inflight>,
    /// Senast behandlade paket: sekvensnummer, slag och innehåll.
    last: Option<(u32, u8, Vec<Tlv>)>,
    init_seen: bool,
    /// I "conditional receive" efter en Hello med Sequence-TLV.
    cr: bool,
}

#[derive(Default)]
struct IfaceState {
    up: bool,
    addrs: Vec<(Ipv4Addr, u8)>,
    next_hello: Option<Instant>,
}

/// En rutt till kärnan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub prefix: Prefix,
    /// (nästa hopp, gränssnitt).
    pub hops: Vec<(Ipv4Addr, usize)>,
    pub external: bool,
    pub metric: u64,
}

// ---------------------------------------------------------------- läget

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NeighborStatus {
    pub address: String,
    pub iface: String,
    /// Sekunder kvar innan grannen räknas borta.
    pub hold: u64,
    /// Sekunder sedan grannskapet började.
    pub uptime: u64,
    pub up: bool,
    /// Paket i kön.
    pub queue: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PathStatus {
    /// Grannens adress.
    pub via: String,
    pub iface: String,
    pub distance: u64,
    pub reported: u64,
    pub successor: bool,
    pub feasible: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouteStatus {
    pub prefix: String,
    pub active: bool,
    /// Eget nät (anslutet eller omfördelat).
    pub local: bool,
    pub external: bool,
    pub fd: u64,
    pub paths: Vec<PathStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct IfaceStatus {
    pub name: String,
    pub peers: usize,
    pub passive: bool,
    pub hello: u16,
    pub hold: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Status {
    pub asn: u16,
    pub router_id: String,
    pub neighbors: Vec<NeighborStatus>,
    pub routes: Vec<RouteStatus>,
    pub interfaces: Vec<IfaceStatus>,
}

pub struct Router {
    pub settings: Settings,
    ifaces: Vec<IfaceState>,
    neighbors: BTreeMap<u32, Neighbor>,
    pub dual: Dual,
    statics: BTreeSet<Prefix>,
    seq: u32,
    next_id: u32,
    out: Vec<Send>,
    events: Vec<String>,
    /// Grannar med fel K-värden som redan loggats.
    complained: BTreeSet<Ipv4Addr>,
}

impl Router {
    /// `seed` ger första sekvensnumret, så att en omstartad router inte
    /// upprepar sina gamla nummer.
    pub fn new(settings: Settings, seed: u32) -> Router {
        let mut dual = Dual::new(settings.k);
        dual.variance = u64::from(settings.variance.max(1));
        dual.max_paths = usize::from(settings.maximum_paths.clamp(1, 32));
        dual.active_time = Duration::from_secs(settings.active_time.max(1).into());
        let ifaces = settings
            .interfaces
            .iter()
            .map(|_| IfaceState::default())
            .collect();
        let statics = settings.statics.iter().copied().collect();
        Router {
            ifaces,
            statics,
            dual,
            settings,
            neighbors: BTreeMap::new(),
            seq: (seed % 0x7fff_0000).max(1),
            next_id: 1,
            out: Vec::new(),
            events: Vec::new(),
            complained: BTreeSet::new(),
        }
    }

    fn link(&self, i: usize) -> Link {
        let c = &self.settings.interfaces[i];
        Link {
            bandwidth: c.bandwidth,
            delay: c.delay,
            mtu: 1500,
        }
    }

    fn in_network(&self, ip: Ipv4Addr) -> bool {
        self.settings.networks.iter().any(|(net, wild)| {
            let care = !u32::from(*wild);
            u32::from(ip) & care == u32::from(*net) & care
        })
    }

    /// Kör gränssnittet EIGRP (hello och grannar)?
    pub fn enabled(&self, i: usize) -> bool {
        let (c, s) = (&self.settings.interfaces[i], &self.ifaces[i]);
        !c.passive && s.up && s.addrs.iter().any(|a| self.in_network(a.0))
    }

    fn event(&mut self, text: String) {
        if self.events.len() < MAX_EVENTS {
            self.events.push(text);
        }
    }

    /// Den första adressen på gränssnittet.
    pub fn address(&self, i: usize) -> Option<Ipv4Addr> {
        self.ifaces.get(i).filter(|s| s.up)?.addrs.first().map(|a| a.0)
    }

    /// Loggraderna sedan förra gången.
    pub fn take_events(&mut self) -> Vec<String> {
        std::mem::take(&mut self.events)
    }

    pub fn take_output(&mut self) -> Vec<Send> {
        std::mem::take(&mut self.out)
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.checked_add(1).unwrap_or(1);
        self.seq
    }

    /// Gränssnittets läge och adresser just nu.
    pub fn set_iface(&mut self, i: usize, up: bool, mut addrs: Vec<(Ipv4Addr, u8)>, now: Instant) {
        if i >= self.ifaces.len() {
            return;
        }
        addrs.sort();
        let s = &mut self.ifaces[i];
        if s.up == up && s.addrs == addrs {
            return;
        }
        s.up = up;
        s.addrs = addrs;
        s.next_hello = None;
        let enabled = self.enabled(i);
        let lost: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, n)| {
                n.iface == i
                    && (!enabled
                        || !self.ifaces[i]
                            .addrs
                            .iter()
                            .any(|a| Prefix::new(a.0, a.1).contains(n.addr)))
            })
            .map(|(id, _)| *id)
            .collect();
        for id in lost {
            self.remove(id, "gränssnittet gick ner", now);
        }
        self.refresh_local(now);
        self.tick(now);
    }

    /// De statiska rutter som finns i kärnan just nu.
    pub fn set_statics(&mut self, list: BTreeSet<Prefix>, now: Instant) {
        if list != self.statics {
            self.statics = list;
            self.refresh_local(now);
            self.finish(now);
        }
    }

    /// Anslutna och omfördelade nät.
    fn refresh_local(&mut self, now: Instant) {
        let mut local: BTreeMap<Prefix, (Metric, Option<External>)> = BTreeMap::new();
        let external = |protocol| {
            Some(External {
                router_id: self.settings.router_id,
                asn: 0,
                tag: 0,
                metric: 0,
                protocol,
                flags: 0,
            })
        };
        for (i, s) in self.ifaces.iter().enumerate() {
            if !s.up {
                continue;
            }
            for (ip, len) in &s.addrs {
                let p = Prefix::new(*ip, *len);
                if !p.usable() || local.len() >= MAX_PREFIXES {
                    continue;
                }
                let metric = self.link(i).local_metric();
                if self.in_network(*ip) {
                    local.insert(p, (metric, None));
                } else if self.settings.redistribute_connected {
                    local.entry(p).or_insert((metric, external(EXT_CONNECTED)));
                }
            }
        }
        if self.settings.redistribute_static {
            // Som ett FastEthernet: `redistribute static` utan egen metrik.
            let metric = Link {
                bandwidth: super::DEFAULT_BANDWIDTH,
                delay: super::DEFAULT_DELAY,
                mtu: 1500,
            }
            .local_metric();
            for p in self.statics.iter().take(MAX_PREFIXES) {
                if p.usable() {
                    local.entry(*p).or_insert((metric, external(EXT_STATIC)));
                }
            }
        }
        self.dual.set_local(&local, now);
    }

    fn send_hello(&mut self, i: usize, k: [u8; 5], extra: Option<Tlv>) {
        let mut p = Packet::new(OPC_HELLO, self.settings.asn);
        p.tlvs.push(Tlv::Parameters {
            k: [k[0], k[1], k[2], k[3], k[4], 0],
            hold: self.settings.interfaces[i].hold,
        });
        p.tlvs.push(Tlv::Version);
        p.tlvs.extend(extra);
        self.out.push(Send {
            iface: i,
            to: MULTICAST,
            bytes: proto::encode(&p),
        });
    }

    fn send_ack(&mut self, i: usize, to: Ipv4Addr, seq: u32) {
        let mut p = Packet::new(OPC_HELLO, self.settings.asn);
        p.ack = seq;
        self.out.push(Send {
            iface: i,
            to,
            bytes: proto::encode(&p),
        });
    }

    /// Tar bort en granne och säger det till DUAL.
    fn remove(&mut self, id: u32, why: &str, now: Instant) {
        let Some(n) = self.neighbors.remove(&id) else {
            return;
        };
        let name = &self.settings.interfaces[n.iface].name;
        let line = format!("Grannen {} på {name} är borta: {why}", n.addr);
        self.event(line);
        self.dual.remove_neighbor(id, now);
    }

    /// Startar om grannskapet och säger det till grannen.
    fn reset(&mut self, id: u32, why: &str, now: Instant) {
        if let Some(n) = self.neighbors.get(&id) {
            let (i, addr) = (n.iface, n.addr);
            let k = self.settings.k;
            self.send_hello(i, k, Some(Tlv::Termination(vec![addr])));
        }
        self.remove(id, why, now);
    }

    /// En ny granne: skicka den tomma INIT-uppdateringen.
    fn add(&mut self, i: usize, addr: Ipv4Addr, hold: Duration, now: Instant) -> Option<u32> {
        if self.neighbors.values().filter(|n| n.iface == i).count() >= MAX_NEIGHBORS {
            return None;
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let mut init = Packet::new(OPC_UPDATE, self.settings.asn);
        init.flags = FLAG_INIT;
        self.neighbors.insert(
            id,
            Neighbor {
                addr,
                iface: i,
                up: false,
                since: now,
                hold,
                expires: now + hold,
                queue: VecDeque::from([init]),
                inflight: None,
                last: None,
                init_seen: false,
                cr: false,
            },
        );
        let k = self.settings.k;
        self.send_hello(i, k, None);
        Some(id)
    }

    /// Lägger DUAL:s meddelanden i grannarnas köer och skickar nästa paket.
    fn finish(&mut self, now: Instant) {
        self.queue_messages();
        self.pump_all(now);
    }

    fn queue_messages(&mut self) {
        let messages = std::mem::take(&mut self.dual.out);
        let mut open: BTreeMap<(u32, u8), Packet> = BTreeMap::new();
        let mut order: Vec<(u32, Packet)> = Vec::new();
        for m in messages {
            let opcode = match m.kind {
                Kind::Update => OPC_UPDATE,
                Kind::Query => OPC_QUERY,
                Kind::Reply => OPC_REPLY,
                Kind::SiaQuery => OPC_SIA_QUERY,
                Kind::SiaReply => OPC_SIA_REPLY,
            };
            // Ordningen mellan slagen ska bevaras: ett annat slag till samma
            // granne stänger det öppna paketet.
            let other: Vec<(u32, u8)> = open
                .keys()
                .filter(|k| k.0 == m.to && k.1 != opcode)
                .copied()
                .collect();
            for k in other {
                order.push((k.0, open.remove(&k).expect("nyckeln finns")));
            }
            let p = open
                .entry((m.to, opcode))
                .or_insert_with(|| Packet::new(opcode, self.settings.asn));
            p.tlvs.push(Tlv::Route(m.route));
            if p.tlvs.len() >= ROUTES_PER_PACKET {
                order.push((m.to, open.remove(&(m.to, opcode)).expect("nyckeln finns")));
            }
        }
        order.extend(open.into_iter().map(|((id, _), p)| (id, p)));
        for (id, p) in order {
            if let Some(n) = self.neighbors.get_mut(&id) {
                n.queue.push_back(p);
            }
        }
    }

    fn pump_all(&mut self, now: Instant) {
        let full: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.queue.len() > MAX_QUEUE)
            .map(|(id, _)| *id)
            .collect();
        for id in full {
            self.reset(id, "kön blev för lång", now);
        }
        let waiting: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.inflight.is_none() && !n.queue.is_empty())
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.pump(id, now);
        }
    }

    fn pump(&mut self, id: u32, now: Instant) {
        let seq = self.next_seq();
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        if n.inflight.is_some() {
            return;
        }
        let Some(mut p) = n.queue.pop_front() else {
            return;
        };
        p.seq = seq;
        let bytes = proto::encode(&p);
        self.out.push(Send {
            iface: n.iface,
            to: n.addr,
            bytes: bytes.clone(),
        });
        n.inflight = Some(Inflight {
            seq,
            bytes,
            init: p.flags & FLAG_INIT != 0,
            at: now + RTO_FIRST,
            rto: RTO_FIRST,
            tries: 0,
        });
    }

    /// Grannen har kvitterat vårt INIT: nu får den hela tabellen.
    fn came_up(&mut self, id: u32, now: Instant) {
        let link = match self.neighbors.get_mut(&id) {
            Some(n) if !n.up => {
                n.up = true;
                n.since = now;
                let i = n.iface;
                let line = format!(
                    "Grannen {} på {} är uppe",
                    n.addr, self.settings.interfaces[i].name
                );
                let link = self.link(i);
                self.event(line);
                (i, link)
            }
            _ => return,
        };
        self.queue_messages();
        self.dual.add_neighbor(id, link.0, link.1);
        self.dual.full_table(id);
        self.queue_messages();
        let asn = self.settings.asn;
        if let Some(n) = self.neighbors.get_mut(&id) {
            // Sista uppdateringen i starten märks med "slut på tabellen".
            match n.queue.iter_mut().rev().find(|p| p.opcode == OPC_UPDATE) {
                Some(p) => p.flags |= FLAG_EOT,
                None => {
                    let mut p = Packet::new(OPC_UPDATE, asn);
                    p.flags = FLAG_EOT;
                    n.queue.push_back(p);
                }
            }
        }
    }

    /// Ett mottaget EIGRP-paket (utan IP-huvudet) från `from`.
    pub fn receive(&mut self, i: usize, from: Ipv4Addr, bytes: &[u8], now: Instant) {
        if i >= self.ifaces.len() || !self.enabled(i) {
            return;
        }
        // Avsändaren ska ligga i gränssnittets nät och inte vara vi själva.
        let on_net = self.ifaces[i]
            .addrs
            .iter()
            .any(|a| Prefix::new(a.0, a.1).contains(from));
        if !on_net || self.ifaces.iter().any(|s| s.addrs.iter().any(|a| a.0 == from)) {
            return;
        }
        let Some(p) = proto::decode(bytes) else {
            return;
        };
        if p.asn != self.settings.asn {
            return;
        }
        let id = self
            .neighbors
            .iter()
            .find(|(_, n)| n.iface == i && n.addr == from)
            .map(|(id, _)| *id);
        if p.opcode == OPC_HELLO && p.ack == 0 {
            self.receive_hello(i, from, id, &p, now);
        } else if let Some(id) = id {
            self.receive_other(id, &p, now);
        }
        self.finish(now);
    }

    fn receive_hello(&mut self, i: usize, from: Ipv4Addr, id: Option<u32>, p: &Packet, now: Instant) {
        let own: Vec<Ipv4Addr> = self.ifaces[i].addrs.iter().map(|a| a.0).collect();
        if p.tlvs
            .iter()
            .any(|t| matches!(t, Tlv::Termination(list) if list.iter().any(|a| own.contains(a))))
        {
            if let Some(id) = id {
                self.remove(id, "den avslutade grannskapet", now);
            }
            return;
        }
        let parameters = p.tlvs.iter().find_map(|t| match t {
            Tlv::Parameters { k, hold } => Some((*k, *hold)),
            _ => None,
        });
        let Some((k, hold)) = parameters else {
            // En Hello som bara avslutar någon annans grannskap.
            return;
        };
        if k[..5] == [255; 5] {
            if let Some(id) = id {
                self.remove(id, "den stängde av EIGRP", now);
            }
            return;
        }
        if k[..5] != self.settings.k {
            if self.complained.len() < 64 && self.complained.insert(from) {
                let line = format!("Grannen {from} har andra K-värden: {:?}", &k[..5]);
                self.event(line);
            }
            if let Some(id) = id {
                self.remove(id, "K-värdena stämmer inte", now);
            }
            return;
        }
        let hold = Duration::from_secs(hold.max(1).into());
        let sequence = p.tlvs.iter().find_map(|t| match t {
            Tlv::Sequence(list) => Some(list.clone()),
            _ => None,
        });
        match id {
            Some(id) => {
                if let Some(n) = self.neighbors.get_mut(&id) {
                    n.hold = hold;
                    n.expires = now + hold;
                    if let Some(list) = sequence {
                        n.cr = !list.iter().any(|a| own.contains(a));
                    }
                }
            }
            None => {
                self.add(i, from, hold, now);
            }
        }
    }

    fn receive_other(&mut self, id: u32, p: &Packet, now: Instant) {
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        n.expires = now + n.hold;
        if p.ack != 0 && n.inflight.as_ref().is_some_and(|f| f.seq == p.ack) {
            let init = n.inflight.take().is_some_and(|f| f.init);
            if init {
                self.came_up(id, now);
            }
        }
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        if p.seq == 0 || p.opcode == OPC_HELLO {
            return;
        }
        if p.flags & FLAG_CR != 0 {
            if !n.cr {
                return;
            }
            n.cr = false;
        }
        let (i, addr) = (n.iface, n.addr);
        // En omsändning är likadan. Bara numret räcker inte: FRR:s eigrpd ger
        // en Update till gruppen och ett Reply till en granne samma nummer.
        if n.last
            .as_ref()
            .is_some_and(|l| l.0 == p.seq && l.1 == p.opcode && l.2 == p.tlvs)
        {
            if !self.ack_in_init(id, p.seq, now) {
                self.send_ack(i, addr, p.seq);
            }
            return;
        }
        let init = p.opcode == OPC_UPDATE && p.flags & FLAG_INIT != 0;
        let mut id = id;
        if init {
            // Bara ett uppe grannskap kan ha startat om, och inte ett som just
            // kommit upp: annars kan två routrar starta om varandra i en
            // oändlig slinga.
            if n.init_seen && n.up && now.saturating_duration_since(n.since) >= SETTLE {
                // Grannen har startat om: allt vi lärt av den är borta.
                let hold = n.hold;
                self.remove(id, "den startade om", now);
                match self.add(i, addr, hold, now) {
                    Some(new) => id = new,
                    None => return,
                }
                // Vårt INIT ska komma före kvittensen av grannens.
                self.finish(now);
            }
        } else if !n.up {
            // Vi väntar på kvittensen av vårt INIT: grannen skickar om.
            return;
        }
        let Some(n) = self.neighbors.get_mut(&id) else {
            return;
        };
        n.init_seen |= init;
        n.last = Some((p.seq, p.opcode, p.tlvs.clone()));
        if init {
            if !self.ack_in_init(id, p.seq, now) {
                self.send_ack(i, addr, p.seq);
            }
            return;
        }
        self.send_ack(i, addr, p.seq);
        let kind = match p.opcode {
            OPC_UPDATE => Kind::Update,
            OPC_QUERY => Kind::Query,
            OPC_REPLY => Kind::Reply,
            OPC_SIA_QUERY => Kind::SiaQuery,
            OPC_SIA_REPLY => Kind::SiaReply,
            _ => return,
        };
        for r in p.routes() {
            let mut r = r.clone();
            // Våra egna omfördelade nät som kommer tillbaka går inte att använda.
            if r.external.is_some_and(|e| e.router_id == self.settings.router_id) {
                r.metric = Metric::INFINITY;
            }
            self.dual.receive(id, kind, &r, now);
        }
    }

    /// Väntar vårt INIT på kvittens går grannens kvittens med i det, och
    /// det skickas om genast. En Ack för sig får FRR:s eigrpd att räkna
    /// grannskapet som uppe och sedan tro att vi startat om när INIT kommer
    /// igen. `false` om inget INIT väntar.
    fn ack_in_init(&mut self, id: u32, seq: u32, now: Instant) -> bool {
        let Some(n) = self.neighbors.get_mut(&id) else {
            return false;
        };
        let Some(f) = n.inflight.as_mut().filter(|f| f.init) else {
            return false;
        };
        let Some(mut p) = proto::decode(&f.bytes) else {
            return false;
        };
        p.ack = seq;
        f.bytes = proto::encode(&p);
        f.at = now + f.rto;
        self.out.push(Send {
            iface: n.iface,
            to: n.addr,
            bytes: f.bytes.clone(),
        });
        true
    }

    /// Tiderna: hello, hålltid, omsändningar och stuck-in-active.
    pub fn tick(&mut self, now: Instant) {
        for i in 0..self.ifaces.len() {
            if !self.enabled(i) {
                continue;
            }
            if self.ifaces[i].next_hello.is_none_or(|t| now >= t) {
                let hello = self.settings.interfaces[i].hello.max(1);
                self.ifaces[i].next_hello = Some(now + Duration::from_secs(hello.into()));
                let k = self.settings.k;
                self.send_hello(i, k, None);
            }
        }
        let expired: Vec<u32> = self
            .neighbors
            .iter()
            .filter(|(_, n)| now >= n.expires)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            self.remove(id, "hålltiden gick ut", now);
        }
        let mut dead = Vec::new();
        for (id, n) in &mut self.neighbors {
            let Some(f) = &mut n.inflight else { continue };
            if now < f.at {
                continue;
            }
            f.tries += 1;
            if f.tries > MAX_RETRIES {
                dead.push(*id);
                continue;
            }
            f.rto = (f.rto * 3 / 2).min(RTO_MAX);
            f.at = now + f.rto;
            self.out.push(Send {
                iface: n.iface,
                to: n.addr,
                bytes: f.bytes.clone(),
            });
        }
        for id in dead {
            self.reset(id, "kvitterar inte", now);
        }
        for id in self.dual.tick(now) {
            self.reset(id, "svarar inte på en fråga (stuck in active)", now);
        }
        self.finish(now);
    }

    /// Säger till grannarna att EIGRP stängs av (alla K-värden 255).
    pub fn shutdown(&mut self) {
        for i in 0..self.ifaces.len() {
            if self.enabled(i) {
                self.send_hello(i, [255; 5], None);
            }
        }
    }

    /// Rutterna som ska ligga i kärnan.
    pub fn routes(&self) -> Vec<Installed> {
        self.dual
            .view()
            .into_iter()
            .filter(|v| !v.local)
            .filter_map(|v| {
                let list: Vec<_> = v.paths.iter().filter(|p| p.successor).collect();
                let metric = list.iter().map(|p| p.distance).min()?;
                let hops = list
                    .iter()
                    .filter_map(|p| self.neighbors.get(&p.neighbor))
                    .map(|n| (n.addr, n.iface))
                    .collect::<Vec<_>>();
                (!hops.is_empty()).then_some(Installed {
                    prefix: v.prefix,
                    hops,
                    external: v.external,
                    metric,
                })
            })
            .collect()
    }

    /// Finns det något kvar att skicka eller räkna på?
    pub fn busy(&self) -> bool {
        self.neighbors
            .values()
            .any(|n| !n.up || n.inflight.is_some() || !n.queue.is_empty())
            || self.dual.view().iter().any(|v| v.active)
    }

    pub fn status(&self, now: Instant) -> Status {
        let name = |i: usize| self.settings.interfaces[i].name.clone();
        let neighbors = self
            .neighbors
            .values()
            .map(|n| NeighborStatus {
                address: n.addr.to_string(),
                iface: name(n.iface),
                hold: n.expires.saturating_duration_since(now).as_secs(),
                uptime: now.saturating_duration_since(n.since).as_secs(),
                up: n.up,
                queue: n.queue.len() + usize::from(n.inflight.is_some()),
            })
            .collect();
        let routes = self
            .dual
            .view()
            .into_iter()
            .map(|v| RouteStatus {
                prefix: v.prefix.to_string(),
                active: v.active,
                local: v.local,
                external: v.external,
                fd: v.fd,
                paths: v
                    .paths
                    .iter()
                    .filter_map(|p| {
                        let n = self.neighbors.get(&p.neighbor)?;
                        Some(PathStatus {
                            via: n.addr.to_string(),
                            iface: name(n.iface),
                            distance: p.distance,
                            reported: p.reported,
                            successor: p.successor,
                            feasible: p.feasible,
                        })
                    })
                    .collect(),
            })
            .collect();
        let interfaces = (0..self.ifaces.len())
            .filter(|&i| {
                let s = &self.ifaces[i];
                s.up && s.addrs.iter().any(|a| self.in_network(a.0))
            })
            .map(|i| {
                let c = &self.settings.interfaces[i];
                IfaceStatus {
                    name: c.name.clone(),
                    peers: self.neighbors.values().filter(|n| n.iface == i && n.up).count(),
                    passive: c.passive,
                    hello: c.hello,
                    hold: c.hold,
                }
            })
            .collect();
        Status {
            asn: self.settings.asn,
            router_id: self.settings.router_id.to_string(),
            neighbors,
            routes,
            interfaces,
        }
    }
}
