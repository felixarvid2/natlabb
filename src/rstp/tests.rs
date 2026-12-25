//! Tillståndsmaskinen i simulerade nät. Simuleringen är deterministisk: ett
//! frö styr i vilken ordning BPDU:erna kommer fram och klockorna tickar. Efter
//! **varje** händelse kontrolleras att de vidarebefordrande portarna inte bildar
//! en loop.

use super::*;
use std::collections::VecDeque;

struct Sim {
    bridges: Vec<Bridge>,
    /// Kablarna: två (brygga, port) och om den är hel.
    links: Vec<([(usize, usize); 2], bool)>,
    /// BPDU:er på väg: (kabel, mottagande ände, ram).
    queue: VecDeque<(usize, usize, Vec<u8>)>,
    seed: u64,
    seconds: u32,
    /// Tillåt tillfälliga loopar (bara i kaostestet) och kom ihåg den längsta.
    lenient: bool,
    looped_since: std::cell::Cell<Option<u32>>,
    longest_loop: std::cell::Cell<u32>,
}

fn mac(i: usize) -> [u8; 6] {
    [2, 0, 0, 0, 0, i as u8 + 1]
}

fn config(i: usize) -> BridgeConfig {
    BridgeConfig {
        mac: mac(i),
        priority: 32768,
        hello: 2,
        max_age: 20,
        forward_delay: 15,
        force_stp: false,
    }
}

impl Sim {
    fn new(configs: &[BridgeConfig], cables: &[(usize, usize)], seed: u64) -> Sim {
        let mut s = Sim {
            bridges: configs.iter().map(|c| Bridge::new(*c)).collect(),
            links: Vec::new(),
            queue: VecDeque::new(),
            seed: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            seconds: 0,
            lenient: false,
            looped_since: Default::default(),
            longest_loop: Default::default(),
        };
        for &(a, b) in cables {
            let ends = [a, b].map(|n| {
                let number = s.bridges[n].ports() as u16 + 1;
                let i = s.bridges[n].add_port(PortConfig {
                    number,
                    priority: 128,
                    cost: 2000,
                });
                (n, i)
            });
            s.links.push((ends, false));
        }
        s
    }

    fn rand(&mut self, n: usize) -> usize {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        (self.seed % n as u64) as usize
    }

    fn set_link(&mut self, l: usize, up: bool) {
        self.links[l].1 = up;
        if !up {
            self.queue.retain(|m| m.0 != l);
        }
        for (n, p) in self.links[l].0 {
            self.bridges[n].set_link(p, up);
            self.collect(n);
            // En död länk stänger båda ändar samtidigt; kontrollen görs när
            // båda har fått veta det.
        }
        self.check();
    }

    fn all_up(&mut self) {
        for l in 0..self.links.len() {
            self.set_link(l, true);
        }
    }

    fn collect(&mut self, n: usize) {
        for o in self.bridges[n].take_output() {
            let Output::Send(port, bpdu) = o else { continue };
            let found = self.links.iter().enumerate().find_map(|(l, (ends, up))| {
                let end = ends.iter().position(|e| *e == (n, port))?;
                up.then_some((l, 1 - end))
            });
            if let Some((l, to)) = found {
                self.queue.push_back((l, to, bpdu.frame(mac(n))));
            }
        }
    }

    fn deliver(&mut self) -> bool {
        let Some((l, end, frame)) = self.queue.pop_front() else {
            return false;
        };
        let (n, p) = self.links[l].0[end];
        let bpdu = Bpdu::parse(&frame).expect("egen BPDU går att tolka");
        // En STP-brygga förstår inte RST BPDU:er.
        if !(self.bridges[n].cfg.force_stp && bpdu.kind == Kind::Rst) {
            self.bridges[n].receive(p, &bpdu);
            self.collect(n);
            self.check();
        }
        true
    }

    /// En sekund: bryggorna tickar en i taget i slumpad ordning, med BPDU:er
    /// som kommer fram däremellan.
    fn second(&mut self) {
        self.seconds += 1;
        let mut order: Vec<usize> = (0..self.bridges.len()).collect();
        for i in (1..order.len()).rev() {
            let j = self.rand(i + 1);
            order.swap(i, j);
        }
        for n in order {
            self.bridges[n].tick();
            self.collect(n);
            self.check();
            for _ in 0..self.rand(4) {
                self.deliver();
            }
        }
        let mut guard = 0;
        while self.deliver() {
            guard += 1;
            assert!(guard < 10_000, "BPDU:erna tar aldrig slut");
        }
    }

    fn run(&mut self, seconds: u32) {
        for _ in 0..seconds {
            self.second();
        }
    }

    fn open(&self, l: usize) -> bool {
        let (ends, up) = &self.links[l];
        *up && ends
            .iter()
            .all(|(n, p)| self.bridges[*n].state(*p) == State::Forwarding)
    }

    /// Bryggorna som nås från 0 över öppna kablar, och om det finns en loop.
    fn forest(&self, usable: impl Fn(usize) -> bool) -> (Vec<usize>, bool) {
        let mut group: Vec<usize> = (0..self.bridges.len()).collect();
        let find = |g: &Vec<usize>, mut x: usize| {
            while g[x] != x {
                x = g[x];
            }
            x
        };
        let mut looped = false;
        for l in (0..self.links.len()).filter(|l| usable(*l)) {
            let [a, b] = self.links[l].0;
            let (x, y) = (find(&group, a.0), find(&group, b.0));
            if x == y {
                looped = true;
            } else {
                group[x] = y;
            }
        }
        let roots = (0..self.bridges.len()).map(|i| find(&group, i)).collect();
        (roots, looped)
    }

    fn check(&self) {
        let (_, looped) = self.forest(|l| self.open(l));
        if !self.lenient {
            assert!(!looped, "loop efter {} s: {}", self.seconds, self.describe());
        } else if !looped {
            self.looped_since.set(None);
        } else {
            let since = self.looped_since.get().unwrap_or(self.seconds);
            self.looped_since.set(Some(since));
            self.longest_loop
                .set(self.longest_loop.get().max(self.seconds - since));
        }
    }

    fn describe(&self) -> String {
        let mut out = String::new();
        for (l, (ends, up)) in self.links.iter().enumerate() {
            out.push_str(&format!("\n kabel {l} {}", if *up { "hel" } else { "död" }));
            for (n, p) in ends {
                out.push_str(&format!(
                    " [{n}:{p} {:?} {:?} rot {:?}]",
                    self.bridges[*n].role(*p),
                    self.bridges[*n].state(*p),
                    mac_of(self.bridges[*n].root_id())[5]
                ));
            }
        }
        out
    }

    /// En rot, alla når varandra, och varje hel kabels portar är färdiga.
    fn converged(&self, root: usize, alive: &[usize]) -> bool {
        let id = self.bridges[root].id();
        let (groups, _) = self.forest(|l| self.open(l));
        alive
            .iter()
            .all(|n| self.bridges[*n].root_id() == id && groups[*n] == groups[root])
    }

    /// Kör tills nätet är klart och ger hur många sekunder det tog.
    fn converge(&mut self, root: usize, alive: &[usize], limit: u32) -> u32 {
        for s in 0..=limit {
            if self.converged(root, alive) {
                return s;
            }
            self.second();
        }
        panic!("inte klart efter {limit} s: {}", self.describe());
    }

    fn blocked(&self) -> usize {
        (0..self.links.len())
            .filter(|l| self.links[*l].1 && !self.open(*l))
            .count()
    }
}

fn configs(n: usize) -> Vec<BridgeConfig> {
    (0..n).map(config).collect()
}

const SEEDS: std::ops::Range<u64> = 1..60;

fn ring(n: usize) -> Vec<(usize, usize)> {
    (0..n).map(|i| (i, (i + 1) % n)).collect()
}

/// Bygger, väntar in trädet, bryter varje kabel i tur och ordning och lagar den.
fn break_each_link(n: usize, cables: &[(usize, usize)], seed: u64) {
    let mut s = Sim::new(&configs(n), cables, seed);
    let all: Vec<usize> = (0..n).collect();
    s.all_up();
    let t = s.converge(0, &all, 8);
    assert!(t <= 8, "{t}");
    s.run(10);
    s.converge(0, &all, 0);
    assert_eq!(s.blocked(), cables.len() - (n - 1), "{}", s.describe());
    for l in 0..cables.len() {
        let rest: Vec<_> = (0..cables.len()).filter(|x| *x != l).collect();
        let connected = {
            let (g, _) = s.forest(|x| rest.contains(&x));
            g.iter().all(|x| *x == g[0])
        };
        if !connected {
            continue;
        }
        s.set_link(l, false);
        s.converge(0, &all, 8);
        s.run(10);
        s.set_link(l, true);
        s.converge(0, &all, 8);
        s.run(10);
        s.converge(0, &all, 0);
    }
}

#[test]
fn tva_bryggor_med_tva_kablar() {
    for seed in SEEDS {
        break_each_link(2, &[(0, 1), (0, 1)], seed);
    }
}

#[test]
fn triangel_och_ringar() {
    for seed in SEEDS {
        for n in [3, 4, 6] {
            break_each_link(n, &ring(n), seed);
        }
    }
}

#[test]
fn maskat_nat() {
    for seed in SEEDS {
        break_each_link(4, &[(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)], seed);
    }
}

/// Roten försvinner: en ny väljs, utan loop på vägen.
#[test]
fn roten_dor() {
    for seed in SEEDS {
        for cables in [ring(3), ring(5), vec![(0, 1), (0, 2), (1, 2), (1, 3), (2, 3)]] {
            let n = cables.iter().map(|c| c.0.max(c.1) + 1).max().unwrap();
            let mut s = Sim::new(&configs(n), &cables, seed);
            s.all_up();
            s.run(20);
            for (l, c) in cables.iter().enumerate() {
                if c.0 == 0 || c.1 == 0 {
                    s.set_link(l, false);
                }
            }
            let rest: Vec<usize> = (1..n).collect();
            // Gammal information om roten får dö ut först (message age).
            s.converge(1, &rest, 40);
        }
    }
}

#[test]
fn prioriteten_avgor_roten() {
    let mut c = configs(4);
    c[2].priority = 4096;
    let mut s = Sim::new(&c, &ring(4), 7);
    s.all_up();
    s.converge(2, &[0, 1, 2, 3], 8);
    // En ny lägsta prioritet flyttar roten.
    let cables = ring(4);
    c[1].priority = 0;
    let mut s = Sim::new(&c, &cables, 8);
    s.all_up();
    s.converge(1, &[0, 1, 2, 3], 8);
    s.bridges[3].cfg.priority = 0;
    s.bridges[3].cfg.mac = [2, 0, 0, 0, 0, 0];
    for p in &mut s.bridges[3].ports {
        p.reselect = true;
        p.selected = false;
    }
    s.bridges[3].run();
    s.collect(3);
    s.check();
    s.converge(3, &[0, 1, 2, 3], 10);
}

#[test]
fn dator_pa_en_kantport() {
    let mut s = Sim::new(&configs(1), &[], 1);
    s.bridges[0].add_port(PortConfig {
        number: 1,
        priority: 128,
        cost: 2000,
    });
    s.bridges[0].set_link(0, true);
    assert_eq!(s.bridges[0].state(0), State::Discarding);
    for _ in 0..4 {
        s.bridges[0].tick();
    }
    assert_eq!(s.bridges[0].state(0), State::Forwarding);
    assert!(s.bridges[0].is_edge(0));
}

/// En granne som slutar skicka tas inte för en dator: porten öppnar först
/// efter de vanliga fördröjningarna.
#[test]
fn tyst_granne_ar_ingen_kantport() {
    let mut c = configs(2);
    c[0].priority = 4096;
    let mut s = Sim::new(&c, &[(0, 1), (0, 1)], 3);
    s.all_up();
    s.run(10);
    assert_eq!(s.bridges[1].role(1), Role::Alternate);
    // Grannens tjänst dör: inget mer kommer fram till brygga 1.
    for _ in 0..8 {
        s.bridges[1].tick();
    }
    assert_eq!(s.bridges[1].role(1), Role::Designated);
    assert!(!s.bridges[1].is_edge(1));
    assert_ne!(s.bridges[1].state(1), State::Forwarding);
}

/// En STP-brygga i ringen: portarna mot den går över till STP, och det blir
/// ändå ett träd utan loop.
#[test]
fn stp_granne() {
    for seed in SEEDS {
        for root in [0, 1] {
            let mut c = configs(3);
            c[1].force_stp = true;
            c[root].priority = 4096;
            for x in &mut c {
                x.forward_delay = 4;
                x.max_age = 6;
            }
            let mut s = Sim::new(&c, &ring(3), seed);
            s.all_up();
            s.converge(root, &[0, 1, 2], 30);
            s.run(15);
            s.converge(root, &[0, 1, 2], 0);
            assert_eq!(s.blocked(), 1, "{}", s.describe());
            let talks_stp = |s: &Sim, n: usize| (0..2).filter(|p| s.bridges[n].is_stp(*p)).count();
            assert_eq!(talks_stp(&s, 0), 1, "{}", s.describe());
            assert_eq!(talks_stp(&s, 2), 1, "{}", s.describe());
            for l in 0..3 {
                s.set_link(l, false);
                s.converge(root, &[0, 1, 2], 30);
                s.set_link(l, true);
                s.converge(root, &[0, 1, 2], 30);
                s.run(10);
            }
        }
    }
}

/// Kablar som går av och lagas huller om buller, även innan trädet är klart,
/// så att roten ibland blir helt avskuren. RSTP kan då ge korta loopar medan
/// gammal information om roten går runt (begränsat av message age), så här
/// krävs att de går över snabbt och att nätet till slut blir ett träd.
#[test]
fn slumpade_fel() {
    let mesh = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 0), (0, 2), (1, 3)];
    let mut longest = 0;
    for seed in 1..400 {
        let mut s = Sim::new(&configs(5), &mesh, seed);
        s.lenient = true;
        s.all_up();
        for _ in 0..40 {
            let l = s.rand(mesh.len());
            let up = !s.links[l].1;
            s.set_link(l, up);
            while s.deliver() {}
            for _ in 0..s.rand(3) {
                s.second();
            }
        }
        s.all_up();
        s.converge(0, &[0, 1, 2, 3, 4], 40);
        s.run(20);
        assert!(s.looped_since.get().is_none(), "{}", s.describe());
        longest = longest.max(s.longest_loop.get());
    }
    assert!(longest <= 3, "en loop varade i {longest} s");
}

#[test]
fn byte_av_vag_tommer_mac_tabellen() {
    let mut s = Sim::new(&configs(3), &ring(3), 5);
    s.all_up();
    s.run(15);
    // Fånga vad brygga 1 gör när kabeln mellan 0 och 2 går av.
    for (n, p) in s.links[2].0 {
        s.bridges[n].set_link(p, false);
    }
    s.links[2].1 = false;
    let mut flushed = false;
    for n in [0, 2] {
        s.collect(n);
    }
    for _ in 0..50 {
        let Some((l, end, frame)) = s.queue.pop_front() else {
            break;
        };
        let (n, p) = s.links[l].0[end];
        s.bridges[n].receive(p, &Bpdu::parse(&frame).unwrap());
        flushed |= n == 1 && s.bridges[n].out.iter().any(|o| matches!(o, Output::Flush(_)));
        s.collect(n);
    }
    assert!(flushed);
}

#[test]
fn bpdu_fram_och_tillbaka() {
    let times = Times {
        message_age: 1,
        max_age: 20,
        hello: 2,
        forward_delay: 15,
        hops: 0,
    };
    for kind in [Kind::Config, Kind::Rst] {
        let b = Bpdu {
            kind,
            flags: FLAG_TC | FLAG_AGREEMENT,
            root: bridge_id(4096, mac(1)),
            cost: 4000,
            bridge: bridge_id(32768, mac(2)),
            port: 0x8003,
            times,
        };
        let f = b.frame(mac(2));
        assert_eq!(f.len(), 60);
        assert_eq!(Bpdu::parse(&f), Some(b));
    }
}

/// Stympade och slumpade ramar får aldrig ge panik.
#[test]
fn skrap_ger_inget() {
    let good = Bpdu {
        kind: Kind::Rst,
        flags: 0,
        root: 1,
        cost: 2,
        bridge: 3,
        port: 4,
        times: Times {
            message_age: 0,
            max_age: 20,
            hello: 2,
            forward_delay: 15,
            hops: 0,
        },
    }
    .frame(mac(0));
    for n in 0..53 {
        assert_eq!(Bpdu::parse(&good[..n]), None, "{n}");
    }
    let mut s = Sim::new(&configs(1), &[], 99);
    let mut bridge = Bridge::new(config(0));
    bridge.add_port(PortConfig {
        number: 1,
        priority: 128,
        cost: 1,
    });
    bridge.set_link(0, true);
    for round in 0..20_000 {
        let mut f = good.clone();
        if round % 2 == 0 {
            f.truncate(s.rand(f.len() + 1));
        }
        for _ in 0..=s.rand(8) {
            if !f.is_empty() {
                let i = s.rand(f.len());
                f[i] = s.rand(256) as u8;
            }
        }
        if let Some(b) = Bpdu::parse(&f) {
            bridge.receive(0, &b);
        }
        if round % 100 == 0 {
            bridge.tick();
        }
        bridge.take_output();
    }
}
