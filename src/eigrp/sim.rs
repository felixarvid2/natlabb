//! Flera EIGRP-routrar i minnet, utan nät: för testerna och för rutterna som
//! vägspårningen räknar ut. Samma kod som i tjänsten, så det blir samma svar.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::router::{Installed, MULTICAST, Router, Send};

/// Högst så många paket flyttas i ett steg (skydd mot en oändlig loop).
const MAX_DELIVERIES: usize = 200_000;

/// Ska paketet tappas? (avsändare, mottagare, paket)
pub type Loss = Box<dyn FnMut(usize, usize, &[u8]) -> bool>;

/// Routrar och vilka gränssnitt som sitter i samma nät.
pub struct Sim {
    pub routers: Vec<Router>,
    /// Segment: (router, gränssnitt).
    pub segments: Vec<Vec<(usize, usize)>>,
    pub now: Instant,
    queue: VecDeque<(usize, Send)>,
    pub loss: Loss,
}

impl Sim {
    pub fn new(routers: Vec<Router>, segments: Vec<Vec<(usize, usize)>>) -> Sim {
        Sim {
            routers,
            segments,
            now: Instant::now(),
            queue: VecDeque::new(),
            loss: Box::new(|_, _, _| false),
        }
    }

    fn collect(&mut self, r: usize) {
        self.queue
            .extend(self.routers[r].take_output().into_iter().map(|s| (r, s)));
        self.routers[r].take_events();
    }

    /// Levererar allt som väntar.
    pub fn deliver(&mut self) {
        for r in 0..self.routers.len() {
            self.collect(r);
        }
        for _ in 0..MAX_DELIVERIES {
            let Some((from, send)) = self.queue.pop_front() else {
                break;
            };
            let Some(source) = self.routers[from].address(send.iface) else {
                continue;
            };
            let members: Vec<(usize, usize)> = self
                .segments
                .iter()
                .find(|s| s.contains(&(from, send.iface)))
                .map(|s| s.iter().copied().filter(|m| m.0 != from).collect())
                .unwrap_or_default();
            for (to, iface) in members {
                if (send.to == MULTICAST || self.routers[to].address(iface) == Some(send.to))
                    && !(self.loss)(from, to, &send.bytes)
                {
                    self.routers[to].receive(iface, source, &send.bytes, self.now);
                    self.collect(to);
                }
            }
        }
    }

    /// Låter tiden gå `step` och levererar det som skickas.
    pub fn step(&mut self, step: Duration) {
        self.now += step;
        for r in &mut self.routers {
            r.tick(self.now);
        }
        self.deliver();
    }

    /// Kör så många sekunder, i steg om 100 ms.
    pub fn run(&mut self, secs: u64) {
        for _ in 0..secs * 10 {
            self.step(Duration::from_millis(100));
        }
    }

    pub fn routes(&self) -> Vec<Vec<Installed>> {
        self.routers.iter().map(Router::routes).collect()
    }

    /// Kör tills ingen har något kvar att göra och rutterna står stilla.
    /// `false` om det inte hände inom `max` steg om en sekund.
    pub fn converge(&mut self, max: usize) -> bool {
        let mut last = self.routes();
        let mut calm = 0;
        for _ in 0..max {
            self.step(Duration::from_secs(1));
            let now = self.routes();
            if now == last && !self.routers.iter().any(Router::busy) {
                calm += 1;
                if calm >= 6 {
                    return true;
                }
            } else {
                calm = 0;
            }
            last = now;
        }
        false
    }
}
