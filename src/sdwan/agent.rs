//! `natlabb sdwan-agent KATALOG`: mäter varje tunnel och väljer väg per klass.
//!
//! Inställningarna kommer som JSON på stdin. Processen delar sig i två: den
//! som mäter lämnar root och blir nobody, och den som är kvar som root gör
//! bara en sak, `ip route replace` för nät, gränssnitt och tabeller som står i
//! inställningarna. Mätdelen säger till med rader på ett rör:
//!
//! ```text
//! R klass motpart i,j     lägg klassens rutter mot motparten genom tunnel i (och j)
//! L text                  skriv i loggen
//! S {json}                läget, sparas i state.json
//! ```
//!
//! Dör agenten ligger de senaste rutterna kvar. Den slutar när den blir
//! stoppad eller när namnrymden tas bort.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::trafik::metrics::{Jitter, mos, percentile, r_factor};

/// Mätpaket per tunnel och sekund.
pub const RATE: u32 = 5;
/// Fönstret som mätvärdena räknas över.
pub const WINDOW: Duration = Duration::from_secs(10);
/// Ett svar som inte kommit så här länge räknas som förlorat.
pub const LATE: Duration = Duration::from_millis(1000);
/// Så länge en bättre väg ska ha uppfyllt kraven innan man går tillbaka.
pub const HOLD: f64 = 30.0;
/// Fönstret måste ha så här många avgjorda paket innan det bedöms.
pub const MIN_SAMPLES: u32 = 10;
/// Punkter i tidslinjen (var annan sekund, fem minuter).
pub const HISTORY: usize = 150;
pub const CONFIG_MAX: u64 = 64 * 1024;
const MAGIC: &[u8; 4] = b"NLSD";
const PROBE: u8 = 1;
const ECHO: u8 = 2;
const PORT: u16 = super::PROBE_PORT;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: String,
    pub peers: Vec<Peer>,
    pub classes: Vec<ClassConf>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub prefixes: Vec<String>,
    pub tunnels: Vec<TunnelConf>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TunnelConf {
    pub colour: String,
    pub iface: String,
    pub local: Ipv4Addr,
    pub remote: Ipv4Addr,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClassConf {
    pub name: String,
    pub loss: u16,
    pub latency: u16,
    pub jitter: u16,
    pub prefer: String,
    pub share: bool,
}

impl Config {
    pub fn check(&self) -> anyhow::Result<()> {
        ensure!(self.peers.len() < super::MAX_MEMBERS, "för många motparter");
        ensure!(self.classes.len() <= super::MAX_CLASSES, "för många klasser");
        ensure!(
            !self.peers.is_empty() && !self.classes.is_empty(),
            "inget att mäta"
        );
        for c in &self.classes {
            ensure!(super::class_name_ok(&c.name), "otillåtet klassnamn");
        }
        for p in &self.peers {
            ensure!(crate::frr::iface_name_ok(&p.name), "otillåtet namn");
            ensure!(
                p.prefixes.len() <= super::MAX_PREFIXES * super::MAX_MEMBERS,
                "för många nät"
            );
            for n in &p.prefixes {
                ensure!(
                    n.contains('/') && crate::gre::parse_cidr(n).is_some(),
                    "otillåtet nät"
                );
            }
            ensure!(
                !p.tunnels.is_empty() && p.tunnels.len() <= super::MAX_COLOURS,
                "otillåtet antal tunnlar"
            );
            for t in &p.tunnels {
                ensure!(super::iface_ok(&t.iface), "otillåtet gränssnitt");
                ensure!(super::colour_ok(&t.colour), "otillåten färg");
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------ mätvärdena

/// Mätvärdena för en tunnel över fönstret.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Metrics {
    /// Förlust i procent. Ett enda borta paket räknas inte.
    pub loss: f64,
    /// Fördröjning i ett håll (halva tiden tur och retur), ms.
    pub latency: f64,
    pub jitter: f64,
    /// Avgjorda paket i fönstret.
    pub samples: u32,
    /// Inget svar alls.
    pub dead: bool,
}

impl Metrics {
    pub fn mos(&self) -> f64 {
        if self.dead {
            1.0
        } else {
            mos(r_factor(2.0 * self.latency, self.jitter, self.loss))
        }
    }

    pub fn r(&self) -> f64 {
        if self.dead {
            0.0
        } else {
            r_factor(2.0 * self.latency, self.jitter, self.loss)
        }
    }

    pub fn meets(&self, c: &ClassConf) -> bool {
        self.samples > 0
            && !self.dead
            && self.loss <= f64::from(c.loss)
            && self.latency <= f64::from(c.latency)
            && self.jitter <= f64::from(c.jitter)
    }

    /// Varför kraven inte hålls.
    pub fn why(&self, c: &ClassConf) -> String {
        if self.dead {
            "inget svar".into()
        } else if self.loss > f64::from(c.loss) {
            format!("förlust {:.0} %", self.loss)
        } else if self.latency > f64::from(c.latency) {
            format!("fördröjning {:.0} ms", self.latency)
        } else {
            format!("jitter {:.0} ms", self.jitter)
        }
    }
}

/// Valet för en klass mot en motpart.
#[derive(Clone, Debug, Default)]
pub struct Choice {
    /// Tunnlarna som används (en, eller flera vid lastdelning).
    pub current: Vec<usize>,
    /// Sedan när varje tunnel har uppfyllt kraven, i sekunder.
    good_since: Vec<Option<f64>>,
}

impl Choice {
    pub fn new(start: usize, tunnels: usize) -> Choice {
        Choice {
            current: vec![start],
            good_since: vec![None; tunnels],
        }
    }

    /// Bedömer läget `now`. `order` är tunnlarna från den mest föredragna.
    /// Ger anledningen när valet ändras.
    pub fn update(&mut self, c: &ClassConf, m: &[Metrics], order: &[usize], now: f64) -> Option<String> {
        for (i, x) in m.iter().enumerate() {
            if x.samples >= MIN_SAMPLES && x.meets(c) {
                self.good_since[i].get_or_insert(now);
            } else {
                self.good_since[i] = None;
            }
        }
        let judged = |i: usize| m[i].samples >= MIN_SAMPLES;
        let settled = |i: usize| self.good_since[i].is_some_and(|t| now - t >= HOLD);
        let rank = |i: usize| order.iter().position(|&x| x == i).unwrap_or(usize::MAX);
        let current = *self.current.first()?;
        // Går någon av de valda dåligt?
        let bad: Vec<usize> = self
            .current
            .iter()
            .copied()
            .filter(|&i| judged(i) && !m[i].meets(c))
            .collect();
        let good: Vec<usize> = order
            .iter()
            .copied()
            .filter(|&i| self.good_since[i].is_some())
            .collect();
        let next: Vec<usize> = if c.share {
            // Lastdelning: de som håller kraven. En ny kommer med efter en tid.
            let mut set: Vec<usize> = order
                .iter()
                .copied()
                .filter(|&i| self.good_since[i].is_some() && (self.current.contains(&i) || settled(i)))
                .collect();
            if set.is_empty() {
                set = good.first().copied().into_iter().collect();
            }
            if set.is_empty() {
                self.best(m, current, &judged).into_iter().collect()
            } else {
                set
            }
        } else if bad.is_empty() {
            // Tillbaka till en mer föredragen väg när den varit bra länge nog.
            match order.iter().copied().find(|&i| settled(i)) {
                Some(i) if rank(i) < rank(current) => vec![i],
                _ => vec![current],
            }
        } else if let Some(&i) = good.first() {
            vec![i]
        } else {
            self.best(m, current, &judged).into_iter().collect()
        };
        if next.is_empty() || next == self.current {
            return None;
        }
        let why = if let Some(&i) = bad.first() {
            m[i].why(c)
        } else {
            "kraven hålls igen".into()
        };
        self.current = next;
        Some(why)
    }

    /// Den bästa av allt som går dåligt: bara om den är tydligt bättre.
    fn best(&self, m: &[Metrics], current: usize, judged: &dyn Fn(usize) -> bool) -> Option<usize> {
        let best = (0..m.len())
            .filter(|&i| judged(i))
            .max_by(|&a, &b| m[a].r().total_cmp(&m[b].r()))?;
        Some(if judged(current) && m[best].r() <= m[current].r() + 5.0 {
            current
        } else {
            best
        })
    }
}

/// Tunnlarnas ordning för en klass: den föredragna färgen först.
pub fn order(peer: &Peer, c: &ClassConf) -> Vec<usize> {
    let mut o: Vec<usize> = (0..peer.tunnels.len()).collect();
    o.sort_by_key(|&i| peer.tunnels[i].colour != c.prefer);
    o
}

// ------------------------------------------------------------ läget

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    pub node: String,
    pub peers: Vec<PeerState>,
    pub paths: Vec<PathState>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PeerState {
    pub name: String,
    pub tunnels: Vec<TunnelState>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct TunnelState {
    pub colour: String,
    pub iface: String,
    pub rtt: f64,
    pub metrics: Metrics,
    pub mos: f64,
    /// (förlust %, fördröjning ms), ett värde varannan sekund.
    pub history: Vec<(f32, f32)>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PathState {
    pub class: String,
    pub peer: String,
    pub colours: Vec<String>,
}

// ------------------------------------------------------------ mätningen

struct Probe {
    seq: u32,
    sent: Instant,
    rtt: Option<f64>,
}

struct Link {
    socket: UdpSocket,
    probes: VecDeque<Probe>,
    jitter: Jitter,
    seq: u32,
    history: VecDeque<(f32, f32)>,
    last_reply: Option<Instant>,
}

impl Link {
    fn metrics(&self, now: Instant) -> Metrics {
        let mut rtts = Vec::new();
        let (mut total, mut lost) = (0u32, 0u32);
        for p in &self.probes {
            let age = now.saturating_duration_since(p.sent);
            if let Some(r) = p.rtt {
                total += 1;
                rtts.push(r);
            } else if age > LATE {
                total += 1;
                lost += 1;
            }
        }
        let silent = self
            .last_reply
            .is_none_or(|t| now.saturating_duration_since(t) > Duration::from_secs(3));
        let dead = total >= MIN_SAMPLES && silent;
        let loss = if lost >= 2 {
            100.0 * f64::from(lost) / f64::from(total.max(1))
        } else {
            0.0
        };
        Metrics {
            loss: if dead { 100.0 } else { loss },
            latency: percentile(&rtts, 0.5).unwrap_or(0.0) / 2.0,
            jitter: self.jitter.value().unwrap_or(0.0),
            samples: total,
            dead,
        }
    }
}

fn packet(kind: u8, seq: u32) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..4].copy_from_slice(MAGIC);
    b[4] = kind;
    b[8..12].copy_from_slice(&seq.to_be_bytes());
    b
}

fn parse_packet(b: &[u8]) -> Option<(u8, u32)> {
    if b.len() < 12 || &b[..4] != MAGIC {
        return None;
    }
    Some((b[4], u32::from_be_bytes(b[8..12].try_into().ok()?)))
}

fn socket(t: &TunnelConf) -> std::io::Result<UdpSocket> {
    let s = UdpSocket::bind(SocketAddrV4::new(t.local, PORT))?;
    s.connect(SocketAddrV4::new(t.remote, PORT))?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// Mätdelen: körs som nobody och skriver besluten på röret.
fn measure(c: &Config, out: &mut impl Write) -> anyhow::Result<()> {
    let mut links: Vec<Vec<Link>> = Vec::new();
    for p in &c.peers {
        let mut v = Vec::new();
        for t in &p.tunnels {
            v.push(Link {
                socket: socket(t).with_context(|| format!("{} går inte att öppna", t.iface))?,
                probes: VecDeque::new(),
                jitter: Jitter::default(),
                seq: 0,
                history: VecDeque::new(),
                last_reply: None,
            });
        }
        links.push(v);
    }
    let orders: Vec<Vec<Vec<usize>>> = c
        .classes
        .iter()
        .map(|cl| c.peers.iter().map(|p| order(p, cl)).collect())
        .collect();
    let mut choices: Vec<Vec<Choice>> = orders
        .iter()
        .map(|o| {
            o.iter()
                .map(|o| Choice::new(o.first().copied().unwrap_or(0), o.len()))
                .collect()
        })
        .collect();
    let start = Instant::now();
    let gap = Duration::from_millis(1000 / u64::from(RATE));
    let mut next_send = start;
    let mut next_eval = start + Duration::from_secs(1);
    let mut evals = 0u64;
    let mut buf = [0u8; 256];
    loop {
        let now = Instant::now();
        if now >= next_send {
            next_send += gap;
            if next_send < now {
                next_send = now + gap;
            }
            for l in links.iter_mut().flatten() {
                l.seq = l.seq.wrapping_add(1);
                let _ = l.socket.send(&packet(PROBE, l.seq));
                l.probes.push_back(Probe {
                    seq: l.seq,
                    sent: now,
                    rtt: None,
                });
                while l
                    .probes
                    .front()
                    .is_some_and(|p| now.saturating_duration_since(p.sent) > WINDOW + LATE)
                {
                    l.probes.pop_front();
                }
            }
        }
        // Vänta på paket till nästa sändning.
        let mut fds: Vec<libc::pollfd> = links
            .iter()
            .flatten()
            .map(|l| libc::pollfd {
                fd: l.socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let wait = next_send.saturating_duration_since(Instant::now()).as_millis() as i32;
        // SAFETY: `fds` lever under anropet och längden stämmer.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait.max(1)) };
        for l in links.iter_mut().flatten() {
            while let Ok(n) = l.socket.recv(&mut buf) {
                match parse_packet(&buf[..n]) {
                    Some((PROBE, seq)) => {
                        let _ = l.socket.send(&packet(ECHO, seq));
                    }
                    Some((ECHO, seq)) => {
                        let now = Instant::now();
                        if let Some(p) = l.probes.iter_mut().find(|p| p.seq == seq && p.rtt.is_none()) {
                            let rtt = now.duration_since(p.sent).as_secs_f64() * 1000.0;
                            p.rtt = Some(rtt);
                            l.jitter.add(rtt);
                            l.last_reply = Some(now);
                        }
                    }
                    _ => {}
                }
            }
        }
        let now = Instant::now();
        if now < next_eval {
            continue;
        }
        next_eval = now + Duration::from_secs(1);
        evals += 1;
        let metrics: Vec<Vec<Metrics>> = links
            .iter()
            .map(|v| v.iter().map(|l| l.metrics(now)).collect())
            .collect();
        let t = now.duration_since(start).as_secs_f64();
        for (ci, cl) in c.classes.iter().enumerate() {
            for (pi, p) in c.peers.iter().enumerate() {
                let choice = &mut choices[ci][pi];
                let before = choice.current.clone();
                let Some(why) = choice.update(cl, &metrics[pi], &orders[ci][pi], t) else {
                    continue;
                };
                let names = |v: &[usize]| {
                    v.iter()
                        .map(|&i| p.tunnels[i].colour.clone())
                        .collect::<Vec<_>>()
                        .join(" och ")
                };
                let ids = choice
                    .current
                    .iter()
                    .map(usize::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                writeln!(out, "R {ci} {pi} {ids}")?;
                writeln!(
                    out,
                    "L {} mot {} bytte från {} till {}: {why}",
                    cl.name,
                    p.name,
                    names(&before),
                    names(&choice.current)
                )?;
            }
        }
        if evals.is_multiple_of(2) {
            for (v, m) in links.iter_mut().zip(&metrics) {
                for (l, m) in v.iter_mut().zip(m) {
                    l.history.push_back((m.loss as f32, m.latency as f32));
                    while l.history.len() > HISTORY {
                        l.history.pop_front();
                    }
                }
            }
        }
        let state = State {
            node: c.node.clone(),
            peers: c
                .peers
                .iter()
                .enumerate()
                .map(|(pi, p)| PeerState {
                    name: p.name.clone(),
                    tunnels: p
                        .tunnels
                        .iter()
                        .enumerate()
                        .map(|(ti, tc)| {
                            let m = metrics[pi][ti];
                            TunnelState {
                                colour: tc.colour.clone(),
                                iface: tc.iface.clone(),
                                rtt: m.latency * 2.0,
                                metrics: m,
                                mos: m.mos(),
                                history: links[pi][ti].history.iter().copied().collect(),
                            }
                        })
                        .collect(),
                })
                .collect(),
            paths: c
                .classes
                .iter()
                .enumerate()
                .flat_map(|(ci, cl)| {
                    let choices = &choices;
                    c.peers.iter().enumerate().map(move |(pi, p)| PathState {
                        class: cl.name.clone(),
                        peer: p.name.clone(),
                        colours: choices[ci][pi]
                            .current
                            .iter()
                            .map(|&i| p.tunnels[i].colour.clone())
                            .collect(),
                    })
                })
                .collect(),
        };
        writeln!(out, "S {}", serde_json::to_string(&state)?)?;
        out.flush()?;
        if !crate::trafik::agent::namespace_alive() {
            return Ok(());
        }
    }
}

// ------------------------------------------------------------ den som har root

/// Argumenten till `ip` för ett beslut. `None` när raden inte stämmer med
/// inställningarna.
pub fn route_argv(c: &Config, class: usize, peer: usize, tunnels: &[usize]) -> Option<Vec<Vec<String>>> {
    let p = c.peers.get(peer)?;
    if class >= c.classes.len() || tunnels.is_empty() || tunnels.len() > p.tunnels.len() {
        return None;
    }
    let ifaces = tunnels
        .iter()
        .map(|&i| p.tunnels.get(i).map(|t| t.iface.as_str()))
        .collect::<Option<Vec<_>>>()?;
    let table = (super::BASE + class as u32).to_string();
    Some(
        p.prefixes
            .iter()
            .map(|prefix| {
                let mut a: Vec<String> = ["route", "replace", prefix, "table", &table]
                    .map(String::from)
                    .to_vec();
                if let [one] = ifaces.as_slice() {
                    a.extend(["dev".to_string(), one.to_string()]);
                } else {
                    for i in &ifaces {
                        a.extend(["nexthop".to_string(), "dev".to_string(), i.to_string()]);
                    }
                }
                a
            })
            .collect(),
    )
}

fn clock() -> String {
    // SAFETY: `t` och `tm` lever under anropen.
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

/// Läser rader från mätdelen tills röret stängs.
fn apply(c: &Config, dir: &Path, from: impl Read) -> anyhow::Result<()> {
    for line in BufReader::new(from).lines() {
        let line = line?;
        match line.split_once(' ') {
            Some(("R", rest)) => {
                let w: Vec<&str> = rest.split(' ').collect();
                let [class, peer, ids] = w.as_slice() else {
                    continue;
                };
                let ids: Option<Vec<usize>> = ids.split(',').map(|i| i.parse().ok()).collect();
                let (Ok(class), Ok(peer), Some(ids)) = (class.parse(), peer.parse(), ids) else {
                    continue;
                };
                for args in route_argv(c, class, peer, &ids).into_iter().flatten() {
                    let out = std::process::Command::new("ip").args(&args).output();
                    if !out.as_ref().is_ok_and(|o| o.status.success()) {
                        println!("{} kunde inte lägga rutten: ip {}", clock(), args.join(" "));
                    }
                }
            }
            Some(("L", text)) => println!("{} {text}", clock()),
            Some(("S", json)) if json.len() < 1 << 20 => {
                let tmp = dir.join("state.new");
                if std::fs::write(&tmp, json).is_ok() {
                    let _ = std::fs::rename(&tmp, dir.join("state.json"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn leave_root() -> anyhow::Result<()> {
    const NOBODY: libc::uid_t = 65534;
    // SAFETY: anropen rör inget minne utöver den tomma grupplistan.
    unsafe {
        if libc::geteuid() == 0
            && (libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
                || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
                || libc::geteuid() == 0)
        {
            bail!("kunde inte lämna root: {}", std::io::Error::last_os_error());
        }
        // Efter bytet av användare, som annars nollställer den.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
    Ok(())
}

/// `natlabb sdwan-agent KATALOG`.
pub fn main(dir: &str) -> anyhow::Result<()> {
    ensure!(super::dir_ok(dir), "otillåten katalog");
    let mut text = String::new();
    std::io::stdin()
        .lock()
        .take(CONFIG_MAX + 1)
        .read_to_string(&mut text)?;
    ensure!(text.len() as u64 <= CONFIG_MAX, "inställningarna är för stora");
    let c: Config = serde_json::from_str(&text).context("ogiltiga inställningar")?;
    c.check()?;
    let dir = Path::new(dir);
    std::fs::write(dir.join("agent.pid"), format!("{}\n", std::process::id()))?;
    let mut pipe = [0i32; 2];
    // SAFETY: `pipe` har plats för två beskrivare.
    ensure!(
        unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } == 0,
        "inget rör"
    );
    // SAFETY: beskrivarna är nya och ägs bara här. Processen har en tråd.
    let (read, write) = unsafe {
        (
            std::fs::File::from_raw_fd(pipe[0]),
            std::fs::File::from_raw_fd(pipe[1]),
        )
    };
    // SAFETY: processen har bara en tråd när den delar sig.
    match unsafe { libc::fork() } {
        0 => {
            drop(read);
            let mut out = std::io::BufWriter::new(write);
            let r = leave_root().and_then(|()| measure(&c, &mut out));
            if let Err(e) = r {
                let _ = writeln!(out, "L agenten slutade: {e:#}");
                let _ = out.flush();
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        pid if pid > 0 => {
            drop(write);
            apply(&c, dir, read)
        }
        _ => bail!("kunde inte dela processen: {}", std::io::Error::last_os_error()),
    }
}
