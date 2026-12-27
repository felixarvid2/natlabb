//! `natlabb trafik-svar` och `natlabb trafik-klient`: det som körs i
//! enheternas namnrymder.
//!
//! Båda läser en rad JSON (strikt tolkad, okända fält nekas) på stdin, lämnar
//! root och blir nobody, och slutar efter tidsgränsen, när stdin stängs eller
//! när namnrymden har tagits bort. Klienten skriver en rad JSON i sekunden med
//! mätvärden, mottagaren en rad när den lyssnar.
//!
//! Protokollet är vanlig TCP och UDP. En TCP-anslutning börjar med `GET`
//! (webb) eller en rad `NLT1 ...`. UDP besvaras bara den som har en öppen
//! TCP-anslutning från samma adress och skickar anslutningens nyckel, så
//! mottagaren kan inte riktas mot någon annan. Svaret är aldrig större än
//! frågan, och sänder mottagaren av sig själv (video) går det till den som
//! begärt det.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};

use super::metrics::{Jitter, mos, percentile, r_factor};
use super::{
    Kind, PORT_MAX, PORT_MIN, Proto, SECONDS_MAX, SIZE_MAX, SIZE_MIN, STREAM_KBIT_MAX, STREAMS_MAX,
    TOTAL_KBIT_MAX,
};

/// Längsta inställningsraden.
pub const CONFIG_MAX: usize = 48 * 1024;
/// Största webbsidan mottagaren skickar.
const WEB_MAX: usize = 1_000_000;
/// Samtidiga TCP-anslutningar till mottagaren.
const CONNECTIONS_MAX: usize = 128;
/// Ett UDP-paket som inte kommit tillbaka så här länge räknas som förlorat.
const LATE: Duration = Duration::from_millis(1500);
/// G.711: 160 byte tal och 12 byte RTP-huvud.
const VOICE_SIZE: usize = 172;
const PROBE_SIZE: usize = 100;
const MAGIC: &[u8; 4] = b"NLTU";
const HEADER: usize = 40;
const PROBE: u8 = 1;
const ECHO: u8 = 2;
const DATA: u8 = 3;

/// Vad mottagaren ska lyssna på.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub seconds: u32,
    pub listen: Vec<(IpAddr, u16)>,
}

/// En ström som klienten kör.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    pub id: u32,
    pub kind: Kind,
    pub addr: IpAddr,
    pub port: u16,
    pub proto: Proto,
    pub kbit: u32,
    pub dscp: u8,
    /// UDP-nyttolast för egna strömmar.
    #[serde(default)]
    pub size: u16,
    /// Tanketid mellan webbhämtningar i medel (ms).
    #[serde(default)]
    pub think_ms: u32,
    /// DNS-frågor per sekund.
    #[serde(default)]
    pub per_second: u32,
    /// Namnet som frågas i DNS.
    #[serde(default)]
    pub query: String,
    /// En riktig webbtjänst: hämta startsidan i stället för en egen storlek.
    #[serde(default)]
    pub real: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub seconds: u32,
    pub flows: Vec<Flow>,
}

/// En ströms sekund.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Sample {
    pub id: u32,
    /// Mottagna (för uppladdning bekräftade) byte under sekunden.
    pub bytes: u64,
    /// Svarstid: median och 95:e percentilen (ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_p95_ms: Option<f64>,
    /// Avgjorda paket eller frågor, och hur många av dem som gick förlorade.
    pub sent: u32,
    pub lost: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Tick {
    pub second: u32,
    pub samples: Vec<Sample>,
}

fn addr_ok(a: IpAddr) -> bool {
    !a.is_unspecified() && !a.is_multicast() && !matches!(a, IpAddr::V4(v) if v.is_broadcast())
}

impl ServerConfig {
    pub fn check(&self) -> anyhow::Result<()> {
        ensure!((1..=SECONDS_MAX + 60).contains(&self.seconds), "otillåten tid");
        ensure!(
            !self.listen.is_empty() && self.listen.len() <= 4 * STREAMS_MAX,
            "otillåtet antal portar"
        );
        for (a, p) in &self.listen {
            ensure!(addr_ok(*a), "otillåten adress {a}");
            ensure!((PORT_MIN..=PORT_MAX).contains(p), "otillåten port {p}");
        }
        Ok(())
    }
}

impl ClientConfig {
    pub fn check(&self) -> anyhow::Result<()> {
        ensure!((1..=SECONDS_MAX).contains(&self.seconds), "otillåten tid");
        ensure!(
            !self.flows.is_empty() && self.flows.len() <= STREAMS_MAX,
            "otillåtet antal strömmar"
        );
        let mut total = 0u64;
        for f in &self.flows {
            ensure!(addr_ok(f.addr), "otillåten adress {}", f.addr);
            ensure!(f.kbit <= STREAM_KBIT_MAX, "otillåten takt");
            ensure!(f.dscp <= 63, "otillåten DSCP");
            ensure!(
                f.size == 0 || (SIZE_MIN..=SIZE_MAX).contains(&f.size),
                "otillåten paketstorlek"
            );
            ensure!(f.per_second <= 50, "för många DNS-frågor");
            ensure!(
                f.query.len() <= 200 && f.query.bytes().all(|c| c.is_ascii_graphic()),
                "otillåtet namn"
            );
            let real = f.kind == Kind::Dns || (f.kind == Kind::Webb && f.real);
            ensure!(
                real || (PORT_MIN..=PORT_MAX).contains(&f.port),
                "otillåten port {}",
                f.port
            );
            total += u64::from(f.kbit);
        }
        ensure!(total <= u64::from(TOTAL_KBIT_MAX), "för hög sammanlagd takt");
        Ok(())
    }
}

/// Tolkar inställningsraden.
pub fn parse<T: serde::de::DeserializeOwned>(line: &str) -> anyhow::Result<T> {
    ensure!(line.len() <= CONFIG_MAX, "inställningarna är för stora");
    serde_json::from_str(line.trim()).context("ogiltiga inställningar")
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Nanosekunder på klockan som alla processer på datorn delar.
fn clock() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `t` lever under anropet.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn set_tos<S: AsRawFd>(socket: &S, ipv4: bool, dscp: u8) {
    let value: libc::c_int = libc::c_int::from(dscp) << 2;
    let (level, name) = if ipv4 {
        (libc::IPPROTO_IP, libc::IP_TOS)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    };
    // SAFETY: pekaren och längden hör till `value`, som lever under anropet.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
}

/// Ett enkelt slumptal (xorshift), bara för tanketider och sidstorlekar.
struct Random(u64);

impl Random {
    fn new() -> Random {
        Random(clock() | 1)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }
}

/// Håller en takt: `take(n)` väntar tills `n` byte får skickas.
struct Pace {
    rate: f64,
    due: Instant,
}

impl Pace {
    fn new(kbit: u32) -> Pace {
        Pace {
            rate: f64::from(kbit.max(1)) * 125.0,
            due: Instant::now(),
        }
    }
    fn take(&mut self, n: usize) {
        let now = Instant::now();
        // En kort paus (en upptagen dator) tas igen, men högst en kvarts sekund, så
        // att det inte blir en lång skur.
        self.due = self
            .due
            .max(now.checked_sub(Duration::from_millis(250)).unwrap_or(now));
        std::thread::sleep(self.due.saturating_duration_since(now));
        self.due += Duration::from_secs_f64(n as f64 / self.rate);
    }
}

/// Den gemensamma takten för processen.
type Total = Arc<Mutex<Pace>>;

fn total() -> Total {
    Arc::new(Mutex::new(Pace::new(TOTAL_KBIT_MAX)))
}

// ------------------------------------------------------------ paketen

#[derive(Clone, Copy, Debug, PartialEq)]
struct Packet {
    kind: u8,
    token: u64,
    seq: u64,
    client: u64,
    server: u64,
}

impl Packet {
    fn write(&self, buf: &mut [u8]) {
        buf[..4].copy_from_slice(MAGIC);
        buf[4..8].copy_from_slice(&[self.kind, 0, 0, 0]);
        for (i, v) in [self.token, self.seq, self.client, self.server]
            .iter()
            .enumerate()
        {
            buf[8 + i * 8..16 + i * 8].copy_from_slice(&v.to_be_bytes());
        }
    }

    fn read(buf: &[u8]) -> Option<Packet> {
        if buf.len() < HEADER || &buf[..4] != MAGIC {
            return None;
        }
        let n = |i: usize| u64::from_be_bytes(buf[i..i + 8].try_into().unwrap_or_default());
        Some(Packet {
            kind: buf[4],
            token: n(8),
            seq: n(16),
            client: n(24),
            server: n(32),
        })
    }
}

// ------------------------------------------------------------ mottagaren

/// En öppen UDP-session.
#[derive(Clone, Copy)]
struct Peer {
    ip: IpAddr,
    dscp: u8,
    /// Var klientens UDP finns, när första paketet har kommit.
    at: Option<SocketAddr>,
}

struct UdpPort {
    rx: UdpSocket,
    /// Sändning, med den märkning som står på uttaget.
    tx: Mutex<(UdpSocket, u8)>,
}

impl UdpPort {
    fn send(&self, data: &[u8], to: SocketAddr, dscp: u8) {
        let mut g = lock(&self.tx);
        if g.1 != dscp {
            set_tos(&g.0, to.is_ipv4(), dscp);
            g.1 = dscp;
        }
        let _ = g.0.send_to(data, to);
    }
}

struct Server {
    peers: Mutex<HashMap<u64, Peer>>,
    open: AtomicUsize,
    total: Total,
    tokens: AtomicU64,
}

impl Server {
    fn token(&self) -> u64 {
        let mut bytes = [0u8; 8];
        let random = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut bytes));
        match random {
            Ok(()) => u64::from_le_bytes(bytes),
            Err(_) => clock() ^ self.tokens.fetch_add(1, Ordering::Relaxed),
        }
    }
}

fn udp_loop(server: &Server, port: &UdpPort) {
    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, from)) = port.rx.recv_from(&mut buf) else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let Some(mut p) = Packet::read(&buf[..n]).filter(|p| p.kind == PROBE) else {
            continue;
        };
        let dscp = {
            let mut peers = lock(&server.peers);
            let Some(peer) = peers.get_mut(&p.token).filter(|x| x.ip == from.ip()) else {
                continue;
            };
            peer.at = Some(from);
            peer.dscp
        };
        p.kind = ECHO;
        p.server = clock();
        p.write(&mut buf[..n]);
        port.send(&buf[..n], from, dscp);
    }
}

/// Läser en rad om högst 200 byte.
fn read_line(s: &mut TcpStream) -> Option<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while line.len() < 200 {
        if s.read(&mut b).ok()? == 0 {
            return None;
        }
        if b[0] == b'\n' {
            return String::from_utf8(line).ok().map(|l| l.trim_end().to_string());
        }
        line.push(b[0]);
    }
    None
}

/// Videoströmmen till en öppen session tills `stop` sätts.
fn video(server: &Server, port: &UdpPort, token: u64, kbit: u32, size: usize, stop: &AtomicBool) {
    let mut pace = Pace::new(kbit);
    let mut buf = vec![0u8; size];
    let mut seq = 0u64;
    while !stop.load(Ordering::Relaxed) {
        let peer = lock(&server.peers).get(&token).copied();
        let Some((at, dscp)) = peer.and_then(|p| Some((p.at?, p.dscp))) else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        pace.take(size);
        lock(&server.total).take(size);
        Packet {
            kind: DATA,
            token,
            seq,
            client: 0,
            server: clock(),
        }
        .write(&mut buf);
        port.send(&buf, at, dscp);
        seq += 1;
    }
}

fn connection(server: &Server, port: Option<&Arc<UdpPort>>, mut s: TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    let ipv4 = s.peer_addr()?.is_ipv4();
    let Some(first) = read_line(&mut s) else {
        return Ok(());
    };
    let words: Vec<&str> = first.split(' ').collect();
    match words.as_slice() {
        ["GET", path, ..] => {
            // Resten av huvudet läses, så att stängningen inte blir en reset.
            while read_line(&mut s).is_some_and(|l| !l.is_empty()) {}
            let n = path
                .trim_start_matches('/')
                .parse::<usize>()
                .unwrap_or(1000)
                .min(WEB_MAX);
            write!(
                s,
                "HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {n}\r\n\r\n"
            )?;
            let chunk = [b'n'; 8192];
            let mut left = n;
            while left > 0 {
                let c = left.min(chunk.len());
                lock(&server.total).take(c);
                s.write_all(&chunk[..c])?;
                left -= c;
            }
        }
        ["NLT1", "HAMTA", kbit, dscp] => {
            let (Ok(kbit), Ok(dscp)) = (kbit.parse::<u32>(), dscp.parse::<u8>()) else {
                return Ok(());
            };
            set_tos(&s, ipv4, dscp.min(63));
            writeln!(s, "OK")?;
            let mut pace = Pace::new(kbit.min(STREAM_KBIT_MAX));
            let chunk = [0u8; 8192];
            loop {
                pace.take(chunk.len());
                lock(&server.total).take(chunk.len());
                s.write_all(&chunk)?;
            }
        }
        ["NLT1", "SKICKA", dscp] => {
            let Ok(dscp) = dscp.parse::<u8>() else {
                return Ok(());
            };
            set_tos(&s, ipv4, dscp.min(63));
            writeln!(s, "OK")?;
            let mut report = s.try_clone()?;
            let mut buf = [0u8; 16 * 1024];
            let mut got = 0u64;
            let mut last = Instant::now();
            s.set_read_timeout(Some(Duration::from_millis(200)))?;
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => got += n as u64,
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                    Err(e) => return Err(e),
                }
                if last.elapsed() >= Duration::from_millis(200) {
                    last = Instant::now();
                    writeln!(report, "{got}")?;
                }
            }
        }
        ["NLT1", "UDP", dscp] => session(server, port, s, dscp, None)?,
        ["NLT1", "VIDEO", kbit, size, dscp] => {
            let (Ok(kbit), Ok(size)) = (kbit.parse::<u32>(), size.parse::<usize>()) else {
                return Ok(());
            };
            let size = size.clamp(HEADER, usize::from(SIZE_MAX));
            session(server, port, s, dscp, Some((kbit.min(STREAM_KBIT_MAX), size)))?;
        }
        _ => {}
    }
    Ok(())
}

/// En UDP-session: öppen så länge TCP-anslutningen är det.
fn session(
    server: &Server,
    port: Option<&Arc<UdpPort>>,
    mut s: TcpStream,
    dscp: &str,
    stream: Option<(u32, usize)>,
) -> io::Result<()> {
    let (Some(port), Ok(dscp)) = (port, dscp.parse::<u8>()) else {
        return Ok(());
    };
    let token = server.token();
    lock(&server.peers).insert(
        token,
        Peer {
            ip: s.peer_addr()?.ip(),
            dscp: dscp.min(63),
            at: None,
        },
    );
    let stop = AtomicBool::new(false);
    let result = writeln!(s, "OK {token}").and_then(|()| {
        std::thread::scope(|scope| {
            if let Some((kbit, size)) = stream {
                let stop = &stop;
                scope.spawn(move || video(server, port, token, kbit, size, stop));
            }
            s.set_read_timeout(None)?;
            let mut buf = [0u8; 64];
            while s.read(&mut buf).is_ok_and(|n| n > 0) {}
            stop.store(true, Ordering::Relaxed);
            Ok(())
        })
    });
    lock(&server.peers).remove(&token);
    result
}

/// Öppnar portarna och startar trådarna som svarar. Återvänder när allt lyssnar.
pub fn serve(c: &ServerConfig) -> anyhow::Result<()> {
    let server = Arc::new(Server {
        peers: Mutex::new(HashMap::new()),
        open: AtomicUsize::new(0),
        total: total(),
        tokens: AtomicU64::new(1),
    });
    for &(ip, port) in &c.listen {
        let at = SocketAddr::new(ip, port);
        let listener = TcpListener::bind(at).with_context(|| format!("TCP {at} går inte att öppna"))?;
        let rx = UdpSocket::bind(at).with_context(|| format!("UDP {at} går inte att öppna"))?;
        let udp = Arc::new(UdpPort {
            tx: Mutex::new((rx.try_clone()?, 0)),
            rx,
        });
        let (s, u) = (server.clone(), udp.clone());
        std::thread::spawn(move || udp_loop(&s, &u));
        let server = server.clone();
        std::thread::spawn(move || {
            for s in listener.incoming() {
                let Ok(s) = s else {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                if server.open.load(Ordering::SeqCst) >= CONNECTIONS_MAX {
                    continue;
                }
                server.open.fetch_add(1, Ordering::SeqCst);
                let (server, udp) = (server.clone(), udp.clone());
                std::thread::spawn(move || {
                    let _ = connection(&server, Some(&udp), s);
                    server.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
    }
    Ok(())
}

// ------------------------------------------------------------ klienten

/// Det som en ström har samlat sedan förra sekunden.
#[derive(Default)]
struct Acc {
    bytes: u64,
    rtts: Vec<f64>,
    sent: u32,
    lost: u32,
    jitter: Jitter,
    error: Option<String>,
}

#[derive(Clone)]
struct State {
    acc: Arc<Mutex<Acc>>,
    total: Total,
}

impl State {
    fn bytes(&self, n: u64) {
        lock(&self.acc).bytes += n;
    }
    fn answer(&self, rtt_ms: f64) {
        let mut a = lock(&self.acc);
        a.sent += 1;
        a.rtts.push(rtt_ms);
        a.error = None;
    }
    fn lost(&self, n: u32) {
        let mut a = lock(&self.acc);
        a.sent += n;
        a.lost += n;
    }
    fn fail(&self, e: impl std::fmt::Display) {
        lock(&self.acc).error = Some(e.to_string());
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn connect(f: &Flow) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::new(f.addr, f.port), Duration::from_secs(5))?;
    set_tos(&s, f.addr.is_ipv4(), f.dscp);
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(1)))?;
    Ok(s)
}

/// Öppnar en session mot mottagaren och ger svarsraden efter `OK`.
fn hello(f: &Flow, command: &str) -> io::Result<(TcpStream, String)> {
    let mut s = connect(f)?;
    writeln!(s, "{command}")?;
    let line = read_line(&mut s).unwrap_or_default();
    let Some(rest) = line.strip_prefix("OK") else {
        return Err(io::Error::other("mottagaren svarade inte"));
    };
    Ok((s, rest.trim().to_string()))
}

/// Kör `work` om och om igen; ett fel noteras och försöket görs om.
fn retry(state: &State, mut work: impl FnMut() -> io::Result<()>) -> ! {
    loop {
        if let Err(e) = work() {
            state.fail(e);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn web_once(f: &Flow, size: u64, state: &State) -> io::Result<()> {
    let mut s = connect(f)?;
    let path = if f.real { String::new() } else { size.to_string() };
    write!(
        s,
        "GET /{path} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        SocketAddr::new(f.addr, f.port)
    )?;
    let mut buf = [0u8; 16 * 1024];
    let mut got = 0u64;
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        got += n as u64;
        state.bytes(n as u64);
        if got > 4 * WEB_MAX as u64 || Instant::now() > end {
            return Err(io::Error::other("sidan blev inte klar"));
        }
    }
    if got == 0 {
        return Err(io::Error::other("tomt svar"));
    }
    Ok(())
}

fn web(f: &Flow, state: &State) -> ! {
    // Små sidor och ibland en stor bild.
    const SIZES: [u64; 8] = [2_000, 2_000, 8_000, 8_000, 20_000, 50_000, 120_000, 400_000];
    let mut random = Random::new();
    loop {
        let start = Instant::now();
        let size = SIZES[random.below(SIZES.len() as u64) as usize];
        match web_once(f, size, state) {
            Ok(()) => state.answer(ms(start.elapsed())),
            Err(e) => {
                state.lost(1);
                state.fail(e);
            }
        }
        let think = u64::from(f.think_ms.max(50));
        std::thread::sleep(Duration::from_millis(think / 2 + random.below(think)));
    }
}

/// En A-fråga för `name` med nummer `id`.
fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        q.push(label.len().min(63) as u8);
        q.extend(label.bytes().take(63));
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

fn dns_once(f: &Flow, state: &State, id: u16) -> io::Result<()> {
    let at = SocketAddr::new(f.addr, f.port);
    let local: IpAddr = if f.addr.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let s = UdpSocket::bind(SocketAddr::new(local, 0))?;
    s.connect(at)?;
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    let start = Instant::now();
    s.send(&dns_query(id, &f.query))?;
    let mut buf = [0u8; 1500];
    loop {
        let n = s.recv(&mut buf)?;
        if n >= 12 && buf[..2] == id.to_be_bytes() {
            state.bytes(n as u64);
            state.answer(ms(start.elapsed()));
            return Ok(());
        }
    }
}

fn dns(f: &Flow, state: &State) -> ! {
    let gap = Duration::from_millis(1000 / u64::from(f.per_second.max(1)));
    let mut id = 0u16;
    loop {
        let start = Instant::now();
        id = id.wrapping_add(1);
        if let Err(e) = dns_once(f, state, id) {
            state.lost(1);
            state.fail(match e.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "inget svar".to_string(),
                _ => e.to_string(),
            });
        }
        std::thread::sleep(gap.saturating_sub(start.elapsed()));
    }
}

/// UDP mot mottagaren: skickar prov med jämna mellanrum och räknar svaren,
/// och för video även strömmen som kommer. Återvänder när sessionen bryts.
fn udp(f: &Flow, state: &State, size: usize, gap: Duration, count_echo: bool) -> io::Result<()> {
    let video = f.kind == Kind::Video && f.proto == Proto::Udp;
    let command = if video {
        format!("NLT1 VIDEO {} 1200 {}", f.kbit, f.dscp)
    } else {
        format!("NLT1 UDP {}", f.dscp)
    };
    let (control, token) = hello(f, &command)?;
    let token: u64 = token
        .parse()
        .map_err(|_| io::Error::other("mottagaren gav ingen nyckel"))?;
    let local = SocketAddr::new(control.local_addr()?.ip(), 0);
    let socket = UdpSocket::bind(local)?;
    socket.connect(SocketAddr::new(f.addr, f.port))?;
    set_tos(&socket, f.addr.is_ipv4(), f.dscp);
    control.set_nonblocking(true)?;
    let mut control = control;

    let mut out = vec![0u8; size.max(HEADER)];
    let mut buf = [0u8; 2048];
    let mut pending: VecDeque<(u64, Instant)> = VecDeque::new();
    let mut seq = 0u64;
    let mut next = Instant::now();
    let mut expected: Option<u64> = None;
    loop {
        let now = Instant::now();
        // Alla paket som skulle ha gått, så att takten hålls även när en väntan
        // blir längre än avsett (klockans upplösning, en upptagen dator).
        if now > next + Duration::from_secs(1) {
            next = now;
        }
        let mut burst = 0;
        while now >= next && burst < 64 {
            burst += 1;
            Packet {
                kind: PROBE,
                token,
                seq,
                client: clock(),
                server: 0,
            }
            .write(&mut out);
            lock(&state.total).take(out.len());
            // Ett sändfel (full kö, ingen rutt) är ett förlorat paket.
            let _ = socket.send(&out);
            pending.push_back((seq, now));
            seq += 1;
            next += gap;
        }
        let mut late = 0;
        while pending.front().is_some_and(|p| p.1.elapsed() > LATE) {
            pending.pop_front();
            late += 1;
        }
        if late > 0 {
            state.lost(late);
            let mut b = [0u8; 16];
            if matches!(control.read(&mut b), Ok(0)) {
                return Err(io::Error::other("anslutningen bröts"));
            }
        }
        let wait = next
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_millis(1), Duration::from_millis(100));
        socket.set_read_timeout(Some(wait))?;
        let n = match socket.recv(&mut buf) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
            // Till exempel "port unreachable" medan något startar om.
            Err(e) => {
                state.fail(e);
                std::thread::sleep(wait);
                continue;
            }
        };
        let Some(p) = Packet::read(&buf[..n]).filter(|p| p.token == token) else {
            continue;
        };
        let transit = clock() as f64 / 1e6 - p.server as f64 / 1e6;
        match p.kind {
            ECHO => {
                if let Some(i) = pending.iter().position(|x| x.0 == p.seq) {
                    let sent = pending.remove(i).map_or(now, |x| x.1);
                    state.answer(ms(sent.elapsed()));
                    if count_echo {
                        state.bytes(n as u64);
                        lock(&state.acc).jitter.add(transit);
                    }
                }
            }
            DATA => {
                state.bytes(n as u64);
                let mut a = lock(&state.acc);
                a.jitter.add(transit);
                let e = *expected.get_or_insert(p.seq);
                if p.seq >= e {
                    // Luckan är förlorade paket.
                    let gap = u32::try_from(p.seq - e).unwrap_or(u32::MAX).min(100_000);
                    a.sent += gap + 1;
                    a.lost += gap;
                    expected = Some(p.seq + 1);
                }
            }
            _ => {}
        }
    }
}

fn download(f: &Flow, state: &State) -> ! {
    retry(state, || {
        let (mut s, _) = hello(f, &format!("NLT1 HAMTA {} {}", f.kbit, f.dscp))?;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match s.read(&mut buf) {
                Ok(0) => return Err(io::Error::other("anslutningen bröts")),
                Ok(n) => state.bytes(n as u64),
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                Err(e) => return Err(e),
            }
        }
    })
}

fn upload(f: &Flow, state: &State) -> ! {
    retry(state, || {
        let (mut s, _) = hello(f, &format!("NLT1 SKICKA {}", f.dscp))?;
        let reports = s.try_clone()?;
        reports.set_read_timeout(None)?;
        let counter = state.clone();
        // Mottagarens räkning av det som kommit fram är takten.
        std::thread::spawn(move || {
            let mut last = 0u64;
            for line in io::BufReader::new(reports).lines().map_while(Result::ok) {
                if let Ok(total) = line.parse::<u64>() {
                    counter.bytes(total.saturating_sub(last));
                    last = total;
                }
            }
        });
        let mut pace = Pace::new(f.kbit);
        let chunk = [0u8; 4096];
        loop {
            pace.take(chunk.len());
            lock(&state.total).take(chunk.len());
            let mut done = 0;
            while done < chunk.len() {
                match s.write(&chunk[done..]) {
                    Ok(0) => return Err(io::Error::other("anslutningen bröts")),
                    Ok(n) => done += n,
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
                    Err(e) => return Err(e),
                }
            }
        }
    })
}

/// Startar trådarna för en ström.
fn start_flow(f: Flow, state: State) {
    let spawn = |f: Flow, state: State, work: fn(&Flow, &State) -> !| {
        std::thread::spawn(move || work(&f, &state));
    };
    // Prov med UDP för svarstid och förlust bredvid en TCP-ström.
    let probe = |f: Flow, state: State| {
        std::thread::spawn(move || {
            retry(&state, || {
                udp(&f, &state, PROBE_SIZE, Duration::from_millis(200), false)
            })
        });
    };
    let udp_flow = |f: Flow, state: State, size: usize, gap: Duration, count: bool| {
        std::thread::spawn(move || retry(&state, || udp(&f, &state, size, gap, count)));
    };
    match (f.kind, f.proto) {
        (Kind::Webb, _) => spawn(f, state, web),
        (Kind::Dns, _) => spawn(f, state, dns),
        (Kind::Samtal, _) => udp_flow(f, state, VOICE_SIZE, Duration::from_millis(20), true),
        (Kind::Video, Proto::Udp) => probe(f, state),
        (Kind::Eget, Proto::Udp) => {
            let size = if f.size == 0 { 512 } else { usize::from(f.size) };
            let gap = Duration::from_secs_f64(size as f64 / (f64::from(f.kbit.max(1)) * 125.0));
            udp_flow(f, state, size, gap.max(Duration::from_micros(200)), true);
        }
        (Kind::Nedladdning, _) | (Kind::Video, Proto::Tcp) => {
            probe(f.clone(), state.clone());
            spawn(f, state, download);
        }
        (Kind::Sakerhetskopia, _) | (Kind::Eget, Proto::Tcp) => {
            probe(f.clone(), state.clone());
            spawn(f, state, upload);
        }
    }
}

/// Det som räknas ihop över de senaste sekunderna för samtalskvaliteten.
#[derive(Default)]
struct Window(VecDeque<(u32, u32, Vec<f64>)>);

impl Window {
    fn add(&mut self, sent: u32, lost: u32, rtts: &[f64]) -> Option<(f64, f64)> {
        self.0.push_back((sent, lost, rtts.to_vec()));
        while self.0.len() > 3 {
            self.0.pop_front();
        }
        let sent: u32 = self.0.iter().map(|x| x.0).sum();
        let lost: u32 = self.0.iter().map(|x| x.1).sum();
        let rtts: Vec<f64> = self.0.iter().flat_map(|x| x.2.iter().copied()).collect();
        if sent == 0 {
            return None;
        }
        let rtt = percentile(&rtts, 0.5).unwrap_or(ms(LATE));
        Some((rtt, f64::from(lost) * 100.0 / f64::from(sent)))
    }
}

/// Kör strömmarna i `c.seconds` sekunder och ger `emit` en rad i sekunden.
/// `alive` kan avbryta.
pub fn drive(c: &ClientConfig, emit: &mut dyn FnMut(&Tick) -> bool, alive: &dyn Fn() -> bool) {
    let total = total();
    let states: Vec<State> = c
        .flows
        .iter()
        .map(|f| {
            let state = State {
                acc: Arc::default(),
                total: total.clone(),
            };
            start_flow(f.clone(), state.clone());
            state
        })
        .collect();
    let mut windows: BTreeMap<u32, Window> = BTreeMap::new();
    let start = Instant::now();
    for second in 1..=c.seconds {
        let due = start + Duration::from_secs(u64::from(second));
        std::thread::sleep(due.saturating_duration_since(Instant::now()));
        if !alive() {
            break;
        }
        let samples = c
            .flows
            .iter()
            .zip(&states)
            .map(|(f, s)| {
                let mut a = lock(&s.acc);
                let rtts = std::mem::take(&mut a.rtts);
                let mut sample = Sample {
                    id: f.id,
                    bytes: std::mem::take(&mut a.bytes),
                    rtt_ms: percentile(&rtts, 0.5),
                    rtt_p95_ms: percentile(&rtts, 0.95),
                    sent: std::mem::take(&mut a.sent),
                    lost: std::mem::take(&mut a.lost),
                    jitter_ms: a.jitter.value(),
                    error: a.error.clone(),
                    ..Sample::default()
                };
                if f.kind == Kind::Samtal
                    && let Some((rtt, loss)) =
                        windows
                            .entry(f.id)
                            .or_default()
                            .add(sample.sent, sample.lost, &rtts)
                {
                    let r = r_factor(rtt, sample.jitter_ms.unwrap_or(0.0), loss);
                    sample.r = Some(r);
                    sample.mos = Some(mos(r));
                }
                sample
            })
            .collect();
        if !emit(&Tick { second, samples }) {
            break;
        }
    }
}

// ------------------------------------------------------------ programmen

/// Finns den egna namnrymden kvar under något namn?
pub(crate) fn namespace_alive() -> bool {
    let Ok(me) = std::fs::metadata("/proc/self/ns/net") else {
        return true;
    };
    let Ok(dir) = std::fs::read_dir("/run/netns") else {
        return false;
    };
    dir.flatten()
        .any(|e| std::fs::metadata(e.path()).is_ok_and(|m| m.ino() == me.ino()))
}

/// Lämnar root (inte dumpbar och utan grupper) och dör med den som startade.
pub(crate) fn drop_privileges() -> anyhow::Result<()> {
    drop_privileges_keeping(&[])
}

/// Byter till nobody med bara grupperna `groups` som tilläggsgrupper.
pub(crate) fn drop_privileges_keeping(groups: &[libc::gid_t]) -> anyhow::Result<()> {
    const NOBODY: libc::uid_t = 65534;
    // SAFETY: anropen rör inget minne utöver grupplistan, som lever under anropet.
    unsafe {
        if libc::geteuid() == 0
            && (libc::setgroups(groups.len(), groups.as_ptr()) != 0
                || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
                || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
                || libc::geteuid() == 0)
        {
            bail!("kunde inte lämna root: {}", io::Error::last_os_error());
        }
        // Efter bytet av användare, som annars nollställer den.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
    }
    Ok(())
}

/// Läser inställningsraden och avslutar processen när stdin sedan stängs.
pub(crate) fn config_line() -> anyhow::Result<String> {
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(CONFIG_MAX as u64 + 1)
        .read_line(&mut line)?;
    ensure!(line.ends_with('\n'), "inställningarna saknas eller är för stora");
    std::thread::spawn(|| {
        let mut buf = [0u8; 64];
        while io::stdin().read(&mut buf).is_ok_and(|n| n > 0) {}
        std::process::exit(0);
    });
    Ok(line)
}

fn print(line: &str) -> bool {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
}

/// `natlabb trafik-svar`.
pub fn server_main() -> anyhow::Result<()> {
    drop_privileges()?;
    let c: ServerConfig = parse(&config_line()?)?;
    c.check()?;
    serve(&c)?;
    print("{\"ready\":true}");
    let end = Instant::now() + Duration::from_secs(u64::from(c.seconds));
    while Instant::now() < end && namespace_alive() {
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(())
}

/// `natlabb trafik-klient`.
pub fn client_main() -> anyhow::Result<()> {
    drop_privileges()?;
    let c: ClientConfig = parse(&config_line()?)?;
    c.check()?;
    drive(
        &c,
        &mut |t| serde_json::to_string(t).is_ok_and(|l| print(&l)),
        &namespace_alive,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(kind: Kind, port: u16) -> Flow {
        Flow {
            id: 0,
            kind,
            addr: "127.0.0.1".parse().unwrap(),
            port,
            proto: kind.default_proto(),
            kbit: kind.default_kbit(),
            dscp: kind.default_dscp(),
            size: 0,
            think_ms: 100,
            per_second: 0,
            query: String::new(),
            real: false,
        }
    }

    #[test]
    fn strict_config() {
        let ok = r#"{"seconds":5,"listen":[["10.0.0.1",47020]]}"#;
        parse::<ServerConfig>(ok).unwrap().check().unwrap();
        for bad in [
            r#"{"seconds":5,"listen":[["10.0.0.1",47020]],"x":1}"#,
            r#"{"seconds":5,"listen":[["10.0.0.1",22]]}"#,
            r#"{"seconds":5,"listen":[["0.0.0.0",47020]]}"#,
            r#"{"seconds":999999,"listen":[["10.0.0.1",47020]]}"#,
            "rm -rf /",
        ] {
            assert!(
                parse::<ServerConfig>(bad).and_then(|c| c.check()).is_err(),
                "{bad}"
            );
        }
        let mut c = ClientConfig {
            seconds: 5,
            flows: vec![flow(Kind::Samtal, 47021)],
        };
        c.check().unwrap();
        c.flows[0].port = 53;
        assert!(c.check().is_err());
        c.flows[0] = flow(Kind::Nedladdning, 47023);
        c.flows[0].kbit = STREAM_KBIT_MAX + 1;
        assert!(c.check().is_err());
        c.flows = vec![flow(Kind::Nedladdning, 47023); 6];
        c.flows.iter_mut().for_each(|f| f.kbit = STREAM_KBIT_MAX);
        assert!(c.check().is_err(), "sammanlagd takt");
        c.flows = vec![flow(Kind::Samtal, 47021); STREAMS_MAX + 1];
        assert!(c.check().is_err());
    }

    #[test]
    fn packets_and_dns() {
        let p = Packet {
            kind: ECHO,
            token: 7,
            seq: 2,
            client: 3,
            server: 4,
        };
        let mut buf = [0u8; HEADER];
        p.write(&mut buf);
        assert_eq!(Packet::read(&buf), Some(p));
        assert_eq!(Packet::read(&buf[..10]), None);
        assert_eq!(
            dns_query(1, "a.lab"),
            [
                0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 3, b'l', b'a', b'b', 0, 0, 1, 0, 1
            ]
        );
    }

    /// Alla slag mot mottagaren på loopback: takten hålls och svar kommer.
    #[test]
    fn streams_over_loopback() {
        // Lediga portar i det tillåtna området.
        let ports: Vec<u16> = (47700..PORT_MAX)
            .filter(|p| {
                TcpListener::bind(("127.0.0.1", *p)).is_ok() && UdpSocket::bind(("127.0.0.1", *p)).is_ok()
            })
            .take(6)
            .collect();
        let at = "127.0.0.1".parse().unwrap();
        serve(&ServerConfig {
            seconds: 30,
            listen: ports.iter().map(|p| (at, *p)).collect(),
        })
        .unwrap();
        let mut flows = vec![
            flow(Kind::Webb, ports[0]),
            flow(Kind::Samtal, ports[1]),
            flow(Kind::Video, ports[2]),
            flow(Kind::Nedladdning, ports[3]),
            flow(Kind::Sakerhetskopia, ports[4]),
            flow(Kind::Eget, ports[5]),
        ];
        flows[3].kbit = 8_000;
        flows[4].kbit = 4_000;
        for (i, f) in flows.iter_mut().enumerate() {
            f.id = i as u32;
        }
        let c = ClientConfig { seconds: 4, flows };
        c.check().unwrap();
        let mut ticks = Vec::new();
        drive(
            &c,
            &mut |t| {
                ticks.push(t.clone());
                true
            },
            &|| true,
        );
        assert_eq!(ticks.len(), 4);
        let last = |id: usize, n: usize| {
            let v: Vec<&Sample> = ticks.iter().skip(4 - n).map(|t| &t.samples[id]).collect();
            v
        };
        let kbit = |id: usize| last(id, 2).iter().map(|s| s.bytes).sum::<u64>() as f64 * 8.0 / 2000.0;
        for (id, f) in c.flows.iter().enumerate() {
            let s = last(id, 1)[0];
            assert!(s.bytes > 0, "{:?}: {s:?}", f.kind);
            assert!(s.sent > 0 && s.rtt_ms.is_some(), "{:?}: {s:?}", f.kind);
        }
        assert!((40.0..100.0).contains(&kbit(1)), "samtal {}", kbit(1));
        assert!((2500.0..5000.0).contains(&kbit(2)), "video {}", kbit(2));
        assert!((5000.0..10000.0).contains(&kbit(3)), "nedladdning {}", kbit(3));
        assert!((2500.0..5500.0).contains(&kbit(4)), "kopia {}", kbit(4));
        assert!((600.0..1300.0).contains(&kbit(5)), "eget {}", kbit(5));
        assert!(last(1, 1)[0].mos.unwrap() > 4.0);
    }
}
