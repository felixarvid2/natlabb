//! `natlabb siem-samlare KATALOG INSTÄLLNINGAR`: tar emot syslog på UDP och
//! TCP 514 i sin nods namnrymd, tolkar raderna, kör reglerna och skriver ett
//! begränsat lager till `siem.json`.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::event::{self, Event, LINE_MAX};
use super::rules::Engine;
use super::{Config, DATA_FILE, State};
use crate::flode::daemon::{self, now_ms};

/// Händelser och byte som sparas; de äldsta kastas.
pub const EVENTS_MAX: usize = 2000;
pub const BYTES_MAX: usize = 512 * 1024;
const CONNECTIONS_MAX: usize = 64;
/// En förbindelse som inte sagt något så här länge stängs när det är fullt.
const IDLE: Duration = Duration::from_secs(600);
const WRITE_EVERY: Duration = Duration::from_millis(500);
const FLOWS_EVERY: Duration = Duration::from_secs(5);
/// Flödesfilens största storlek.
const FLOW_MAX: u64 = 8 * 1024 * 1024;

/// Insamlarens minne.
pub struct Store {
    events: VecDeque<Event>,
    bytes: usize,
    next: u64,
    pub engine: Engine,
    pub started_ms: u64,
    pub dropped: u64,
}

impl Store {
    pub fn new(engine: Engine, started_ms: u64) -> Store {
        Store {
            events: VecDeque::new(),
            bytes: 0,
            next: 1,
            engine,
            started_ms,
            dropped: 0,
        }
    }

    /// En mottagen rad. `true` = den blev en händelse.
    pub fn line(&mut self, line: &str, from: IpAddr, now: u64) -> bool {
        let Some(mut e) = event::parse(line, from, now) else {
            return false;
        };
        e.id = self.next;
        self.next += 1;
        self.engine.event(&e);
        self.bytes += e.size();
        self.events.push_back(e);
        while self.events.len() > EVENTS_MAX || self.bytes > BYTES_MAX {
            match self.events.pop_front() {
                Some(old) => {
                    self.bytes -= old.size();
                    self.dropped += 1;
                }
                None => break,
            }
        }
        true
    }

    pub fn state(&self, now: u64) -> State {
        State {
            time_ms: now,
            started_ms: self.started_ms,
            dropped: self.dropped,
            events: self.events.iter().cloned().collect(),
            alarms: self.engine.alarms.clone(),
        }
    }
}

/// Plockar hela meddelanden ur en TCP-ström: radbrytning, eller längden först
/// (`123 <...`, RFC 6587).
pub fn frames(buffer: &mut Vec<u8>) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let digits = buffer.iter().take(6).take_while(|b| b.is_ascii_digit()).count();
        let counted =
            digits > 0 && buffer.get(digits) == Some(&b' ') && buffer.get(digits + 1) == Some(&b'<');
        let (frame, used) = if counted {
            let length = std::str::from_utf8(&buffer[..digits])
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let end = digits + 1 + length;
            if length > 4 * LINE_MAX {
                buffer.clear();
                break;
            }
            if buffer.len() < end {
                break;
            }
            (buffer[digits + 1..end].to_vec(), end)
        } else {
            match buffer.iter().position(|&b| b == b'\n') {
                Some(i) => (buffer[..i].to_vec(), i + 1),
                // En rad utan slut får inte växa obegränsat.
                None if buffer.len() > 4 * LINE_MAX => (std::mem::take(buffer), 0),
                None => break,
            }
        };
        buffer.drain(..used.min(buffer.len()));
        out.push(String::from_utf8_lossy(&frame).into_owned());
    }
    out
}

struct Connection {
    stream: TcpStream,
    from: IpAddr,
    buffer: Vec<u8>,
    seen: Instant,
}

/// Flödesinsamlarnas filer i det byggda labbet.
fn flow_files() -> Vec<std::path::PathBuf> {
    let list = |p: &std::path::Path| -> Vec<std::path::PathBuf> {
        std::fs::read_dir(p)
            .map(|d| d.filter_map(|e| Some(e.ok()?.path())).take(512).collect())
            .unwrap_or_default()
    };
    list(std::path::Path::new(crate::services::RUN_DIR))
        .iter()
        .flat_map(|node| list(node))
        .map(|service| service.join("floden.json"))
        .filter(|f| f.is_file())
        .collect()
}

/// Flödesinsamlarens fil, om den går att läsa. Länkar följs inte.
fn read_flows(path: &std::path::Path) -> Option<crate::flode::Snapshot> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut text = String::new();
    f.take(FLOW_MAX).read_to_string(&mut text).ok()?;
    crate::flode::Snapshot::parse(&text)
}

/// Binder med dubbla stackar när IPv6 finns, annars bara IPv4.
fn bind<T>(f: impl Fn(&'static str) -> std::io::Result<T>) -> anyhow::Result<T> {
    f("::")
        .or_else(|_| f("0.0.0.0"))
        .context("kunde inte lyssna på port 514")
}

pub fn main(args: &[String]) -> anyhow::Result<()> {
    let [dir, config] = args else {
        bail!("{} KATALOG INSTÄLLNINGAR", super::COLLECTOR_COMMAND);
    };
    let config = Config::decode(config).context("inställningarna går inte att tolka")?;
    daemon::create_dir(dir)?;
    let port = crate::syslog::PORT;
    let udp = bind(|a| UdpSocket::bind((a, port)))?;
    let tcp = bind(|a| TcpListener::bind((a, port)))?;
    udp.set_nonblocking(true)?;
    tcp.set_nonblocking(true)?;
    daemon::socket_option(udp.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, 4 << 20);
    let data = daemon::open(dir, DATA_FILE)?;
    daemon::background(dir)?;
    let started = now_ms();
    let mut store = Store::new(Engine::new(config.rules, started), started);
    let mut connections: Vec<Connection> = Vec::new();
    let mut buffer = vec![0u8; 8192];
    let mut dirty = true;
    let (mut written, mut flows_read) = (Instant::now() - WRITE_EVERY, Instant::now());
    loop {
        let mut fds = vec![udp.as_raw_fd(), tcp.as_raw_fd()];
        fds.extend(connections.iter().map(|c| c.stream.as_raw_fd()));
        daemon::wait(&fds, 250);
        for _ in 0..500 {
            let Ok((n, from)) = udp.recv_from(&mut buffer) else {
                break;
            };
            // Ett datagram kan ha flera rader.
            for line in String::from_utf8_lossy(&buffer[..n]).split('\n') {
                dirty |= store.line(line, from.ip(), now_ms());
            }
        }
        while let Ok((stream, from)) = tcp.accept() {
            if connections.len() >= CONNECTIONS_MAX {
                connections.retain(|c| c.seen.elapsed() < IDLE);
            }
            if connections.len() < CONNECTIONS_MAX && stream.set_nonblocking(true).is_ok() {
                connections.push(Connection {
                    stream,
                    from: SocketAddr::ip(&from),
                    buffer: Vec::new(),
                    seen: Instant::now(),
                });
            }
        }
        connections.retain_mut(|c| {
            for _ in 0..32 {
                match c.stream.read(&mut buffer) {
                    Ok(0) => return false,
                    Ok(n) => {
                        c.seen = Instant::now();
                        c.buffer.extend_from_slice(&buffer[..n]);
                        for line in frames(&mut c.buffer) {
                            dirty |= store.line(&line, c.from, now_ms());
                        }
                    }
                    Err(e) => return e.kind() == ErrorKind::WouldBlock,
                }
            }
            true
        });
        if flows_read.elapsed() >= FLOWS_EVERY {
            flows_read = Instant::now();
            for path in flow_files() {
                if let Some(flow) = read_flows(&path) {
                    let before = store.engine.alarms.len();
                    store.engine.flows(&flow, now_ms());
                    dirty |= store.engine.alarms.len() != before;
                }
            }
        }
        if dirty && written.elapsed() >= WRITE_EVERY {
            written = Instant::now();
            dirty = false;
            let text = serde_json::to_string(&store.state(now_ms())).unwrap_or_default();
            daemon::rewrite(&data, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_ramar_delas() {
        let mut b = b"<1>a\n<1>b".to_vec();
        assert_eq!(frames(&mut b), ["<1>a"]);
        b.extend_from_slice(b"c\n6 <1>hej9 <1>");
        assert_eq!(frames(&mut b), ["<1>bc", "<1>hej"]);
        assert_eq!(b, b"9 <1>");
        let mut b = vec![b'x'; 5 * LINE_MAX];
        assert_eq!(frames(&mut b).len(), 1);
        assert!(b.is_empty());
    }

    #[test]
    fn lagret_ar_begransat() {
        let mut s = Store::new(Engine::new(Vec::new(), 0), 0);
        let from = "10.0.0.1".parse().unwrap();
        for i in 0..EVENTS_MAX + 10 {
            assert!(s.line(&format!("<13>Dec 27 10:00:00 pc x: {i}"), from, 1));
        }
        let state = s.state(2);
        assert_eq!(state.events.len(), EVENTS_MAX);
        assert_eq!((state.dropped, state.events[0].id), (10, 11));
        for i in 0..3000 {
            s.line(
                &format!("<13>Dec 27 10:00:00 pc x: {} {i}", "y".repeat(1000)),
                from,
                1,
            );
        }
        assert!(s.bytes <= BYTES_MAX, "{}", s.bytes);
    }
}
