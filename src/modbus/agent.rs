//! `natlabb modbus-agent`: det som körs i enheternas namnrymder. Programmet
//! läser en rad JSON på stdin (utom `request`), lämnar root och blir nobody
//! innan något paket tolkas.
//!
//! - `plc`: styrenheten. Porten binds före bytet av användare (502 är
//!   privilegierad).
//! - `hmi`: panelen, som läser styrenheterna och skriver en rad per avläsning.
//! - `filter`: Modbusfiltret.
//! - `request IP PORT UNIT TABELL ADRESS (las ANTAL | skriv V,V,...)`: ett enda
//!   anrop, som panelens skrivningar och kommandoraden använder.
//!
//! Allt skrivs på stdout som en rad JSON i taget; startskriptet lägger raderna
//! i loggfilen. När filen blivit stor töms den och de senaste skrivs om.

use std::collections::VecDeque;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::modbus::process::{self, Plant, Table};
use crate::modbus::proto::{self, Client, Error, Frame, Request};
use crate::modbus::{FilterRule, ProcessKind, Target, decide};

/// Underkommandot.
pub const COMMAND: &str = "modbus-agent";
/// Flest förbindelser samtidigt i styrenheten och filtret.
const CONNECTIONS: usize = 16;
/// En förbindelse utan trafik stängs efter så länge.
const IDLE: Duration = Duration::from_secs(30);
/// Så lång tid får en skickad ram ta.
const FRAME: Duration = Duration::from_secs(5);
const TIMEOUT: Duration = Duration::from_secs(3);
/// Så stor får loggen bli innan den skrivs om, och raderna som sparas då.
const LOG_MAX: usize = 1_000_000;
const KEEP: usize = 500;
/// Rader i loggen per sekund; resten räknas bara.
const PER_SECOND: u32 = 50;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlcRun {
    pub port: u16,
    pub unit: u8,
    pub process: ProcessKind,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HmiRun {
    pub interval: u32,
    pub targets: Vec<Target>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub listen: u16,
    pub name: String,
    pub ip: Ipv4Addr,
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FilterRun {
    pub routes: Vec<Route>,
    #[serde(default)]
    pub rules: Vec<FilterRule>,
}

/// En rad i styrenhetens eller filtrets logg.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Access {
    /// Sekunder sedan 1970.
    pub t: u64,
    /// Klientens adress.
    pub ip: String,
    /// Styrenheten filtret skyddar (tom i styrenhetens egen logg).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plc: String,
    pub unit: u8,
    pub fc: u8,
    pub addr: u16,
    pub count: u16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<u16>,
    /// Felkoden, 0 = utfört.
    pub code: u8,
}

/// En avläsning i panelens logg.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Reading {
    pub t: u64,
    pub plc: String,
    /// Tom när avläsningen gick bra.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default)]
    pub coils: Vec<u16>,
    #[serde(default)]
    pub discrete: Vec<u16>,
    #[serde(default)]
    pub holding: Vec<u16>,
    #[serde(default)]
    pub input: Vec<u16>,
}

/// Svaret från `request`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Answer {
    pub ok: bool,
    #[serde(default)]
    pub values: Vec<u16>,
    /// Felkoden när styrenheten eller filtret nekade.
    #[serde(default)]
    pub code: u8,
    #[serde(default)]
    pub error: String,
}

fn now() -> u64 {
    SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn config<T: serde::de::DeserializeOwned>() -> anyhow::Result<T> {
    let mut line = String::new();
    io::stdin().lock().take(64 * 1024).read_line(&mut line)?;
    serde_json::from_str(line.trim()).context("ogiltiga inställningar")
}

/// Loggen på stdout, med tak.
#[derive(Default)]
struct Log {
    written: usize,
    recent: VecDeque<String>,
    second: u64,
    count: u32,
}

impl Log {
    fn add(&mut self, line: String) {
        let t = now();
        if t != self.second {
            (self.second, self.count) = (t, 0);
        }
        self.count += 1;
        if self.count > PER_SECOND {
            return;
        }
        self.recent.push_back(line.clone());
        if self.recent.len() > KEEP {
            self.recent.pop_front();
        }
        let mut out = io::stdout().lock();
        // En loggfil som inte går att skriva stoppar inte styrningen.
        if self.written + line.len() <= LOG_MAX {
            self.written += line.len() + 1;
            let _ = writeln!(out, "{line}");
        } else {
            // Filen är öppnad för tillägg av det fasta skriptet.
            // SAFETY: stdout är en giltig filbeskrivare.
            unsafe { libc::ftruncate(1, 0) };
            self.written = 0;
            for l in &self.recent {
                self.written += l.len() + 1;
                let _ = writeln!(out, "{l}");
            }
        }
        let _ = out.flush();
    }

    fn json(&mut self, value: &impl Serialize) {
        if let Ok(line) = serde_json::to_string(value) {
            self.add(line);
        }
    }
}

type Shared<T> = Arc<Mutex<T>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn bind(port: u16) -> anyhow::Result<TcpListener> {
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .with_context(|| format!("kunde inte lyssna på port {port}"))
}

/// En ram från klienten: `None` när den stängde, var tyst för länge, skickade
/// för långsamt eller skickade något annat än Modbus.
fn next_frame(s: &mut TcpStream) -> Option<Frame> {
    s.set_read_timeout(Some(IDLE)).ok()?;
    let mut first = [0u8; 1];
    if s.peek(&mut first).ok()? == 0 {
        return None;
    }
    // Hela ramen inom en fast tid, även om den kommer byte för byte.
    struct Deadline<'a>(&'a mut TcpStream, Instant);
    impl Read for Deadline<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let left = self.1.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.0.set_read_timeout(Some(left))?;
            self.0.read(buf)
        }
    }
    proto::read_frame(&mut Deadline(s, Instant::now() + FRAME)).ok()?
}

/// Tar emot förbindelser, en tråd var, högst `CONNECTIONS` samtidigt.
fn accept(
    listener: &TcpListener,
    active: &Arc<AtomicUsize>,
    serve: impl FnOnce(TcpStream, Ipv4Addr) + Send + 'static,
) {
    let Ok((stream, peer)) = listener.accept() else {
        return;
    };
    let IpAddr::V4(ip) = peer.ip() else { return };
    // Över taket stängs förbindelsen direkt.
    if active.fetch_add(1, Ordering::SeqCst) >= CONNECTIONS {
        active.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let _ = stream.set_write_timeout(Some(FRAME));
    let active = Arc::clone(active);
    std::thread::spawn(move || {
        serve(stream, ip);
        active.fetch_sub(1, Ordering::SeqCst);
    });
}

// ------------------------------------------------------------ styrenheten

/// Så ofta skrivs samma lyckade läsning från samma klient i loggen. Panelen
/// läser hela tiden, och utan taket försvinner skrivningarna bland läsningarna.
const REPEAT: u64 = 30;
/// Flest olika läsningar som minns.
const REMEMBER: usize = 256;

/// Vilka läsningar som nyss har skrivits i loggen.
#[derive(Default)]
struct Seen(std::collections::HashMap<(String, u8, u16, u16), u64>);

impl Seen {
    /// Ska raden skrivas? Skrivningar och nekade anrop alltid.
    fn wanted(&mut self, a: &Access) -> bool {
        if a.code != 0 || proto::is_write(a.fc) {
            return true;
        }
        let key = (a.ip.clone(), a.fc, a.addr, a.count);
        if self.0.get(&key).is_some_and(|t| a.t < t + REPEAT) {
            return false;
        }
        if self.0.len() >= REMEMBER {
            self.0.clear();
        }
        self.0.insert(key, a.t);
        true
    }
}

/// Svaret på en ram till styrenheten, och raden till loggen.
fn answer(plant: &mut Plant, unit: u8, ip: Ipv4Addr, f: &Frame) -> (Frame, Access) {
    let mut entry = Access {
        t: now(),
        ip: ip.to_string(),
        unit: f.unit,
        fc: f.pdu.first().copied().unwrap_or(0),
        ..Access::default()
    };
    let parsed = Request::parse(&f.pdu);
    if let Ok(req) = &parsed {
        (entry.addr, entry.count, entry.values) = (req.addr(), req.count(), req.values());
        entry.values.truncate(16);
    }
    let result = if f.unit != unit {
        Err(proto::NO_SUCH_UNIT)
    } else {
        parsed.and_then(|req| plant.handle(&req))
    };
    let reply = match result {
        Ok(pdu) => Frame {
            id: f.id,
            unit: f.unit,
            pdu,
        },
        Err(code) => {
            entry.code = code;
            f.exception(code)
        }
    };
    (reply, entry)
}

fn plc(c: &PlcRun, listener: TcpListener) {
    let plant: Shared<Plant> = Arc::new(Mutex::new(Plant::new(c.process)));
    let log: Shared<Log> = Arc::default();
    let sim = Arc::clone(&plant);
    std::thread::spawn(move || {
        let step = Duration::from_millis(process::STEP_MS);
        let mut due = Instant::now();
        while crate::trafik::agent::namespace_alive() {
            due += step;
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            lock(&sim).step(step.as_secs_f64());
        }
        std::process::exit(0);
    });
    let active = Arc::default();
    let seen: Shared<Seen> = Arc::default();
    loop {
        let (plant, log, unit) = (Arc::clone(&plant), Arc::clone(&log), c.unit);
        let seen = Arc::clone(&seen);
        accept(&listener, &active, move |mut s, ip| {
            while let Some(f) = next_frame(&mut s) {
                let (reply, entry) = answer(&mut lock(&plant), unit, ip, &f);
                if lock(&seen).wanted(&entry) {
                    lock(&log).json(&entry);
                }
                if s.write_all(&reply.encode()).is_err() {
                    break;
                }
            }
        });
    }
}

// ------------------------------------------------------------ panelen

/// Ett anrop mot en styrenhet.
fn call(addr: SocketAddr, unit: u8, requests: &[Request]) -> Result<Vec<Vec<u16>>, Error> {
    let mut client = Client::connect(addr, unit, TIMEOUT)?;
    requests.iter().map(|r| client.send(r)).collect()
}

/// Läser allt i en styrenhet.
fn read_plc(x: &Target) -> Reading {
    let mut out = Reading {
        t: now(),
        plc: x.name.clone(),
        ..Reading::default()
    };
    let requests: Vec<Request> = Table::ALL
        .into_iter()
        .map(|t| t.read(0, process::size(x.process, t)))
        .collect();
    match call((x.ip, x.port).into(), x.unit, &requests) {
        Ok(mut v) => {
            let mut next = || if v.is_empty() { Vec::new() } else { v.remove(0) };
            out.coils = next();
            out.discrete = next();
            out.holding = next();
            out.input = next();
        }
        Err(e) => out.error = e.to_string(),
    }
    out
}

fn hmi(c: &HmiRun) {
    let mut log = Log::default();
    let interval = Duration::from_secs(u64::from(c.interval.clamp(1, 60)));
    while crate::trafik::agent::namespace_alive() {
        let start = Instant::now();
        for x in c.targets.iter().take(crate::modbus::MAX_TARGETS) {
            log.json(&read_plc(x));
        }
        std::thread::sleep(interval.saturating_sub(start.elapsed()));
    }
}

// ------------------------------------------------------------ filtret

/// Vidarebefordrar en klients ramar till styrenheten, och nekar det reglerna
/// inte släpper igenom. Det som inte går att tolka når aldrig styrenheten.
fn relay(mut client: TcpStream, ip: Ipv4Addr, route: &Route, rules: &[FilterRule], log: &Mutex<Log>) {
    let mut upstream: Option<TcpStream> = None;
    while let Some(f) = next_frame(&mut client) {
        let parsed = Request::parse(&f.pdu);
        let allowed = parsed.as_ref().is_ok_and(|r| decide(rules, ip, f.unit, r));
        let reply = if allowed {
            if upstream.is_none() {
                let addr = SocketAddr::from((route.ip, route.port));
                upstream = TcpStream::connect_timeout(&addr, TIMEOUT).ok();
                if let Some(s) = &upstream {
                    let _ = s.set_read_timeout(Some(TIMEOUT));
                    let _ = s.set_write_timeout(Some(TIMEOUT));
                }
            }
            let answer = upstream.as_mut().and_then(|s| {
                s.write_all(&f.encode()).ok()?;
                proto::read_frame(s).ok().flatten()
            });
            match answer {
                Some(a) => a,
                // 0x0B: styrenheten bakom svarar inte.
                None => {
                    upstream = None;
                    f.exception(proto::NO_SUCH_UNIT)
                }
            }
        } else {
            let code = match &parsed {
                Err(code) => *code,
                Ok(_) => proto::ILLEGAL_FUNCTION,
            };
            let (addr, count, mut values) =
                parsed.map_or((0, 0, Vec::new()), |r| (r.addr(), r.count(), r.values()));
            values.truncate(16);
            lock(log).json(&Access {
                t: now(),
                ip: ip.to_string(),
                plc: route.name.clone(),
                unit: f.unit,
                fc: f.pdu.first().copied().unwrap_or(0),
                addr,
                count,
                values,
                code,
            });
            f.exception(code)
        };
        if client.write_all(&reply.encode()).is_err() {
            break;
        }
    }
}

fn filter(c: FilterRun, listeners: Vec<TcpListener>) {
    let log: Shared<Log> = Arc::default();
    let rules = Arc::new(c.rules);
    let active: Arc<AtomicUsize> = Arc::default();
    for (listener, route) in listeners.into_iter().zip(c.routes) {
        let (log, rules, active, route) = (
            Arc::clone(&log),
            Arc::clone(&rules),
            Arc::clone(&active),
            Arc::new(route),
        );
        std::thread::spawn(move || {
            loop {
                let (log, rules, route) = (Arc::clone(&log), Arc::clone(&rules), Arc::clone(&route));
                accept(&listener, &active, move |s, ip| {
                    relay(s, ip, &route, &rules, &log)
                });
            }
        });
    }
    while crate::trafik::agent::namespace_alive() {
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ------------------------------------------------------------ ett anrop

/// Argumenten till `request` som ett anrop: (mål, unit id, förfrågan).
pub fn parse_request(args: &[&str]) -> Option<(SocketAddr, u8, Request)> {
    let [ip, port, unit, table, addr, op, value] = args else {
        return None;
    };
    let ip: Ipv4Addr = ip.parse().ok()?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let unit: u8 = unit.parse().ok()?;
    let table = Table::from_word(table)?;
    let addr: u16 = addr.parse().ok()?;
    let req = match *op {
        "las" => {
            let count: u16 = value.parse().ok()?;
            table.read(addr, count)
        }
        "skriv" => {
            let values: Vec<u16> = value
                .split(',')
                .map(|v| v.parse::<u16>().ok())
                .collect::<Option<_>>()?;
            table.write(addr, &values)?
        }
        _ => return None,
    };
    // Samma gränser som styrenheten har.
    Request::parse(&req.encode()).ok()?;
    Some(((ip, port).into(), unit, req))
}

fn request(addr: SocketAddr, unit: u8, req: &Request) -> Answer {
    match call(addr, unit, std::slice::from_ref(req)) {
        Ok(mut v) => Answer {
            ok: true,
            values: v.pop().unwrap_or_default(),
            ..Answer::default()
        },
        Err(e) => Answer {
            code: match &e {
                Error::Exception(c) => *c,
                Error::Io(_) => 0,
            },
            error: e.to_string(),
            ..Answer::default()
        },
    }
}

// ------------------------------------------------------------ programmet

/// `natlabb modbus-agent`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Som IoT-agenten: processen dör inte med skalet som startade den.
    let drop = crate::iot::agent::drop_privileges;
    match args.as_slice() {
        ["plc"] => {
            let c: PlcRun = config()?;
            let listener = bind(c.port)?;
            drop()?;
            plc(&c, listener);
        }
        ["hmi"] => {
            drop()?;
            hmi(&config()?);
            return Ok(());
        }
        ["filter"] => {
            let c: FilterRun = config()?;
            ensure!(c.routes.len() <= crate::modbus::MAX_TARGETS, "för många portar");
            let listeners = c
                .routes
                .iter()
                .map(|r| bind(r.listen))
                .collect::<anyhow::Result<_>>()?;
            drop()?;
            filter(c, listeners);
        }
        ["request", rest @ ..] => {
            let Some((addr, unit, req)) = parse_request(rest) else {
                bail!("request tar adress, port, unit id, tabell, register, las eller skriv och värde");
            };
            drop()?;
            println!("{}", serde_json::to_string(&request(addr, unit, &req))?);
        }
        _ => bail!("modbus-agent tar plc, hmi, filter eller request"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samma_lasning_skrivs_sallan_men_skrivningar_alltid() {
        let mut seen = Seen::default();
        let mut a = Access {
            t: 100,
            ip: "10.0.0.1".into(),
            fc: 3,
            count: 2,
            ..Access::default()
        };
        assert!(seen.wanted(&a));
        a.t = 110;
        assert!(!seen.wanted(&a));
        a.t = 130;
        assert!(seen.wanted(&a));
        a.fc = 6;
        assert!(seen.wanted(&a) && seen.wanted(&a));
        (a.fc, a.code) = (3, 2);
        assert!(seen.wanted(&a) && seen.wanted(&a));
    }
}
