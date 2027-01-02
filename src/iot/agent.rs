//! `natlabb iot-agent`: det som körs i enheternas namnrymder. Programmet läser
//! en rad JSON på stdin, lämnar root och blir nobody innan något paket tolkas.
//!
//! - `device`: en sensor eller ett styrdon.
//! - `motor`: regelmotorn hos mäklaren. Den skriver det den ser som rader på
//!   stdout (läses av `crate::iot::state`) och kör reglerna.
//! - `send ÄMNE TEXT`: publicerar ett kommando.
//! - `listen FILTER SEKUNDER`: skriver det som kommer (för test och felsökning).

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufRead, Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::iot::mqtt::{Client, Message, Options, Will};
use crate::iot::{IotKind, RuleOp};

/// Underkommandot.
pub const COMMAND: &str = "iot-agent";
const KEEPALIVE: u16 = 10;
/// Så stor får motorns fil bli innan den skrivs om.
const LOG_MAX: usize = 1_000_000;
/// Rader som sparas per ämne när filen skrivs om, och antalet ämnen.
const KEEP: usize = 30;
const TOPICS_MAX: usize = 200;
/// Längsta texten i ett meddelande som sparas.
const PAYLOAD_MAX: usize = 256;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// Adressen att ansluta till och namnet certifikatet ska gälla.
    pub connect: String,
    pub name: String,
    pub port: u16,
    pub tls: bool,
    pub user: String,
    pub password: String,
    pub client_id: String,
    pub kind: IotKind,
    pub data_topic: String,
    pub status_topic: String,
    pub command_topic: String,
    pub interval: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub topic: String,
    pub field: String,
    pub op: RuleOp,
    pub value: String,
    pub command_topic: String,
    pub command: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EngineConfig {
    pub connect: String,
    pub name: String,
    pub port: u16,
    pub tls: bool,
    pub user: String,
    pub password: String,
    pub rules: Vec<Rule>,
}

/// Uppgifterna för en anslutning. Både enhetens och motorns inställningar
/// kan läsas som dessa.
#[derive(Deserialize)]
struct Link {
    connect: String,
    name: String,
    port: u16,
    tls: bool,
    user: String,
    password: String,
}

fn open(l: &Link, client_id: &str, will: Option<Will>) -> anyhow::Result<Client> {
    let addr: IpAddr = l.connect.parse().context("ogiltig adress")?;
    let name: IpAddr = l.name.parse().context("ogiltigt namn")?;
    Client::connect(&Options {
        addr,
        tls_name: name,
        port: l.port,
        ca: l.tls.then(|| Path::new(crate::webcert::CA_FILE)),
        client_id,
        user: &l.user,
        password: &l.password,
        keepalive: KEEPALIVE,
        will,
    })
}

/// Lämnar root (inte dumpbar och utan grupper). Till skillnad från
/// trafikgeneratorn dör processen inte med skalet som startade den.
pub(crate) fn drop_privileges() -> anyhow::Result<()> {
    const NOBODY: libc::uid_t = 65534;
    // SAFETY: anropen rör inget minne utöver den tomma grupplistan.
    unsafe {
        if libc::geteuid() == 0
            && (libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(NOBODY, NOBODY, NOBODY) != 0
                || libc::setresuid(NOBODY, NOBODY, NOBODY) != 0
                || libc::geteuid() == 0)
        {
            bail!("kunde inte lämna root: {}", io::Error::last_os_error());
        }
    }
    Ok(())
}

fn config<T: serde::de::DeserializeOwned>() -> anyhow::Result<T> {
    let mut line = String::new();
    io::stdin().lock().take(64 * 1024).read_line(&mut line)?;
    serde_json::from_str(line.trim()).context("ogiltiga inställningar")
}

fn now() -> u64 {
    SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

fn note(text: &str) {
    eprintln!("{} {text}", now());
}

// ------------------------------------------------------------ enheten

/// Ett enkelt slumptal (xorshift) för sensorns påhittade värden.
struct Random(u64);

impl Random {
    fn new() -> Random {
        let t = SystemTime::UNIX_EPOCH
            .elapsed()
            .map_or(1, |d| d.as_nanos() as u64);
        Random((t ^ (u64::from(std::process::id()) << 32)) | 1)
    }
    /// -1 till 1.
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % 2001) as f64 / 1000.0 - 1.0
    }
}

/// Sensorns n:te mätning som JSON. Rörelsen är 1 i tre mätningar av tio, så att
/// en regel går att se slå till och av.
pub fn reading(kind: IotKind, n: u64, noise: f64) -> String {
    let wave = (n as f64 / 20.0).sin();
    let round = |v: f64| (v * 10.0).round() / 10.0;
    let value = match kind {
        IotKind::Temperatur => round(21.0 + 2.0 * wave + noise * 0.3),
        IotKind::Fukt => round(45.0 + 10.0 * wave + noise),
        IotKind::Rorelse => f64::from(u8::from(n % 10 < 3)),
        IotKind::Effekt => (150.0 + 100.0 * wave + noise * 20.0).round(),
        _ => 0.0,
    };
    serde_json::json!({ kind.field(): value }).to_string()
}

fn state_payload(state: &str) -> String {
    serde_json::json!({ "lage": state }).to_string()
}

/// Det enheten minns mellan anslutningarna.
struct Device {
    random: Random,
    state: &'static str,
    count: u64,
}

fn run_device(c: &DeviceConfig, client: &mut Client, d: &mut Device) -> anyhow::Result<()> {
    client.publish(&c.status_topic, b"online", 1, true)?;
    if !c.kind.is_sensor() {
        client.subscribe(&[&c.command_topic])?;
        client.publish(&c.data_topic, state_payload(d.state).as_bytes(), 1, true)?;
    }
    let interval = Duration::from_secs(u64::from(c.interval.max(1)));
    let mut due = Instant::now();
    while crate::trafik::agent::namespace_alive() {
        if c.kind.is_sensor() && Instant::now() >= due {
            let payload = reading(c.kind, d.count, d.random.next());
            client.publish(&c.data_topic, payload.as_bytes(), 0, true)?;
            d.count += 1;
            due = Instant::now() + interval;
        }
        if let Some(m) = client.poll()?
            && m.topic == c.command_topic
        {
            let command = String::from_utf8_lossy(&m.payload);
            match c.kind.state_after(command.trim()) {
                Some(s) => {
                    d.state = s;
                    note(&format!("läget är nu {s}"));
                    client.publish(&c.data_topic, state_payload(s).as_bytes(), 1, true)?;
                }
                None => note("okänt kommando"),
            }
        }
    }
    Ok(())
}

fn device(c: &DeviceConfig) -> anyhow::Result<()> {
    let mut d = Device {
        random: Random::new(),
        state: match c.kind {
            IotKind::Las => "locked",
            IotKind::Ventil => "closed",
            _ => "off",
        },
        count: 0,
    };
    let link = Link {
        connect: c.connect.clone(),
        name: c.name.clone(),
        port: c.port,
        tls: c.tls,
        user: c.user.clone(),
        password: c.password.clone(),
    };
    retry(crate::trafik::agent::namespace_alive, || {
        let will = Will {
            topic: &c.status_topic,
            payload: "offline",
        };
        let mut client = open(&link, &c.client_id, Some(will))?;
        note("ansluten");
        run_device(c, &mut client, &mut d)
    });
    Ok(())
}

/// Ansluter om efter ett fel, tills namnrymden är borta.
fn retry(running: impl Fn() -> bool, mut session: impl FnMut() -> anyhow::Result<()>) {
    let mut wait = 1;
    let mut last = String::new();
    while running() {
        let start = Instant::now();
        if let Err(e) = session() {
            let text = format!("{e:#}");
            // Samma fel skrivs en gång, så att loggen inte växer.
            if text != last {
                note(&text);
                last = text;
            }
        }
        if start.elapsed() > Duration::from_secs(20) {
            wait = 1;
        }
        std::thread::sleep(Duration::from_secs(wait));
        wait = (wait * 2).min(5);
    }
}

// ------------------------------------------------------------ motorn

/// Mäklarens process enligt pid-filen. Motorn slutar när den är borta, så att
/// det räcker att stoppa mäklaren (som när ett bygge ångras).
pub struct Watch {
    file: std::path::PathBuf,
    pid: String,
}

impl Watch {
    pub fn new(file: &Path) -> Watch {
        Watch {
            file: file.to_path_buf(),
            pid: read_pid(file),
        }
    }
    /// Falskt när filen är borta eller pekar på en annan process, eller när
    /// processen har slutat.
    pub fn alive(&self) -> bool {
        !self.pid.is_empty()
            && read_pid(&self.file) == self.pid
            && std::fs::read_to_string(format!("/proc/{}/stat", self.pid))
                .is_ok_and(|s| !s.rsplit_once(") ").is_some_and(|x| x.1.starts_with(['Z', 'X'])))
    }
}

fn read_pid(file: &Path) -> String {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let pid = text.trim();
    if pid.bytes().all(|b| b.is_ascii_digit()) {
        pid.to_string()
    } else {
        String::new()
    }
}

/// Är villkoret uppfyllt av meddelandet? `None` om fältet saknas.
pub fn holds(rule: &Rule, payload: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(payload).ok()?;
    let field = v.get(&rule.field)?;
    let number = field
        .as_f64()
        .or_else(|| field.as_bool().map(|b| f64::from(u8::from(b))));
    let wanted = rule.value.parse::<f64>().ok();
    Some(match (rule.op, number, wanted) {
        (RuleOp::Over, Some(a), Some(b)) => a > b,
        (RuleOp::Under, Some(a), Some(b)) => a < b,
        (RuleOp::Lika, Some(a), Some(b)) => a == b,
        (RuleOp::Lika, _, _) => field.as_str() == Some(rule.value.as_str()),
        _ => false,
    })
}

/// Motorns fil: varje meddelande en rad. När den blivit stor töms den och de
/// senaste raderna per ämne skrivs om.
#[derive(Default)]
struct Log {
    written: usize,
    recent: BTreeMap<String, VecDeque<String>>,
}

impl Log {
    /// Raderna att skriva för meddelandet, och om filen ska tömmas först.
    fn add(&mut self, m: &Message, t: u64) -> (bool, Vec<String>) {
        let mut payload = String::from_utf8_lossy(&m.payload).into_owned();
        if payload.len() > PAYLOAD_MAX {
            let mut end = PAYLOAD_MAX;
            while !payload.is_char_boundary(end) {
                end -= 1;
            }
            payload.truncate(end);
        }
        let line = serde_json::json!({"t": t, "topic": m.topic, "payload": payload}).to_string();
        if self.recent.len() < TOPICS_MAX || self.recent.contains_key(&m.topic) {
            let q = self.recent.entry(m.topic.clone()).or_default();
            q.push_back(line.clone());
            if q.len() > KEEP {
                q.pop_front();
            }
        }
        let (truncate, lines) = if self.written + line.len() <= LOG_MAX {
            (false, vec![line])
        } else {
            self.written = 0;
            (true, self.recent.values().flatten().cloned().collect())
        };
        self.written += lines.iter().map(|l| l.len() + 1).sum::<usize>();
        (truncate, lines)
    }
}

fn emit(truncate: bool, lines: &[String]) -> bool {
    let mut out = io::stdout().lock();
    if truncate {
        // Filen är öppnad för tillägg av det fasta skriptet.
        // SAFETY: stdout är en giltig filbeskrivare.
        unsafe { libc::ftruncate(1, 0) };
    }
    lines
        .iter()
        .try_for_each(|l| writeln!(out, "{l}"))
        .and_then(|()| out.flush())
        .is_ok()
}

fn engine(c: &EngineConfig, broker: Option<&Watch>) -> anyhow::Result<()> {
    let running = || crate::trafik::agent::namespace_alive() && broker.is_none_or(Watch::alive);
    let mut log = Log::default();
    let mut active = vec![false; c.rules.len()];
    let link = Link {
        connect: c.connect.clone(),
        name: c.name.clone(),
        port: c.port,
        tls: c.tls,
        user: c.user.clone(),
        password: c.password.clone(),
    };
    retry(running, || {
        let mut client = open(&link, "natlabb-motor", None)?;
        client.subscribe(&["#"])?;
        note("ansluten");
        while running() {
            let Some(m) = client.poll()? else { continue };
            let (truncate, lines) = log.add(&m, now());
            ensure!(emit(truncate, &lines), "kunde inte skriva loggen");
            let payload = String::from_utf8_lossy(&m.payload);
            for (i, r) in c.rules.iter().enumerate().filter(|(_, r)| r.topic == m.topic) {
                let Some(now_true) = holds(r, &payload) else {
                    continue;
                };
                // Bara när villkoret blir sant, inte vid varje mätning.
                if now_true && !active[i] {
                    note(&format!(
                        "regel {} skickar {} till {}",
                        i + 1,
                        r.command,
                        r.command_topic
                    ));
                    client.publish(&r.command_topic, r.command.as_bytes(), 1, false)?;
                }
                active[i] = now_true;
            }
        }
        Ok(())
    });
    Ok(())
}

// ------------------------------------------------------------ programmet

/// `natlabb iot-agent`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    drop_privileges()?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let pid = std::process::id();
    match args.as_slice() {
        ["device"] => device(&config()?),
        ["motor"] => engine(&config()?, None),
        ["motor", pid_file] => engine(&config()?, Some(&Watch::new(Path::new(pid_file)))),
        ["send", topic, payload] => {
            ensure!(crate::iot::topic_ok(topic, false), "ogiltigt ämne");
            let mut client = open(&config()?, &format!("natlabb-send-{pid}"), None)?;
            client.publish(topic, payload.as_bytes(), 1, false)?;
            client.disconnect();
            Ok(())
        }
        ["listen", filter, seconds] => {
            ensure!(crate::iot::topic_ok(filter, true), "ogiltigt filter");
            let seconds = seconds.parse::<u64>().context("tid")?.min(60);
            let mut client = open(&config()?, &format!("natlabb-lyssna-{pid}"), None)?;
            client.subscribe(&[filter])?;
            let end = Instant::now() + Duration::from_secs(seconds);
            while Instant::now() < end {
                if let Some(m) = client.poll()? {
                    println!("{} {}", m.topic, String::from_utf8_lossy(&m.payload));
                }
            }
            Ok(())
        }
        _ => bail!("iot-agent tar device, motor, send ÄMNE TEXT eller listen FILTER SEKUNDER"),
    }
}
