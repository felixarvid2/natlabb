//! `natlabb telefon-agent`: styr en telefon (baresip) inne i dess namnrymd.
//!
//! Läser en rad JSON på stdin, lämnar root och blir nobody, talar med
//! telefonens `ctrl_tcp` på 127.0.0.1 och skriver en rad JSON per händelse.
//! Ett samtal i taget per telefon (`ctrl_tcp` har en enda klient).

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::phone::{CTRL_PORT, dir_ok};
use super::{ECHO_NUMBER, TALK_NUMBER, number_ok};

/// Underkommandot.
pub const COMMAND: &str = "telefon-agent";
/// Längsta samtalet (talet i `ljud.wav` är en minut).
pub const SECONDS_MAX: u32 = 60;
pub const SECONDS_MIN: u32 = 1;
/// Så länge väntar uppringaren på svar.
const ANSWER_WAIT: Duration = Duration::from_secs(20);

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Op {
    /// Är telefonen registrerad, och ringer den?
    Status,
    /// Ring `uri` och lägg på efter `seconds`.
    Ring,
    /// Vänta på ett samtal och mät det.
    Lyssna,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub op: Op,
    /// Telefonens katalog.
    pub dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uri: String,
    #[serde(default)]
    pub seconds: u32,
}

/// Ett nummer som går att ringa: en anknytning eller ett testnummer.
pub fn dialable(number: &str) -> bool {
    number_ok(number) || number == ECHO_NUMBER || number == TALK_NUMBER
}

/// `sip:NUMMER@IPv4`, inget annat.
pub fn uri_ok(uri: &str) -> bool {
    uri.strip_prefix("sip:")
        .and_then(|r| r.split_once('@'))
        .is_some_and(|(n, host)| dialable(n) && host.parse::<Ipv4Addr>().is_ok())
}

impl Config {
    pub fn check(&self) -> anyhow::Result<()> {
        ensure!(dir_ok(&self.dir), "ingen telefonkatalog");
        if self.op == Op::Ring {
            ensure!(uri_ok(&self.uri), "ogiltig adress att ringa");
        }
        if self.op != Op::Status {
            ensure!(
                (SECONDS_MIN..=SECONDS_MAX).contains(&self.seconds),
                "tiden ska vara {SECONDS_MIN} till {SECONDS_MAX} sekunder"
            );
        }
        Ok(())
    }
}

/// Vad den här telefonens sida mätte.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Leg {
    pub answered: bool,
    /// Tid från uppringning till svar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_ms: Option<f64>,
    /// Sekunder samtalet var uppkopplat.
    pub seconds: f64,
    /// Senaste RTCP-rapporten: paket och förluster.
    pub rtcp: bool,
    pub sent: u64,
    /// Förlorade på vägen härifrån (motpartens rapport).
    pub lost_sent: u64,
    pub expected: u64,
    /// Förlorade på vägen hit.
    pub lost_received: u64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    pub registered: bool,
    /// "ledig", "ringer" eller "i samtal".
    pub state: String,
}

/// Lägger in en RTCP-händelse från `ctrl_tcp` i mätningen. Tiderna är i
/// mikrosekunder.
pub fn add_rtcp(leg: &mut Leg, event: &Value) {
    let s = &event["rtcp_stats"];
    if !s.is_object() {
        return;
    }
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let lost = |v: &Value| v.as_i64().unwrap_or(0).max(0) as u64;
    leg.rtcp = true;
    leg.sent = n(&s["tx"]["sent"]);
    leg.lost_sent = lost(&s["tx"]["lost"]);
    leg.expected = n(&s["rx"]["sent"]);
    leg.lost_received = lost(&s["rx"]["lost"]);
    leg.jitter_ms = n(&s["rx"]["jit"]) as f64 / 1000.0;
    leg.rtt_ms = n(&s["rtt"]) as f64 / 1000.0;
}

/// Ett helt netstring-meddelande ur `buf`, om det finns.
pub fn take_message(buf: &mut Vec<u8>) -> Option<Value> {
    let colon = buf.iter().position(|b| *b == b':')?;
    let len: usize = std::str::from_utf8(&buf[..colon]).ok()?.parse().ok()?;
    if len > 1 << 20 {
        buf.clear();
        return None;
    }
    let end = colon + 1 + len;
    if buf.len() <= end {
        return None;
    }
    let value = serde_json::from_slice(&buf[colon + 1..end]).ok();
    buf.drain(..=end);
    value.or(Some(Value::Null))
}

/// Läget ur baresips svar på `reginfo` och `listcalls`.
pub fn state_of(reginfo: &str, calls: &str) -> State {
    let registered = reginfo.lines().any(|l| {
        l.contains("sip:")
            && l.replace("\u{1b}[32m", "")
                .split_whitespace()
                .any(|w| w.starts_with("OK"))
    });
    let upper = calls.to_uppercase();
    let state = if upper.contains("ESTABLISHED") {
        "i samtal"
    } else if upper.contains("RINGING") || upper.contains("INCOMING") || upper.contains("OUTGOING") {
        "ringer"
    } else {
        "ledig"
    };
    State {
        registered,
        state: state.into(),
    }
}

struct Ctrl {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Ctrl {
    fn connect() -> anyhow::Result<Ctrl> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, CTRL_PORT));
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .context("telefonen svarar inte (är nätet byggt och telefonen igång?)")?;
        stream.set_read_timeout(Some(Duration::from_millis(200)))?;
        Ok(Ctrl {
            stream,
            buf: Vec::new(),
        })
    }

    fn send(&mut self, command: &str, params: &str) -> anyhow::Result<()> {
        let m = json!({"command": command, "params": params, "token": command}).to_string();
        write!(self.stream, "{}:{m},", m.len())?;
        Ok(())
    }

    /// Nästa meddelande före `until`, `None` när tiden är ute.
    fn next(&mut self, until: Instant) -> anyhow::Result<Option<Value>> {
        loop {
            if let Some(v) = take_message(&mut self.buf) {
                return Ok(Some(v));
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => bail!("telefonen stängde anslutningen"),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Svaret på kommandot `command`.
    fn ask(&mut self, command: &str) -> anyhow::Result<String> {
        self.send(command, "")?;
        let until = Instant::now() + Duration::from_secs(5);
        while let Some(m) = self.next(until)? {
            if m["response"] == true {
                return Ok(m["data"].as_str().unwrap_or_default().to_string());
            }
        }
        bail!("telefonen svarade inte på {command}")
    }
}

fn print(v: &Value) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{v}").and_then(|()| out.flush());
}

/// Inspelningen av det mottagna ljudet sedan `since`: den största, eftersom
/// baresip börjar en ny (som kan bli tom) om ljudet startas om i samtalet.
fn recording(dir: &str, since: SystemTime) -> Option<String> {
    std::fs::read_dir(format!("{dir}/rec"))
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with("-dec.wav"))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            (m.modified().ok()? >= since).then(|| (m.len(), e.path()))
        })
        .max()
        .map(|(_, p)| p.to_string_lossy().into_owned())
}

/// Ett samtal: `dial` = adressen att ringa, annars väntar telefonen på ett.
fn call(c: &Config, ctrl: &mut Ctrl) -> anyhow::Result<Leg> {
    let dial = (c.op == Op::Ring).then_some(c.uri.as_str());
    let since = SystemTime::now() - Duration::from_secs(1);
    let mut leg = Leg::default();
    let start = Instant::now();
    if let Some(uri) = dial {
        ctrl.send("hangup", "")?;
        std::thread::sleep(Duration::from_millis(200));
        ctrl.send("dial", uri)?;
    }
    print(&json!({"ready": true}));
    let mut established: Option<Instant> = None;
    let mut hung_up = false;
    loop {
        let limit = match established {
            None if dial.is_some() => start + ANSWER_WAIT,
            None => start + ANSWER_WAIT + Duration::from_secs(5),
            Some(e) if dial.is_some() && !hung_up => e + Duration::from_secs(c.seconds.into()),
            Some(e) => e + Duration::from_secs(u64::from(c.seconds) + 10),
        };
        let Some(m) = ctrl.next(limit)? else {
            if established.is_some() && dial.is_some() && !hung_up {
                ctrl.send("hangup", "")?;
                hung_up = true;
                continue;
            }
            if established.is_none() {
                ctrl.send("hangup", "")?;
                leg.error = Some("inget svar".into());
            }
            break;
        };
        match m["type"].as_str().unwrap_or_default() {
            "CALL_RINGING" | "CALL_INCOMING" => print(&json!({"progress": "ringer"})),
            "CALL_ESTABLISHED" if established.is_none() => {
                established = Some(Instant::now());
                leg.answered = true;
                leg.setup_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
                print(&json!({"progress": "i samtal"}));
            }
            "CALL_RTCP" => add_rtcp(&mut leg, &m),
            "CALL_CLOSED" => {
                if established.is_none() {
                    let why = m["param"].as_str().unwrap_or_default();
                    leg.error = Some(if why.is_empty() {
                        "samtalet kopplades inte".into()
                    } else {
                        why.chars().take(120).collect()
                    });
                }
                break;
            }
            _ => {}
        }
    }
    if let Some(e) = established {
        leg.seconds = e.elapsed().as_secs_f64();
        // Filen får sitt huvud när samtalet har stängts.
        std::thread::sleep(Duration::from_millis(700));
        leg.recording = recording(&c.dir, since);
    }
    Ok(leg)
}

/// `natlabb telefon-agent`.
pub fn main() -> anyhow::Result<()> {
    crate::trafik::agent::drop_privileges()?;
    let c: Config = crate::trafik::agent::parse(&crate::trafik::agent::config_line()?)?;
    c.check()?;
    let mut ctrl = Ctrl::connect()?;
    match c.op {
        Op::Status => {
            let reg = ctrl.ask("reginfo")?;
            let calls = ctrl.ask("listcalls")?;
            print(&json!({ "state": state_of(&reg, &calls) }));
        }
        Op::Ring | Op::Lyssna => {
            let leg = call(&c, &mut ctrl)?;
            print(&json!({ "leg": leg }));
        }
    }
    Ok(())
}
