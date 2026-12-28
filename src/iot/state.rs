//! Läget i ett byggt IoT-nät, ur regelmotorns logg: vilka enheter som är uppe,
//! deras värden och de senaste meddelandena. Fönstret IoT, `natlabb iot` och
//! AI-klienten använder samma funktioner.

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::iot::{self, IotKind, broker};
use crate::model::Topology;
use crate::speedtest::Runner;

const TIMEOUT: Duration = Duration::from_secs(20);
/// Värden per enhet (för kurvan) och meddelanden i loggen.
pub const HISTORY: usize = 30;
pub const MESSAGES: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct DeviceState {
    pub name: String,
    pub broker: String,
    pub kind: IotKind,
    /// `None` = enheten har inte hörts av, eller mäklaren går inte.
    pub online: Option<bool>,
    /// Senaste värdet, t.ex. `21.4 °C` eller `on`.
    pub value: String,
    /// Sekunder sedan 1970 för värdet.
    #[serde(default)]
    pub time: u64,
    pub history: Vec<f64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub t: u64,
    pub topic: String,
    pub payload: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub devices: Vec<DeviceState>,
    /// Senaste meddelandena, äldst först.
    pub messages: Vec<Entry>,
    /// Mäklare som inte går att nå.
    pub problems: Vec<String>,
}

/// Värdet som ett tal för kurvan: tal, eller 1 för på, öppet och upplåst.
fn number(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| match v.as_str()? {
        "on" | "open" | "unlocked" => Some(1.0),
        "off" | "closed" | "locked" => Some(0.0),
        _ => None,
    })
}

fn shown(kind: IotKind, v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        _ => format!("{v} {}", kind.unit()).trim().to_string(),
    }
}

/// Lägger in en mäklares logg i rapporten.
pub fn fold(t: &Topology, broker_name: &str, log: &str, running: bool, out: &mut Report) {
    let Some(b) = t.nodes.iter().find(|n| n.name == broker_name) else {
        return;
    };
    let entries: Vec<Entry> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .collect();
    for n in iot::devices_of(t, b) {
        let kind = n.ns.iot.as_ref().map(|c| c.kind).unwrap_or_default();
        let (data, status) = (iot::data_topic(n), iot::status_topic(n));
        let mut d = DeviceState {
            name: n.name.clone(),
            broker: b.name.clone(),
            kind,
            ..DeviceState::default()
        };
        for e in &entries {
            if e.topic == status {
                d.online = Some(e.payload == "online");
            } else if e.topic == data
                && let Ok(json) = serde_json::from_str::<Value>(&e.payload)
                && let Some(v) = json.get(kind.field())
            {
                d.value = shown(kind, v);
                d.time = e.t;
                if let Some(x) = number(v) {
                    d.history.push(x);
                }
            }
        }
        if d.history.len() > HISTORY {
            d.history.drain(..d.history.len() - HISTORY);
        }
        if !running {
            d.online = None;
        }
        out.devices.push(d);
    }
    out.messages.extend(entries);
    out.messages.sort_by_key(|e| e.t);
    if out.messages.len() > MESSAGES {
        out.messages.drain(..out.messages.len() - MESSAGES);
    }
}

/// Läser läget från alla mäklare i det byggda nätet.
pub fn read(run: &Runner, t: &Topology) -> Report {
    let never = AtomicBool::new(false);
    let mut out = Report::default();
    for n in &t.nodes {
        let Some((i, _)) = iot::broker_service(n) else {
            continue;
        };
        let running = run(&crate::services::check_argv(n, i), TIMEOUT, &never).ok();
        let argv = ["tail", "-n", "2000", &broker::log_path(n, i)]
            .map(String::from)
            .to_vec();
        let o = run(&argv, TIMEOUT, &never);
        if !running || !o.ok() {
            out.problems
                .push(format!("Mäklaren {} går inte. Bygg nätet igen.", n.name));
        }
        fold(t, &n.name, &o.stdout, running, &mut out);
    }
    out
}

/// Skickar ett kommando till styrdonet `device` genom mäklaren.
pub fn send(run: &Runner, t: &Topology, device: &str, command: &str) -> Result<(), String> {
    let n = t
        .nodes
        .iter()
        .find(|n| n.ns.iot.is_some() && n.name == device)
        .ok_or_else(|| format!("Det finns ingen IoT-enhet som heter {device}."))?;
    let kind = n.ns.iot.as_ref().map(|c| c.kind).unwrap_or_default();
    if kind.is_sensor() {
        return Err(format!("{device} är en sensor och tar inga kommandon."));
    }
    if kind.state_after(command).is_none() {
        return Err(format!(
            "{device} förstår bara kommandona {}.",
            kind.commands().join(" och ")
        ));
    }
    let (b, i) = iot::broker_of(t, n)
        .and_then(|(b, _)| iot::broker_service(b).map(|(i, _)| (b, i)))
        .ok_or_else(|| format!("{device}: det finns ingen MQTT-mäklare."))?;
    let argv = broker::send_argv(b, i, &iot::command_topic(n), command);
    let o = run(&argv, TIMEOUT, &AtomicBool::new(false));
    if o.ok() {
        Ok(())
    } else {
        let why = o.stderr.lines().last().unwrap_or("okänt fel").to_string();
        Err(format!("Kommandot kunde inte skickas: {why}"))
    }
}

pub fn status_word(online: Option<bool>) -> &'static str {
    match online {
        Some(true) => "uppe",
        Some(false) => "nere",
        None => "okänt",
    }
}

impl Report {
    pub fn lines(&self) -> Vec<String> {
        let mut out = self.problems.clone();
        for d in &self.devices {
            out.push(format!(
                "{} ({}, {}): {}, {}",
                d.name,
                d.kind.label(),
                d.broker,
                status_word(d.online),
                if d.value.is_empty() {
                    "inget värde än"
                } else {
                    d.value.as_str()
                }
            ));
        }
        if self.devices.is_empty() {
            out.push("Inga IoT-enheter i nätet.".into());
        }
        out
    }
}
