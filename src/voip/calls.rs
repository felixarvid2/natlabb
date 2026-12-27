//! Samtal i ett byggt nät: ring från en telefon till en annan (eller till ett
//! testnummer), mät kvaliteten och läs växelns samtalslista. Fönstret
//! Telefoni, `natlabb ring` och AI-klienten använder samma funktioner.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::agent::{Config, Leg, Op, SECONDS_MAX, SECONDS_MIN, State, dialable};
use super::{ECHO_NUMBER, TALK_NUMBER, pbx_of, phone, phone_of};
use crate::model::{Node, ServiceKind, Topology};
use crate::speedtest::{Runner, num};
use crate::trafik::metrics::{mos, mos_word, r_factor};
use crate::trafik::run::LineRunner;

/// Standardlängden för ett samtal.
pub const SECONDS_DEFAULT: u32 = 10;

/// Kvaliteten åt ett håll.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Direction {
    /// Den som pratar och den som lyssnar.
    pub from: String,
    pub to: String,
    pub loss_percent: f64,
    pub jitter_ms: f64,
    pub rtt_ms: f64,
    pub r: f64,
    pub mos: f64,
    /// Det som kom fram, inspelat hos lyssnaren.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct CallReport {
    pub from: String,
    /// Telefonens namn eller testnumrets.
    pub to: String,
    pub number: String,
    pub answered: bool,
    pub seconds: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directions: Vec<Direction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl CallReport {
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![if self.answered {
            format!(
                "Samtal från {} till {} ({}): {} s, svar efter {} ms",
                self.from,
                self.to,
                self.number,
                num(self.seconds),
                num(self.setup_ms.unwrap_or(0.0))
            )
        } else {
            format!(
                "Samtalet från {} till {} ({}) kom inte fram: {}",
                self.from,
                self.to,
                self.number,
                self.error.as_deref().unwrap_or("inget svar")
            )
        }];
        for d in &self.directions {
            out.push(format!(
                "{} till {}: {} % förlust, jitter {} ms, tur och retur {} ms, MOS {} ({}), R {}",
                d.from,
                d.to,
                num(d.loss_percent),
                num(d.jitter_ms),
                num(d.rtt_ms),
                num(d.mos),
                mos_word(d.mos),
                num(d.r)
            ));
            if let Some(r) = &d.recording {
                out.push(format!("Ljudet hos {}: {r}", d.to));
            }
        }
        if self.answered && self.directions.is_empty() {
            out.push("Inga mätvärden. Ring minst 6 sekunder, så hinner telefonen få en rapport.".into());
        }
        out
    }
}

fn percent(lost: u64, expected: u64) -> f64 {
    if expected == 0 {
        0.0
    } else {
        (lost as f64 * 100.0 / expected as f64).min(100.0)
    }
}

fn direction(from: &str, to: &str, loss: f64, jitter: f64, rtt: f64, recording: Option<String>) -> Direction {
    let r = r_factor(rtt, jitter, loss);
    let round = |v: f64| (v * 100.0).round() / 100.0;
    Direction {
        from: from.into(),
        to: to.into(),
        loss_percent: round(loss),
        jitter_ms: round(jitter),
        rtt_ms: round(rtt),
        r: round(r),
        mos: round(mos(r)),
        recording,
    }
}

/// Kvaliteten åt båda hållen ur telefonernas mätningar. Förlusten räknas på
/// den sträcka som förlorat mest (den egna till växeln eller den från växeln),
/// och fördröjningen är båda sträckorna efter varandra.
pub fn directions(from: &str, to: &str, a: &Leg, b: Option<&Leg>) -> Vec<Direction> {
    let mut out = Vec::new();
    match b {
        Some(b) if a.rtcp || b.rtcp => {
            let rtt = a.rtt_ms + b.rtt_ms;
            for (speaker, listener, s, l) in [(from, to, a, b), (to, from, b, a)] {
                let loss = percent(l.lost_received, l.expected).max(percent(s.lost_sent, s.sent));
                out.push(direction(
                    speaker,
                    listener,
                    loss,
                    l.jitter_ms,
                    rtt,
                    l.recording.clone(),
                ));
            }
        }
        // Ett testnummer: växeln är andra änden, och bara uppringaren mäter.
        None if a.rtcp => {
            let loss = percent(a.lost_received, a.expected).max(percent(a.lost_sent, a.sent));
            out.push(direction(
                to,
                from,
                loss,
                a.jitter_ms,
                a.rtt_ms,
                a.recording.clone(),
            ));
        }
        _ => {}
    }
    out
}

/// En telefon efter namn eller nummer.
fn find_phone<'a>(t: &'a Topology, who: &str) -> Option<&'a Node> {
    t.nodes
        .iter()
        .find(|n| n.ns.phone.is_some() && n.name == who)
        .or_else(|| {
            t.nodes
                .iter()
                .find(|n| phone_of(n).is_some_and(|p| p.number == who))
        })
}

/// Vem som ringer vem: (telefonen, numret, namnet, växelns adress, motparten).
fn resolve<'a>(
    t: &'a Topology,
    from: &str,
    to: &str,
) -> Result<(&'a Node, String, String, std::net::Ipv4Addr, Option<&'a Node>), String> {
    let a = find_phone(t, from).ok_or_else(|| format!("Det finns ingen IP-telefon som heter {from}."))?;
    let (_, pbx) = pbx_of(t, a).ok_or_else(|| format!("{}: det finns ingen telefonväxel.", a.name))?;
    let to = to.trim();
    if let Some(b) = find_phone(t, to) {
        if b.id == a.id {
            return Err("En telefon kan inte ringa sig själv.".into());
        }
        let number = phone_of(b).map(|p| p.number.clone()).unwrap_or_default();
        return Ok((a, number, b.name.clone(), pbx, Some(b)));
    }
    if !dialable(to) {
        return Err(format!(
            "{to} är varken en telefon eller ett nummer. Ekotest är {ECHO_NUMBER}, taltest {TALK_NUMBER}."
        ));
    }
    let group = t.nodes.iter().any(|n| {
        n.ns.services
            .iter()
            .any(|s| s.kind == ServiceKind::Pbx && s.ring_group.trim() == to)
    });
    let name = match to {
        ECHO_NUMBER => "ekotest".to_string(),
        TALK_NUMBER => "taltest".to_string(),
        _ if group => "ringgruppen".to_string(),
        _ => to.to_string(),
    };
    Ok((a, to.to_string(), name, pbx, None))
}

/// Raden till agenten.
fn config(node: &str, op: Op, uri: String, seconds: u32) -> String {
    let c = Config {
        op,
        dir: phone::dir(node),
        uri,
        seconds,
    };
    format!("{}\n", serde_json::to_string(&c).unwrap_or_default())
}

pub fn agent_argv(ns: &str) -> Vec<String> {
    let exe = crate::rstpd::exe();
    ["ip", "netns", "exec", ns, &exe, super::agent::COMMAND]
        .map(String::from)
        .to_vec()
}

/// Kör agenten i telefonens namnrymd och ger varje JSON-rad till `line`.
fn agent(
    run: &LineRunner,
    node: &str,
    input: &str,
    seconds: u32,
    cancel: &AtomicBool,
    line: &mut dyn FnMut(Value),
) -> Result<(), String> {
    let timeout = Duration::from_secs(u64::from(seconds) + 60);
    let out = run(&agent_argv(node), input, timeout, cancel, &mut |l| {
        if let Ok(v) = serde_json::from_str::<Value>(l) {
            line(v);
        }
    });
    if out.code == Some(0) {
        Ok(())
    } else {
        let why = out
            .stderr
            .lines()
            .last()
            .unwrap_or("telefonen svarade inte")
            .to_string();
        Err(format!("{node}: {why}"))
    }
}

/// En telefons läge.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PhoneStatus {
    pub name: String,
    pub number: String,
    pub registered: bool,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl PhoneStatus {
    pub fn line(&self) -> String {
        match &self.error {
            Some(e) => format!("{} ({}): {e}", self.name, self.number),
            None => format!(
                "{} ({}): {}, {}",
                self.name,
                self.number,
                if self.registered {
                    "registrerad"
                } else {
                    "inte registrerad"
                },
                self.state
            ),
        }
    }
}

/// Alla telefoners läge.
pub fn status(run: &LineRunner, t: &Topology) -> Vec<PhoneStatus> {
    let never = AtomicBool::new(false);
    t.nodes
        .iter()
        .filter_map(|n| Some((n, phone_of(n)?)))
        .map(|(n, p)| {
            let mut state: Option<State> = None;
            let input = config(&n.name, Op::Status, String::new(), 0);
            let result = agent(run, &n.name, &input, 0, &never, &mut |v| {
                if let Ok(s) = serde_json::from_value(v["state"].clone()) {
                    state = Some(s);
                }
            });
            let state = state.unwrap_or_default();
            PhoneStatus {
                name: n.name.clone(),
                number: p.number.clone(),
                registered: state.registered,
                state: state.state,
                error: result.err(),
            }
        })
        .collect()
}

/// Ringer från `from` till `to` (telefonens namn eller nummer) i `seconds`
/// sekunder. `progress` får "ringer" och "i samtal".
pub fn ring(
    run: &LineRunner,
    t: &Topology,
    from: &str,
    to: &str,
    seconds: u32,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&str),
) -> Result<CallReport, String> {
    let t = super::effective(t);
    let t: &Topology = &t;
    if !(SECONDS_MIN..=SECONDS_MAX).contains(&seconds) {
        return Err(format!(
            "Tiden ska vara {SECONDS_MIN} till {SECONDS_MAX} sekunder."
        ));
    }
    let (a, number, name, pbx, b) = resolve(t, from, to)?;
    let dial = config(&a.name, Op::Ring, format!("sip:{number}@{pbx}"), seconds);
    let listener: Mutex<Option<Result<Leg, String>>> = Mutex::new(None);
    let caller = std::thread::scope(|scope| {
        let (ready, wait) = channel();
        if let Some(b) = b {
            let listen = config(&b.name, Op::Lyssna, String::new(), seconds);
            let slot = &listener;
            scope.spawn(move || {
                let mut leg = None;
                let result = agent(run, &b.name, &listen, seconds, cancel, &mut |v| {
                    if v["ready"] == true {
                        let _ = ready.send(());
                    }
                    if let Ok(l) = serde_json::from_value::<Leg>(v["leg"].clone()) {
                        leg = Some(l);
                    }
                });
                *slot.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(result.map(|()| leg.unwrap_or_default()));
            });
            // Lyssnaren ska vara ansluten innan det ringer.
            let _ = wait.recv_timeout(Duration::from_secs(10));
        }
        if cancel.load(Ordering::SeqCst) {
            return Err("Avbrutet.".to_string());
        }
        let mut leg = None;
        agent(run, &a.name, &dial, seconds, cancel, &mut |v| {
            if let Some(p) = v["progress"].as_str() {
                progress(p);
            }
            if let Ok(l) = serde_json::from_value::<Leg>(v["leg"].clone()) {
                leg = Some(l);
            }
        })?;
        leg.ok_or_else(|| format!("{}: telefonen gav inget svar.", a.name))
    })?;
    let listener = listener.into_inner().unwrap_or_else(|p| p.into_inner());
    let b_leg = match listener {
        Some(Ok(l)) => Some(l),
        Some(Err(e)) => return Err(e),
        None => None,
    };
    let to_name = b.map_or(name, |b| b.name.clone());
    Ok(CallReport {
        directions: directions(&a.name, &to_name, &caller, b_leg.as_ref()),
        from: a.name.clone(),
        to: to_name,
        number,
        answered: caller.answered,
        seconds: (caller.seconds * 10.0).round() / 10.0,
        setup_ms: caller.setup_ms.map(f64::round),
        error: caller.error,
    })
}

/// En rad i växelns samtalslista.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct CdrRow {
    pub from: String,
    pub to: String,
    pub start: String,
    pub seconds: u32,
    pub result: String,
}

/// En CSV-rad med citattecken (`""` i ett fält är ett citattecken).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                if let Some(f) = out.last_mut() {
                    f.push('"');
                }
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(String::new()),
            c => {
                if let Some(f) = out.last_mut() {
                    f.push(c);
                }
            }
        }
    }
    out
}

/// Tolkar `Master.csv`.
pub fn parse_cdr(text: &str) -> Vec<CdrRow> {
    text.lines()
        .filter_map(|l| {
            let f = csv_fields(l);
            // accountcode, src, dst, ... start (9), answer, end, duration, billsec, disposition
            (f.len() >= 15).then(|| CdrRow {
                from: f[1].clone(),
                to: f[2].clone(),
                start: f[9].clone(),
                seconds: f[13].parse().unwrap_or(0),
                result: match f[14].as_str() {
                    "ANSWERED" => "besvarat",
                    "NO ANSWER" => "inget svar",
                    "BUSY" => "upptaget",
                    _ => "misslyckat",
                }
                .into(),
            })
        })
        .collect()
}

/// Samtalslistan från alla växlar.
pub fn cdr(run: &Runner, t: &Topology) -> Vec<CdrRow> {
    let never = AtomicBool::new(false);
    let mut out = Vec::new();
    for n in &t.nodes {
        for (i, s) in n.ns.services.iter().enumerate() {
            if s.kind != ServiceKind::Pbx {
                continue;
            }
            let path = super::pbx::cdr_path(&crate::services::paths(&n.name, i).dir);
            let argv = ["tail", "-n", "200", &path].map(String::from).to_vec();
            let o = run(&argv, Duration::from_secs(15), &never);
            out.extend(parse_cdr(&o.stdout));
        }
    }
    out
}
