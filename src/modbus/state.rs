//! Läget i ett byggt styrnät: panelernas avläsningar (hämtade över labbets
//! nät), styrenheternas förbindelselogg och filtrets nekade anrop. Fönstret
//! Industrinät, `natlabb modbus` och AI-klienten använder samma funktioner.

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::modbus::agent::{Access, Answer, COMMAND, Reading};
use crate::modbus::device::{self, Role};
use crate::modbus::process::{self, Table};
use crate::modbus::{self, ProcessKind, proto};
use crate::model::{Node, Topology};
use crate::speedtest::Runner;

const TIMEOUT: Duration = Duration::from_secs(20);
/// Punkter i kurvan och rader i loggarna.
pub const HISTORY: usize = 60;
pub const LOG_ROWS: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct PlcState {
    pub name: String,
    pub process: ProcessKind,
    /// Panelen värdena kommer från. Tom = ingen panel läser styrenheten.
    pub hmi: String,
    /// Senaste avläsningen, `None` innan panelen har hunnit.
    pub reading: Option<Reading>,
    /// Huvudvärdet (nivå, hastighet eller temperatur) över tiden.
    pub history: Vec<u16>,
}

impl PlcState {
    /// Värdet i senaste avläsningen för registret `name`.
    pub fn value(&self, name: &str) -> Option<u16> {
        let r = self.reading.as_ref().filter(|r| r.error.is_empty())?;
        let reg = process::find(self.process, name)?;
        let list = match reg.table {
            Table::Coil => &r.coils,
            Table::Discrete => &r.discrete,
            Table::Holding => &r.holding,
            Table::Input => &r.input,
        };
        list.get(usize::from(reg.addr)).copied()
    }
}

/// Namnet på huvudvärdet.
pub fn main_register(kind: ProcessKind) -> &'static str {
    match kind {
        ProcessKind::Tank => "niva",
        ProcessKind::Band => "hastighet",
        ProcessKind::Varme => "temperatur",
    }
}

/// Ett anrop i en logg, med styrenhetens namn.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Entry {
    pub plc: String,
    /// Enheten med adressen, tom om den inte finns i ritningen.
    pub client: String,
    pub access: Access,
}

impl Entry {
    /// `12:00:01 hmi (10.0.0.1): skrev börvärde = 80`.
    pub fn text(&self, kind: ProcessKind) -> String {
        let a = &self.access;
        let table = match a.fc {
            1 | 5 | 15 => Some(Table::Coil),
            2 => Some(Table::Discrete),
            3 | 6 | 16 => Some(Table::Holding),
            4 => Some(Table::Input),
            _ => None,
        };
        let what = match table {
            Some(t) if a.count <= 1 => process::at(kind, t, a.addr)
                .map_or(format!("{} {}", t.label(), a.addr), |r| r.name.to_string()),
            Some(t) => format!(
                "{} {}-{}",
                t.label(),
                a.addr,
                u32::from(a.addr) + u32::from(a.count) - 1
            ),
            None => format!("funktion {}", a.fc),
        };
        let verb = if proto::is_write(a.fc) { "skrev" } else { "läste" };
        let values = if a.values.is_empty() {
            String::new()
        } else {
            format!(
                " = {}",
                a.values.iter().map(u16::to_string).collect::<Vec<_>>().join(",")
            )
        };
        let who = if self.client.is_empty() {
            a.ip.clone()
        } else {
            format!("{} ({})", self.client, a.ip)
        };
        let result = if a.code == 0 {
            String::new()
        } else {
            format!(
                ", nekat: felkod {:02} ({})",
                a.code,
                proto::exception_text(a.code)
            )
        };
        format!(
            "{:02}:{:02}:{:02} {who} {verb} {what}{values} i {}{result}",
            a.t / 3600 % 24,
            a.t / 60 % 60,
            a.t % 60,
            self.plc
        )
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub plcs: Vec<PlcState>,
    /// Anropen i styrenheterna, äldst först.
    pub log: Vec<Entry>,
    /// Det filtren har nekat, äldst först.
    pub denied: Vec<Entry>,
    pub problems: Vec<String>,
}

/// Enheten med adressen `ip`.
fn owner(t: &Topology, ip: &str) -> String {
    let Ok(ip) = ip.parse::<Ipv4Addr>() else {
        return String::new();
    };
    t.nodes
        .iter()
        .find(|n| crate::radius::addresses(t, n).contains(&ip))
        .map(|n| n.name.clone())
        .unwrap_or_default()
}

fn trim<T>(v: &mut Vec<T>, max: usize) {
    if v.len() > max {
        v.drain(..v.len() - max);
    }
}

/// Lägger in en panels logg.
pub fn fold_readings(hmi: &str, log: &str, out: &mut Report) {
    let readings: Vec<Reading> = log.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    for p in &mut out.plcs {
        if p.hmi != hmi {
            continue;
        }
        let mine: Vec<&Reading> = readings.iter().filter(|r| r.plc == p.name).collect();
        p.reading = mine.last().map(|r| (*r).clone());
        let kind = p.process;
        let reg = process::find(kind, main_register(kind)).map_or(0, |r| usize::from(r.addr));
        p.history = mine
            .iter()
            .filter(|r| r.error.is_empty())
            .filter_map(|r| r.input.get(reg).copied())
            .collect();
        trim(&mut p.history, HISTORY);
    }
}

/// Lägger in en styrenhets eller ett filters logg.
pub fn fold_log(t: &Topology, plc: &str, log: &str, out: &mut Vec<Entry>) {
    for line in log.lines() {
        let Ok(access) = serde_json::from_str::<Access>(line) else {
            continue;
        };
        let plc = if plc.is_empty() {
            access.plc.clone()
        } else {
            plc.to_string()
        };
        out.push(Entry {
            plc,
            client: owner(t, &access.ip),
            access,
        });
    }
    out.sort_by_key(|e| e.access.t);
    // Blir det för många tas de äldsta lyckade läsningarna bort först.
    let mut extra = out.len().saturating_sub(LOG_ROWS);
    out.retain(|e| {
        let read = e.access.code == 0 && !proto::is_write(e.access.fc);
        let drop = read && extra > 0;
        extra -= usize::from(drop);
        !drop
    });
    trim(out, LOG_ROWS);
}

fn tail(run: &Runner, node: &str, role: Role, lines: &str) -> Option<String> {
    let argv = ["tail", "-n", lines, &device::log_path(node, role)]
        .map(String::from)
        .to_vec();
    let o = run(&argv, TIMEOUT, &AtomicBool::new(false));
    o.ok().then_some(o.stdout)
}

fn running(run: &Runner, node: &str, role: Role) -> bool {
    let argv = ["pkill", "-0", "-F", &device::pid_path(node, role)]
        .map(String::from)
        .to_vec();
    run(&argv, TIMEOUT, &AtomicBool::new(false)).ok()
}

/// Det tomma läget: styrenheterna och vilken panel som läser var och en.
pub fn skeleton(t: &Topology) -> Report {
    Report {
        plcs: modbus::plcs(t)
            .into_iter()
            .map(|n| PlcState {
                name: n.name.clone(),
                process: n.ns.plc.as_ref().map(|c| c.process).unwrap_or_default(),
                hmi: modbus::hmis_for(t, &n.name)
                    .first()
                    .map(|h| h.name.clone())
                    .unwrap_or_default(),
                ..PlcState::default()
            })
            .collect(),
        ..Report::default()
    }
}

/// Läser läget i det byggda nätet.
pub fn read(run: &Runner, t: &Topology) -> Report {
    let mut out = skeleton(t);
    for n in &t.nodes {
        for role in device::roles(n) {
            if !running(run, &n.name, role) {
                out.problems.push(format!(
                    "{} på {} går inte. Bygg nätet igen.",
                    role.label(),
                    n.name
                ));
            }
            let lines = if role == Role::Hmi { "300" } else { "500" };
            let Some(text) = tail(run, &n.name, role, lines) else {
                continue;
            };
            match role {
                Role::Hmi => fold_readings(&n.name, &text, &mut out),
                Role::Plc => fold_log(t, &n.name, &text, &mut out.log),
                Role::Filter => fold_log(t, "", &text, &mut out.denied),
            }
        }
    }
    out
}

/// argv för ett anrop från enheten `from` (utan `ip netns exec`).
#[allow(clippy::too_many_arguments)]
pub fn request_argv(
    ip: Ipv4Addr,
    port: u16,
    unit: u8,
    table: Table,
    addr: u16,
    write: bool,
    value: &str,
) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.into(),
        "request".into(),
        ip.to_string(),
        port.to_string(),
        unit.to_string(),
        table.word().into(),
        addr.to_string(),
        if write { "skriv" } else { "las" }.into(),
        value.into(),
    ]
}

/// Ett anrop att göra från enheten `from`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub unit: u8,
    pub table: Table,
    pub addr: u16,
    /// `las` med ett antal, eller `skriv` med värden.
    pub values: Vec<u16>,
    pub count: u16,
}

impl Call {
    pub fn is_write(&self) -> bool {
        !self.values.is_empty()
    }

    fn value(&self) -> String {
        if self.is_write() {
            self.values
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",")
        } else {
            self.count.to_string()
        }
    }
}

/// Gör anropet i enhetens namnrymd: samma vanliga klient som panelen.
pub fn call(run: &Runner, from: &Node, c: &Call) -> Result<Answer, String> {
    let netns = from
        .netns()
        .ok_or_else(|| format!("{} har ingen egen namnrymd.", from.name))?;
    let mut argv = ["ip", "netns", "exec", netns].map(String::from).to_vec();
    argv.extend(request_argv(
        c.ip,
        c.port,
        c.unit,
        c.table,
        c.addr,
        c.is_write(),
        &c.value(),
    ));
    let o = run(&argv, TIMEOUT, &AtomicBool::new(false));
    if !o.ok() {
        let why = o.stderr.lines().last().unwrap_or("okänt fel").to_string();
        return Err(format!("Anropet kunde inte göras: {why}"));
    }
    serde_json::from_str(o.stdout.trim()).map_err(|_| "Anropet gav inget svar.".to_string())
}

/// Registret `word`: ett namn i kartan, eller `tabell:adress`.
pub fn register(kind: ProcessKind, word: &str) -> Result<(Table, u16), String> {
    if let Some(r) = process::find(kind, word) {
        return Ok((r.table, r.addr));
    }
    word.split_once(':')
        .and_then(|(t, a)| Some((Table::from_word(t)?, a.parse().ok()?)))
        .ok_or_else(|| {
            let names: Vec<&str> = process::registers(kind).iter().map(|r| r.name).collect();
            format!(
                "Okänt register {word}. Skriv ett namn ({}) eller tabell:adress, till exempel holding:0.",
                names.join(", ")
            )
        })
}

/// Anropet från `from` till `target` (en styrenhet eller ett filter, namn eller
/// adress). Bara till enheter i ritningen.
pub fn resolve(
    t: &Topology,
    from: &str,
    target: &str,
    register_word: &str,
    values: &[u16],
    count: u16,
    port: Option<u16>,
) -> Result<(Call, ProcessKind), String> {
    let node = modbus::by_name(t, from).ok_or_else(|| format!("Det finns ingen enhet som heter {from}."))?;
    let (server, ip) = match target.parse::<Ipv4Addr>() {
        Ok(ip) => (
            t.nodes
                .iter()
                .find(|n| crate::radius::addresses(t, n).contains(&ip))
                .ok_or_else(|| format!("Adressen {ip} finns inte i ritningen."))?,
            ip,
        ),
        Err(_) => {
            let n = modbus::by_name(t, target)
                .ok_or_else(|| format!("Det finns ingen enhet som heter {target}."))?;
            let ip = modbus::address_for(t, node, n).ok_or_else(|| format!("{target} har ingen adress."))?;
            (n, ip)
        }
    };
    let (plc, port) = if let Some(c) = &server.ns.plc {
        (c, port.unwrap_or(c.port()))
    } else if let Some(f) = &server.ns.modbus_filter {
        let route = f
            .targets
            .iter()
            .find(|x| port.is_none_or(|p| p == x.port))
            .ok_or_else(|| format!("Filtret på {} har ingen sådan port.", server.name))?;
        let plc = modbus::by_name(t, &route.plc)
            .and_then(|n| n.ns.plc.as_ref())
            .ok_or_else(|| format!("Det finns ingen styrenhet {}.", route.plc))?;
        (plc, route.port)
    } else {
        return Err(format!(
            "{} är varken en styrenhet eller ett Modbusfilter.",
            server.name
        ));
    };
    let (table, addr) = register(plc.process, register_word)?;
    if !values.is_empty() && !table.writable() {
        return Err(format!("Registret {register_word} går bara att läsa."));
    }
    Ok((
        Call {
            ip,
            port,
            unit: plc.unit(),
            table,
            addr,
            values: values.to_vec(),
            count,
        },
        plc.process,
    ))
}

/// Skriver `value` i registret `name` i styrenheten `plc`, från panelen `hmi`
/// (tom = den som läser den).
pub fn write(run: &Runner, t: &Topology, hmi: &str, plc: &str, name: &str, value: u16) -> Result<(), String> {
    let hmi = if hmi.is_empty() {
        modbus::hmis_for(t, plc)
            .first()
            .map(|n| n.name.clone())
            .ok_or_else(|| format!("Ingen operatörspanel läser {plc}."))?
    } else {
        hmi.to_string()
    };
    let node = modbus::by_name(t, &hmi).ok_or_else(|| format!("Det finns ingen enhet som heter {hmi}."))?;
    let x = modbus::hmi_targets(t, node)
        .into_iter()
        .find(|x| x.name == plc)
        .ok_or_else(|| format!("{hmi} läser inte {plc}."))?;
    let (table, addr) = register(x.process, name)?;
    if !table.writable() {
        return Err(format!("Registret {name} går bara att läsa."));
    }
    let answer = call(
        run,
        node,
        &Call {
            ip: x.ip,
            port: x.port,
            unit: x.unit,
            table,
            addr,
            values: vec![value],
            count: 1,
        },
    )?;
    if answer.ok {
        Ok(())
    } else {
        Err(format!("Skrivningen gick inte: {}", answer.error))
    }
}

impl Report {
    pub fn lines(&self) -> Vec<String> {
        let mut out = self.problems.clone();
        for p in &self.plcs {
            let head = format!("{} ({})", p.name, p.process.label());
            match &p.reading {
                None if p.hmi.is_empty() => out.push(format!("{head}: ingen operatörspanel läser den.")),
                None => out.push(format!("{head}: inget värde än.")),
                Some(r) if !r.error.is_empty() => {
                    out.push(format!("{head}: {} når den inte ({}).", p.hmi, r.error));
                }
                Some(_) => {
                    let values: Vec<String> = process::registers(p.process)
                        .iter()
                        .filter_map(|reg| Some(format!("{} {}", reg.name, p.value(reg.name)?)))
                        .collect();
                    out.push(format!("{head}, via {}: {}", p.hmi, values.join(", ")));
                }
            }
        }
        if self.plcs.is_empty() {
            out.push("Inga styrenheter i nätet.".into());
        }
        out
    }
}
