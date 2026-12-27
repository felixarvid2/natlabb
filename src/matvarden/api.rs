//! Frågor till Prometheus API. `natlabb matvarden-api PORT SÖKVÄG` körs i
//! Prometheus-nodens namnrymd, hämtar `http://127.0.0.1:PORT/SÖKVÄG` och
//! skriver svaret. Bara läsande adresser godtas.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::Value;

use crate::model::{NodeId, Topology};

/// Underkommandot.
pub const COMMAND: &str = "matvarden-api";
/// Längsta frågan (tecken, före kodningen).
pub const QUERY_MAX: usize = 1000;
/// Största svaret som läses.
const ANSWER_MAX: u64 = 4 * 1024 * 1024;

/// Procentkodar allt utom de tecken som aldrig behöver det.
pub fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// Får sökvägen frågas? Bara de läsande delarna av API:t och kodade tecken.
pub fn path_ok(p: &str) -> bool {
    let base = p.split('?').next().unwrap_or_default();
    matches!(
        base,
        "/api/v1/query" | "/api/v1/query_range" | "/api/v1/alerts" | "/api/v1/targets"
    ) && p.len() <= 4000
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '?' | '&' | '=' | '%' | '-' | '.' | '_'))
}

pub fn args_ok(args: &[String]) -> bool {
    matches!(args, [port, path]
        if port.parse::<u16>().is_ok_and(|p| p > 0 && p.to_string() == *port) && path_ok(path))
}

/// Svaret utan HTTP-huvudet, och statusen.
fn body(response: &str) -> Option<(u16, String)> {
    let (head, rest) = response.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    let chunked = head.lines().any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if !chunked {
        return Some((status, rest.to_string()));
    }
    let mut out = Vec::new();
    let mut r = rest.as_bytes();
    loop {
        let end = r.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&r[..end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            break;
        }
        out.extend_from_slice(r.get(end + 2..end + 2 + size)?);
        r = r.get(end + 4 + size..)?;
    }
    Some((status, String::from_utf8_lossy(&out).into_owned()))
}

/// Hämtar `path` från Prometheus på den här namnrymdens `port`.
pub fn get(port: u16, path: &str) -> anyhow::Result<String> {
    let limit = Duration::from_secs(10);
    let at = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut s = TcpStream::connect_timeout(&at, limit).context("Prometheus svarar inte. Kör den?")?;
    s.set_read_timeout(Some(limit))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    s.take(ANSWER_MAX).read_to_end(&mut raw)?;
    let (status, text) = body(&String::from_utf8_lossy(&raw)).context("obegripligt svar")?;
    // 400 och 422 bär felet i frågan, som JSON.
    if !matches!(status, 200 | 400 | 422 | 503) {
        bail!("Prometheus svarade {status}");
    }
    Ok(text)
}

/// `natlabb matvarden-api PORT SÖKVÄG`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    if !args_ok(args) {
        bail!("användning: matvarden-api PORT SÖKVÄG");
    }
    let port: u16 = args[0].parse()?;
    // SAFETY: anropet rör inget minne.
    if unsafe { libc::geteuid() } == 0 {
        crate::trafik::agent::drop_privileges()?;
    }
    println!("{}", get(port, &args[1])?);
    Ok(())
}

/// argv (utan `ip netns exec`).
pub fn argv(port: u16, path: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.into(),
        port.to_string(),
        path.to_string(),
    ]
}

pub fn query_path(query: &str) -> String {
    format!("/api/v1/query?query={}", encode(query))
}

/// `minutes` bakåt från `now`, med ungefär 120 punkter.
pub fn range_path(query: &str, now: u64, minutes: u32) -> String {
    let secs = u64::from(minutes.clamp(1, 1440)) * 60;
    format!(
        "/api/v1/query_range?query={}&start={}&end={now}&step={}",
        encode(query),
        now.saturating_sub(secs),
        (secs / 120).max(2)
    )
}

/// En tidsserie ur ett svar.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Series {
    /// Etiketterna, utom `__name__` och `job`.
    pub labels: Vec<(String, String)>,
    /// (tid i sekunder, värde).
    pub points: Vec<(f64, f64)>,
}

impl Series {
    /// Namnet i förklaringen: `r1 eth0`.
    pub fn name(&self) -> String {
        let get = |k: &str| self.labels.iter().find(|l| l.0 == k).map(|l| l.1.as_str());
        let mut parts: Vec<&str> = [
            "enhet",
            "interface",
            "neighbour",
            "service",
            "state",
            "family",
            "probe",
            "target",
            "alertname",
        ]
        .iter()
        .filter_map(|k| get(k))
        .collect();
        if parts.is_empty() {
            parts.extend(get("instance"));
        }
        if parts.is_empty() {
            "värdet".into()
        } else {
            parts.join(" ")
        }
    }

    pub fn last(&self) -> Option<f64> {
        self.points.last().map(|p| p.1)
    }
}

fn error_of(v: &Value) -> Option<String> {
    (v["status"] != "success").then(|| {
        v["error"]
            .as_str()
            .unwrap_or("Prometheus svarade inte som väntat")
            .chars()
            .take(400)
            .collect()
    })
}

fn labels(v: &Value) -> Vec<(String, String)> {
    v.as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| *k != "__name__" && *k != "job")
        .filter_map(|(k, v)| {
            let v: String = v
                .as_str()?
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            Some((k.clone(), v))
        })
        .collect()
}

fn point(v: &Value) -> Option<(f64, f64)> {
    Some((v.get(0)?.as_f64()?, v.get(1)?.as_str()?.parse().ok()?))
}

/// Tolkar svaret på en fråga (`query` eller `query_range`).
pub fn parse_series(text: &str) -> Result<Vec<Series>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|_| "Svaret går inte att läsa".to_string())?;
    if let Some(e) = error_of(&v) {
        return Err(e);
    }
    let data = &v["data"];
    if matches!(data["resultType"].as_str(), Some("scalar" | "string")) {
        return Ok(vec![Series {
            labels: Vec::new(),
            points: point(&data["result"]).into_iter().collect(),
        }]);
    }
    Ok(data["result"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| Series {
            labels: labels(&r["metric"]),
            points: match r["values"].as_array() {
                Some(list) => list
                    .iter()
                    .filter_map(point)
                    .filter(|p| p.1.is_finite())
                    .collect(),
                None => point(&r["value"]).into_iter().collect(),
            },
        })
        .collect())
}

/// Ett larm.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Alert {
    pub name: String,
    /// `firing` eller `pending`.
    pub state: String,
    /// Enheten det gäller.
    pub device: String,
    pub summary: String,
}

/// Tolkar `/api/v1/alerts`.
pub fn parse_alerts(text: &str) -> Result<Vec<Alert>, String> {
    let v: Value = serde_json::from_str(text.trim()).map_err(|_| "Svaret går inte att läsa".to_string())?;
    if let Some(e) = error_of(&v) {
        return Err(e);
    }
    let clean = |v: &Value| -> String {
        v.as_str()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect()
    };
    let mut out: Vec<Alert> = v["data"]["alerts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|a| Alert {
            name: clean(&a["labels"]["alertname"]),
            state: clean(&a["state"]),
            device: clean(&a["labels"]["enhet"]),
            summary: clean(&a["annotations"]["summary"]),
        })
        .collect();
    out.sort_by(|a, b| (&a.device, &a.name, &a.summary).cmp(&(&b.device, &b.name, &b.summary)));
    Ok(out)
}

/// De larm som gäller nu, med enhetens id när den finns i ritningen.
pub fn firing(t: &Topology, alerts: &[Alert]) -> Vec<(Option<NodeId>, String)> {
    alerts
        .iter()
        .filter(|a| a.state == "firing")
        .map(|a| {
            let id = t.nodes.iter().find(|n| n.name == a.device).map(|n| n.id);
            (id, format!("Larm: {}", a.summary))
        })
        .collect()
}

/// Ställer en fråga till Prometheus i det byggda nätet. `run` kör en argv och
/// ger utskriften. Fel när ingen Prometheus finns.
pub fn ask(
    t: &Topology,
    path: &str,
    run: &dyn Fn(Vec<String>) -> Result<String, String>,
) -> Result<String, String> {
    let (id, index) = *super::servers(t)
        .first()
        .ok_or("Det finns ingen Prometheus i ritningen.")?;
    let n = t.node(id).ok_or("Det finns ingen Prometheus i ritningen.")?;
    let port = crate::services::port(&n.ns.services[index]);
    run(crate::services::in_ns(n, argv(port, path)))
}
