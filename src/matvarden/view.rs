//! Det kommandoraden, AI-verktyget och fönstret visar ur Prometheus.

use serde::Serialize;

use super::api::{self, Alert, Series};
use super::{QUESTIONS, fill};
use crate::model::Topology;

/// Svaret på en fråga, eller överblicken utan fråga.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Answer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    pub series: Vec<Series>,
    pub alerts: Vec<Alert>,
}

/// Utan fråga: larmen. Med `minutes`: en tidsserie, annars värdet nu.
pub fn read(
    t: &Topology,
    query: Option<&str>,
    minutes: Option<u32>,
    run: &dyn Fn(Vec<String>) -> Result<String, String>,
) -> Result<Answer, String> {
    let query = query.map(str::trim).filter(|q| !q.is_empty());
    let mut a = Answer {
        query: query.map(String::from),
        ..Answer::default()
    };
    let Some(q) = query else {
        a.alerts = api::parse_alerts(&api::ask(t, "/api/v1/alerts", run)?)?;
        return Ok(a);
    };
    if q.len() > api::QUERY_MAX {
        return Err(format!("Frågan är för lång (högst {} tecken).", api::QUERY_MAX));
    }
    let q = fill(q, "");
    let path = match minutes {
        None => api::query_path(&q),
        Some(m) => api::range_path(&q, now(), m),
    };
    a.series = api::parse_series(&api::ask(t, &path, run)?)?;
    Ok(a)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Ett värde med lagom många decimaler.
pub fn number(v: f64) -> String {
    let text = if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
    };
    if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        text
    }
}

/// Raderna i klartext.
pub fn lines(a: &Answer) -> Vec<String> {
    if a.query.is_none() {
        let mut out: Vec<String> = a
            .alerts
            .iter()
            .map(|x| format!("{} ({}): {}", x.name, x.state, x.summary))
            .collect();
        if out.is_empty() {
            out.push("Inga larm.".into());
        }
        out.push("Färdiga frågor:".into());
        out.extend(QUESTIONS.iter().map(|q| format!("  {}: {}", q.title, q.query)));
        return out;
    }
    if a.series.is_empty() {
        return vec!["Inga värden.".into()];
    }
    a.series
        .iter()
        .map(|s| match (s.points.len(), s.last()) {
            (_, None) => format!("{}: inga värden", s.name()),
            (1, Some(v)) => format!("{}: {}", s.name(), number(v)),
            (n, Some(v)) => {
                let max = s.points.iter().map(|p| p.1).fold(f64::MIN, f64::max);
                format!(
                    "{}: senast {}, högst {} ({n} punkter)",
                    s.name(),
                    number(v),
                    number(max)
                )
            }
        })
        .collect()
}
