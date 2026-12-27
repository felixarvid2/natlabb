//! Läget som agenterna skriver, läst och formaterat.

use super::agent::State;
use crate::i18n::{tr, trf, trl};

/// En medlems läge.
#[derive(Clone, Debug, PartialEq, Default, serde::Serialize)]
pub struct Live {
    pub state: State,
    pub log: Vec<String>,
}

/// Tolkar utskriften från [`super::show_argv`]. `None` utan läge.
pub fn parse(out: &str) -> Option<Live> {
    let (json, log) = out.split_once("--- logg ---").unwrap_or((out, ""));
    let state: State = serde_json::from_str(json.trim()).ok()?;
    Some(Live {
        state,
        log: log
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect(),
    })
}

/// Logg-raden på valt språk.
pub fn log_line(line: &str) -> String {
    match line.split_once(' ') {
        Some((time, text)) => format!("{time} {}", trl(text)),
        None => line.to_string(),
    }
}

/// Läget som text, för kommandoraden och `natlabb sdwan`.
pub fn text(live: &Live) -> String {
    let mut s = trf(format!("SD-WAN på {}", live.state.node));
    s.push('\n');
    s.push_str(&format!(
        "{:<12} {:<12} {:>9} {:>9} {:>8} {:>5}\n",
        tr("Motpart"),
        tr("Underlag"),
        tr("Fördr."),
        tr("Jitter"),
        tr("Förlust"),
        "MOS"
    ));
    for p in &live.state.peers {
        for t in &p.tunnels {
            let m = t.metrics;
            let (lat, jit) = if m.dead {
                ("-".to_string(), "-".to_string())
            } else {
                (format!("{:.1} ms", m.latency), format!("{:.1} ms", m.jitter))
            };
            s.push_str(&format!(
                "{:<12} {:<12} {:>9} {:>9} {:>7.0}% {:>5.1}\n",
                p.name, t.colour, lat, jit, m.loss, t.mos
            ));
        }
    }
    s.push('\n');
    s.push_str(tr("Vald väg per klass:"));
    s.push('\n');
    for p in &live.state.paths {
        s.push_str(&format!(
            "  {:<16} {} {:<12} {}\n",
            trl(&p.class),
            tr("mot"),
            p.peer,
            p.colours.join(" + ")
        ));
    }
    if !live.log.is_empty() {
        s.push('\n');
        s.push_str(tr("Byten:"));
        s.push('\n');
        for l in &live.log {
            s.push_str(&format!("  {}\n", log_line(l)));
        }
    }
    s
}
