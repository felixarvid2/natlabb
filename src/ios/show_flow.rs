//! `show ip flow export`, `show ip cache flow` och `show flow top`.

use super::*;
use crate::flode::{self, Snapshot, view};

/// Sammanställningen ur insamlaren, för flöden som `exporter` har sett.
fn collected(e: &Env, own: bool, render: impl FnOnce(view::Summary) -> Vec<String> + Send + 'static) -> R {
    let l = live(e)?;
    let (id, index) = *flode::collectors(&l.t)
        .first()
        .ok_or("% Det finns ingen flödesinsamlare i det byggda nätet.")?;
    let collector = l.t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    show(vec![flode::read_argv(&collector, index)], move |out| {
        let snapshot =
            Snapshot::parse(get(out, 0)?).ok_or("% Insamlaren har inte skrivit klart, prova igen.")?;
        let filter = view::Filter {
            minutes: 5,
            node: None,
            exporter: own.then_some(l.n.id),
        };
        Ok(render(view::summarize(&l.t, &snapshot, filter)).join("\n"))
    })
}

pub(in crate::ios) fn cache(e: &mut Env, _: &[String]) -> R {
    collected(e, true, |s| {
        if s.flows.is_empty() {
            return vec![trl("Inga flöden från enheten de senaste 5 minuterna.").into_owned()];
        }
        view::flow_lines(&s, 40)
    })
}

pub(in crate::ios) fn top(e: &mut Env, _: &[String]) -> R {
    collected(e, false, |s| view::lines(&s))
}

pub(in crate::ios) fn export(e: &mut Env, _: &[String]) -> R {
    let l = live(e)?;
    let Some(setup) = flode::setup(&l.t, &l.n) else {
        return text("Flödesexport är inte påslagen i det byggda nätet.");
    };
    let Some(f) = l.n.flow_export.clone() else {
        return text("Flödesexport är inte påslagen i det byggda nätet.");
    };
    let collector = l.t.node(f.collector).map(|n| n.name.clone()).unwrap_or_default();
    let target = flode::collector_address(&l.t, l.n.id, &f)
        .map(|a| a.to_string())
        .unwrap_or_default();
    let head = vec![
        format!(
            "Flow export {} is enabled",
            if setup.ovs.is_some() {
                "sFlow v5"
            } else {
                f.version.label()
            }
        ),
        format!(
            "  Destination: {collector} ({target}), UDP {}",
            if setup.ovs.is_some() {
                flode::SFLOW_PORT
            } else {
                flode::NETFLOW_PORT
            }
        ),
        format!(
            "  Active timeout: {} s, inactive: {} s",
            f.active_secs, f.inactive_secs
        ),
        format!("  Interfaces: {}", flode::interfaces(&l.t, &l.n, &f).join(", ")),
    ];
    if setup.ovs.is_some() {
        return text(head.join("\n"));
    }
    let argv = vec!["cat".to_string(), flode::status_file(&l.n.name)];
    show(vec![argv], move |out| {
        let s: flode::export::Status =
            serde_json::from_str(get(out, 0)?).map_err(|_| "% Kunde inte läsa.")?;
        let mut rows = head;
        rows.push(format!(
            "  {} paket, {} flöden, {} datagram, {} fel, {} tappade",
            s.packets, s.flows, s.datagrams, s.errors, s.drops
        ));
        if !s.last_error.is_empty() {
            rows.push(format!("  {}", s.last_error));
        }
        Ok(rows.join("\n"))
    })
}
