//! Vägen genom en åtkomstgateway: klienten till gatewayen (TLS), sedan en ny
//! anslutning till backenden, med gatewayens beslut enligt ritningen.

use super::*;
use crate::zerotrust::{self, Decision};

/// Är `to` namnet (eller DNS-namnet) på ett publicerat program? Ger då hela
/// vägen. Annars `None`.
pub(super) fn trace(
    t: &Topology,
    from: NodeId,
    to: &str,
    live: Option<&LiveState>,
) -> Option<Result<Trace>> {
    let wanted = to.trim().trim_end_matches('.').to_ascii_lowercase();
    for (gw, i) in zerotrust::gateways(t) {
        let c = zerotrust::config_of(&gw.ns.services[i]);
        let Some(app) = zerotrust::apps(&c).into_iter().find(|a| {
            zerotrust::dns_of(a).as_deref() == Some(wanted.as_str()) || a.name.to_ascii_lowercase() == wanted
        }) else {
            continue;
        };
        if gw.id == from {
            return None;
        }
        let decision = zerotrust::identities(t, &c)
            .into_iter()
            .find(|(_, d)| d.id == from)
            .map_or_else(
                || Decision {
                    allowed: false,
                    reason: "inget certifikat".into(),
                },
                |(u, _)| zerotrust::decide(t, &c, u, from, app, Some(zerotrust::hour_now())),
            );
        return Some(join(t, from, gw.id, app, decision, live));
    }
    None
}

fn join(
    t: &Topology,
    from: NodeId,
    gw: NodeId,
    app: &zerotrust::ZtApp,
    decision: Decision,
    live: Option<&LiveState>,
) -> Result<Trace> {
    let name = |id: NodeId| t.node(id).map(|n| n.name.clone()).unwrap_or_default();
    let mut a = trace_with(t, from, &name(gw), live, false)?;
    if a.outcome != Outcome::Reached {
        return Ok(a);
    }
    if !decision.allowed {
        let message = format!(
            "Åtkomstgatewayen {} nekar {} att öppna {}: {}.",
            name(gw),
            name(from),
            app.name,
            decision.reason
        );
        if let Some(h) = a.hops.last_mut() {
            h.note = format!("{}; TLS avslutas här, nekad: {}", h.note, decision.reason);
        }
        a.findings.insert(
            0,
            Finding {
                certainty: Certainty::Verified,
                problem: Problem::Other,
                node: Some(gw),
                link: None,
                message,
                evidence: Vec::new(),
                fix_text: "Ändra grupper, villkor eller certifikat i fönstret Zero trust.".into(),
                fix: Vec::new(),
            },
        );
        a.outcome = Outcome::Stopped { at: gw };
        return Ok(a);
    }
    let b = trace_with(t, gw, &name(app.backend), live, false)?;
    let mut rest = b.hops.into_iter();
    if let Some(last) = a.hops.last_mut() {
        last.note = format!(
            "{}; TLS avslutas här ({}), ny anslutning till {}",
            last.note,
            decision.reason,
            name(app.backend)
        );
        if let Some(first) = rest.next() {
            last.out_iface = first.out_iface;
            last.links = first.links;
        }
    }
    a.hops.extend(rest);
    a.findings.extend(b.findings);
    a.outcome = b.outcome;
    a.to_ip = b.to_ip;
    a.to_node = b.to_node;
    Ok(a)
}
