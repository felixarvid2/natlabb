//! Vägen genom en webbrandvägg: klienten till brandväggen, sedan en ny
//! anslutning till webbservern bakom.

use super::*;

/// Är `to` en webbrandvägg (namnet)? Ger då vägen genom den.
pub(super) fn trace(t: &Topology, from: NodeId, to: &str, live: Option<&LiveState>) -> Option<Result<Trace>> {
    let (waf, i) = crate::waf::wafs(t)
        .into_iter()
        .find(|(n, _)| n.name == to.trim() && n.id != from)?;
    let server = waf.ns.services[i]
        .backends
        .iter()
        .find_map(|b| crate::waf::node_with(t, b.address.trim().parse().ok()?))
        .filter(|s| s.id != waf.id)?;
    Some(join(t, from, waf, server, live))
}

fn join(t: &Topology, from: NodeId, waf: &Node, server: &Node, live: Option<&LiveState>) -> Result<Trace> {
    let mut a = trace_with(t, from, &waf.name, live, false)?;
    if a.outcome != Outcome::Reached {
        return Ok(a);
    }
    let b = trace_with(t, waf.id, &server.name, live, false)?;
    let mut rest = b.hops.into_iter();
    if let Some(last) = a.hops.last_mut() {
        last.note = format!(
            "{}; webbrandväggen prövar begäran mot reglerna och öppnar en ny anslutning till {}",
            last.note, server.name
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
