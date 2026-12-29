//! Vad en SSH-session får ändra: sin egen enhet, och för en switch dess
//! router `namn-l3`. Kommandotabellen begränsar redan, men det litar vi inte
//! på: den nya ritningen jämförs med den gamla.

use std::collections::{BTreeSet, HashSet};

use crate::l3switch;
use crate::model::{LinkId, NodeId, Topology};

const DENIED: &str = "Ändringen rör andra enheter än den du är inloggad på.";

/// Får en session på `device` gå från `old` till `new`?
pub fn check(old: &Topology, new: &Topology, device: NodeId) -> Result<(), String> {
    let mut own: HashSet<NodeId> = [device].into();
    own.extend(l3switch::router_of(old, device));
    own.extend(l3switch::router_of(new, device));
    // Allt utom enheterna och kablarna måste vara orört.
    let rest = |t: &Topology| {
        let mut t = t.clone();
        t.nodes.clear();
        t.links.clear();
        t.next_id = 0;
        t
    };
    if rest(old) != rest(new) {
        return Err(DENIED.into());
    }
    let ids: BTreeSet<NodeId> = old.nodes.iter().chain(&new.nodes).map(|n| n.id).collect();
    for id in ids.into_iter().filter(|id| !own.contains(id)) {
        if old.node(id) != new.node(id) {
            return Err(DENIED.into());
        }
    }
    let ids: BTreeSet<LinkId> = old.links.iter().chain(&new.links).map(|l| l.id).collect();
    for id in ids {
        let (a, b) = (old.link(id), new.link(id));
        if a == b {
            continue;
        }
        let touches = |l: &crate::model::Link| own.contains(&l.a.node) || own.contains(&l.b.node);
        let inside = |l: &crate::model::Link| own.contains(&l.a.node) && own.contains(&l.b.node);
        match (a, b) {
            // Kabeln till den egna routern får komma och gå; andra kablar inte.
            (Some(l), None) | (None, Some(l)) if inside(l) => {}
            (Some(a), Some(b)) if touches(a) && a.a.node == b.a.node && a.b.node == b.b.node => {
                // Den andra enhetens ände får inte ändras.
                if (!own.contains(&a.a.node) && a.a != b.a) || (!own.contains(&a.b.node) && a.b != b.b) {
                    return Err(DENIED.into());
                }
            }
            _ => return Err(DENIED.into()),
        }
    }
    Ok(())
}

/// Ger ändringen ett fel som ritningen inte redan hade?
pub fn new_errors(old: &Topology, new: &Topology) -> bool {
    let errors = |t: &Topology| -> BTreeSet<String> {
        crate::validate::validate(t)
            .into_iter()
            .filter(|p| p.severity == crate::validate::Severity::Error)
            .map(|p| p.message)
            .collect()
    };
    !errors(new).is_subset(&errors(old))
}

/// Varför ändringen måste godkännas i fönstret, om den måste det.
pub fn needs_approval(
    old: &Topology,
    new: &Topology,
    built: Option<&Topology>,
    device: NodeId,
    opts: &crate::plan::PlanOptions,
) -> Option<&'static str> {
    let exposed = |t: &Topology| super::exposed(t, &crate::samtid::reach::reach(t), device);
    // Samma regel som för gäster i en delad ritning, åt båda hållen.
    if exposed(old) || exposed(new) || crate::samtid::reach::check(old, new).is_err() {
        return Some("Enheten sitter i ett nät som når datorns riktiga nät.");
    }
    let built = built?;
    if built
        .node(device)
        .is_some_and(|_| super::exposed(built, &crate::samtid::reach::reach(built), device))
    {
        return Some("Enheten sitter i ett nät som når datorns riktiga nät.");
    }
    let preview = crate::preview::preview(Some(built), new, opts, None, None);
    preview
        .max_host_risk()
        .is_some_and(|l| l >= crate::preview::RiskLevel::Warning)
        .then_some("Ändringen kan påverka datorns nät.")
}
