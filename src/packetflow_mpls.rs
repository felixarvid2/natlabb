//! MPLS i paketflödet: etiketterna på ramen genom operatörens nät.
//!
//! `pathtrace` märker hoppen som går med etiketter. Här får ramarna på de
//! kablarna två etiketter (den yttre för vägen till den andra PE:n, den inre
//! för kundens VRF), och det läggs in steg där de sätts på och tas bort. LDP
//! delar ut numren först när nätet är byggt, så simuleringen skriver vad
//! etiketten är till för. En fångst visar numren.

use crate::model::{NodeId, Topology};
use crate::mpls::{INGRESS_NOTE, TRANSIT_NOTE};
use crate::packetflow::{Headers, Layer, Location, Step, StepKind};
use crate::pathtrace::Hop;

/// Etiketterna i simuleringen.
pub const TRANSPORT: &str = "yttre (vägen till PE)";
pub const VPN: &str = "inre (VRF)";
pub const ETH_MPLS: u16 = 0x8847;

/// Lägger etiketterna på stegen från `first`, som är vägen `hops`.
pub(crate) fn annotate(t: &Topology, hops: &[Hop], steps: &mut Vec<Step>, first: usize) {
    let name = |n: NodeId| t.node(n).map_or_else(String::new, |n| n.name.clone());
    let mut from = first;
    let mut inside = false;
    for (i, hop) in hops.iter().enumerate() {
        let ingress = hop.note.starts_with(INGRESS_NOTE);
        let transit = hop.note.starts_with(TRANSIT_NOTE);
        if !(ingress || transit) {
            if inside {
                // Den andra PE:n.
                let text = format!(
                    "{} tar bort VPN-etiketten, som pekar ut kundens VRF, och slår upp målet där.",
                    name(hop.node)
                );
                let at = steps[from..]
                    .iter()
                    .position(|s| s.at == Location::Node(hop.node))
                    .map_or(steps.len(), |p| from + p);
                let headers = steps[..at].last().map(|s| s.headers.clone()).unwrap_or_default();
                steps.insert(
                    at,
                    Step::new(StepKind::Mpls, Location::Node(hop.node), Layer::L3, headers, text),
                );
                inside = false;
            }
            continue;
        }
        inside = true;
        // Näst sista routern tar bort den yttre etiketten.
        let last = !hops.get(i + 1).is_some_and(|h| h.note.starts_with(TRANSIT_NOTE));
        let labels: &[&str] = if last { &[VPN] } else { &[TRANSPORT, VPN] };
        let on_wire = |s: &Step| {
            matches!(s.at, Location::Link { link, from_node, .. } if from_node == hop.node && hop.links.contains(&link))
                && s.headers.ip.is_some()
        };
        let sw_wire = |s: &Step| {
            matches!(s.at, Location::Link { link, .. } if hop.links.contains(&link)) && s.headers.ip.is_some()
        };
        let Some(at) = steps[from..].iter().position(on_wire).map(|p| from + p) else {
            continue;
        };
        for s in steps[at..].iter_mut().take_while(|s| {
            // Ramen går också genom switchar på vägen till nästa router.
            sw_wire(s) || !matches!(s.kind, StepKind::Route | StepKind::Deliver)
        }) {
            if sw_wire(s) {
                label(&mut s.headers, labels);
            }
        }
        if transit {
            for s in steps[from..at].iter_mut() {
                if s.kind == StepKind::Route && s.at == Location::Node(hop.node) {
                    s.text = format!(
                        "{} läser bara etiketten, inte IP-adresserna, byter MAC-adresser och minskar TTL.",
                        name(hop.node)
                    );
                }
            }
        }
        let n = name(hop.node);
        let text = match (ingress, last) {
            (true, false) => format!(
                "{n} hittar målet i VRF:en hos en annan PE och lägger på två etiketter: den yttre för vägen dit, den inre säger vilken VRF."
            ),
            (true, true) => format!(
                "{n} lägger på VPN-etiketten. Den andra PE:n är granne, så ingen yttre etikett behövs."
            ),
            (false, false) => format!("{n} byter den yttre etiketten mot nästa routers."),
            (false, true) => format!(
                "{n} tar bort den yttre etiketten (näst sista routern) och skickar vidare med VPN-etiketten."
            ),
        };
        let headers = steps[at].headers.clone();
        steps.insert(
            at,
            Step::new(StepKind::Mpls, Location::Node(hop.node), Layer::L3, headers, text),
        );
        from = at + 1;
    }
}

fn label(h: &mut Headers, labels: &[&str]) {
    h.mpls = labels.iter().map(|l| l.to_string()).collect();
    if let Some(e) = &mut h.eth {
        e.ethertype = ETH_MPLS;
    }
}

/// Etikettnumren i en rad från `tcpdump`, den yttre först.
pub(crate) fn labels_in(line: &str) -> Vec<String> {
    line.split("(label ")
        .skip(1)
        .filter_map(|p| p.split([',', ')']).next())
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
#[path = "packetflow_mpls/tests.rs"]
mod tests;
