//! Följer vägen ett paket tar genom nätet och letar efter felet när det inte kommer fram.
//!
//! `trace` simulerar IPv4-vidarebefordran från en källnod mot en adress (eller
//! en nod) med modellen: källans adresser och rutter, lager 2-segmenten
//! (`addressing::segments`, med VLAN), gatewayer, routrars rutter och
//! vidarebefordran. Med ett `LiveState` (nätet är byggt) jämförs varje steg
//! också med verkligheten: gränssnitt som är nere, rutter som saknas i
//! kärnan, vidarebefordran avstängd, brandväggsregler. Svaret är vägen (för
//! att markera den i ritningen) och, om paketet stannar, var och varför.
//!
//! Varje fynd säger om det är **verifierat** (syns i modellen eller i det
//! avlästa tillståndet) eller en **hypotes** (rimlig förklaring som inte går
//! att bevisa härifrån, t.ex. att en brandväggsregel kan blockera). Fynd kan
//! ha ett förslag på åtgärd som ändringar (`control::Edit`), som användaren
//! godkänner innan de görs.

use anyhow::Result;

use crate::control::Edit;
use crate::inspect::LiveState;
use crate::model::{LinkId, NodeId, Topology};

/// Hur säkert ett fynd är.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Certainty {
    /// Syns i modellen eller i det avlästa tillståndet.
    Verified,
    /// En rimlig förklaring som inte går att bevisa härifrån.
    Hypothesis,
}

/// Sorts fel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Ingen adress på källan eller ett gränssnitt på vägen.
    NoAddress,
    /// Ingen rutt till målet (och ingen standardrutt).
    MissingRoute,
    /// Gatewayen finns inte i något anslutet nät, eller ingen svarar på den adressen.
    WrongGateway,
    /// Ett gränssnitt på vägen är nere (i modellen eller på riktigt).
    IfaceDown,
    /// Två ändar i samma segment har olika nätmask, eller adressen ligger i fel nät.
    WrongMask,
    /// VLAN stämmer inte (access-VLAN, trunk som saknar VLAN:et, subgränssnitt).
    VlanMismatch,
    /// En router på vägen vidarebefordrar inte (ip_forward = 0).
    ForwardingOff,
    /// Brandväggsregler i en namnrymd på vägen kan stoppa trafiken.
    Firewall,
    /// Ingen kabel/inget segment når målet.
    NoPath,
    /// Svarsvägen saknas (målet har ingen rutt tillbaka).
    NoReturnRoute,
    /// Nätet är inte byggt, eller skiljer sig från ritningen.
    NotBuilt,
    /// Annat.
    Other,
}

/// Ett fynd.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub certainty: Certainty,
    pub problem: Problem,
    pub node: Option<NodeId>,
    pub link: Option<LinkId>,
    /// Vad som är fel, på svenska, en eller två meningar.
    pub message: String,
    /// Underlaget: konkreta rader ur modellen eller tillståndet
    /// ("pc1: standardgateway 10.0.1.1, men eth0 har 10.0.2.10/24").
    pub evidence: Vec<String>,
    /// Förslag på åtgärd i klartext. Tom = inget förslag.
    pub fix_text: String,
    /// Förslaget som ändringar, om det går att uttrycka så.
    pub fix: Vec<Edit>,
}

/// Ett steg på vägen.
#[derive(Clone, Debug, PartialEq)]
pub struct Hop {
    pub node: NodeId,
    /// Gränssnittet paketet kom in på (tomt för källan).
    pub in_iface: String,
    /// Gränssnittet det går ut på (tomt för målet).
    pub out_iface: String,
    /// Kablar det passerar till nästa L3-nod (även via switchar).
    pub links: Vec<LinkId>,
    /// Kort beskrivning, t.ex. "rutt 10.0.2.0/24 via 10.0.1.2 (statisk)".
    pub note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// Paketet kommer fram (och svaret hittar tillbaka).
    Reached,
    /// Paketet stannar vid `at`.
    Stopped { at: NodeId },
}

/// Resultatet av `trace`.
#[derive(Clone, Debug, PartialEq)]
pub struct Trace {
    pub from: NodeId,
    pub to_ip: String,
    pub to_node: Option<NodeId>,
    pub hops: Vec<Hop>,
    pub outcome: Outcome,
    /// Fynd längs vägen, viktigast först.
    pub findings: Vec<Finding>,
    /// Om ett avläst tillstånd användes.
    pub live: bool,
}

/// Tolkar ett mål: ett nodnamn (första adressen på noden, eller VM-/Azure-gästens)
/// eller en IPv4-adress. Returnerar (adress, nod om den är känd).
pub fn resolve_target(t: &Topology, target: &str) -> Result<(String, Option<NodeId>)> {
    let _ = (t, target);
    todo!()
}

/// Följer vägen från `from` till `to` (nodnamn eller adress).
pub fn trace(t: &Topology, from: NodeId, to: &str, live: Option<&LiveState>) -> Result<Trace> {
    let _ = (t, from, to, live);
    todo!()
}

/// Letar efter fel i hela nätet (utan en särskild väg): gatewayer utanför
/// sitt nät, gränssnitt nere, olika nätmasker i ett segment, routrar utan
/// vidarebefordran, VLAN som inte möts, modell och verklighet som skiljer sig.
pub fn troubleshoot(t: &Topology, live: Option<&LiveState>) -> Vec<Finding> {
    let _ = (t, live);
    todo!()
}

/// Textrapport (svenska) av en väg och dess fynd, för loggen, urklipp och AI.
pub fn report(t: &Topology, trace: &Trace) -> String {
    let _ = (t, trace);
    todo!()
}

/// Textrapport av fynd från `troubleshoot`.
pub fn report_findings(t: &Topology, findings: &[Finding]) -> String {
    let _ = (t, findings);
    todo!()
}
