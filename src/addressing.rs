//! Automatiska adresser för nybörjare: varje L2-segment (allt som hänger
//! ihop via switchar och bryggor) får ett eget nät, routrar får `.1` och
//! datorer och VM:ar får nästa lediga adress och routern som gateway.

use crate::model::{LinkId, NodeId, Topology};

/// Ett L2-segment: kabeländar (länk, nod) med L3 på samma switchnät.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub ends: Vec<(LinkId, NodeId)>,
    /// Nätet segmentet redan använder (från en befintlig adress), t.ex. `192.168.1.0/24`.
    pub subnet: Option<String>,
}

pub fn segments(_t: &Topology) -> Vec<Segment> {
    todo!()
}

/// Föreslår en adress (med prefix) för `node`s ände av `link`.
pub fn suggest(_t: &Topology, _link: LinkId, _node: NodeId) -> Option<String> {
    todo!()
}

/// Ger alla L3-gränssnitt utan adress en adress, och datorer/VM:ar utan
/// gateway routerns adress i segmentet. Returnerar en beskrivning per ändring
/// (på svenska, t.ex. "pc1 eth0: 192.168.1.10/24").
pub fn auto_address(_t: &mut Topology) -> Vec<String> {
    todo!()
}
