//! `segment-routing mpls` under `router ospf`: Segment Routing i stället för LDP.

use super::*;

fn put(e: &Env, on: bool) -> R {
    let Some(mut m) = e.node().ns.routing.mpls.clone() else {
        return Err(
            "% Routern har inte MPLS. Slå på det i inspektorn (loopback och gränssnitt) först.".into(),
        );
    };
    if on == m.sr.is_some() {
        return text("");
    }
    m.sr = on.then(crate::sr::Sr::default);
    set_device(e, "mpls", json!(m))
}

pub(in crate::ios) fn segment_routing(e: &mut Env, _: &[String]) -> R {
    put(e, true)
}

pub(in crate::ios) fn no_segment_routing(e: &mut Env, _: &[String]) -> R {
    put(e, false)
}
