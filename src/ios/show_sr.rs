//! `show segment-routing ...` och `show mpls forwarding-table`.

use super::*;
use crate::mpls;

/// Läget i det byggda nätet: nod-SID, LFIB och policyer.
fn read(e: &Env, render: impl FnOnce(&Live, mpls::Live) -> Vec<String> + Send + 'static, need_sr: bool) -> R {
    let l = live(e)?;
    let argv = match (crate::sr::of(&l.n), mpls::of(&l.n)) {
        (Some(_), _) => crate::sr::show_argv(&l.n.name),
        (None, Some(_)) if !need_sr => mpls::show_argv(&l.n.name),
        _ if need_sr => return Err("% Segment Routing är inte påslaget i det byggda nätet.".into()),
        _ => return Err("% MPLS är inte påslaget i det byggda nätet.".into()),
    };
    show(vec![argv], move |out| {
        let mut state = mpls::parse_show(get(out, 0)?);
        crate::sr::explain(&l.t, &l.n, &mut state);
        Ok(render(&l, state).join("\n"))
    })
}

pub(in crate::ios) fn segment_routing(e: &mut Env, _: &[String]) -> R {
    read(
        e,
        |_, s| {
            let mut rows = vec![format!(
                "{:<16} {:<8} {:<8} {}",
                "Router", "Index", "Label", "Next Hop"
            )];
            for x in s.sids {
                let next = match x.next.as_str() {
                    "egen" => "local",
                    "" => "-",
                    n => n,
                };
                rows.push(format!("{:<16} {:<8} {:<8} {next}", x.router, x.index, x.label));
            }
            rows
        },
        true,
    )
}

pub(in crate::ios) fn forwarding_table(e: &mut Env, _: &[String]) -> R {
    read(
        e,
        |_, s| {
            let mut rows = vec![format!(
                "{:<8} {:<16} {:<20} {}",
                "Local", "Outgoing", "Next Hop", "Source"
            )];
            for x in s.lfib {
                let out = if x.out_labels.is_empty() {
                    "Pop Label".to_string()
                } else {
                    x.out_labels
                };
                rows.push(format!("{:<8} {out:<16} {:<20} {}", x.in_label, x.next, x.from));
            }
            rows
        },
        false,
    )
}

pub(in crate::ios) fn policies(e: &mut Env, _: &[String]) -> R {
    read(
        e,
        |_, s| {
            if s.policies.is_empty() {
                return vec![trl("Inga SR-policyer.").into_owned()];
            }
            let mut rows = Vec::new();
            for p in s.policies {
                rows.push(format!("Color: {}, Endpoint: {}", p.color, p.endpoint));
                rows.push(format!(
                    "  Name: {}  Status: {}  Preference: {}  BSID: {}",
                    p.name,
                    if p.active { "up" } else { "down" },
                    p.preference,
                    if p.bsid.is_empty() { "-" } else { &p.bsid }
                ));
                if !p.why.is_empty() {
                    rows.push(format!("  {}", trl(&p.why)));
                }
            }
            rows
        },
        true,
    )
}
