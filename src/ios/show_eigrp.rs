//! `show ip eigrp`.

use super::*;

fn status(e: &mut Env, f: impl Fn(&Live, &crate::eigrp::Status) -> Vec<String> + Send + 'static) -> R {
    let l = live(e)?;
    if l.n.ns.eigrp.is_none() {
        return Err("% EIGRP är inte påslaget i det byggda nätet.".into());
    }
    show(vec![crate::eigrp::show_argv(&l.n.name)], move |out| {
        let Some(s) = out
            .first()
            .and_then(|o| o.as_ref().ok())
            .and_then(|o| crate::eigrp::parse_status(o))
        else {
            return Err(daemon_error(out, "eigrp"));
        };
        Ok(f(&l, &s).join("\n"))
    })
}

pub(crate) fn neighbors(e: &mut Env, _: &[String]) -> R {
    status(e, |l, s| {
        let mut rows = vec![
            format!("EIGRP-IPv4 Neighbors for AS({})", s.asn),
            format!(
                "{:<16} {:<16} {:>5} {:>7} {:>5}",
                "Address", "Interface", "Hold", "Uptime", "Q Cnt"
            ),
        ];
        rows.extend(s.neighbors.iter().map(|n| {
            format!(
                "{:<16} {:<16} {:>5} {:>7} {:>5}",
                n.address.to_string(),
                l.display(&n.iface),
                n.hold,
                format!("{}s", n.uptime),
                n.queue
            )
        }));
        rows
    })
}

pub(crate) fn topology(e: &mut Env, _: &[String]) -> R {
    status(e, |l, s| {
        let mut rows = vec![
            format!("EIGRP-IPv4 Topology Table for AS({})/ID({})", s.asn, s.router_id),
            "Codes: P - Passive, A - Active".to_string(),
        ];
        for r in &s.routes {
            let successors = r.paths.iter().filter(|p| p.successor).count();
            let fd = if r.fd == u64::MAX {
                "Inaccessible".to_string()
            } else {
                r.fd.to_string()
            };
            rows.push(format!(
                "{} {}, {successors} successors, FD is {fd}",
                if r.active { "A" } else { "P" },
                r.prefix
            ));
            if r.local {
                rows.push("        via Connected".to_string());
            }
            for p in &r.paths {
                rows.push(format!(
                    "        via {} ({}/{}), {}",
                    p.via,
                    p.distance,
                    p.reported,
                    l.display(&p.iface)
                ));
            }
        }
        rows
    })
}

pub(crate) fn interfaces(e: &mut Env, _: &[String]) -> R {
    status(e, |l, s| {
        let mut rows = vec![
            format!("EIGRP-IPv4 Interfaces for AS({})", s.asn),
            format!(
                "{:<16} {:>5} {:>6} {:>5} {}",
                "Interface", "Peers", "Hello", "Hold", "Passive"
            ),
        ];
        rows.extend(s.interfaces.iter().map(|i| {
            format!(
                "{:<16} {:>5} {:>6} {:>5} {}",
                l.display(&i.name),
                i.peers,
                i.hello,
                i.hold,
                if i.passive { "yes" } else { "no" }
            )
        }));
        rows
    })
}
