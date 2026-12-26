//! `route-map` och `ip policy route-map`: policybaserad routing. Modellen och
//! det som byggs finns i [`crate::wan::routemap`]. BGP:s route-maps (per
//! granne, [`crate::bgppol`]) visas också i `show route-map` men ställs in i
//! inspektorn.

use serde_json::json;

use super::config::{R, edits, last, one, text};
use super::switching::{routed, target};
use super::{Env, Mode, Reply, Show};
use crate::i18n::{tr, trf, trl};
use crate::model::{Node, Topology};
use crate::wan::policy;
use crate::wan::routemap::{Clause, IfPolicy, RouteMap, name_ok};

fn good_name(s: &str) -> Result<&str, String> {
    name_ok(s)
        .then_some(s)
        .ok_or_else(|| format!("% {s} går inte att använda som namn (a-z, 0-9, - _ ., högst 32)."))
}

fn put(n: &Node, maps: &[RouteMap]) -> serde_json::Value {
    json!({"op": "set_device", "name": n.name, "route_maps": maps})
}

/// `[permit|deny] [sekvens]` efter namnet.
fn mode_and_seq(words: &[String]) -> Result<(Option<bool>, Option<u16>), String> {
    let mut deny = None;
    let mut seq = None;
    for w in words {
        match w.as_str() {
            "permit" => deny = Some(false),
            "deny" => deny = Some(true),
            n => {
                seq = Some(
                    n.parse()
                        .ok()
                        .filter(|s| *s > 0)
                        .ok_or("% Sekvensnumret är 1-65535.")?,
                )
            }
        }
    }
    Ok((deny, seq))
}

pub(super) fn route_map(e: &mut Env, w: &[String]) -> R {
    let n = routed(e)?;
    let name = good_name(&w[1])?.to_string();
    let (deny, seq) = mode_and_seq(&w[2..])?;
    let seq = seq.unwrap_or(10);
    let mut maps = n.ns.route_maps.clone();
    let at = maps.iter().position(|m| m.name == name).unwrap_or_else(|| {
        maps.push(RouteMap {
            name: name.clone(),
            clauses: Vec::new(),
        });
        maps.len() - 1
    });
    e.s.mode = Mode::RouteMap(name, seq);
    match maps[at].clauses.iter_mut().find(|c| c.seq == seq) {
        Some(c) if deny.is_none_or(|d| d == c.deny) => return text(""),
        Some(c) => c.deny = deny.unwrap_or(false),
        None => {
            maps[at].clauses.push(Clause {
                seq,
                deny: deny.unwrap_or(false),
                ..Default::default()
            });
            maps[at].clauses.sort_by_key(|c| c.seq);
        }
    }
    one(put(&n, &maps))
}

pub(super) fn no_route_map(e: &mut Env, w: &[String]) -> R {
    let n = routed(e)?;
    let name = w[2].as_str();
    let (_, seq) = mode_and_seq(&w[3..])?;
    let mut maps = n.ns.route_maps.clone();
    let Some(map) = maps.iter_mut().find(|m| m.name == name) else {
        return Err(format!("% Det finns ingen route-map {name}."));
    };
    match seq {
        Some(s) if !map.clauses.iter().any(|c| c.seq == s) => {
            return Err(format!("% route-map {name} har ingen rad {s}."));
        }
        Some(s) => map.clauses.retain(|c| c.seq != s),
        None => map.clauses.clear(),
    }
    maps.retain(|m| !m.clauses.is_empty());
    one(put(&n, &maps))
}

/// Ändrar klausulen man står i.
fn change(e: &Env, f: impl FnOnce(&mut Clause) -> Result<(), String>) -> R {
    let n = routed(e)?;
    let Mode::RouteMap(name, seq) = &e.s.mode else {
        return Err("% Gå in i en route-map först.".into());
    };
    let mut maps = n.ns.route_maps.clone();
    let clause = maps
        .iter_mut()
        .find(|m| m.name == *name)
        .and_then(|m| m.clauses.iter_mut().find(|c| c.seq == *seq))
        .ok_or("% Raden i route-mapen finns inte längre.")?;
    f(clause)?;
    one(put(&n, &maps))
}

pub(super) fn match_address(e: &mut Env, w: &[String]) -> R {
    let lists: Vec<&str> = last(w)
        .split_whitespace()
        .map(good_name)
        .collect::<Result<_, _>>()?;
    change(e, |c| {
        for l in lists {
            if !c.match_address.iter().any(|x| x == l) {
                c.match_address.push(l.to_string());
            }
        }
        Ok(())
    })
}

pub(super) fn no_match_address(e: &mut Env, _: &[String]) -> R {
    change(e, |c| {
        c.match_address.clear();
        Ok(())
    })
}

/// Ett DSCP-värde med nummer eller namn (`ef`, `af21`, `cs3`, `default`).
pub(super) fn dscp_value(s: &str) -> Option<u8> {
    let s = s.to_ascii_lowercase();
    let v = match s.as_str() {
        "default" => 0,
        "ef" => 46,
        _ => {
            if let Some(n) = s.strip_prefix("cs") {
                let n: u8 = n.parse().ok()?;
                (n <= 7).then_some(n * 8)?
            } else if let Some(n) = s.strip_prefix("af") {
                let n: u8 = n.parse().ok()?;
                let (class, drop) = (n / 10, n % 10);
                ((1..=4).contains(&class) && (1..=3).contains(&drop)).then_some(class * 8 + drop * 2)?
            } else {
                s.parse().ok()?
            }
        }
    };
    (v <= 63).then_some(v)
}

pub(super) fn match_dscp(e: &mut Env, w: &[String]) -> R {
    let values: Vec<u8> = last(w)
        .split_whitespace()
        .map(|s| dscp_value(s).ok_or_else(|| format!("% {s} är inget DSCP-värde.")))
        .collect::<Result<_, _>>()?;
    change(e, |c| {
        c.match_dscp = values;
        Ok(())
    })
}

pub(super) fn no_match_dscp(e: &mut Env, _: &[String]) -> R {
    change(e, |c| {
        c.match_dscp.clear();
        Ok(())
    })
}

pub(super) fn set_next_hop(e: &mut Env, w: &[String]) -> R {
    change(e, |c| {
        c.next_hop = last(w).to_string();
        Ok(())
    })
}

pub(super) fn no_set_next_hop(e: &mut Env, _: &[String]) -> R {
    change(e, |c| {
        c.next_hop.clear();
        Ok(())
    })
}

pub(super) fn set_default_next_hop(e: &mut Env, w: &[String]) -> R {
    change(e, |c| {
        c.default_next_hop = last(w).to_string();
        Ok(())
    })
}

pub(super) fn no_set_default_next_hop(e: &mut Env, _: &[String]) -> R {
    change(e, |c| {
        c.default_next_hop.clear();
        Ok(())
    })
}

pub(super) fn set_interface(e: &mut Env, w: &[String]) -> R {
    if !last(w).eq_ignore_ascii_case("null0") {
        return Err("% Bara set interface Null0 (kasta) går här; välj annars nästa hopp.".into());
    }
    change(e, |c| {
        c.null0 = true;
        Ok(())
    })
}

pub(super) fn no_set_interface(e: &mut Env, _: &[String]) -> R {
    change(e, |c| {
        c.null0 = false;
        Ok(())
    })
}

pub(super) fn ip_policy(e: &mut Env, w: &[String]) -> R {
    let map = good_name(last(w))?.to_string();
    let (n, iface) = target(e)?;
    let mut list = n.ns.ip_policy.clone();
    list.retain(|p| p.iface != iface);
    list.push(IfPolicy {
        iface,
        map: map.clone(),
    });
    let note = if n.ns.route_maps.iter().any(|m| m.name == map) {
        String::new()
    } else {
        format!("route-map {map} finns inte ännu: inget händer förrän den skrivs.")
    };
    edits(
        vec![json!({"op": "set_device", "name": n.name, "ip_policy": list})],
        note,
    )
}

pub(super) fn no_ip_policy(e: &mut Env, _: &[String]) -> R {
    let (n, iface) = target(e)?;
    let mut list = n.ns.ip_policy.clone();
    if !list.iter().any(|p| p.iface == iface) {
        return Err("% Gränssnittet har ingen ip policy.".into());
    }
    list.retain(|p| p.iface != iface);
    one(json!({"op": "set_device", "name": n.name, "ip_policy": list}))
}

/// En route-map så som den skrivs i konfigurationen.
pub(super) fn lines(m: &RouteMap) -> Vec<String> {
    let mut out = Vec::new();
    for c in &m.clauses {
        let verb = if c.deny { "deny" } else { "permit" };
        out.push(format!("route-map {} {verb} {}", m.name, c.seq));
        if !c.match_address.is_empty() {
            out.push(format!(" match ip address {}", c.match_address.join(" ")));
        }
        if !c.match_dscp.is_empty() {
            let v: Vec<String> = c.match_dscp.iter().map(u8::to_string).collect();
            out.push(format!(" match ip dscp {}", v.join(" ")));
        }
        if !c.next_hop.is_empty() {
            out.push(format!(" set ip next-hop {}", c.next_hop));
        }
        if !c.default_next_hop.is_empty() {
            out.push(format!(" set ip default next-hop {}", c.default_next_hop));
        }
        if c.null0 {
            out.push(" set interface Null0".into());
        }
        out.push("!".into());
    }
    out
}

/// BGP:s route-maps, som byggs av grannarnas regler.
fn bgp_maps(n: &Node, only: Option<&str>) -> Vec<String> {
    let Some(bgp) = &n.ns.routing.bgp else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, x) in bgp.neighbors.iter().enumerate() {
        for (dir, rules) in [(false, &x.rules_in), (true, &x.rules_out)] {
            let name = crate::bgppol::map_name(i, dir);
            if rules.is_empty() || only.is_some_and(|o| o != name) {
                continue;
            }
            out.push(trf(format!(
                "route-map {name}: BGP mot {}, {} regler (ställs in i inspektorn)",
                x.address,
                rules.len()
            )));
        }
    }
    out
}

pub(super) fn show_route_map(e: &mut Env, w: &[String]) -> R {
    let n = routed(e)?;
    let only = w.get(2).cloned();
    let maps: Vec<RouteMap> =
        n.ns.route_maps
            .iter()
            .filter(|m| only.as_ref().is_none_or(|o| *o == m.name))
            .cloned()
            .collect();
    let bgp = bgp_maps(&n, only.as_deref());
    if maps.is_empty() && bgp.is_empty() {
        return text("Inga route-maps.");
    }
    let mut out: Vec<String> = Vec::new();
    for m in &maps {
        out.extend(lines(m).into_iter().filter(|l| l != "!"));
    }
    out.extend(bgp);
    // Träffarna finns bara i det byggda nätet, för det som hängs på ett
    // gränssnitt.
    let live = e
        .ctx
        .built
        .and_then(|b| b.node(n.id))
        .filter(|b| !b.ns.ip_policy.is_empty())
        .map(|b| policy::counters_argv(&b.name));
    let Some(argv) = live else {
        return Ok(Reply::Text(out.join("\n")));
    };
    let wanted: Vec<String> = maps.into_iter().map(|m| m.name).collect();
    Ok(Reply::Show(Show::new(vec![argv], move |read| {
        match read.first() {
            Some(Ok(s)) => {
                out.push(tr("Träffar (paket, byte):").into());
                for (map, seq, packets, bytes) in policy::parse_map_counters(s) {
                    if wanted.contains(&map) {
                        out.push(format!("  {map} {seq}: {packets}, {bytes}"));
                    }
                }
            }
            _ => out.push(trl("% Räknarna gick inte att läsa.").into_owned()),
        }
        out.join("\n")
    })))
}

pub(super) fn show_ip_policy(e: &mut Env, _: &[String]) -> R {
    let n = routed(e)?;
    if n.ns.ip_policy.is_empty() {
        return text("Ingen ip policy.");
    }
    let t: &Topology = e.ctx.topo;
    let switch = e.node().kind.is_switch();
    let mut out = vec![format!("{:<20} {}", "Interface", "Route map")];
    for p in &n.ns.ip_policy {
        let name = if switch {
            super::switching::vlan_name_of(&p.iface)
        } else {
            super::ifname::display(t, n.id, &p.iface)
        };
        out.push(format!("{name:<20} {}", p.map));
    }
    Ok(Reply::Text(out.join("\n")))
}
