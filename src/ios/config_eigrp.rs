//! `router eigrp` och gränssnittens EIGRP-kommandon.

use serde_json::json;

use super::*;
use crate::eigrp::Eigrp;

/// Enhetens inställning; fel om EIGRP inte är påslaget.
fn settings(e: &Env) -> Result<Eigrp, String> {
    e.node()
        .ns
        .eigrp
        .clone()
        .ok_or_else(|| "% EIGRP är inte påslaget; skriv router eigrp AS först.".into())
}

fn put(e: &Env, s: Eigrp) -> R {
    set_device(e, "eigrp", json!(s))
}

fn change(e: &mut Env, f: impl FnOnce(&mut Eigrp) -> Result<(), String>) -> R {
    let mut s = settings(e)?;
    f(&mut s)?;
    put(e, s)
}

pub(crate) fn router(e: &mut Env, w: &[String]) -> R {
    let asn: u16 = num(last(w))?;
    if asn == 0 {
        return Err("% AS-numret ska vara 1-65535.".into());
    }
    match &e.node().ns.eigrp {
        Some(x) if x.asn == asn => {
            e.s.mode = Mode::Eigrp;
            text("")
        }
        Some(x) => Err(format!(
            "% Nätlabb kör ett EIGRP-AS per router; {} är redan påslaget.",
            x.asn
        )),
        None => {
            e.s.mode = Mode::Eigrp;
            put(
                e,
                Eigrp {
                    asn,
                    ..Eigrp::default()
                },
            )
        }
    }
}

pub(crate) fn no_router(e: &mut Env, w: &[String]) -> R {
    if settings(e)?.asn != num::<u16>(last(w))? {
        return Err("% Det AS-numret körs inte.".into());
    }
    put(e, Eigrp::default())
}

/// `network ADRESS [JOKERTECKEN]`, sparat som det skrevs.
fn net_of(w: &[String]) -> Result<String, String> {
    let i = w.iter().position(|x| x.starts_with(|c: char| c.is_ascii_digit()));
    let text = i.map_or(String::new(), |i| w[i..].join(" "));
    if crate::eigrp::parse_network(&text).is_none() {
        return Err(format!("% {text} är inget nät med jokertecken."));
    }
    Ok(text)
}

pub(crate) fn network(e: &mut Env, w: &[String]) -> R {
    let net = net_of(w)?;
    change(e, |s| {
        let want = crate::eigrp::parse_network(&net);
        if !s.networks.iter().any(|n| crate::eigrp::parse_network(n) == want) {
            s.networks.push(net);
        }
        Ok(())
    })
}

pub(crate) fn no_network(e: &mut Env, w: &[String]) -> R {
    let want = crate::eigrp::parse_network(&net_of(w)?);
    change(e, |s| {
        let before = s.networks.len();
        s.networks.retain(|n| crate::eigrp::parse_network(n) != want);
        if s.networks.len() == before {
            return Err("% Nätet finns inte.".into());
        }
        Ok(())
    })
}

fn set_passive(e: &mut Env, input: &str, on: bool) -> R {
    let name = ifname::resolve(e.ctx.topo, e.s.node, input)?;
    change(e, |s| {
        s.passive.retain(|p| *p != name);
        if on {
            s.passive.push(name);
        }
        Ok(())
    })
}

pub(crate) fn passive(e: &mut Env, w: &[String]) -> R {
    set_passive(e, last(w), true)
}

pub(crate) fn active(e: &mut Env, w: &[String]) -> R {
    set_passive(e, last(w), false)
}

pub(crate) fn router_id(e: &mut Env, w: &[String]) -> R {
    let id = ip4(last(w))?;
    change(e, |s| {
        s.router_id = id.to_string();
        Ok(())
    })
}

pub(crate) fn no_router_id(e: &mut Env, _: &[String]) -> R {
    change(e, |s| {
        s.router_id.clear();
        Ok(())
    })
}

fn set_redistribute(e: &mut Env, w: &[String], on: bool) -> R {
    let connected = last(w) == "connected";
    change(e, |s| {
        if connected {
            s.redistribute_connected = on;
        } else {
            s.redistribute_static = on;
        }
        Ok(())
    })
}

pub(crate) fn redistribute(e: &mut Env, w: &[String]) -> R {
    set_redistribute(e, w, true)
}

pub(crate) fn no_redistribute(e: &mut Env, w: &[String]) -> R {
    set_redistribute(e, w, false)
}

pub(crate) fn variance(e: &mut Env, w: &[String]) -> R {
    let v: u8 = num(last(w))?;
    change(e, |s| {
        s.variance = v;
        Ok(())
    })
}

pub(crate) fn maximum_paths(e: &mut Env, w: &[String]) -> R {
    let v: u8 = num(last(w))?;
    change(e, |s| {
        s.maximum_paths = v;
        Ok(())
    })
}

/// Gränssnittets värden. Kommandot kan skrivas före `router eigrp` på
/// Cisco; här måste EIGRP vara påslaget.
fn iface(e: &mut Env, f: impl FnOnce(&mut crate::eigrp::EigrpIface)) -> R {
    if e.node().ns.eigrp.is_none() {
        return Err(
            "% Det används bara av EIGRP här; skriv router eigrp AS först. Verklig bandbredd sätts med speed eller på kabeln."
                .into(),
        );
    }
    let name = current(e)?;
    change(e, |s| {
        f(s.iface_mut(&name));
        Ok(())
    })
}

/// `ip hello-interval eigrp AS SEKUNDER`.
fn timer(e: &mut Env, w: &[String]) -> Result<u16, String> {
    let n = w.len();
    let asn: u16 = num(w.get(n.wrapping_sub(2)).map_or("", String::as_str))?;
    if settings(e)?.asn != asn {
        return Err("% Det AS-numret körs inte.".into());
    }
    num(last(w))
}

pub(crate) fn hello(e: &mut Env, w: &[String]) -> R {
    let v = timer(e, w)?;
    iface(e, |i| i.hello = v)
}

pub(crate) fn hold(e: &mut Env, w: &[String]) -> R {
    let v = timer(e, w)?;
    iface(e, |i| i.hold = v)
}

pub(crate) fn delay(e: &mut Env, w: &[String]) -> R {
    let v: u32 = num(last(w))?;
    iface(e, |i| i.delay = v)
}

pub(crate) fn bandwidth(e: &mut Env, w: &[String]) -> R {
    let v: u32 = num(last(w))?;
    iface(e, |i| i.bandwidth = v)
}
