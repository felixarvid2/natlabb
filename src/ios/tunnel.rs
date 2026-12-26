//! Tunnelgränssnitten i kommandoraden: `interface Tunnel0`, `tunnel ...` och
//! `show interfaces tunnel`.

use std::net::Ipv4Addr;

use serde_json::json;

use super::{Env, Mode, Reply, config};
use crate::gre::{self, Gre};
use crate::model::Node;

type R = Result<Reply, String>;

/// `tunnel0`, `Tunnel0` och `Tu0` är samma gränssnitt; annars inget.
pub fn name_of(input: &str) -> Option<String> {
    let lower = input.to_ascii_lowercase();
    let digits = lower.find(|c: char| c.is_ascii_digit())?;
    let (word, number) = lower.split_at(digits);
    let n: u32 = number.parse().ok()?;
    (word.len() >= 2 && "tunnel".starts_with(word)).then(|| format!("tunnel{n}"))
}

/// Tunneln man står i, om man står i en tunnel.
pub(super) fn current(e: &Env) -> Option<String> {
    match &e.s.mode {
        Mode::If(n) => name_of(n).filter(|x| x == n),
        _ => None,
    }
}

/// `interface TunnelN`: går in i tunneln och skapar den om den inte finns.
pub(super) fn enter(e: &mut Env, name: String) -> R {
    if e.node().kind.is_switch() {
        return Err("% En switch har inga tunnlar.".into());
    }
    e.s.mode = Mode::If(name.clone());
    if e.node().ns.gre.iter().any(|g| g.name == name) {
        return config::text("");
    }
    let mut list = e.node().ns.gre.clone();
    list.push(Gre {
        name,
        ..Gre::default()
    });
    put(e, list)
}

fn put(e: &Env, list: Vec<Gre>) -> R {
    config::one(json!({"op": "set_device", "name": e.node().name, "gre": list}))
}

/// Ändrar tunneln man står i.
pub(super) fn change(e: &Env, f: impl FnOnce(&mut Gre)) -> R {
    let name = current(e).ok_or("% Välj ett tunnelgränssnitt först (interface Tunnel0).")?;
    let mut list = e.node().ns.gre.clone();
    let g = list
        .iter_mut()
        .find(|g| g.name == name)
        .ok_or_else(|| format!("% {name} finns inte längre."))?;
    f(g);
    put(e, list)
}

/// Adressen på tunneln (`ip address`), för `config`.
pub(super) fn addresses(e: &Env) -> Option<Vec<String>> {
    let name = current(e)?;
    let g = e.node().ns.gre.iter().find(|g| g.name == name)?;
    Some(
        (!g.address.is_empty())
            .then(|| g.address.clone())
            .into_iter()
            .collect(),
    )
}

pub(super) fn source(e: &mut Env, w: &[String]) -> R {
    let input = config::last(w);
    let source = if input.parse::<Ipv4Addr>().is_ok() {
        input.to_string()
    } else {
        super::ifname::resolve(e.ctx.topo, e.s.node, input)?
    };
    change(e, |g| g.local = source)
}

pub(super) fn destination(e: &mut Env, w: &[String]) -> R {
    let to = config::last(w).to_string();
    change(e, |g| g.remote = to)
}

pub(super) fn key(e: &mut Env, w: &[String]) -> R {
    let k: u32 = config::num(config::last(w))?;
    change(e, |g| g.key = k)
}

pub(super) fn no_key(e: &mut Env, _: &[String]) -> R {
    change(e, |g| g.key = 0)
}

pub(super) fn mtu(e: &mut Env, w: &[String]) -> R {
    let m: u16 = config::num(config::last(w))?;
    if !(576..=9000).contains(&m) {
        return Err("% MTU är 576-9000.".into());
    }
    change(e, |g| g.mtu = m)
}

pub(super) fn mode_gre(e: &mut Env, _: &[String]) -> R {
    change(e, |_| {})
}

pub(super) fn protection(e: &mut Env, w: &[String]) -> R {
    let psk = config::last(w).to_string();
    if !crate::ipsec::psk_ok(&psk) {
        return Err("% Nyckeln ska vara 8-64 tecken (a-z, 0-9, . _ -).".into());
    }
    change(e, |g| {
        g.ipsec = true;
        g.psk = psk;
    })
}

pub(super) fn no_protection(e: &mut Env, _: &[String]) -> R {
    change(e, |g| {
        g.ipsec = false;
        g.psk.clear();
    })
}

pub(super) fn remove(e: &mut Env, w: &[String]) -> R {
    let name = name_of(config::last(w)).ok_or("% Bara tunnlar går att ta bort så här.")?;
    let mut list = e.node().ns.gre.clone();
    let before = list.len();
    list.retain(|g| g.name != name);
    if list.len() == before {
        return Err(format!("% {name} finns inte."));
    }
    put(e, list)
}

/// Raderna i `show running-config`.
pub(super) fn running(n: &Node, out: &mut Vec<String>) {
    for g in &n.ns.gre {
        let number = g.name.strip_prefix("tunnel");
        out.push(match number {
            Some(n) => format!("interface Tunnel{n}"),
            None => format!("! interface {}", g.name),
        });
        if let Some((a, len)) = gre::parse_cidr(&g.address) {
            let mask = Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0));
            out.push(format!(" ip address {a} {mask}"));
        }
        if g.mtu > 0 {
            out.push(format!(" ip mtu {}", g.mtu));
        }
        if !g.local.is_empty() {
            out.push(format!(" tunnel source {}", g.local));
        }
        if !g.remote.is_empty() {
            out.push(format!(" tunnel destination {}", g.remote));
        }
        out.push(" tunnel mode gre ip".into());
        if g.key > 0 {
            out.push(format!(" tunnel key {}", g.key));
        }
        if g.ipsec {
            out.push(format!(" tunnel protection ipsec shared-key {}", g.psk));
        }
        out.push("!".into());
    }
}

/// `show interfaces tunnel`: alla tunnlar i det byggda nätet.
pub(super) fn show(e: &mut Env, _: &[String]) -> R {
    let built = e.ctx.built.ok_or("% Nätet är inte byggt.")?;
    let n = built
        .node(e.s.node)
        .ok_or("% Enheten finns inte i det byggda nätet. Bygg det igen.")?;
    if n.ns.gre.is_empty() {
        return config::text("Enheten har inga tunnlar.");
    }
    let argv = gre::show_argv(&n.name);
    Ok(Reply::Show(super::Show::new(vec![argv], |out| {
        match out.first() {
            Some(Ok(text)) => text.clone(),
            _ => crate::i18n::tr("% Kunde inte läsa.").to_string(),
        }
    })))
}
