//! Tunnelgränssnitten i kommandoraden: `interface Tunnel0`, `tunnel ...` och
//! `show interfaces tunnel`.

use std::net::Ipv4Addr;

use serde_json::json;

use super::{Env, Mode, Reply, config};
use crate::dmvpn::{Dmvpn, Role};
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
    if e.node().ns.gre.iter().any(|g| g.name == name) || multipoint(e, &name).is_some() {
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

/// DMVPN-inställningen, om den är gränssnittet `name`.
fn multipoint(e: &Env, name: &str) -> Option<Dmvpn> {
    e.node().ns.dmvpn.clone().filter(|d| d.tunnel == name)
}

fn put_dmvpn(e: &Env, d: Dmvpn) -> R {
    config::one(json!({"op": "set_device", "name": e.node().name, "dmvpn": d}))
}

/// Samma fält som en punkt-till-punkt-tunnel har, för de gemensamma kommandona.
fn as_gre(d: &Dmvpn) -> Gre {
    Gre {
        name: d.tunnel.clone(),
        local: d.local.clone(),
        address: d.address.clone(),
        address6: d.address6.clone(),
        key: d.key,
        ipsec: d.ipsec,
        psk: d.psk.clone(),
        ..Gre::default()
    }
}

fn selected(e: &Env) -> Result<String, String> {
    current(e).ok_or_else(|| "% Välj ett tunnelgränssnitt först (interface Tunnel0).".into())
}

/// Ändrar DMVPN-gränssnittet man står i (`ip nhrp ...`).
fn nhrp(e: &Env, f: impl FnOnce(&mut Dmvpn)) -> R {
    let name = selected(e)?;
    let mut d = multipoint(e, &name)
        .ok_or_else(|| format!("% {name} är inte multipunkt (tunnel mode gre multipoint)."))?;
    f(&mut d);
    put_dmvpn(e, d)
}

/// Ändrar tunneln man står i.
pub(super) fn change(e: &Env, f: impl FnOnce(&mut Gre)) -> R {
    let name = selected(e)?;
    if let Some(mut d) = multipoint(e, &name) {
        let mut g = as_gre(&d);
        f(&mut g);
        if !g.remote.is_empty() || g.mtu != 0 {
            return Err("% En multipunktstunnel har varken destination eller egen MTU.".into());
        }
        (d.local, d.address, d.address6) = (g.local, g.address, g.address6);
        (d.key, d.ipsec, d.psk) = (g.key, g.ipsec, g.psk);
        return put_dmvpn(e, d);
    }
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
    let (address, address6) = match multipoint(e, &name) {
        Some(d) => (d.address, d.address6),
        None => {
            let g = e.node().ns.gre.iter().find(|g| g.name == name)?;
            (g.address.clone(), g.address6.clone())
        }
    };
    Some(
        [address, address6]
            .into_iter()
            .filter(|a| !a.is_empty())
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
    let name = selected(e)?;
    let Some(d) = multipoint(e, &name) else {
        return change(e, |_| {});
    };
    let mut list = e.node().ns.gre.clone();
    list.push(as_gre(&d));
    config::edits(
        vec![json!({"op": "set_device", "name": e.node().name, "gre": list, "dmvpn": {"tunnel": ""}})],
        "",
    )
}

/// `tunnel mode gre multipoint`: tunneln blir nodens DMVPN-gränssnitt.
pub(super) fn mode_multipoint(e: &mut Env, _: &[String]) -> R {
    let name = selected(e)?;
    if multipoint(e, &name).is_some() {
        return config::text("");
    }
    if e.node().ns.dmvpn.is_some() {
        return Err("% En enhet har bara ett multipunktsgränssnitt.".into());
    }
    let mut list = e.node().ns.gre.clone();
    let Some(at) = list.iter().position(|g| g.name == name) else {
        return Err(format!("% {name} finns inte längre."));
    };
    let g = list.remove(at);
    let d = Dmvpn {
        tunnel: g.name,
        local: g.local,
        address: g.address,
        address6: g.address6,
        key: g.key,
        ipsec: g.ipsec,
        psk: g.psk,
        ..Dmvpn::default()
    };
    config::edits(
        vec![json!({"op": "set_device", "name": e.node().name, "gre": list, "dmvpn": d})],
        "",
    )
}

pub(super) fn network_id(e: &mut Env, w: &[String]) -> R {
    let v: u32 = config::num(config::last(w))?;
    nhrp(e, |d| d.network_id = v)
}

pub(super) fn holdtime(e: &mut Env, w: &[String]) -> R {
    let v: u32 = config::num(config::last(w))?;
    if !(1..=65535).contains(&v) {
        return Err("% Giltigheten är 1-65535 sekunder.".into());
    }
    nhrp(e, |d| d.holdtime = v)
}

pub(super) fn authentication(e: &mut Env, w: &[String]) -> R {
    let v = config::last(w).to_string();
    if !crate::dmvpn::password_ok(&v) {
        return Err("% NHRP-lösenordet får ha högst 8 tecken (a-z, 0-9, . _ -).".into());
    }
    nhrp(e, |d| d.password = v)
}

pub(super) fn redirect(e: &mut Env, _: &[String]) -> R {
    nhrp(e, |d| {
        d.role = Role::Hub;
        d.hub_underlay.clear();
        d.hub_address.clear();
    })
}

pub(super) fn shortcut(e: &mut Env, _: &[String]) -> R {
    nhrp(e, |d| d.role = Role::Spoke)
}

pub(super) fn nhs(e: &mut Env, w: &[String]) -> R {
    let underlay = config::last(w).to_string();
    let inner = w[w.len() - 3].clone();
    nhrp(e, |d| {
        d.role = Role::Spoke;
        d.hub_address = inner;
        d.hub_underlay = underlay;
    })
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
    if multipoint(e, &name).is_some() {
        return put_dmvpn(e, Dmvpn::default());
    }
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
        if !g.address6.is_empty() {
            out.push(format!(" ipv6 address {}", g.address6));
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
    let Some(d) = &n.ns.dmvpn else { return };
    out.push(match d.tunnel.strip_prefix("tunnel") {
        Some(n) => format!("interface Tunnel{n}"),
        None => format!("! interface {}", d.tunnel),
    });
    if let Some((a, len)) = gre::parse_cidr(&d.address) {
        let mask = Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0));
        out.push(format!(" ip address {a} {mask}"));
    }
    if !d.address6.is_empty() {
        out.push(format!(" ipv6 address {}", d.address6));
    }
    if !d.password.is_empty() {
        out.push(format!(" ip nhrp authentication {}", d.password));
    }
    out.push(format!(" ip nhrp network-id {}", d.network_id()));
    if d.holdtime > 0 {
        out.push(format!(" ip nhrp holdtime {}", d.holdtime));
    }
    if !d.local.is_empty() {
        out.push(format!(" tunnel source {}", d.local));
    }
    out.push(" tunnel mode gre multipoint".into());
    match d.role {
        Role::Hub => out.push(" ip nhrp redirect".into()),
        Role::Spoke => {
            if !d.hub_underlay.is_empty() && !d.hub_address.is_empty() {
                out.push(format!(" ip nhrp nhs {} nbma {}", d.hub_address, d.hub_underlay));
            }
            out.push(" ip nhrp shortcut".into());
        }
    }
    if d.key > 0 {
        out.push(format!(" tunnel key {}", d.key));
    }
    if d.ipsec {
        out.push(format!(" tunnel protection ipsec shared-key {}", d.psk));
    }
    out.push("!".into());
}

/// `show dmvpn` och `show ip nhrp`.
fn nhrpd(e: &mut Env, argv: fn(&str) -> Vec<String>) -> R {
    let built = e.ctx.built.ok_or("% Nätet är inte byggt.")?;
    let n = built
        .node(e.s.node)
        .ok_or("% Enheten finns inte i det byggda nätet. Bygg det igen.")?;
    if n.ns.dmvpn.is_none() {
        return config::text("Enheten är inte med i något DMVPN-nät.");
    }
    Ok(read(argv(&n.name)))
}

pub(super) fn show_dmvpn(e: &mut Env, _: &[String]) -> R {
    nhrpd(e, crate::dmvpn::dmvpn_argv)
}

pub(super) fn show_nhrp(e: &mut Env, _: &[String]) -> R {
    nhrpd(e, crate::dmvpn::nhrp_argv)
}

pub(super) fn show_nhrp6(e: &mut Env, _: &[String]) -> R {
    nhrpd(e, crate::dmvpn::nhrp6_argv)
}

fn read(argv: Vec<String>) -> Reply {
    Reply::Show(super::Show::new(vec![argv], |out| match out.first() {
        Some(Ok(text)) => text.clone(),
        _ => crate::i18n::tr("% Kunde inte läsa.").to_string(),
    }))
}

/// `show sdwan`: mätningarna och valen på routern.
pub(super) fn show_sdwan(e: &mut Env, _: &[String]) -> R {
    let built = e.ctx.built.ok_or("% Nätet är inte byggt.")?;
    let n = built
        .node(e.s.node)
        .ok_or("% Enheten finns inte i det byggda nätet. Bygg det igen.")?;
    if !crate::sdwan::member_node(built, n.id) {
        return config::text("Enheten är inte med i något SD-WAN.");
    }
    let mut argv = ["ip", "netns", "exec", &n.name].map(String::from).to_vec();
    argv.extend(crate::sdwan::show_argv(&n.name));
    Ok(Reply::Show(super::Show::new(vec![argv], |out| {
        match out.first() {
            Some(Ok(text)) => crate::sdwan::show::parse(text).map_or_else(
                || crate::i18n::tr("% Agenten har inte mätt något ännu.").to_string(),
                |l| crate::sdwan::show::text(&l),
            ),
            _ => crate::i18n::tr("% Kunde inte läsa.").to_string(),
        }
    })))
}

/// `show interfaces tunnel`: alla tunnlar i det byggda nätet.
pub(super) fn show(e: &mut Env, _: &[String]) -> R {
    let built = e.ctx.built.ok_or("% Nätet är inte byggt.")?;
    let n = built
        .node(e.s.node)
        .ok_or("% Enheten finns inte i det byggda nätet. Bygg det igen.")?;
    if n.ns.gre.is_empty() && n.ns.dmvpn.is_none() {
        return config::text("Enheten har inga tunnlar.");
    }
    Ok(read(gre::show_argv(&n.name)))
}
