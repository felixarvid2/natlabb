//! Det en L3-switch gör (`interface vlan N` med flera), VLAN-namn, VRRP
//! (`standby` för HSRP, `vrrp`) och en handfull `show`- och småkommandon.
//!
//! En switch har ingen egen routing: den ligger i routern `<namn>-l3`
//! bredvid ([`crate::l3switch`]), precis som när en Cisco-konfiguration
//! importeras.

use std::net::Ipv4Addr;

use serde_json::json;

use super::config::{R, address_of, current, edits, ip4, last, num, one, peer_name, text};
use super::{Env, Mode, Reply, Show, ifname, show};
use crate::hsrp::HsrpGroup;
use crate::i18n::{tr, trf, trl};
use crate::l3switch;
use crate::model::{Node, PortSecurityAction, VlanMode};
use crate::vrrp::VrrpInstance;

/// `eth0.10` i switchens router är `Vlan10`.
pub(super) fn vlan_name_of(iface: &str) -> String {
    match iface.strip_prefix("eth0.") {
        Some(v) => format!("Vlan{v}"),
        None if iface == "eth0" => "Vlan1".into(),
        None => iface.to_string(),
    }
}

/// Noden som routar: enheten själv, eller switchens router.
pub(super) fn routed(e: &Env) -> Result<Node, String> {
    if !e.node().kind.is_switch() {
        return Ok(e.node().clone());
    }
    l3switch::router_of(e.ctx.topo, e.s.node)
        .and_then(|r| e.ctx.topo.node(r))
        .cloned()
        .ok_or_else(|| "% Switchen routar inte ännu: skapa ett interface vlan N först.".into())
}

/// (nod, gränssnitt) som ett gränssnittskommando gäller.
pub(super) fn target(e: &Env) -> Result<(Node, String), String> {
    match &e.s.mode {
        Mode::Svi(v) => Ok((routed(e)?, l3switch::iface_name(*v))),
        _ if e.node().kind.is_switch() => {
            Err("% En port i en switch har inga adresser: använd interface vlan N.".into())
        }
        _ => Ok((e.node().clone(), current(e)?)),
    }
}

// ---------------------------------------------------------------- SVI

fn svi_of(e: &Env) -> Result<(u16, l3switch::Svi), String> {
    let Mode::Svi(vid) = e.s.mode else {
        return Err("% Gå in i ett interface vlan först.".into());
    };
    let svi = l3switch::svis(e.ctx.topo, e.s.node)
        .into_iter()
        .find(|s| s.vid == vid)
        .ok_or_else(|| format!("% interface vlan {vid} finns inte längre."))?;
    Ok((vid, svi))
}

fn set_svi(e: &Env, vid: u16, field: &str, value: serde_json::Value) -> serde_json::Value {
    json!({"op": "set_svi", "device": e.node().name, "vlan": vid, field: value})
}

pub(super) fn interface_vlan(e: &mut Env, w: &[String]) -> R {
    let vid: u16 = num(last(w))?;
    if !(1..=4094).contains(&vid) {
        return Err("% VLAN är 1-4094.".into());
    }
    e.s.mode = Mode::Svi(vid);
    if l3switch::svis(e.ctx.topo, e.s.node).iter().any(|s| s.vid == vid) {
        return text("");
    }
    let note = if l3switch::router_of(e.ctx.topo, e.s.node).is_none() {
        format!(
            "Switchen routar i routern {}, kopplad med en trunk.",
            l3switch::fit(&e.node().name, "-l3")
        )
    } else {
        String::new()
    };
    edits(
        vec![json!({"op": "set_svi", "device": e.node().name, "vlan": vid})],
        note,
    )
}

pub(super) fn no_interface_vlan(e: &mut Env, w: &[String]) -> R {
    let vid: u16 = num(last(w))?;
    one(set_svi(e, vid, "remove", json!(true)))
}

pub(super) fn svi_address(e: &mut Env, w: &[String]) -> R {
    let secondary = last(w) == "secondary";
    let new = address_of(&w[2], &w[3])?;
    let (vid, svi) = svi_of(e)?;
    let mut list = svi.addrs;
    if !secondary {
        list.retain(|x| x.contains(':'));
    }
    list.retain(|x| *x != new);
    let at = if secondary { list.len() } else { 0 };
    list.insert(at, new);
    one(set_svi(e, vid, "addrs", json!(list)))
}

pub(super) fn no_svi_address(e: &mut Env, _: &[String]) -> R {
    let (vid, svi) = svi_of(e)?;
    let list: Vec<String> = svi.addrs.into_iter().filter(|x| x.contains(':')).collect();
    one(set_svi(e, vid, "addrs", json!(list)))
}

pub(super) fn svi_shutdown(e: &mut Env, _: &[String]) -> R {
    let (vid, _) = svi_of(e)?;
    one(set_svi(e, vid, "down", json!(true)))
}

pub(super) fn svi_no_shutdown(e: &mut Env, _: &[String]) -> R {
    let (vid, _) = svi_of(e)?;
    one(set_svi(e, vid, "down", json!(false)))
}

pub(super) fn svi_helper(e: &mut Env, w: &[String]) -> R {
    let server = ip4(last(w))?.to_string();
    let (n, iface) = target(e)?;
    let mut relay = n.ns.dhcp_relay.clone().unwrap_or_default();
    if !relay.ifaces.is_empty() && relay.server != server && relay.ifaces != [iface.clone()] {
        return Err(format!(
            "% Nätlabb skickar DHCP vidare till en server per router ({}).",
            relay.server
        ));
    }
    relay.server = server;
    if !relay.ifaces.contains(&iface) {
        relay.ifaces.push(iface);
    }
    one(json!({"op": "set_dhcp", "device": n.name, "relay": relay}))
}

pub(super) fn no_svi_helper(e: &mut Env, w: &[String]) -> R {
    let (n, iface) = target(e)?;
    let mut relay = n.ns.dhcp_relay.clone().unwrap_or_default();
    if relay.server != last(w) || !relay.ifaces.contains(&iface) {
        return Err("% Gränssnittet skickar inte DHCP till den servern.".into());
    }
    relay.ifaces.retain(|i| *i != iface);
    one(json!({"op": "set_dhcp", "device": n.name, "relay": relay}))
}

pub(super) fn switch_routing(e: &mut Env, _: &[String]) -> R {
    match routed(e) {
        Ok(n) => one(json!({"op": "set_device", "name": n.name, "forwarding": true})),
        Err(_) => text("Ruttningen är på i routern som skapas med interface vlan N."),
    }
}

pub(super) fn no_switch_routing(e: &mut Env, _: &[String]) -> R {
    let n = routed(e)?;
    one(json!({"op": "set_device", "name": n.name, "forwarding": false}))
}

pub(super) fn switch_gateway(e: &mut Env, w: &[String]) -> R {
    let n = routed(e)?;
    one(json!({"op": "set_device", "name": n.name, "gateway": last(w)}))
}

pub(super) fn no_switch_gateway(e: &mut Env, _: &[String]) -> R {
    let n = routed(e)?;
    one(json!({"op": "set_device", "name": n.name, "gateway": ""}))
}

// ---------------------------------------------------------------- VLAN-namn

fn put_vlan_name(e: &Env, name: Option<&str>) -> R {
    let Mode::Vlan(vid) = e.s.mode else {
        return Err("% Gå in i ett vlan först.".into());
    };
    let mut names = e.node().switch.vlan_names.clone();
    match name {
        Some(n) => names.insert(vid, n.to_string()),
        None => names.remove(&vid),
    };
    one(
        json!({"op": "set_switch", "name": e.node().name, "vlan_names": names.into_iter().collect::<Vec<_>>()}),
    )
}

pub(super) fn vlan_name(e: &mut Env, w: &[String]) -> R {
    let name = last(w);
    if !crate::control::vlan_name_ok(name) {
        return Err("% Namnet får vara högst 32 tecken utan mellanslag.".into());
    }
    put_vlan_name(e, Some(name))
}

pub(super) fn no_vlan_name(e: &mut Env, _: &[String]) -> R {
    put_vlan_name(e, None)
}

/// Den virtuella adressen `vip` med prefixet från gränssnittets nät.
fn virtual_address(e: &mut Env, vip: &str) -> Result<(Ipv4Addr, u8), String> {
    let vip = ip4(vip)?;
    let (n, iface) = target(e)?;
    let len = crate::frr::interfaces(e.ctx.topo, &n)
        .into_iter()
        .filter(|(i, _)| *i == iface)
        .flat_map(|(_, a)| a)
        .filter_map(|a| {
            let (ip, len) = a.split_once('/')?;
            Some((ip.parse::<Ipv4Addr>().ok()?, len.parse::<u8>().ok()?))
        })
        .find(|&(ip, len)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0);
            u32::from(ip) & mask == u32::from(vip) & mask
        })
        .map(|(_, len)| len)
        .ok_or("% Den virtuella adressen ska ligga i gränssnittets nät: sätt ip address först.")?;
    Ok((vip, len))
}

// ---------------------------------------------------------------- HSRP

/// Gruppnumret i `standby N ...` (0-255, i version 2 till 4095).
fn standby_group(s: &str) -> Result<u16, String> {
    s.parse()
        .ok()
        .filter(|v| *v <= 4095)
        .ok_or_else(|| "% Gruppnumret är 0-255, i version 2 till 4095.".into())
}

/// Ändrar HSRP-gruppen i `w` på gränssnittet man står i. Finns den inte än
/// hålls den i kommandoraden tills `ip` anger den virtuella adressen.
fn change_standby(e: &mut Env, w: &[String], f: impl FnOnce(&mut HsrpGroup) -> Result<(), String>) -> R {
    let (n, iface) = target(e)?;
    let at = if w[0] == "no" { 2 } else { 1 };
    let group = standby_group(&w[at])?;
    let key = (n.name.clone(), iface.clone(), group);
    let mut list = n.ns.hsrp.clone();
    if let Some(g) = list.iter_mut().find(|g| g.iface == iface && g.group == group) {
        f(g)?;
        crate::hsrp::check(g).map_err(|x| format!("% {x}"))?;
        return one(json!({"op": "set_device", "name": n.name, "hsrp": list}));
    }
    let v2 = e.s.hsrp_v2.contains(&(n.name.clone(), iface.clone()))
        || list.iter().any(|g| g.iface == iface && g.v2);
    let mut g = e.s.hsrp.remove(&key).unwrap_or(HsrpGroup {
        iface,
        group,
        v2,
        ..Default::default()
    });
    f(&mut g)?;
    if g.address.is_empty() {
        e.s.hsrp.insert(key, g);
        return text("Gruppen sparas när den virtuella adressen anges med ip.");
    }
    crate::hsrp::check(&g).map_err(|x| format!("% {x}"))?;
    list.push(g);
    one(json!({"op": "set_device", "name": n.name, "hsrp": list}))
}

pub(super) fn standby_ip(e: &mut Env, w: &[String]) -> R {
    let (vip, len) = virtual_address(e, last(w))?;
    change_standby(e, w, |g| {
        g.address = format!("{vip}/{len}");
        Ok(())
    })
}

pub(super) fn standby_priority(e: &mut Env, w: &[String]) -> R {
    let p: u8 = last(w).parse().map_err(|_| "% Prioriteten är 0-255.")?;
    change_standby(e, w, |g| {
        g.priority = p;
        Ok(())
    })
}

/// `standby N preempt [delay minimum S]`.
pub(super) fn standby_preempt(e: &mut Env, w: &[String]) -> R {
    let delay: u16 = match w.iter().any(|x| x == "delay") {
        true => num(last(w))?,
        false => 0,
    };
    change_standby(e, w, |g| {
        g.preempt = true;
        g.preempt_delay = delay;
        Ok(())
    })
}

pub(super) fn no_standby_preempt(e: &mut Env, w: &[String]) -> R {
    change_standby(e, w, |g| {
        g.preempt = false;
        g.preempt_delay = 0;
        Ok(())
    })
}

pub(super) fn standby_timers(e: &mut Env, w: &[String]) -> R {
    let hello: u16 = num(&w[w.len() - 2])?;
    let hold: u16 = num(last(w))?;
    change_standby(e, w, |g| {
        g.hello = hello;
        g.hold = hold;
        Ok(())
    })
}

pub(super) fn standby_auth(e: &mut Env, w: &[String]) -> R {
    let password = last(w).to_string();
    if !crate::hsrp::password_ok(&password) {
        return Err("% Lösenordet är högst 8 tecken, utan mellanslag.".into());
    }
    change_standby(e, w, |g| {
        g.password = password;
        Ok(())
    })
}

/// `standby N track GRÄNSSNITT [decrement D]`.
pub(super) fn standby_track(e: &mut Env, w: &[String]) -> R {
    let with = w.iter().any(|x| x == "decrement");
    let input = w[if with { w.len() - 3 } else { w.len() - 1 }].clone();
    let decrement: u8 = match with {
        true => num(last(w))?,
        false => crate::hsrp::DEFAULT_DECREMENT,
    };
    let (n, _) = target(e)?;
    let iface = ifname::resolve(e.ctx.topo, n.id, &input)?;
    change_standby(e, w, |g| {
        g.track.retain(|t| t.iface != iface);
        g.track.push(crate::hsrp::Track { iface, decrement });
        Ok(())
    })
}

/// `standby version {1|2}` gäller alla grupper på gränssnittet.
pub(super) fn standby_version(e: &mut Env, w: &[String]) -> R {
    let v2 = match last(w) {
        "1" => false,
        "2" => true,
        _ => return Err("% Versionen är 1 eller 2.".into()),
    };
    let (n, iface) = target(e)?;
    let key = (n.name.clone(), iface.clone());
    if v2 {
        e.s.hsrp_v2.insert(key);
    } else {
        e.s.hsrp_v2.remove(&key);
    }
    for ((name, i, _), g) in &mut e.s.hsrp {
        if *name == n.name && *i == iface {
            g.v2 = v2;
        }
    }
    let mut list = n.ns.hsrp.clone();
    let mut changed = false;
    for g in list.iter_mut().filter(|g| g.iface == iface && g.v2 != v2) {
        g.v2 = v2;
        crate::hsrp::check(g).map_err(|x| format!("% {x}"))?;
        changed = true;
    }
    if !changed {
        return text("");
    }
    one(json!({"op": "set_device", "name": n.name, "hsrp": list}))
}

pub(super) fn no_standby(e: &mut Env, w: &[String]) -> R {
    let (n, iface) = target(e)?;
    let group = standby_group(last(w))?;
    let pending = e.s.hsrp.remove(&(n.name.clone(), iface.clone(), group)).is_some();
    let mut list = n.ns.hsrp.clone();
    let before = list.len();
    list.retain(|g| !(g.iface == iface && g.group == group));
    if list.len() == before {
        return if pending {
            text("")
        } else {
            Err(format!("% Gränssnittet har ingen grupp {group}."))
        };
    }
    one(json!({"op": "set_device", "name": n.name, "hsrp": list}))
}

// ---------------------------------------------------------------- VRRP

/// Grupp 0 finns inte i VRRP.
fn group(s: &str) -> Result<u8, String> {
    s.parse()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| "% Gruppnumret är 1-255.".into())
}

/// Ändrar gruppen `w[1]` på gränssnittet man står i. Finns den inte än hålls
/// den i kommandoraden tills `ip` anger den virtuella adressen.
fn change_group(e: &mut Env, w: &[String], f: impl FnOnce(&mut VrrpInstance) -> Result<(), String>) -> R {
    let (n, iface) = target(e)?;
    let at = if w[0] == "no" { 2 } else { 1 };
    let vrid = group(&w[at])?;
    let key = (n.name.clone(), iface.clone(), vrid);
    let mut list = n.ns.vrrp.clone();
    if let Some(v) = list.iter_mut().find(|v| v.iface == iface && v.vrid == vrid) {
        f(v)?;
        return one(json!({"op": "set_device", "name": n.name, "vrrp": list}));
    }
    let mut v = e.s.vrrp.remove(&key).unwrap_or(VrrpInstance {
        iface,
        vrid,
        ..Default::default()
    });
    f(&mut v)?;
    if v.address.is_empty() {
        e.s.vrrp.insert(key, v);
        return text("Gruppen sparas när den virtuella adressen anges med ip.");
    }
    list.push(v);
    one(json!({"op": "set_device", "name": n.name, "vrrp": list}))
}

pub(super) fn vrrp_ip(e: &mut Env, w: &[String]) -> R {
    let (vip, len) = virtual_address(e, last(w))?;
    change_group(e, w, |v| {
        v.address = format!("{vip}/{len}");
        Ok(())
    })
}

pub(super) fn vrrp_priority(e: &mut Env, w: &[String]) -> R {
    let p: u8 = last(w)
        .parse()
        .ok()
        .filter(|p| (1..=254).contains(p))
        .ok_or("% Prioriteten är 1-254.")?;
    change_group(e, w, |v| {
        v.priority = p;
        Ok(())
    })
}

pub(super) fn vrrp_preempt(e: &mut Env, w: &[String]) -> R {
    change_group(e, w, |v| {
        v.nopreempt = false;
        Ok(())
    })
}

pub(super) fn no_vrrp_preempt(e: &mut Env, w: &[String]) -> R {
    change_group(e, w, |v| {
        v.nopreempt = true;
        Ok(())
    })
}

/// `vrrp N timers advertise N`.
pub(super) fn vrrp_timers(e: &mut Env, w: &[String]) -> R {
    let n: u8 = num(last(w))?;
    change_group(e, w, |v| {
        v.advert = n;
        Ok(())
    })
}

pub(super) fn vrrp_track(e: &mut Env, w: &[String]) -> R {
    let input = last(w).to_string();
    let (n, _) = target(e)?;
    let track = ifname::resolve(e.ctx.topo, n.id, &input)?;
    change_group(e, w, |v| {
        v.track = track;
        Ok(())
    })
}

pub(super) fn no_vrrp(e: &mut Env, w: &[String]) -> R {
    let (n, iface) = target(e)?;
    let vrid = group(last(w))?;
    let pending = e.s.vrrp.remove(&(n.name.clone(), iface.clone(), vrid)).is_some();
    let mut list = n.ns.vrrp.clone();
    let before = list.len();
    list.retain(|v| !(v.iface == iface && v.vrid == vrid));
    if list.len() == before {
        return if pending {
            text("")
        } else {
            Err(format!("% Gränssnittet har ingen grupp {vrid}."))
        };
    }
    one(json!({"op": "set_device", "name": n.name, "vrrp": list}))
}

// ---------------------------------------------------------------- DNS, klocka

pub(super) fn domain_name(e: &mut Env, w: &[String]) -> R {
    let note = if e.node().ns.nameservers.is_empty() {
        "Sökdomänen används när enheten har en namnserver (ip name-server)."
    } else {
        ""
    };
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "domain_name": last(w)})],
        note,
    )
}

pub(super) fn no_domain_name(e: &mut Env, _: &[String]) -> R {
    one(json!({"op": "set_device", "name": e.node().name, "domain_name": ""}))
}

pub(super) fn domain_lookup(_: &mut Env, _: &[String]) -> R {
    text("Kommandoraden slår aldrig upp felskrivna ord som namn, så det finns inget att ändra.")
}

pub(super) fn clock(_: &mut Env, _: &[String]) -> R {
    text(trf(format!(
        "{} UTC (datorns klocka; alla enheter delar den)",
        crate::journal::fmt_time(crate::journal::now())
    )))
}

pub(super) fn users(_: &mut Env, _: &[String]) -> R {
    text("Bara den här kommandoraden: Nätlabbs enheter har inga inloggade användare.")
}

// ---------------------------------------------------------------- grannar

pub(super) fn lldp_status(e: &mut Env, _: &[String]) -> R {
    // Automationen (ios_facts) känner bara igen den engelska raden.
    if e.s.vty.is_some() && !crate::lldp::applies(e.node()) {
        return text("% LLDP is not enabled");
    }
    text(if crate::lldp::applies(e.node()) {
        "LLDP är påslaget (lldp run)."
    } else {
        "% LLDP är inte påslaget (kommandot `lldp run`)."
    })
}

/// Cisco-kommandot för grannar. CDP finns inte: LLDP visas när det är på,
/// annars ritningens kablar.
pub(super) fn cdp(e: &mut Env, w: &[String]) -> R {
    if e.ctx.built.is_some() && crate::lldp::applies(e.node()) {
        return match show::lldp(e, w)? {
            Reply::Show(s) => {
                let inner = s.render;
                Ok(Reply::Show(Show {
                    reads: s.reads,
                    render: Box::new(move |out| {
                        format!(
                            "{}\n{}",
                            tr("CDP finns inte här; detta har LLDP hört:"),
                            inner(out)
                        )
                    }),
                }))
            }
            other => Ok(other),
        };
    }
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = vec![
        trl("CDP finns inte här, och LLDP är inte igång: grannarna ur ritningens kablar.").into_owned(),
        format!("{:<20} {:<24} {}", "Device ID", "Local Intf", "Port ID"),
    ];
    for port in ifname::ports(t, id) {
        let Some((_, other)) = t.link(port.link).and_then(|l| l.ends_for(id)) else {
            continue;
        };
        let Some(peer) = t.node(other.node) else {
            continue;
        };
        rows.push(format!(
            "{:<20} {:<24} {}",
            peer.name,
            port.alias(),
            other.iface.name
        ));
    }
    Ok(Reply::Text(rows.join("\n")))
}

// ---------------------------------------------------------------- portar

pub(super) fn descriptions(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = vec![format!("{:<24} {:<8} {}", "Interface", "Status", "Description")];
    for port in ifname::ports(t, id) {
        let Some((mine, _)) = t.link(port.link).and_then(|l| l.ends_for(id)) else {
            continue;
        };
        rows.push(format!(
            "{:<24} {:<8} {}",
            ifname::display(t, id, &port.name),
            if mine.iface.up { "up" } else { "down" },
            mine.iface.description
        ));
    }
    Ok(Reply::Text(rows.join("\n")))
}

pub(super) fn switchport(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = vec![tr("Ur ritningen:").to_string()];
    for port in ifname::ports(t, id) {
        let Some((mine, _)) = t.link(port.link).and_then(|l| l.ends_for(id)) else {
            continue;
        };
        rows.push(format!("Name: {}", ifname::display(t, id, &port.name)));
        match &mine.iface.vlan {
            VlanMode::Trunk(v) => {
                let list: Vec<String> = v.iter().map(u16::to_string).collect();
                rows.push("  Administrative Mode: trunk".into());
                rows.push(format!("  Trunking VLANs Enabled: {}", list.join(",")));
                if let Some(n) = mine.iface.native_vlan {
                    rows.push(format!("  Trunking Native Mode VLAN: {n}"));
                }
            }
            other => {
                let v = match other {
                    VlanMode::Access(v) => *v,
                    _ => 1,
                };
                rows.push("  Administrative Mode: static access".into());
                rows.push(format!("  Access Mode VLAN: {v}"));
                if let Some(voice) = mine.iface.voice_vlan {
                    rows.push(format!("  Voice VLAN: {voice}"));
                }
            }
        }
    }
    Ok(Reply::Text(rows.join("\n")))
}

pub(super) fn port_security_table(e: &mut Env, _: &[String]) -> R {
    let t = e.ctx.topo;
    let id = e.s.node;
    let mut rows = Vec::new();
    for port in ifname::ports(t, id) {
        let Some(p) = t
            .link(port.link)
            .and_then(|l| l.ends_for(id))
            .and_then(|(m, _)| m.iface.port_security.as_ref())
        else {
            continue;
        };
        rows.push(format!(
            "{:<24} {:<10} {:<8} {}",
            ifname::display(t, id, &port.name),
            p.max_macs,
            p.allowed.len(),
            match p.violation {
                PortSecurityAction::Protect => "Protect",
                PortSecurityAction::Restrict => "Restrict",
                PortSecurityAction::Shutdown => "Shutdown",
            }
        ));
    }
    if rows.is_empty() {
        return text("Ingen port har port security.");
    }
    rows.insert(
        0,
        format!(
            "{:<24} {:<10} {:<8} {}",
            "Secure Port", "MaxAddr", "Static", "Action"
        ),
    );
    Ok(Reply::Text(rows.join("\n")))
}

/// `speed`: bandbredden på kabeln (netem), åt båda hållen.
fn put_speed(e: &Env, mbit: u32) -> R {
    let port = current(e)?;
    let peer = peer_name(e)?;
    edits(
        vec![json!({
            "op": "set_cable", "a": e.node().name, "b": peer, "a_iface": port,
            "rate_kbit": mbit.saturating_mul(1000),
        })],
        "Gäller kabeln, åt båda hållen.",
    )
}

pub(super) fn speed(e: &mut Env, w: &[String]) -> R {
    let mbit: u32 = if last(w) == "auto" { 0 } else { num(last(w))? };
    put_speed(e, mbit)
}

pub(super) fn no_speed(e: &mut Env, _: &[String]) -> R {
    put_speed(e, 0)
}
