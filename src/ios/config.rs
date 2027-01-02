//! Konfigurationskommandona. Varje kommando blir samma [`Edit`] som
//! styrningen använder, så det kontrolleras och går att ångra.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Value, json};

use super::{Env, Mode, PoolDraft, Reply, ifname, tunnel};
use crate::control::{self, Edit};
use crate::frr::{self, BgpNeighbor, OspfIface, RipIface};
use crate::i18n::trl;
use crate::model::{DhcpServer, Iface, Mirror, MirrorDirection, MirrorSource, Route, SubIface, VlanMode};

pub(super) type R = Result<Reply, String>;

pub(super) fn text(s: impl Into<String>) -> R {
    Ok(Reply::Text(trl(&s.into()).into_owned()))
}

fn edit(v: Value) -> Result<Edit, String> {
    let edit: Edit = serde_json::from_value(v.clone()).map_err(|e| format!("% Internt fel: {e}"))?;
    // serde hoppar över okända fält; ett felstavat fält får inte tappas tyst.
    let kept = serde_json::to_value(&edit).unwrap_or_default();
    match v
        .as_object()
        .and_then(|o| o.keys().find(|k| kept.get(k.as_str()).is_none()))
    {
        Some(k) => Err(format!("% Internt fel: fältet {k} finns inte.")),
        None => Ok(edit),
    }
}

pub(super) fn edits(list: Vec<Value>, note: impl Into<String>) -> R {
    Ok(Reply::Edits {
        edits: list.into_iter().map(edit).collect::<Result<_, _>>()?,
        note: note.into(),
    })
}

pub(super) fn one(v: Value) -> R {
    edits(vec![v], "")
}

/// Sista ordet.
pub(super) fn last(w: &[String]) -> &str {
    w.last().map_or("", String::as_str)
}

pub(super) fn num<T: std::str::FromStr>(s: &str) -> Result<T, String> {
    s.parse().map_err(|_| format!("% {s} är för stort."))
}

pub(super) fn ip4(s: &str) -> Result<Ipv4Addr, String> {
    s.parse().map_err(|_| format!("% {s} är ingen IPv4-adress."))
}

/// Prefixlängden för en nätmask, om den är sammanhängande.
fn prefix_len(mask: &str) -> Result<u8, String> {
    let m = u32::from(ip4(mask)?);
    if m.leading_ones() + m.trailing_zeros() != 32 {
        return Err(format!("% {mask} är ingen nätmask."));
    }
    Ok(m.leading_ones() as u8)
}

fn mask_of(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(len.min(32))).unwrap_or(0)
}

/// `nät/längd` ur adress och mask; adressen måste vara nätets.
fn network(addr: &str, mask: &str) -> Result<String, String> {
    let len = prefix_len(mask)?;
    let a = u32::from(ip4(addr)?);
    if a & !mask_of(len) != 0 {
        return Err(format!("% {addr} med masken {mask} är ingen nätadress."));
    }
    Ok(format!("{addr}/{len}"))
}

fn v4_of(addr: &str) -> Option<(Ipv4Addr, u8)> {
    let (a, l) = addr.split_once('/')?;
    Some((a.parse().ok()?, l.parse().ok()?))
}

// ---------------------------------------------------------------- lägen

pub(super) fn nothing(_: &mut Env, _: &[String]) -> R {
    text("")
}

pub(super) fn enable(e: &mut Env, _: &[String]) -> R {
    // Över SSH kan det kräva lösenord; SSH-sessionen frågar.
    if e.s.vty.is_some() && e.s.mode == Mode::User {
        return Ok(Reply::Enable);
    }
    e.s.mode = Mode::Priv;
    text("")
}

pub(super) fn disable(e: &mut Env, _: &[String]) -> R {
    e.s.mode = Mode::User;
    text("")
}

pub(super) fn configure(e: &mut Env, _: &[String]) -> R {
    e.s.mode = Mode::Config;
    text("Ändringar görs i ritningen. Avsluta med end; de kan ångras i programmet.")
}

pub(super) fn close(_: &mut Env, _: &[String]) -> R {
    Ok(Reply::Close)
}

pub(super) fn exit(e: &mut Env, _: &[String]) -> R {
    e.s.mode = match e.s.mode {
        Mode::Config => Mode::Priv,
        Mode::PubkeyUser(_) => Mode::PubkeyChain,
        Mode::Key(ref name) => Mode::KeyChain(name.clone()),
        _ => Mode::Config,
    };
    leave_notes(e)
}

pub(super) fn end(e: &mut Env, _: &[String]) -> R {
    e.s.mode = Mode::Priv;
    leave_notes(e)
}

/// Det som inte blev sparat när man går därifrån.
fn leave_notes(e: &mut Env) -> R {
    let mut out = Vec::new();
    for name in std::mem::take(&mut e.s.drafts).keys() {
        out.push(format!("% DHCP-poolen {name} sparades inte: den saknar network."));
    }
    if !e.s.mode.is_config() {
        for n in std::mem::take(&mut e.s.mirrors).keys() {
            out.push(format!(
                "% monitor session {n} sparades inte: den behöver både source och destination."
            ));
        }
    }
    text(out.join("\n"))
}

pub(super) fn write(_: &mut Env, _: &[String]) -> R {
    Ok(Reply::Save)
}

// ---------------------------------------------------------------- globalt

pub(super) fn hostname(e: &mut Env, w: &[String]) -> R {
    one(json!({"op": "rename_device", "name": e.node().name, "new_name": last(w)}))
}

pub(super) fn interface(e: &mut Env, w: &[String]) -> R {
    // `interface vlan10` utan mellanslag.
    let lower = last(w).to_ascii_lowercase();
    if let Some(v) = lower.strip_prefix("vlan")
        && e.node().kind.is_switch()
        && v.parse::<u16>().is_ok()
    {
        return super::switching::interface_vlan(e, &[v.to_string()]);
    }
    if let Some(name) = tunnel::name_of(last(w)) {
        return tunnel::enter(e, name);
    }
    let name = ifname::resolve(e.ctx.topo, e.s.node, last(w))?;
    let Some((parent, vid)) = name.split_once('.') else {
        e.s.mode = Mode::If(name);
        return text("");
    };
    if e.node().kind.is_switch() {
        return Err("% En switch har inga undergränssnitt.".into());
    }
    let vid: u16 = num(vid)?;
    let exists = iface_of(e, parent)?.vlans.iter().any(|v| v.vid == vid);
    e.s.mode = Mode::If(name.clone());
    if exists {
        return text("");
    }
    one(json!({"op": "set_sub_interface", "device": e.node().name, "iface": parent, "vid": vid}))
}

pub(super) fn vlan(e: &mut Env, w: &[String]) -> R {
    let v: u16 = num(last(w))?;
    if !(1..=4094).contains(&v) {
        return Err("% VLAN är 1-4094.".into());
    }
    e.s.mode = Mode::Vlan(v);
    text("Ett VLAN finns när en port eller trunk använder det; namnet sparas med switchen.")
}

fn main_routes(e: &Env) -> Vec<Route> {
    e.node()
        .ns
        .routes
        .iter()
        .filter(|r| r.vrf.is_empty())
        .cloned()
        .collect()
}

fn routes_edit(e: &Env, routes: Vec<Route>) -> Value {
    json!({"op": "set_static_routes", "device": e.node().name, "routes": routes})
}

pub(super) fn ip_route(e: &mut Env, w: &[String]) -> R {
    let [.., dest, mask, hop] = w else {
        return Err("% Ofullständigt kommando.".into());
    };
    let dest = network(dest, mask)?;
    let (via, dev) = match hop.parse::<Ipv4Addr>() {
        Ok(_) => (hop.clone(), String::new()),
        Err(_) => (String::new(), ifname::resolve(e.ctx.topo, e.s.node, hop)?),
    };
    if dest.ends_with("/0") {
        if via.is_empty() {
            return Err("% Standardrutten behöver en adress som nästa hopp i Nätlabb.".into());
        }
        return one(json!({"op": "set_device", "name": e.node().name, "gateway": via}));
    }
    let mut routes = main_routes(e);
    routes.retain(|r| !(r.dest == dest && r.via == via && r.dev == dev));
    routes.push(Route {
        dest,
        via,
        dev,
        vrf: String::new(),
    });
    one(routes_edit(e, routes))
}

pub(super) fn no_ip_route(e: &mut Env, w: &[String]) -> R {
    // `no ip route NÄT MASK [HOPP]`.
    let (dest, mask) = (&w[3], &w[4]);
    let dest = network(dest, mask)?;
    let hop = w.get(5).map(String::as_str);
    let dev = match hop {
        Some(h) if h.parse::<Ipv4Addr>().is_err() => Some(ifname::resolve(e.ctx.topo, e.s.node, h)?),
        _ => None,
    };
    let matches = |via: &str, d: &str| match (hop, &dev) {
        (None, _) => true,
        (_, Some(x)) => d == x,
        (Some(h), None) => via == h,
    };
    if dest.ends_with("/0") {
        let gw = &e.node().ns.gateway;
        if gw.is_empty() || !matches(gw, "") {
            return Err("% Det finns ingen sådan rutt.".into());
        }
        return one(json!({"op": "set_device", "name": e.node().name, "gateway": ""}));
    }
    let mut routes = main_routes(e);
    let before = routes.len();
    routes.retain(|r| !(r.dest == dest && matches(&r.via, &r.dev)));
    if routes.len() == before {
        return Err("% Det finns ingen sådan rutt.".into());
    }
    one(routes_edit(e, routes))
}

pub(super) fn ipv6_route(e: &mut Env, w: &[String]) -> R {
    let [.., dest, hop] = w else {
        return Err("% Ofullständigt kommando.".into());
    };
    if dest == "::/0" {
        return one(json!({"op": "set_device", "name": e.node().name, "gateway6": hop}));
    }
    let mut routes = main_routes(e);
    routes.retain(|r| !(r.dest == *dest && r.via == *hop));
    routes.push(Route {
        dest: dest.clone(),
        via: hop.clone(),
        ..Route::default()
    });
    one(routes_edit(e, routes))
}

pub(super) fn no_ipv6_route(e: &mut Env, w: &[String]) -> R {
    let [.., dest, hop] = w else {
        return Err("% Ofullständigt kommando.".into());
    };
    if dest == "::/0" && e.node().ns.gateway6 == *hop {
        return one(json!({"op": "set_device", "name": e.node().name, "gateway6": ""}));
    }
    let mut routes = main_routes(e);
    let before = routes.len();
    routes.retain(|r| !(r.dest == *dest && r.via == *hop));
    if routes.len() == before {
        return Err("% Det finns ingen sådan rutt.".into());
    }
    one(routes_edit(e, routes))
}

#[path = "config_eigrp.rs"]
pub(super) mod eigrp;

#[path = "config_flow.rs"]
pub(super) mod flow;

#[path = "config_sr.rs"]
pub(super) mod sr;

pub(super) fn set_device(e: &Env, field: &str, value: Value) -> R {
    one(json!({"op": "set_device", "name": e.node().name, field: value}))
}

pub(super) fn lldp_run(e: &mut Env, _: &[String]) -> R {
    set_device(e, "lldp", json!(true))
}

pub(super) fn no_lldp_run(e: &mut Env, _: &[String]) -> R {
    set_device(e, "lldp", json!(false))
}

pub(super) fn ip_routing(e: &mut Env, _: &[String]) -> R {
    set_device(e, "forwarding", json!(true))
}

pub(super) fn no_ip_routing(e: &mut Env, _: &[String]) -> R {
    set_device(e, "forwarding", json!(false))
}

pub(super) fn ipv6_routing(e: &mut Env, _: &[String]) -> R {
    one(json!({"op": "set_device", "name": e.node().name, "ipv6": true, "forwarding": true}))
}

pub(super) fn default_gateway(e: &mut Env, w: &[String]) -> R {
    set_device(e, "gateway", json!(last(w)))
}

pub(super) fn no_default_gateway(e: &mut Env, _: &[String]) -> R {
    set_device(e, "gateway", json!(""))
}

pub(super) fn vrf_definition(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    let mut names: Vec<String> = e.node().ns.vrfs.iter().map(|v| v.name.clone()).collect();
    e.s.mode = Mode::Vrf(name.clone());
    if names.contains(&name) {
        return text("");
    }
    names.push(name);
    set_device(e, "vrfs", json!(names))
}

pub(super) fn no_vrf_definition(e: &mut Env, w: &[String]) -> R {
    let name = last(w);
    let mut names: Vec<String> = e.node().ns.vrfs.iter().map(|v| v.name.clone()).collect();
    if !names.iter().any(|n| n == name) {
        return Err(format!("% Det finns ingen VRF som heter {name}."));
    }
    names.retain(|n| n != name);
    set_device(e, "vrfs", json!(names))
}

pub(super) fn nat_overload(e: &mut Env, w: &[String]) -> R {
    let iface = ifname::resolve(e.ctx.topo, e.s.node, &w[w.len() - 2])?;
    let list = &w[w.len() - 4];
    let note = if crate::acl::find(e.node(), list).is_some_and(crate::acl::Acl::has_rules) {
        String::new()
    } else {
        format!("Access-listan {list} har inga regler än, så all trafik ut genom {iface} NAT:as.")
    };
    edits(
        vec![
            json!({"op": "set_device", "name": e.node().name, "nat_iface": iface}),
            json!({"op": "set_nat_list", "device": e.node().name, "acl": list}),
        ],
        note,
    )
}

pub(super) fn no_nat_overload(e: &mut Env, _: &[String]) -> R {
    if e.node().ns.nat_iface.is_empty() {
        return Err("% NAT är inte på.".into());
    }
    edits(
        vec![
            json!({"op": "set_device", "name": e.node().name, "nat_iface": ""}),
            json!({"op": "set_nat_list", "device": e.node().name, "acl": ""}),
        ],
        "",
    )
}

/// Portvidarebefordringarna som `set_device forward_ports` skriver dem.
fn forwards(e: &Env) -> Vec<String> {
    e.node()
        .ns
        .forwards
        .iter()
        .map(|f| {
            let to = if f.to.contains(':') {
                format!("[{}]", f.to)
            } else {
                f.to.clone()
            };
            let internal = if f.internal == 0 { f.external } else { f.internal };
            format!("{}:{}:{to}:{internal}", f.external, f.proto.program())
        })
        .collect()
}

/// (protokoll, intern adress, intern port, gränssnitt, port utifrån).
fn static_nat(w: &[String]) -> (&str, &str, &str, &str, &str) {
    let n = w.len();
    (&w[n - 6], &w[n - 5], &w[n - 4], &w[n - 2], &w[n - 1])
}

pub(super) fn nat_static(e: &mut Env, w: &[String]) -> R {
    let (proto, to, internal, iface, external) = static_nat(w);
    let iface = ifname::resolve(e.ctx.topo, e.s.node, iface)?;
    let nat = &e.node().ns.nat_iface;
    if !nat.is_empty() && *nat != iface {
        return Err(format!(
            "% NAT går redan ut genom {nat}; Nätlabb har ett WAN-gränssnitt för NAT."
        ));
    }
    let mut list = forwards(e);
    let head = format!("{external}:{proto}:");
    list.retain(|f| !f.starts_with(&head));
    list.push(format!("{head}{to}:{internal}"));
    one(json!({"op": "set_device", "name": e.node().name, "nat_iface": iface, "forward_ports": list}))
}

pub(super) fn no_nat_static(e: &mut Env, w: &[String]) -> R {
    let (proto, to, internal, _, external) = static_nat(w);
    let entry = format!("{external}:{proto}:{to}:{internal}");
    let mut list = forwards(e);
    let before = list.len();
    list.retain(|f| *f != entry);
    if list.len() == before {
        return Err("% Det finns ingen sådan översättning.".into());
    }
    set_device(e, "forward_ports", json!(list))
}

pub(super) fn name_server(e: &mut Env, w: &[String]) -> R {
    set_device(e, "nameservers", json!(&w[2..]))
}

pub(super) fn no_name_server(e: &mut Env, _: &[String]) -> R {
    set_device(e, "nameservers", json!([]))
}

pub(super) fn ntp_server(e: &mut Env, w: &[String]) -> R {
    let mut list = e.node().ns.ntp_servers.clone();
    let new = last(w).to_string();
    if !list.contains(&new) {
        list.push(new);
    }
    set_device(e, "ntp_servers", json!(list))
}

pub(super) fn no_ntp_server(e: &mut Env, w: &[String]) -> R {
    let mut list = e.node().ns.ntp_servers.clone();
    list.retain(|s| s != last(w));
    set_device(e, "ntp_servers", json!(list))
}

pub(super) fn logging_host(e: &mut Env, w: &[String]) -> R {
    set_device(e, "syslog_server", json!(last(w)))
}

pub(super) fn no_logging_host(e: &mut Env, _: &[String]) -> R {
    set_device(e, "syslog_server", json!(""))
}

// ---------------------------------------------------------------- spanning tree, SPAN, snooping

fn set_switch(e: &Env, field: &str, value: Value, note: &str) -> R {
    edits(
        vec![json!({"op": "set_switch", "name": e.node().name, field: value})],
        note,
    )
}

/// Nätlabb har ett spanning tree per switch.
fn one_tree(w: &[String], at: usize) -> &'static str {
    if w.get(at).is_some_and(|v| v != "1") {
        "Obs: Nätlabb kör ett spanning tree för hela switchen, för alla VLAN."
    } else {
        ""
    }
}

pub(super) fn stp_mode(e: &mut Env, w: &[String]) -> R {
    let rapid = last(w) == "rapid-pvst";
    if !rapid && !e.node().switch.rstp {
        return text("");
    }
    set_switch(e, "rstp", json!(rapid), "")
}

pub(super) fn stp_on(e: &mut Env, w: &[String]) -> R {
    set_switch(e, "stp", json!(true), one_tree(w, 2))
}

pub(super) fn stp_off(e: &mut Env, w: &[String]) -> R {
    set_switch(e, "stp", json!(false), one_tree(w, 3))
}

pub(super) fn stp_priority(e: &mut Env, w: &[String]) -> R {
    set_switch(e, "priority", json!(num::<u16>(last(w))?), one_tree(w, 2))
}

pub(super) fn stp_forward(e: &mut Env, w: &[String]) -> R {
    set_switch(e, "forward_delay", json!(num::<u8>(last(w))?), one_tree(w, 2))
}

/// Porten på switchen, som den heter i en spegling.
fn mirror_port(e: &Env, input: &str) -> Result<String, String> {
    ifname::resolve(e.ctx.topo, e.s.node, input)
}

/// Sparar speglingen `n` om den har både källa och mål.
fn put_mirror(e: &mut Env, n: u32, m: Mirror) -> R {
    let mut list = e.node().switch.mirrors.clone();
    let i = n as usize - 1;
    if i < list.len() {
        list[i] = m;
    } else if !m.sources.is_empty() && !m.target.is_empty() {
        e.s.mirrors.remove(&n);
        list.push(m);
    } else {
        e.s.mirrors.insert(n, m);
        return text("");
    }
    set_device(e, "mirrors", json!(list))
}

fn mirror(e: &Env, n: &str) -> Result<(u32, Mirror), String> {
    let n: u32 = num(n)?;
    if n == 0 || n > 64 {
        return Err("% Sessionsnumret är 1-64.".into());
    }
    let m = e
        .node()
        .switch
        .mirrors
        .get(n as usize - 1)
        .or_else(|| e.s.mirrors.get(&n))
        .cloned()
        .unwrap_or_default();
    Ok((n, m))
}

pub(super) fn monitor_source(e: &mut Env, w: &[String]) -> R {
    let (n, mut m) = mirror(e, &w[2])?;
    let port = mirror_port(e, &w[5])?;
    let direction = match w.get(6).map(String::as_str) {
        Some("rx") => MirrorDirection::In,
        Some("tx") => MirrorDirection::Out,
        _ => MirrorDirection::Both,
    };
    m.sources.retain(|s| s.port != port);
    m.sources.push(MirrorSource { port, direction });
    put_mirror(e, n, m)
}

pub(super) fn monitor_destination(e: &mut Env, w: &[String]) -> R {
    let (n, mut m) = mirror(e, &w[2])?;
    m.target = mirror_port(e, last(w))?;
    put_mirror(e, n, m)
}

pub(super) fn no_monitor(e: &mut Env, w: &[String]) -> R {
    let n: usize = num(last(w))?;
    let mut list = e.node().switch.mirrors.clone();
    let pending = e.s.mirrors.remove(&(n as u32)).is_some();
    if n == 0 || n > list.len() {
        return if pending {
            text("")
        } else {
            Err(format!("% Det finns ingen monitor session {n}."))
        };
    }
    list.remove(n - 1);
    set_device(e, "mirrors", json!(list))
}

pub(super) fn snooping(e: &mut Env, _: &[String]) -> R {
    set_device(e, "snooping", json!(true))
}

pub(super) fn no_snooping(e: &mut Env, _: &[String]) -> R {
    set_device(e, "snooping", json!(false))
}

pub(super) fn ra_guard(e: &mut Env, _: &[String]) -> R {
    set_device(e, "ra_guard", json!(true))
}

pub(super) fn no_ra_guard(e: &mut Env, _: &[String]) -> R {
    set_device(e, "ra_guard", json!(false))
}

pub(super) fn dhcp6_guard(e: &mut Env, _: &[String]) -> R {
    set_device(e, "dhcp6_guard", json!(true))
}

pub(super) fn no_dhcp6_guard(e: &mut Env, _: &[String]) -> R {
    set_device(e, "dhcp6_guard", json!(false))
}

fn trusted(e: &Env) -> Vec<String> {
    e.node()
        .switch
        .snooping
        .as_ref()
        .map(|s| s.trusted.clone())
        .unwrap_or_default()
}

pub(super) fn trust(e: &mut Env, _: &[String]) -> R {
    let port = current(e)?;
    let mut list = trusted(e);
    if !list.contains(&port) {
        list.push(port);
    }
    set_device(e, "snooping_trusted", json!(list))
}

pub(super) fn no_trust(e: &mut Env, _: &[String]) -> R {
    let port = current(e)?;
    let mut list = trusted(e);
    list.retain(|p| *p != port);
    set_device(e, "snooping_trusted", json!(list))
}

pub(super) fn rate_limit(e: &mut Env, w: &[String]) -> R {
    let n: u32 = num(last(w))?;
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "snooping_rate_limit": n})],
        "Obs: gränsen gäller alla obetrodda portar på switchen.",
    )
}

// ---------------------------------------------------------------- gränssnitt

/// Gränssnittet man står i.
pub(super) fn current(e: &Env) -> Result<String, String> {
    match &e.s.mode {
        Mode::If(n) => Ok(n.clone()),
        _ => Err("% Välj ett gränssnitt först.".into()),
    }
}

/// Inställningarna för en port eller ett bond (utan undergränssnitt).
fn iface_of(e: &Env, name: &str) -> Result<Iface, String> {
    control::iface_end(e.ctx.topo, e.s.node, name)
        .map_err(|er| format!("% {er:#}"))
        .and_then(|(l, is_a)| {
            let l = e.ctx.topo.link(l).ok_or("% Kabeln finns inte.")?;
            Ok(if is_a { &l.a.iface } else { &l.b.iface }.clone())
        })
}

/// Undergränssnittet man står i: (moderns namn, inställningarna).
fn sub_of(e: &Env) -> Result<Option<(String, SubIface)>, String> {
    let name = current(e)?;
    let Some((parent, vid)) = name.split_once('.') else {
        return Ok(None);
    };
    let vid: u16 = num(vid)?;
    let sub = iface_of(e, parent)?
        .vlans
        .into_iter()
        .find(|v| v.vid == vid)
        .ok_or_else(|| format!("% Undergränssnittet {name} finns inte längre."))?;
    Ok(Some((parent.to_string(), sub)))
}

fn set_interface(e: &Env, field: &str, value: Value) -> R {
    let iface = current(e)?;
    if iface.contains('.') {
        return Err("% Det går inte att ställa in på ett undergränssnitt i Nätlabb.".into());
    }
    one(json!({"op": "set_interface", "device": e.node().name, "iface": iface, field: value}))
}

fn set_sub(e: &Env, parent: &str, vid: u16, field: &str, value: Value) -> Value {
    json!({"op": "set_sub_interface", "device": e.node().name, "iface": parent, "vid": vid, field: value})
}

fn addresses(e: &Env) -> Result<Vec<String>, String> {
    if let Some(list) = tunnel::addresses(e) {
        return Ok(list);
    }
    Ok(match sub_of(e)? {
        Some((_, sub)) => sub.addrs,
        None => iface_of(e, &current(e)?)?.addrs,
    })
}

fn put_addresses(e: &Env, addrs: Vec<String>) -> R {
    if tunnel::current(e).is_some() {
        // En tunnel har en adress av varje familj: den första.
        let first = |six: bool| {
            addrs
                .iter()
                .find(|a| is_v6(a) == six)
                .cloned()
                .unwrap_or_default()
        };
        let (v4, v6) = (first(false), first(true));
        return tunnel::change(e, |g| (g.address, g.address6) = (v4, v6));
    }
    match sub_of(e)? {
        Some((parent, sub)) => one(set_sub(e, &parent, sub.vid, "addrs", json!(addrs))),
        None => set_interface(e, "addrs", json!(addrs)),
    }
}

/// `adress/längd` för en värd, ur adress och mask.
pub(super) fn address_of(addr: &str, mask: &str) -> Result<String, String> {
    let len = prefix_len(mask)?;
    let a = u32::from(ip4(addr)?);
    let host = a & !mask_of(len);
    if len < 31 && (host == 0 || host == !mask_of(len)) {
        return Err(format!(
            "% {addr} med masken {mask} är nätets eller utsändningens adress."
        ));
    }
    Ok(format!("{addr}/{len}"))
}

pub(super) fn ip_address(e: &mut Env, w: &[String]) -> R {
    let secondary = last(w) == "secondary";
    let new = address_of(&w[2], &w[3])?;
    let mut list = addresses(e)?;
    if !secondary {
        list.retain(|x| v4_of(x).is_none());
    }
    list.retain(|x| *x != new);
    let at = if secondary { list.len() } else { 0 };
    list.insert(at, new);
    put_addresses(e, list)
}

pub(super) fn no_ip_address(e: &mut Env, _: &[String]) -> R {
    let mut list = addresses(e)?;
    list.retain(|x| v4_of(x).is_none());
    put_addresses(e, list)
}

fn is_v6(a: &str) -> bool {
    a.contains(':')
}

pub(super) fn ipv6_address(e: &mut Env, w: &[String]) -> R {
    let new = last(w).to_string();
    let mut list = addresses(e)?;
    let tunnel = tunnel::current(e).is_some();
    if tunnel {
        list.retain(|x| !is_v6(x));
    }
    if !list.contains(&new) {
        list.push(new);
    }
    if tunnel && !e.node().ns.disable_ipv6 {
        return put_addresses(e, list);
    }
    if tunnel {
        return Err("% IPv6 är avstängt i enheten. Slå på det i inspektorn först.".into());
    }
    let name = e.node().name.clone();
    let mut out = Vec::new();
    if e.node().ns.disable_ipv6 {
        out.push(json!({"op": "set_device", "name": name, "ipv6": true}));
    }
    match sub_of(e)? {
        Some((parent, sub)) => out.push(set_sub(e, &parent, sub.vid, "addrs", json!(list))),
        None => out.push(json!({"op": "set_interface", "device": name, "iface": current(e)?, "addrs": list})),
    }
    edits(out, "")
}

pub(super) fn no_ipv6_address(e: &mut Env, _: &[String]) -> R {
    let mut list = addresses(e)?;
    list.retain(|x| !is_v6(x));
    put_addresses(e, list)
}

pub(super) fn shutdown(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "up", json!(false))
}

pub(super) fn no_shutdown(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "up", json!(true))
}

pub(super) fn mtu(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "mtu", json!(num::<u32>(last(w))?))
}

pub(super) fn description(e: &mut Env, w: &[String]) -> R {
    let from = w
        .iter()
        .position(|x| x.eq_ignore_ascii_case("description"))
        .map_or(1, |i| i + 1);
    set_interface(
        e,
        "description",
        json!(w.get(from..).unwrap_or_default().join(" ")),
    )
}

pub(super) fn no_description(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "description", json!(""))
}

fn put_vrf(e: &Env, vrf: &str) -> R {
    match sub_of(e)? {
        Some((parent, sub)) => one(set_sub(e, &parent, sub.vid, "vrf", json!(vrf))),
        None => set_interface(e, "vrf", json!(vrf)),
    }
}

pub(super) fn vrf_forwarding(e: &mut Env, w: &[String]) -> R {
    put_vrf(e, last(w))
}

pub(super) fn no_vrf_forwarding(e: &mut Env, _: &[String]) -> R {
    put_vrf(e, "")
}

pub(super) fn encapsulation(e: &mut Env, w: &[String]) -> R {
    let name = current(e)?;
    match name.split_once('.') {
        Some((_, vid)) if vid == last(w) => text(""),
        Some((parent, _)) => Err(format!(
            "% I Nätlabb heter undergränssnittet efter sitt VLAN: använd interface {parent}.{}.",
            last(w)
        )),
        None => Err("% encapsulation gäller ett undergränssnitt, t.ex. Gi0/0.10.".into()),
    }
}

pub(super) fn helper_address(e: &mut Env, w: &[String]) -> R {
    let (iface, server) = (current(e)?, last(w).to_string());
    let mut relay = e.node().ns.dhcp_relay.clone().unwrap_or_default();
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
    one(json!({"op": "set_dhcp", "device": e.node().name, "relay": relay}))
}

pub(super) fn no_helper_address(e: &mut Env, w: &[String]) -> R {
    let iface = current(e)?;
    let mut relay = e.node().ns.dhcp_relay.clone().unwrap_or_default();
    if relay.server != last(w) || !relay.ifaces.contains(&iface) {
        return Err("% Gränssnittet skickar inte DHCP till den servern.".into());
    }
    relay.ifaces.retain(|i| *i != iface);
    one(json!({"op": "set_dhcp", "device": e.node().name, "relay": relay}))
}

fn ospf_ifaces(e: &Env) -> Vec<OspfIface> {
    e.node()
        .ns
        .routing
        .ospf
        .as_ref()
        .map(|o| o.ifaces.clone())
        .unwrap_or_default()
}

fn put_ospf(e: &Env, ifaces: Vec<OspfIface>) -> R {
    one(json!({"op": "set_device", "name": e.node().name, "ospf": true, "ospf_ifaces": ifaces}))
}

fn ospf_iface_mut<'a>(list: &'a mut Vec<OspfIface>, name: &str) -> &'a mut OspfIface {
    let i = list.iter().position(|i| i.iface == name).unwrap_or_else(|| {
        list.push(OspfIface {
            iface: name.to_string(),
            ..OspfIface::default()
        });
        list.len() - 1
    });
    &mut list[i]
}

pub(super) fn ospf_cost(e: &mut Env, w: &[String]) -> R {
    let iface = current(e)?;
    let mut list = ospf_ifaces(e);
    ospf_iface_mut(&mut list, &iface).cost = num(last(w))?;
    put_ospf(e, list)
}

pub(super) fn ospf_hello(e: &mut Env, w: &[String]) -> R {
    set_device(e, "ospf_hello", json!(num::<u16>(last(w))?))
}

pub(super) fn ospf_area(e: &mut Env, w: &[String]) -> R {
    let iface = current(e)?;
    let mut list = ospf_ifaces(e);
    ospf_iface_mut(&mut list, &iface).area = area(last(w))?;
    put_ospf(e, list)
}

pub(super) fn nat_side(_: &mut Env, _: &[String]) -> R {
    text("Behövs inte: ip nat inside source list N interface X overload slår på NAT ut genom X.")
}

pub(super) fn switchport_mode(e: &mut Env, w: &[String]) -> R {
    let now = iface_of(e, &current(e)?)?.vlan;
    if last(w) == "access" {
        return match now {
            VlanMode::Access(_) => text(""),
            _ => set_interface(e, "vlan", json!(VlanMode::Access(1))),
        };
    }
    if matches!(now, VlanMode::Trunk(_)) {
        return text("");
    }
    // En trunk i Nätlabb har en lista: alla VLAN som används på switchen.
    let mut vlans: Vec<u16> = vec![1];
    for l in e.ctx.topo.links_of(e.s.node) {
        if let Some((mine, _)) = l.ends_for(e.s.node) {
            match &mine.iface.vlan {
                VlanMode::Access(v) => vlans.push(*v),
                VlanMode::Trunk(v) => vlans.extend(v),
                VlanMode::None => {}
            }
        }
    }
    vlans.sort_unstable();
    vlans.dedup();
    let port = current(e)?;
    let name = e.node().name.clone();
    let shown: Vec<String> = vlans.iter().map(u16::to_string).collect();
    edits(
        vec![
            json!({"op": "set_interface", "device": name, "iface": port, "vlan": VlanMode::Trunk(vlans)}),
            json!({"op": "set_native_vlan", "device": name, "iface": port, "vlan": 1}),
        ],
        format!(
            "Trunken bär VLAN {} (de som används på switchen); ändra med switchport trunk allowed vlan.",
            shown.join(",")
        ),
    )
}

pub(super) fn no_switchport_mode(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "vlan", json!(VlanMode::None))
}

fn put_access(e: &Env, v: u16) -> R {
    if matches!(iface_of(e, &current(e)?)?.vlan, VlanMode::Trunk(_)) {
        return Err("% Porten är en trunk; kör switchport mode access först.".into());
    }
    set_interface(e, "vlan", json!(VlanMode::Access(v)))
}

pub(super) fn access_vlan(e: &mut Env, w: &[String]) -> R {
    put_access(e, num(last(w))?)
}

pub(super) fn no_access_vlan(e: &mut Env, _: &[String]) -> R {
    put_access(e, 1)
}

pub(super) fn voice_vlan(e: &mut Env, w: &[String]) -> R {
    let v: u16 = num(last(w))?;
    if v == 0 {
        return Err("% VLAN 0 finns inte.".into());
    }
    set_interface(e, "voice_vlan", json!(v))
}

pub(super) fn no_voice_vlan(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "voice_vlan", json!(0))
}

/// `10,20-25` som en sorterad lista.
pub(crate) fn vlan_list(s: &str) -> Result<Vec<u16>, String> {
    let bad = || format!("% {s} är ingen VLAN-lista (t.ex. 10,20-25).");
    let mut out = Vec::new();
    for part in s.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let a: u16 = a.parse().map_err(|_| bad())?;
        let b: u16 = b.parse().map_err(|_| bad())?;
        if a == 0 || b > 4094 || a > b {
            return Err(bad());
        }
        out.extend(a..=b);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub(super) fn trunk_allowed(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "vlan", json!(VlanMode::Trunk(vlan_list(last(w))?)))
}

pub(super) fn trunk_change(e: &mut Env, w: &[String]) -> R {
    let VlanMode::Trunk(mut now) = iface_of(e, &current(e)?)?.vlan else {
        return Err("% Porten är ingen trunk; kör switchport mode trunk först.".into());
    };
    let change = vlan_list(last(w))?;
    if w[w.len() - 2] == "add" {
        now.extend(change);
        now.sort_unstable();
        now.dedup();
    } else {
        now.retain(|v| !change.contains(v));
    }
    set_interface(e, "vlan", json!(VlanMode::Trunk(now)))
}

fn put_native(e: &Env, v: u16) -> R {
    one(json!({"op": "set_native_vlan", "device": e.node().name, "iface": current(e)?, "vlan": v}))
}

pub(super) fn native_vlan(e: &mut Env, w: &[String]) -> R {
    put_native(e, num(last(w))?)
}

pub(super) fn no_native_vlan(e: &mut Env, _: &[String]) -> R {
    put_native(e, 0)
}

pub(super) fn port_security(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "port_security", json!(true))
}

pub(super) fn no_port_security(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "port_security", json!(false))
}

pub(super) fn port_security_max(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "port_security_max_macs", json!(num::<u16>(last(w))?))
}

pub(super) fn port_security_sticky(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "port_security_sticky", json!(true))
}

pub(super) fn port_security_mac(e: &mut Env, w: &[String]) -> R {
    // `aabb.ccdd.eeff` skrivs om till kolonform.
    let mut mac = last(w).to_ascii_lowercase();
    if mac.contains('.') {
        let hex: Vec<char> = mac.chars().filter(|c| *c != '.').collect();
        mac = hex
            .chunks(2)
            .map(|p| p.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(":");
    }
    let mut list = iface_of(e, &current(e)?)?
        .port_security
        .map(|p| p.allowed)
        .unwrap_or_default();
    if !list.contains(&mac) {
        list.push(mac);
    }
    set_interface(e, "port_security_allowed", json!(list))
}

pub(super) fn port_security_violation(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "port_security_action", json!(last(w)))
}

pub(super) fn stp_cost(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "stp_cost", json!(num::<u32>(last(w))?))
}

pub(super) fn stp_port_priority(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "stp_priority", json!(num::<u8>(last(w))?))
}

pub(super) fn dot1x(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "dot1x", json!(true))
}

pub(super) fn no_dot1x(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "dot1x", json!(false))
}

pub(super) fn pae(_: &mut Env, _: &[String]) -> R {
    Ok(Reply::Text(
        crate::i18n::tr("Switchen är redan authenticator när porten kräver inloggning.").into(),
    ))
}

pub(super) fn mab(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "mab", json!(true))
}

pub(super) fn no_mab(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "mab", json!(false))
}

pub(super) fn guest_vlan(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "guest_vlan", json!(num::<u16>(last(w))?))
}

pub(super) fn no_guest_vlan(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "guest_vlan", json!(0))
}

pub(super) fn fail_vlan(e: &mut Env, w: &[String]) -> R {
    set_interface(e, "fail_vlan", json!(num::<u16>(last(w))?))
}

pub(super) fn no_fail_vlan(e: &mut Env, _: &[String]) -> R {
    set_interface(e, "fail_vlan", json!(0))
}

/// Grannen i andra änden av porten man står i.
pub(super) fn peer_name(e: &Env) -> Result<String, String> {
    let port = current(e)?;
    let (link, _) = control::iface_end(e.ctx.topo, e.s.node, &port).map_err(|er| format!("% {er:#}"))?;
    let other = e.ctx.topo.link(link).map(|l| l.other(e.s.node));
    other
        .and_then(|id| e.ctx.topo.node(id))
        .map(|n| n.name.clone())
        .ok_or_else(|| "% Kabeln har ingen annan ände.".into())
}

fn bond(e: &Env, mode: &str, note: String) -> R {
    edits(
        vec![json!({"op": "set_bond", "a": e.node().name, "b": peer_name(e)?, "mode": mode})],
        note,
    )
}

pub(super) fn channel_group(e: &mut Env, _: &[String]) -> R {
    let peer = peer_name(e)?;
    bond(
        e,
        "lacp",
        format!("Alla kablar mot {peer} ingår nu i ett LACP-bond. Nätlabb numrerar port-channel själv."),
    )
}

pub(super) fn no_channel_group(e: &mut Env, _: &[String]) -> R {
    bond(e, "off", String::new())
}

// ---------------------------------------------------------------- OSPF, BGP, RIP

fn area(s: &str) -> Result<String, String> {
    frr::area_of(s).ok_or_else(|| format!("% {s} är ingen area."))?;
    Ok(s.to_string())
}

pub(super) fn router_ospf(e: &mut Env, _: &[String]) -> R {
    e.s.mode = Mode::Ospf;
    text("")
}

pub(super) fn no_router_ospf(e: &mut Env, _: &[String]) -> R {
    set_device(e, "ospf", json!(false))
}

/// Gränssnitten vars IPv4-adress finns i nätet `addr` med jokertecknen `wild`.
fn in_network(e: &Env, addr: Ipv4Addr, wild: u32) -> Result<Vec<String>, String> {
    let want = u32::from(addr) & !wild;
    let found: Vec<String> = frr::interfaces(e.ctx.topo, e.node())
        .into_iter()
        .filter(|(_, addrs)| {
            addrs
                .iter()
                .filter_map(|a| v4_of(a))
                .any(|(a, _)| u32::from(a) & !wild == want)
        })
        .map(|(n, _)| n)
        .collect();
    if found.is_empty() {
        return Err(
            "% Inget gränssnitt har en adress i nätet. Nätlabb sparar gränssnitten, så sätt adressen först."
                .into(),
        );
    }
    Ok(found)
}

pub(super) fn ospf_network(e: &mut Env, w: &[String]) -> R {
    let wild = u32::from(ip4(&w[2])?);
    let area = area(&w[4])?;
    let mut list = ospf_ifaces(e);
    for name in in_network(e, ip4(&w[1])?, wild)? {
        ospf_iface_mut(&mut list, &name).area = area.clone();
    }
    put_ospf(e, list)
}

pub(super) fn no_ospf_network(e: &mut Env, w: &[String]) -> R {
    let gone = in_network(e, ip4(&w[2])?, u32::from(ip4(&w[3])?))?;
    let mut list = ospf_ifaces(e);
    list.retain(|i| !gone.contains(&i.iface));
    put_ospf(e, list)
}

pub(super) fn ospf_router_id(e: &mut Env, w: &[String]) -> R {
    set_device(e, "ospf_router_id", json!(last(w)))
}

fn passive(e: &mut Env, input: &str, on: bool) -> R {
    let name = ifname::resolve(e.ctx.topo, e.s.node, input)?;
    let mut list = ospf_ifaces(e);
    let Some(i) = list.iter_mut().find(|i| i.iface == name) else {
        return Err(format!(
            "% {name} är inte med i OSPF; lägg till nätet med network först."
        ));
    };
    i.passive = on;
    put_ospf(e, list)
}

pub(super) fn ospf_passive(e: &mut Env, w: &[String]) -> R {
    passive(e, last(w), true)
}

pub(super) fn ospf_active(e: &mut Env, w: &[String]) -> R {
    passive(e, last(w), false)
}

pub(super) fn ospf_default(e: &mut Env, _: &[String]) -> R {
    set_device(e, "ospf_default_originate", json!(true))
}

pub(super) fn no_ospf_default(e: &mut Env, _: &[String]) -> R {
    set_device(e, "ospf_default_originate", json!(false))
}

pub(super) fn router_bgp(e: &mut Env, w: &[String]) -> R {
    let asn: u32 = num(last(w))?;
    if asn == 0 {
        return Err("% AS-numret är 1 eller större.".into());
    }
    if let Some(b) = &e.node().ns.routing.bgp {
        if b.asn != asn {
            return Err(format!("% BGP kör redan med AS {}.", b.asn));
        }
        e.s.mode = Mode::Bgp(asn);
        return text("");
    }
    e.s.mode = Mode::Bgp(asn);
    one(json!({"op": "set_device", "name": e.node().name, "bgp": true, "bgp_asn": asn}))
}

pub(super) fn no_router_bgp(e: &mut Env, w: &[String]) -> R {
    let asn: u32 = num(last(w))?;
    if e.node().ns.routing.bgp.as_ref().is_none_or(|b| b.asn != asn) {
        return Err(format!("% BGP med AS {asn} kör inte."));
    }
    set_device(e, "bgp", json!(false))
}

fn neighbors(e: &Env) -> Vec<BgpNeighbor> {
    e.node()
        .ns
        .routing
        .bgp
        .as_ref()
        .map(|b| b.neighbors.clone())
        .unwrap_or_default()
}

fn neighbor_address(s: &str) -> Result<String, String> {
    s.parse::<IpAddr>()
        .map_err(|_| "% Grannen anges med sin adress.".to_string())?;
    Ok(s.to_string())
}

fn change_neighbor(e: &Env, address: &str, f: impl FnOnce(&mut BgpNeighbor)) -> R {
    let mut list = neighbors(e);
    let Some(n) = list.iter_mut().find(|n| n.address == address) else {
        return Err("% Ange grannens remote-as först.".into());
    };
    f(n);
    set_device(e, "bgp_neighbors", json!(list))
}

pub(super) fn bgp_neighbor(e: &mut Env, w: &[String]) -> R {
    let address = neighbor_address(&w[1])?;
    let remote_as: u32 = num(&w[3])?;
    let mut list = neighbors(e);
    match list.iter_mut().find(|n| n.address == address) {
        Some(n) => n.remote_as = remote_as,
        None => list.push(BgpNeighbor {
            address,
            remote_as,
            ..BgpNeighbor::default()
        }),
    }
    set_device(e, "bgp_neighbors", json!(list))
}

pub(super) fn bgp_next_hop_self(e: &mut Env, w: &[String]) -> R {
    change_neighbor(e, &w[1], |n| n.next_hop_self = true)
}

pub(super) fn bgp_password(e: &mut Env, w: &[String]) -> R {
    let password = w[3].clone();
    if password == crate::assistant::mask::HIDDEN {
        return text("Lösenordet behålls (det visas inte).");
    }
    // Raden finns kvar i historiken annars.
    if let Some(l) = e.s.history.last_mut() {
        *l = format!("neighbor {} password [dold]", w[1]);
    }
    change_neighbor(e, &w[1], |n| n.password = password)
}

pub(super) fn no_bgp_neighbor(e: &mut Env, w: &[String]) -> R {
    let mut list = neighbors(e);
    let before = list.len();
    list.retain(|n| n.address != last(w));
    if list.len() == before {
        return Err("% Det finns ingen sådan granne.".into());
    }
    set_device(e, "bgp_neighbors", json!(list))
}

fn rpki_servers(e: &Env) -> Vec<String> {
    e.node()
        .ns
        .routing
        .bgp
        .as_ref()
        .map(|b| b.rpki.servers.clone())
        .unwrap_or_default()
}

pub(super) fn rpki_server(e: &mut Env, w: &[String]) -> R {
    let mut list = rpki_servers(e);
    let name = last(w).to_string();
    if !list.contains(&name) {
        list.push(name);
    }
    set_device(e, "bgp_rpki_servers", json!(list))
}

pub(super) fn no_rpki_server(e: &mut Env, w: &[String]) -> R {
    let mut list = rpki_servers(e);
    let before = list.len();
    list.retain(|s| s != last(w));
    if list.len() == before {
        return Err("% Routern frågar inte den servern.".into());
    }
    set_device(e, "bgp_rpki_servers", json!(list))
}

pub(super) fn rpki_mode(e: &mut Env, w: &[String]) -> R {
    set_device(e, "bgp_rpki", json!(last(w)))
}

pub(super) fn no_rpki(e: &mut Env, _: &[String]) -> R {
    set_device(e, "bgp_rpki", json!("off"))
}

fn bgp_networks(e: &Env) -> Vec<String> {
    e.node()
        .ns
        .routing
        .bgp
        .as_ref()
        .map(|b| b.networks.clone())
        .unwrap_or_default()
}

pub(super) fn bgp_network(e: &mut Env, w: &[String]) -> R {
    let net = match w {
        [_, addr, _, mask] => network(addr, mask)?,
        _ => last(w).to_string(),
    };
    let mut list = bgp_networks(e);
    if !list.contains(&net) {
        list.push(net);
    }
    set_device(e, "bgp_networks", json!(list))
}

pub(super) fn no_bgp_network(e: &mut Env, w: &[String]) -> R {
    let net = network(&w[2], &w[4])?;
    let mut list = bgp_networks(e);
    let before = list.len();
    list.retain(|n| *n != net);
    if list.len() == before {
        return Err("% Nätet annonseras inte.".into());
    }
    set_device(e, "bgp_networks", json!(list))
}

pub(super) fn bgp_router_id(e: &mut Env, w: &[String]) -> R {
    set_device(e, "bgp_router_id", json!(last(w)))
}

fn redistribute_field(w: &[String]) -> &'static str {
    if last(w) == "ospf" {
        "bgp_redistribute_ospf"
    } else {
        "bgp_redistribute_connected"
    }
}

pub(super) fn redistribute(e: &mut Env, w: &[String]) -> R {
    set_device(e, redistribute_field(w), json!(true))
}

pub(super) fn no_redistribute(e: &mut Env, w: &[String]) -> R {
    set_device(e, redistribute_field(w), json!(false))
}

pub(super) fn router_rip(e: &mut Env, _: &[String]) -> R {
    e.s.mode = Mode::Rip;
    text("")
}

pub(super) fn no_router_rip(e: &mut Env, _: &[String]) -> R {
    set_device(e, "rip", json!(false))
}

fn rip_ifaces(e: &Env) -> Vec<RipIface> {
    e.node()
        .ns
        .routing
        .rip
        .as_ref()
        .map(|r| r.ifaces.clone())
        .unwrap_or_default()
}

fn put_rip(e: &Env, ifaces: Vec<RipIface>) -> R {
    one(json!({"op": "set_device", "name": e.node().name, "rip": true, "rip_ifaces": ifaces}))
}

/// Jokertecknen för det klassfulla nätet, som RIP:s `network` anger.
fn classful(addr: Ipv4Addr) -> u32 {
    match addr.octets()[0] {
        0..128 => 0x00ff_ffff,
        128..192 => 0x0000_ffff,
        _ => 0x0000_00ff,
    }
}

pub(super) fn rip_network(e: &mut Env, w: &[String]) -> R {
    let addr = ip4(last(w))?;
    let mut list = rip_ifaces(e);
    for name in in_network(e, addr, classful(addr))? {
        if !list.iter().any(|i| i.iface == name) {
            list.push(RipIface {
                iface: name,
                passive: false,
            });
        }
    }
    put_rip(e, list)
}

pub(super) fn no_rip_network(e: &mut Env, w: &[String]) -> R {
    let addr = ip4(last(w))?;
    let gone = in_network(e, addr, classful(addr))?;
    let mut list = rip_ifaces(e);
    list.retain(|i| !gone.contains(&i.iface));
    put_rip(e, list)
}

fn rip_set_passive(e: &mut Env, input: &str, on: bool) -> R {
    let name = ifname::resolve(e.ctx.topo, e.s.node, input)?;
    let mut list = rip_ifaces(e);
    let Some(i) = list.iter_mut().find(|i| i.iface == name) else {
        return Err(format!(
            "% {name} är inte med i RIP; lägg till nätet med network först."
        ));
    };
    i.passive = on;
    put_rip(e, list)
}

pub(super) fn rip_passive(e: &mut Env, w: &[String]) -> R {
    rip_set_passive(e, last(w), true)
}

pub(super) fn rip_active(e: &mut Env, w: &[String]) -> R {
    rip_set_passive(e, last(w), false)
}

pub(super) fn rip_timers(e: &mut Env, w: &[String]) -> R {
    set_device(e, "rip_update", json!(num::<u16>(last(w))?))
}

// ---------------------------------------------------------------- DHCP

pub(super) fn dhcp_pool(e: &mut Env, w: &[String]) -> R {
    e.s.mode = Mode::Dhcp(last(w).to_string());
    text("")
}

/// Gränssnittet poolen `name` hör till: ett den redan har, eller ett som heter så.
fn pool_iface(e: &Env, name: &str) -> Option<String> {
    let servers = &e.node().ns.dhcp_servers;
    let known = |i: &str| servers.iter().any(|s| s.iface == i);
    e.s.pools.get(name).filter(|i| known(i)).cloned().or_else(|| {
        ifname::resolve(e.ctx.topo, e.s.node, name)
            .ok()
            .filter(|i| known(i))
    })
}

fn servers_edit(e: &Env, servers: &[DhcpServer]) -> Value {
    json!({"op": "set_dhcp", "device": e.node().name, "servers": servers})
}

pub(super) fn no_dhcp_pool(e: &mut Env, w: &[String]) -> R {
    let name = last(w);
    let draft = e.s.drafts.remove(name).is_some();
    let Some(iface) = pool_iface(e, name) else {
        return if draft {
            text("")
        } else {
            Err(format!("% Det finns ingen pool som heter {name}."))
        };
    };
    let mut servers = e.node().ns.dhcp_servers.clone();
    servers.retain(|s| s.iface != iface);
    e.s.pools.remove(name);
    one(servers_edit(e, &servers))
}

/// Största sammanhängande delen av `from..=to` utan de uteslutna, och om
/// något mer blev över.
fn largest_free(from: u32, to: u32, excluded: &[(u32, u32)]) -> Option<(u32, u32, bool)> {
    let mut cuts: Vec<(u32, u32)> = excluded
        .iter()
        .copied()
        .filter(|(a, b)| *b >= from && *a <= to)
        .collect();
    cuts.sort_unstable();
    let mut free = Vec::new();
    let mut at = Some(from);
    for (a, b) in cuts {
        if let Some(x) = at.filter(|x| a > *x) {
            free.push((x, a - 1));
        }
        at = at.map(|x| x.max(b.saturating_add(1))).filter(|x| *x <= to);
    }
    if let Some(x) = at {
        free.push((x, to));
    }
    let more = free.len() > 1;
    free.into_iter()
        .max_by_key(|(a, b)| (b - a, u32::MAX - a))
        .map(|(a, b)| (a, b, more))
}

fn excluded(e: &Env) -> Vec<(u32, u32)> {
    e.s.excluded
        .iter()
        .map(|(a, b)| (u32::from(*a), u32::from(*b)))
        .collect()
}

const SPLIT_NOTE: &str = "Obs: en pool i Nätlabb är ett sammanhängande område; det största lediga används.";

pub(super) fn dhcp_excluded(e: &mut Env, w: &[String]) -> R {
    let from = ip4(&w[3])?;
    let to = w.get(4).map(|s| ip4(s)).transpose()?.unwrap_or(from);
    if to < from {
        return Err("% Sista adressen ligger före den första.".into());
    }
    e.s.excluded.insert((from, to));
    let mut servers = e.node().ns.dhcp_servers.clone();
    let cuts = [(u32::from(from), u32::from(to))];
    let (mut changed, mut split) = (false, false);
    for s in &mut servers {
        let (Ok(a), Ok(b)) = (s.pool_start.parse::<Ipv4Addr>(), s.pool_end.parse::<Ipv4Addr>()) else {
            continue;
        };
        let (a, b) = (u32::from(a), u32::from(b));
        if cuts[0].1 < a || cuts[0].0 > b {
            continue;
        }
        let Some((x, y, more)) = largest_free(a, b, &cuts) else {
            return Err("% Då blir det inget kvar att dela ut.".into());
        };
        s.pool_start = Ipv4Addr::from(x).to_string();
        s.pool_end = Ipv4Addr::from(y).to_string();
        changed = true;
        split |= more;
    }
    if !changed {
        return text("Gäller pooler som skapas senare i den här kommandoraden.");
    }
    edits(
        vec![servers_edit(e, &servers)],
        if split { SPLIT_NOTE } else { "" },
    )
}

fn pool_name(e: &Env) -> Result<String, String> {
    match &e.s.mode {
        Mode::Dhcp(n) => Ok(n.clone()),
        _ => Err("% Välj en pool först.".into()),
    }
}

pub(super) fn pool_network(e: &mut Env, w: &[String]) -> R {
    let pool = pool_name(e)?;
    let len = prefix_len(&w[2])?;
    let net = u32::from(ip4(&w[1])?) & mask_of(len);
    if len > 30 {
        return Err("% Nätet är för litet för en pool.".into());
    }
    let found = frr::interfaces(e.ctx.topo, e.node())
        .into_iter()
        .find_map(|(name, addrs)| {
            addrs
                .iter()
                .filter_map(|a| v4_of(a))
                .find(|(a, l)| *l == len && u32::from(*a) & mask_of(len) == net)
                .map(|(a, _)| (name, u32::from(a)))
        });
    let Some((iface, own)) = found else {
        return Err("% Inget gränssnitt har en adress i det nätet; sätt adressen först.".into());
    };
    let mut cuts = excluded(e);
    cuts.push((own, own));
    let Some((a, b, split)) = largest_free(net + 1, net + !mask_of(len) - 1, &cuts) else {
        return Err("% Det blir inget kvar att dela ut.".into());
    };
    let mut servers = e.node().ns.dhcp_servers.clone();
    let old = servers.iter().position(|s| s.iface == iface);
    let draft = e.s.drafts.remove(&pool).unwrap_or_default();
    let mut server = old.map(|i| servers[i].clone()).unwrap_or_default();
    server.iface = iface.clone();
    server.pool_start = Ipv4Addr::from(a).to_string();
    server.pool_end = Ipv4Addr::from(b).to_string();
    if !draft.router.is_empty() {
        server.gateway = draft.router;
    }
    if !draft.dns.is_empty() {
        server.dns = draft.dns;
    }
    if draft.lease_secs > 0 {
        server.lease_secs = draft.lease_secs;
    }
    match old {
        Some(i) => servers[i] = server,
        None => servers.push(server),
    }
    e.s.pools.insert(pool, iface);
    edits(
        vec![servers_edit(e, &servers)],
        if split { SPLIT_NOTE } else { "" },
    )
}

fn change_pool(e: &mut Env, server: impl FnOnce(&mut DhcpServer), draft: impl FnOnce(&mut PoolDraft)) -> R {
    let pool = pool_name(e)?;
    match pool_iface(e, &pool) {
        Some(iface) => {
            let mut servers = e.node().ns.dhcp_servers.clone();
            if let Some(s) = servers.iter_mut().find(|s| s.iface == iface) {
                server(s);
            }
            one(servers_edit(e, &servers))
        }
        None => {
            draft(e.s.drafts.entry(pool).or_default());
            text("")
        }
    }
}

pub(super) fn pool_router(e: &mut Env, w: &[String]) -> R {
    let (a, b) = (last(w).to_string(), last(w).to_string());
    change_pool(e, |s| s.gateway = a, |d| d.router = b)
}

pub(super) fn pool_dns(e: &mut Env, w: &[String]) -> R {
    let (a, b) = (w[1..].to_vec(), w[1..].to_vec());
    change_pool(e, |s| s.dns = a, |d| d.dns = b)
}

pub(super) fn pool_lease(e: &mut Env, w: &[String]) -> R {
    let mut secs: u32 = 0;
    for (value, unit) in w[1..].iter().zip([86400, 3600, 60]) {
        secs = secs.saturating_add(num::<u32>(value)?.saturating_mul(unit));
    }
    change_pool(e, |s| s.lease_secs = secs, |d| d.lease_secs = secs)
}
