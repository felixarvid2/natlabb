//! Access-listorna i kommandoraden: `access-list`, `ip access-list` med sitt
//! eget läge, `ip access-group`, `show access-lists` och `show ip interface`,
//! och för IPv6 `ipv6 access-list`, `ipv6 traffic-filter` och
//! `show ipv6 access-list`.

use serde_json::{Value, json};

use super::switching::{routed, target, vlan_name_of};
use super::{Env, Mode, Reply, Show, ifname, show};
use crate::acl::v6::{self, Acl6};
use crate::acl::{self, Acl, Action};
use crate::control::Edit;
use crate::i18n::{tr, trl};
use crate::model::Node;

type R = Result<Reply, String>;

fn text(s: impl Into<String>) -> R {
    Ok(Reply::Text(trl(&s.into()).into_owned()))
}

fn edit(v: Value, note: impl Into<String>) -> R {
    let edit: Edit = serde_json::from_value(v).map_err(|e| format!("% Internt fel: {e}"))?;
    Ok(Reply::Edits {
        edits: vec![edit],
        note: note.into(),
    })
}

fn last(w: &[String]) -> &str {
    w.last().map_or("", String::as_str)
}

fn percent(e: String) -> String {
    format!("% {e}")
}

/// Listan `name` på enheten, eller en ny tom.
fn list_or_new(e: &Env, name: &str, extended: bool) -> Result<Acl, String> {
    if !acl::name_ok(name) {
        return Err(format!(
            "% \"{name}\" är inget giltigt namn på en access-lista (bokstäver, siffror, _ - .)."
        ));
    }
    Ok(match acl::find(&routed(e)?, name) {
        Some(a) if a.extended == extended => a.clone(),
        Some(_) => return Err(format!("% Access-listan {name} är av den andra sorten.")),
        None => Acl {
            name: name.to_string(),
            extended,
            entries: Vec::new(),
        },
    })
}

/// Ändringen som skriver listan.
fn save(e: &Env, a: &Acl, note: impl Into<String>) -> R {
    let lines: Vec<String> = a.entries.iter().map(|x| x.line(a.extended)).collect();
    edit(
        json!({"op": "set_acl", "device": routed(e)?.name, "name": a.name, "extended": a.extended, "entries": lines}),
        note,
    )
}

/// Lägger raden `line` i listan.
fn add(e: &Env, mut a: Acl, line: &str) -> R {
    let entry = acl::parse_entry(line, a.extended).map_err(percent)?;
    // Samma rad en gång till ändrar ingenting.
    if entry.seq == 0
        && a.entries
            .iter()
            .any(|x| x.action != Action::Remark && x.body(a.extended) == entry.body(a.extended))
    {
        return text("");
    }
    a.insert(entry).map_err(percent)?;
    save(e, &a, "")
}

fn numbered_kind(name: &str) -> Result<bool, String> {
    match acl::number_kind(name) {
        Some(k) => k.map_err(percent),
        None => Err(format!("% {name} är inget listnummer.")),
    }
}

/// `access-list 101 permit ...`
pub(super) fn numbered(e: &mut Env, w: &[String]) -> R {
    let name = &w[1];
    let extended = numbered_kind(name)?;
    let list = list_or_new(e, name, extended)?;
    add(e, list, &w[2..].join(" "))
}

fn remove_list(e: &Env, name: &str) -> R {
    if acl::find(&routed(e)?, name).is_none() {
        return Err(format!("% Det finns ingen access-lista som heter {name}."));
    }
    edit(
        json!({"op": "set_acl", "device": routed(e)?.name, "name": name}),
        "",
    )
}

/// `no access-list 101`
pub(super) fn no_numbered(e: &mut Env, w: &[String]) -> R {
    remove_list(e, last(w))
}

/// `ip access-list {standard|extended} NAMN`
pub(super) fn named(e: &mut Env, w: &[String]) -> R {
    let extended = w[2] == "extended";
    let name = last(w).to_string();
    if let Some(k) = acl::number_kind(&name)
        && k.map_err(percent)? != extended
    {
        return Err(format!("% Listnumret {name} är för den andra sortens lista."));
    }
    let list = list_or_new(e, &name, extended)?;
    let exists = acl::find(&routed(e)?, &name).is_some();
    e.s.mode = Mode::Acl(name, extended);
    if exists { text("") } else { save(e, &list, "") }
}

pub(super) fn no_named(e: &mut Env, w: &[String]) -> R {
    remove_list(e, last(w))
}

/// Listan man står i.
fn current(e: &Env) -> Result<Acl, String> {
    match &e.s.mode {
        Mode::Acl(name, extended) => list_or_new(e, name, *extended),
        _ => Err("% Internt fel: inte i en access-lista.".into()),
    }
}

/// `permit ...`, `deny ...`, `remark ...` eller `10 permit ...` i listans läge.
pub(super) fn entry(e: &mut Env, w: &[String]) -> R {
    if let Mode::Acl6(name) = &e.s.mode {
        let name = name.clone();
        return add6(e, &name, &w.join(" "));
    }
    if w[0] == "sequence" {
        return Err("% sequence används bara i IPv6-listor; skriv radnumret först.".into());
    }
    let list = current(e)?;
    add(e, list, &w.join(" "))
}

/// `no 20`
pub(super) fn no_seq(e: &mut Env, w: &[String]) -> R {
    let seq: u32 = last(w)
        .parse()
        .map_err(|_| "% Radnumret är för stort.".to_string())?;
    if let Mode::Acl6(name) = &e.s.mode {
        let mut a = list6(e, name)?;
        let before = a.entries.len();
        a.entries.retain(|x| x.seq != seq);
        if a.entries.len() == before {
            return Err(format!("% Det finns ingen rad {seq} i listan."));
        }
        return save6(e, &a);
    }
    let mut a = current(e)?;
    let before = a.entries.len();
    a.entries.retain(|x| x.seq != seq);
    if a.entries.len() == before {
        return Err(format!("% Det finns ingen rad {seq} i listan."));
    }
    save(e, &a, "")
}

/// `no permit ...`, `no deny ...`, `no remark ...`: raden tas bort efter innehållet.
pub(super) fn no_entry(e: &mut Env, w: &[String]) -> R {
    if let Mode::Acl6(name) = &e.s.mode {
        let mut a = list6(e, name)?;
        let want = v6::parse_entry(&w[1..].join(" ")).map_err(percent)?.body();
        let before = a.entries.len();
        a.entries.retain(|x| x.body() != want);
        if a.entries.len() == before {
            return Err("% Den raden finns inte i listan.".into());
        }
        return save6(e, &a);
    }
    let mut a = current(e)?;
    let want = acl::parse_entry(&w[1..].join(" "), a.extended)
        .map_err(percent)?
        .body(a.extended);
    let before = a.entries.len();
    a.entries.retain(|x| x.body(a.extended) != want);
    if a.entries.len() == before {
        return Err("% Den raden finns inte i listan.".into());
    }
    save(e, &a, "")
}

/// `ip access-list resequence NAMN START STEG`
pub(super) fn resequence(e: &mut Env, w: &[String]) -> R {
    let n = w.len();
    let name = &w[n - 3];
    let mut a = acl::find(&routed(e)?, name)
        .cloned()
        .ok_or_else(|| format!("% Det finns ingen access-lista som heter {name}."))?;
    let num = |s: &str| s.parse::<u32>().map_err(|_| format!("% {s} är för stort."));
    a.resequence(num(&w[n - 2])?, num(&w[n - 1])?).map_err(percent)?;
    save(e, &a, "")
}

fn set_group(e: &Env, direction: &str, name: &str, note: String) -> R {
    let (n, iface) = target(e)?;
    edit(
        json!({"op": "set_access_group", "device": n.name, "iface": iface, "direction": direction, "acl": name}),
        note,
    )
}

/// `ip access-group NAMN {in|out}`
pub(super) fn group(e: &mut Env, w: &[String]) -> R {
    let (name, direction) = (w[2].clone(), w[3].clone());
    let note = if acl::find(&target(e)?.0, &name).is_some_and(Acl::has_rules) {
        String::new()
    } else {
        format!("Access-listan {name} har inga regler än, så allt släpps igenom.")
    };
    set_group(e, &direction, &name, note)
}

pub(super) fn no_group(e: &mut Env, w: &[String]) -> R {
    let (name, direction) = (&w[3], &w[4]);
    let (n, iface) = target(e)?;
    let out = direction == "out";
    if !n
        .ns
        .acl_bind
        .iter()
        .any(|b| b.iface == iface && b.out == out && b.acl == *name)
    {
        return Err(format!(
            "% Access-listan {name} ligger inte {direction} på gränssnittet."
        ));
    }
    set_group(e, direction, "", String::new())
}

/// `show access-lists [NAMN]` och `show ip access-lists [NAMN]`. Utan listor
/// visas brandväggens regler, som förut.
pub(super) fn show_lists(e: &mut Env, w: &[String]) -> R {
    let only = w
        .last()
        .filter(|x| !matches!(x.as_str(), "access-lists"))
        .cloned();
    let drawn = routed(e)?;
    let built = e.ctx.built.and_then(|t| t.node(drawn.id)).cloned();
    let node = built.clone().unwrap_or(drawn);
    if node.ns.acls.is_empty() && only.is_none() {
        let has_firewall = !node.ns.firewall_rules.is_empty() || !node.ns.firewall_zones.is_empty();
        return if has_firewall {
            show::access_lists(e, w)
        } else {
            text("Inga access-listor. Skapa en med access-list eller ip access-list.")
        };
    }
    let acls: Vec<Acl> = node
        .ns
        .acls
        .iter()
        .filter(|a| only.as_ref().is_none_or(|o| *o == a.name))
        .cloned()
        .collect();
    if acls.is_empty() {
        return Err(format!(
            "% Det finns ingen access-lista som heter {}.",
            only.unwrap_or_default()
        ));
    }
    let reads = match (&built, node.netns()) {
        (Some(_), Some(ns)) => vec![acl::counters_argv(ns)],
        _ => Vec::new(),
    };
    let firewall: Vec<String> = node
        .ns
        .firewall_rules
        .iter()
        .enumerate()
        .map(|(i, r)| trl(&crate::firewall::describe(r, i + 1)).into_owned())
        .collect();
    Ok(Reply::Show(Show::new(reads, move |out| {
        // Finns ingen tabell (ingen lista ligger på ett gränssnitt) finns inga träffar.
        let counters = match out.first() {
            Some(Ok(s)) => acl::parse_counters(s),
            _ => Vec::new(),
        };
        let mut rows = acl::show_text(&acls, &counters);
        if !firewall.is_empty() {
            rows.push(tr("Brandväggens regler:").into());
            rows.extend(firewall);
        }
        rows.join("\n")
    })))
}

/// Raderna om access-listorna på ett gränssnitt, som i `show ip interface`.
fn group_status(n: &Node, iface: &str) -> [String; 2] {
    let on = |out: bool| {
        n.ns.acl_bind
            .iter()
            .find(|b| b.iface == iface && b.out == out)
            .map_or_else(|| "not set".to_string(), |b| b.acl.clone())
    };
    [
        format!("  Outgoing access list is {}", on(true)),
        format!("  Inbound  access list is {}", on(false)),
    ]
}

/// `show ip interface [GRÄNSSNITT]`: läge, adresser och access-listor. På en
/// switch är det dess `VlanN`.
pub(super) fn ip_interface(e: &mut Env, w: &[String]) -> R {
    let t = e.ctx.topo;
    let n = &routed(e)?;
    let switch = e.node().kind.is_switch();
    let svis = crate::l3switch::svis(t, e.s.node);
    let only = match w.get(3) {
        Some(input) if switch => {
            let vid = input.to_ascii_lowercase().replacen("vlan", "", 1);
            let svi = svis.iter().find(|s| s.vid.to_string() == vid.trim());
            Some(crate::l3switch::iface_name(
                svi.ok_or_else(|| format!("% Switchen har inget {input}."))?.vid,
            ))
        }
        Some(input) => Some(ifname::resolve(t, n.id, input)?),
        None => None,
    };
    let mut rows = Vec::new();
    let ports = ifname::ports(t, n.id);
    for (name, addrs) in crate::frr::interfaces(t, n) {
        if only.as_ref().is_some_and(|o| *o != name) {
            continue;
        }
        let svi = svis.iter().find(|s| crate::l3switch::iface_name(s.vid) == name);
        if switch && svi.is_none() {
            continue;
        }
        let base = name.split('.').next().unwrap_or_default();
        let up = match svi {
            Some(s) => !s.down,
            None => ports.iter().find(|p| p.name == base).is_none_or(|p| {
                t.link(p.link)
                    .and_then(|l| l.ends_for(n.id))
                    .is_some_and(|(m, _)| m.iface.up)
            }),
        };
        rows.push(format!(
            "{} is {}",
            if switch {
                vlan_name_of(&name)
            } else {
                ifname::display(t, n.id, &name)
            },
            if up { "up" } else { "administratively down" }
        ));
        for a in &addrs {
            rows.push(format!("  Internet address is {a}"));
        }
        rows.extend(group_status(n, &name));
    }
    if rows.is_empty() {
        return text("Enheten har inga gränssnitt.");
    }
    Ok(Reply::Text(rows.join("\n")))
}

/// `clear access-list counters`
pub(super) fn clear(e: &mut Env, _: &[String]) -> R {
    let id = routed(e)?.id;
    let built = e
        .ctx
        .built
        .and_then(|t| t.node(id))
        .ok_or("% Nätet är inte byggt.")?;
    let ns = built.netns().ok_or("% Enheten har inga räknare.")?;
    if acl::script(e.ctx.built.ok_or("% Nätet är inte byggt.")?, built).is_empty() {
        return text("");
    }
    Ok(Reply::Show(Show::new(
        vec![acl::reset_argv(ns)],
        |out| match out.first() {
            Some(Err(err)) => trl(&format!("% Kunde inte nollställa: {}", err.trim())).into_owned(),
            _ => String::new(),
        },
    )))
}

// ---------------------------------------------------------------- IPv6

/// IPv6-listan `name` på enheten, eller en ny tom.
fn list6(e: &Env, name: &str) -> Result<Acl6, String> {
    if !acl::name_ok(name) || acl::number_kind(name).is_some() {
        return Err(format!(
            "% \"{name}\" är inget giltigt namn på en IPv6-access-lista (bokstäver, siffror, _ - ., inte bara siffror)."
        ));
    }
    Ok(v6::find(&routed(e)?, name).cloned().unwrap_or_else(|| Acl6 {
        name: name.to_string(),
        entries: Vec::new(),
    }))
}

fn save6(e: &Env, a: &Acl6) -> R {
    let lines: Vec<String> = a.entries.iter().map(v6::Entry6::line).collect();
    edit(
        json!({"op": "set_acl", "device": routed(e)?.name, "name": a.name, "ipv6": true, "entries": lines}),
        "",
    )
}

fn add6(e: &Env, name: &str, line: &str) -> R {
    let mut a = list6(e, name)?;
    let entry = v6::parse_entry(line).map_err(percent)?;
    if entry.seq == 0
        && a.entries
            .iter()
            .any(|x| x.action != Action::Remark && x.body() == entry.body())
    {
        return text("");
    }
    a.insert(entry).map_err(percent)?;
    save6(e, &a)
}

/// `ipv6 access-list NAMN`
pub(super) fn named6(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    let list = list6(e, &name)?;
    let exists = v6::find(&routed(e)?, &name).is_some();
    e.s.mode = Mode::Acl6(name);
    if exists { text("") } else { save6(e, &list) }
}

pub(super) fn no_named6(e: &mut Env, w: &[String]) -> R {
    let name = last(w);
    if v6::find(&routed(e)?, name).is_none() {
        return Err(format!("% Det finns ingen IPv6-access-lista som heter {name}."));
    }
    edit(
        json!({"op": "set_acl", "device": routed(e)?.name, "name": name, "ipv6": true}),
        "",
    )
}

fn set_group6(e: &Env, direction: &str, name: &str, note: String) -> R {
    let (n, iface) = target(e)?;
    edit(
        json!({"op": "set_access_group", "device": n.name, "iface": iface, "direction": direction, "acl": name, "ipv6": true}),
        note,
    )
}

/// `ipv6 traffic-filter NAMN {in|out}`
pub(super) fn group6(e: &mut Env, w: &[String]) -> R {
    let (name, direction) = (w[2].clone(), w[3].clone());
    let note = if v6::find(&target(e)?.0, &name).is_some_and(Acl6::has_rules) {
        String::new()
    } else {
        format!("IPv6-access-listan {name} har inga regler än, så allt släpps igenom.")
    };
    set_group6(e, &direction, &name, note)
}

pub(super) fn no_group6(e: &mut Env, w: &[String]) -> R {
    let (name, direction) = (&w[3], &w[4]);
    let (n, iface) = target(e)?;
    let out = direction == "out";
    if !n
        .ns
        .acl6_bind
        .iter()
        .any(|b| b.iface == iface && b.out == out && b.acl == *name)
    {
        return Err(format!(
            "% IPv6-access-listan {name} ligger inte {direction} på gränssnittet."
        ));
    }
    set_group6(e, direction, "", String::new())
}

/// `show ipv6 access-list [NAMN]`
pub(super) fn show_lists6(e: &mut Env, w: &[String]) -> R {
    let only = w.get(3).cloned();
    let drawn = routed(e)?;
    let built = e.ctx.built.and_then(|t| t.node(drawn.id)).cloned();
    let node = built.clone().unwrap_or(drawn);
    let acls: Vec<Acl6> = node
        .ns
        .acls6
        .iter()
        .filter(|a| only.as_ref().is_none_or(|o| *o == a.name))
        .cloned()
        .collect();
    if acls.is_empty() {
        return match only {
            Some(o) => Err(format!("% Det finns ingen IPv6-access-lista som heter {o}.")),
            None => text("Inga IPv6-access-listor. Skapa en med ipv6 access-list."),
        };
    }
    let reads = match (&built, node.netns()) {
        (Some(_), Some(ns)) => vec![v6::counters_argv(ns)],
        _ => Vec::new(),
    };
    Ok(Reply::Show(Show::new(reads, move |out| {
        let counters = match out.first() {
            Some(Ok(s)) => acl::parse_counters(s),
            _ => Vec::new(),
        };
        v6::show_text(&acls, &counters).join("\n")
    })))
}

/// `clear ipv6 access-list [NAMN]` (alla listors räknare nollställs).
pub(super) fn clear6(e: &mut Env, _: &[String]) -> R {
    let id = routed(e)?.id;
    let built = e.ctx.built.ok_or("% Nätet är inte byggt.")?;
    let node = built.node(id).ok_or("% Nätet är inte byggt.")?;
    let ns = node.netns().ok_or("% Enheten har inga räknare.")?;
    if v6::script(built, node).is_empty() {
        return text("");
    }
    Ok(Reply::Show(Show::new(
        vec![v6::reset_argv(ns)],
        |out| match out.first() {
            Some(Err(err)) => trl(&format!("% Kunde inte nollställa: {}", err.trim())).into_owned(),
            _ => String::new(),
        },
    )))
}

// ---------------------------------------------------------------- running-config

/// Listorna som de skrivs i konfigurationen. En numrerad lista med vanliga
/// radnummer skrivs som `access-list N ...`.
pub(super) fn config_lines(n: &Node, out: &mut Vec<String>) {
    for a in &n.ns.acls {
        let plain = a
            .entries
            .iter()
            .enumerate()
            .all(|(i, e)| e.seq == 10 * (i as u32 + 1));
        if acl::number_kind(&a.name).is_some() && plain && !a.entries.is_empty() {
            for e in &a.entries {
                out.push(format!("access-list {} {}", a.name, e.body(a.extended)));
            }
        } else {
            let kind = if a.extended { "extended" } else { "standard" };
            out.push(format!("ip access-list {kind} {}", a.name));
            for e in &a.entries {
                out.push(format!(" {}", e.line(a.extended)));
            }
        }
        out.push("!".into());
    }
    for a in &n.ns.acls6 {
        out.push(format!("ipv6 access-list {}", a.name));
        for (i, e) in a.entries.iter().enumerate() {
            if e.seq == 10 * (i as u32 + 1) {
                out.push(format!(" {}", e.body()));
            } else {
                out.push(format!(" sequence {} {}", e.seq, e.body()));
            }
        }
        out.push("!".into());
    }
}

/// `ip access-group`-raderna under ett gränssnitt.
pub(super) fn group_lines(n: &Node, iface: &str, out: &mut Vec<String>) {
    for b in n.ns.acl_bind.iter().filter(|b| b.iface == iface) {
        out.push(format!(" ip access-group {} {}", b.acl, b.direction()));
    }
    for b in n.ns.acl6_bind.iter().filter(|b| b.iface == iface) {
        out.push(format!(" ipv6 traffic-filter {} {}", b.acl, b.direction()));
    }
}
