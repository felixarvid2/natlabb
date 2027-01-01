//! Kommandona för publika nycklar, `scp` och AAA. Inställningarna ligger i
//! [`crate::model::Ssh`].

use serde_json::json;

use super::config::{edits, last, num, text};
use super::{Env, Mode, Reply};
use crate::aaa::{ALL_RADIUS, ALL_TACACS, Aaa, Group, LOCAL, SERVERS_MAX, Server};
use crate::i18n::{tr, trf};
use crate::model::SshUser;
use crate::ssh::pubkey;

type R = Result<Reply, String>;

/// Längsta nyckel som håller på att klistras in.
const KEY_TEXT_MAX: usize = 8192;

fn set_users(e: &Env, users: Vec<SshUser>, note: &str) -> R {
    supported(e)?;
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "ssh": {"users": users}})],
        note,
    )
}

fn supported(e: &Env) -> Result<(), String> {
    if crate::ssh::supported(e.node().kind) {
        Ok(())
    } else {
        Err("% SSH finns bara på routrar och switchar.".into())
    }
}

// ---------------------------------------------------------------- nycklar

pub(super) fn pubkey_chain(e: &mut Env, _: &[String]) -> R {
    supported(e)?;
    e.s.mode = Mode::PubkeyChain;
    text("")
}

pub(super) fn chain_user(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    if !crate::ssh::user_name_ok(&name) {
        return Err("% Ogiltigt användarnamn (bokstäver a-z, siffror, punkt, streck).".into());
    }
    e.s.mode = Mode::PubkeyUser(name);
    text("")
}

fn without_keys(e: &mut Env, name: &str) -> R {
    let mut users = e.node().ssh.users.clone();
    let Some(u) = users.iter_mut().find(|u| u.name == name && !u.keys.is_empty()) else {
        return Err("% Användaren har ingen nyckel.".into());
    };
    u.keys.clear();
    // En användare utan både lösenord och nyckel finns inte.
    users.retain(|u| !u.password.is_empty() || !u.keys.is_empty());
    set_users(e, users, "")
}

pub(super) fn no_chain_user(e: &mut Env, w: &[String]) -> R {
    without_keys(e, last(w))
}

pub(super) fn no_key_string(e: &mut Env, _: &[String]) -> R {
    let Mode::PubkeyUser(name) = e.s.mode.clone() else {
        return Err("% Fel läge.".into());
    };
    without_keys(e, &name)
}

pub(super) fn key_string(e: &mut Env, _: &[String]) -> R {
    let Mode::PubkeyUser(name) = e.s.mode.clone() else {
        return Err("% Fel läge.".into());
    };
    e.s.key_text.clear();
    e.s.mode = Mode::KeyString(name);
    text(tr(
        "Klistra in den publika nyckeln (som i .pub-filen) och skriv exit.",
    ))
}

/// En rad i läget `key-string`.
pub(super) fn key_line(e: &mut Env, name: &str, line: &str) -> R {
    let done = ["exit", "quit", "end"].contains(&line);
    if !done {
        if pubkey::looks_private(line) || e.s.key_text.len() + line.len() > KEY_TEXT_MAX {
            e.s.key_text.clear();
            e.s.mode = Mode::PubkeyUser(name.into());
            return Err(if pubkey::looks_private(line) {
                format!("% {}", pubkey::PRIVATE)
            } else {
                "% Nyckeln är för lång.".into()
            });
        }
        // En rad kan vara delad mitt i base64; typen står för sig först.
        e.s.key_text.push_str(line);
        return text("");
    }
    let key = std::mem::take(&mut e.s.key_text);
    e.s.mode = if line == "end" {
        Mode::Priv
    } else {
        Mode::PubkeyUser(name.into())
    };
    if key.is_empty() {
        return text("");
    }
    let key = pubkey::parse(&key).map_err(|m| format!("% {m}"))?;
    let mut users = e.node().ssh.users.clone();
    let i = users.iter().position(|u| u.name == name).unwrap_or_else(|| {
        users.push(SshUser {
            name: name.into(),
            privilege: 1,
            ..SshUser::default()
        });
        users.len() - 1
    });
    let user = &mut users[i];
    if !user.keys.contains(&key) {
        if user.keys.len() >= pubkey::KEYS_MAX {
            return Err(format!("% Högst {} nycklar per användare.", pubkey::KEYS_MAX));
        }
        user.keys.push(key);
    }
    set_users(e, users, "")
}

/// `username NAMN privilege N` utan lösenord: bara nivån.
pub(super) fn username_privilege(e: &mut Env, w: &[String]) -> R {
    let name = w.get(1).cloned().unwrap_or_default();
    let privilege: u8 = num(last(w))?;
    if privilege > 15 {
        return Err("% Nivån är 0-15.".into());
    }
    let mut users = e.node().ssh.users.clone();
    let Some(u) = users.iter_mut().find(|u| u.name == name) else {
        return Err("% Användaren finns inte: ge ett lösenord (secret) eller en nyckel först.".into());
    };
    u.privilege = privilege;
    set_users(e, users, "")
}

pub(super) fn show_pubkey_chain(e: &mut Env, _: &[String]) -> R {
    let mut out = Vec::new();
    for u in &e.node().ssh.users {
        for k in &u.keys {
            let comment = k.split_whitespace().nth(2).unwrap_or_default();
            out.push(format!(
                "{} {} {} {comment}",
                u.name,
                pubkey::kind(k),
                pubkey::fingerprint(k)
            ));
        }
    }
    if out.is_empty() {
        return text(tr("Inga publika nycklar."));
    }
    text(out.join("\n"))
}

// -------------------------------------------------------------------- scp

fn set_scp(e: &Env, on: bool) -> R {
    supported(e)?;
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "ssh": {"scp": on}})],
        "",
    )
}

pub(super) fn scp_on(e: &mut Env, _: &[String]) -> R {
    set_scp(e, true)
}

pub(super) fn scp_off(e: &mut Env, _: &[String]) -> R {
    set_scp(e, false)
}

// -------------------------------------------------------------------- AAA

fn set_aaa(e: &Env, aaa: Aaa) -> R {
    supported(e)?;
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "ssh": {"aaa": aaa}})],
        "",
    )
}

/// Ändrar AAA-inställningarna; kräver `aaa new-model`.
fn change(e: &mut Env, f: impl FnOnce(&mut Aaa) -> Result<(), String>) -> R {
    let mut aaa = e.node().ssh.aaa.clone();
    if !aaa.new_model {
        return Err("% Skriv aaa new-model först.".into());
    }
    f(&mut aaa)?;
    set_aaa(e, aaa)
}

pub(super) fn new_model(e: &mut Env, _: &[String]) -> R {
    let mut aaa = e.node().ssh.aaa.clone();
    aaa.new_model = true;
    set_aaa(e, aaa)
}

pub(super) fn no_new_model(e: &mut Env, _: &[String]) -> R {
    set_aaa(e, Aaa::default())
}

fn server_name(name: &str) -> Result<String, String> {
    if crate::ssh::user_name_ok(name) {
        Ok(name.to_string())
    } else {
        Err("% Ogiltigt namn.".into())
    }
}

/// `tacacs server NAMN` och `radius server NAMN`.
fn server(e: &mut Env, name: &str, radius: bool) -> R {
    supported(e)?;
    let name = server_name(name)?;
    let mut aaa = e.node().ssh.aaa.clone();
    e.s.mode = if radius {
        Mode::RadiusServer(name.clone())
    } else {
        Mode::TacacsServer(name.clone())
    };
    let list = if radius { &mut aaa.radius } else { &mut aaa.tacacs };
    if list.iter().any(|s| s.name == name) {
        return text("");
    }
    if list.len() >= SERVERS_MAX {
        return Err(format!("% Högst {SERVERS_MAX} servrar."));
    }
    list.push(Server {
        name,
        ..Server::default()
    });
    set_aaa(e, aaa)
}

pub(super) fn tacacs_server(e: &mut Env, w: &[String]) -> R {
    server(e, last(w), false)
}

pub(super) fn radius_server(e: &mut Env, w: &[String]) -> R {
    server(e, last(w), true)
}

fn no_server(e: &mut Env, name: &str, radius: bool) -> R {
    let mut aaa = e.node().ssh.aaa.clone();
    let list = if radius { &mut aaa.radius } else { &mut aaa.tacacs };
    let before = list.len();
    list.retain(|s| s.name != name);
    if list.len() == before {
        return Err("% Det finns ingen sådan server.".into());
    }
    set_aaa(e, aaa)
}

pub(super) fn no_tacacs_server(e: &mut Env, w: &[String]) -> R {
    no_server(e, last(w), false)
}

pub(super) fn no_radius_server(e: &mut Env, w: &[String]) -> R {
    no_server(e, last(w), true)
}

/// Servern som läget gäller.
fn in_server(e: &mut Env, f: impl FnOnce(&mut Server)) -> R {
    let (name, radius) = match &e.s.mode {
        Mode::TacacsServer(n) => (n.clone(), false),
        Mode::RadiusServer(n) => (n.clone(), true),
        _ => return Err("% Fel läge.".into()),
    };
    let mut aaa = e.node().ssh.aaa.clone();
    let list = if radius { &mut aaa.radius } else { &mut aaa.tacacs };
    let Some(s) = list.iter_mut().find(|s| s.name == name) else {
        return Err("% Det finns ingen sådan server.".into());
    };
    f(s);
    set_aaa(e, aaa)
}

fn address(s: &str) -> Result<String, String> {
    s.parse()
        .ok()
        .filter(|a| crate::aaa::address_ok(*a))
        .map(|a: std::net::Ipv4Addr| a.to_string())
        .ok_or_else(|| "% Ogiltig serveradress.".into())
}

pub(super) fn server_address(e: &mut Env, w: &[String]) -> R {
    let a = address(last(w))?;
    in_server(e, |s| s.address = a)
}

/// `address ipv4 A auth-port N [acct-port M]` (bara RADIUS).
pub(super) fn server_address_ports(e: &mut Env, w: &[String]) -> R {
    if !matches!(e.s.mode, Mode::RadiusServer(_)) {
        return Err("% auth-port gäller en RADIUS-server.".into());
    }
    let a = address(w.get(2).map_or("", String::as_str))?;
    let port: u16 = num(w.get(4).map_or("", String::as_str))?;
    if port == 0 {
        return Err("% Porten är 1-65535.".into());
    }
    in_server(e, |s| {
        s.address = a;
        s.port = if port == 1812 { 0 } else { port };
    })
}

pub(super) fn server_port(e: &mut Env, w: &[String]) -> R {
    let port: u16 = num(last(w))?;
    if port == 0 {
        return Err("% Porten är 1-65535.".into());
    }
    in_server(e, |s| s.port = if port == 49 { 0 } else { port })
}

pub(super) fn server_key(e: &mut Env, w: &[String]) -> R {
    let raw = last(w);
    let key = match raw.split_once(' ') {
        Some(("0", rest)) => rest,
        Some(("6" | "7", _)) => {
            return Err("% Krypterade nycklar stöds inte: skriv nyckeln i klartext.".into());
        }
        _ => raw,
    };
    if !crate::aaa::key_ok(key) {
        return Err("% Nyckeln får ha bokstäver, siffror och . _ - (högst 64).".into());
    }
    let key = key.to_string();
    in_server(e, |s| s.key = key)
}

/// `aaa group server {tacacs+|radius} NAMN`.
pub(super) fn group(e: &mut Env, w: &[String]) -> R {
    let radius = w.get(3).is_some_and(|k| k == "radius");
    let name = server_name(last(w))?;
    if [LOCAL, ALL_TACACS, ALL_RADIUS].contains(&name.as_str()) {
        return Err("% Namnet är upptaget.".into());
    }
    let mut aaa = e.node().ssh.aaa.clone();
    if !aaa.new_model {
        return Err("% Skriv aaa new-model först.".into());
    }
    e.s.mode = Mode::AaaGroup(name.clone());
    match aaa.groups.iter().find(|g| g.name == name) {
        Some(g) if g.radius == radius => return text(""),
        Some(_) => return Err("% Gruppen finns med den andra sortens servrar.".into()),
        None => {}
    }
    if aaa.groups.len() >= crate::aaa::GROUPS_MAX {
        return Err("% För många servergrupper.".into());
    }
    aaa.groups.push(Group {
        name,
        radius,
        servers: Vec::new(),
    });
    set_aaa(e, aaa)
}

pub(super) fn no_group(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    change(e, |a| {
        a.groups.retain(|g| g.name != name);
        Ok(())
    })
}

pub(super) fn group_server(e: &mut Env, w: &[String]) -> R {
    let Mode::AaaGroup(group) = e.s.mode.clone() else {
        return Err("% Fel läge.".into());
    };
    let server = last(w).to_string();
    change(e, |a| {
        let Some(g) = a.groups.iter_mut().find(|g| g.name == group) else {
            return Err("% Det finns ingen sådan grupp.".into());
        };
        let all = if g.radius { &a.radius } else { &a.tacacs };
        if !all.iter().any(|s| s.name == server) {
            return Err("% Det finns ingen sådan server.".into());
        }
        if !g.servers.contains(&server) {
            g.servers.push(server);
        }
        Ok(())
    })
}

/// `group X [group Y] [local]`.
fn methods(aaa: &Aaa, words: &str) -> Result<Vec<String>, String> {
    let bad = || "% Skriv t.ex. group tacacs+ local.".to_string();
    let mut out = Vec::new();
    let mut words = words.split_whitespace();
    while let Some(w) = words.next() {
        let name = match w {
            "local" => LOCAL.to_string(),
            "group" => words.next().ok_or_else(bad)?.to_string(),
            _ => return Err(bad()),
        };
        if aaa.method(&name).is_none() {
            return Err(trf(format!("% Det finns ingen servergrupp {name}.")));
        }
        out.push(name);
    }
    if out.is_empty() || out.len() > crate::aaa::METHODS_MAX {
        return Err(bad());
    }
    Ok(out)
}

pub(super) fn authentication_login(e: &mut Env, w: &[String]) -> R {
    let list = last(w).to_string();
    change(e, |a| {
        a.login = methods(a, &list)?;
        Ok(())
    })
}

pub(super) fn no_authentication_login(e: &mut Env, _: &[String]) -> R {
    change(e, |a| {
        a.login.clear();
        Ok(())
    })
}

pub(super) fn authorization_exec(e: &mut Env, w: &[String]) -> R {
    let list = last(w).to_string();
    change(e, |a| {
        a.exec_authorization = methods(a, &list)?;
        Ok(())
    })
}

pub(super) fn no_authorization_exec(e: &mut Env, _: &[String]) -> R {
    change(e, |a| {
        a.exec_authorization.clear();
        Ok(())
    })
}

fn level(s: &str) -> Result<(), String> {
    match num::<u8>(s)? {
        15 => Ok(()),
        _ => Err("% Bara commands 15, som gäller alla kommandon.".into()),
    }
}

pub(super) fn authorization_commands(e: &mut Env, w: &[String]) -> R {
    level(w.get(3).map_or("", String::as_str))?;
    let list = last(w).to_string();
    change(e, |a| {
        let list = methods(a, &list)?;
        if list
            .iter()
            .any(|m| matches!(a.method(m), Some(crate::aaa::Method::Servers(_, true))))
        {
            return Err("% RADIUS kan inte pröva kommandon; använd tacacs+.".into());
        }
        a.command_authorization = list;
        Ok(())
    })
}

pub(super) fn no_authorization_commands(e: &mut Env, _: &[String]) -> R {
    change(e, |a| {
        a.command_authorization.clear();
        Ok(())
    })
}

fn accounting_group(aaa: &Aaa, name: &str) -> Result<String, String> {
    match aaa.method(name) {
        Some(crate::aaa::Method::Servers(_, false)) => Ok(name.to_string()),
        _ => Err("% Bokföringen går bara till en TACACS+-grupp.".into()),
    }
}

pub(super) fn accounting_exec(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    change(e, |a| {
        a.exec_accounting = accounting_group(a, &name)?;
        Ok(())
    })
}

pub(super) fn no_accounting_exec(e: &mut Env, _: &[String]) -> R {
    change(e, |a| {
        a.exec_accounting.clear();
        Ok(())
    })
}

pub(super) fn accounting_commands(e: &mut Env, w: &[String]) -> R {
    level(w.get(3).map_or("", String::as_str))?;
    let name = last(w).to_string();
    change(e, |a| {
        a.command_accounting = accounting_group(a, &name)?;
        Ok(())
    })
}

pub(super) fn no_accounting_commands(e: &mut Env, _: &[String]) -> R {
    change(e, |a| {
        a.command_accounting.clear();
        Ok(())
    })
}

pub(super) fn show_aaa_servers(e: &mut Env, _: &[String]) -> R {
    let a = &e.node().ssh.aaa;
    let mut out = Vec::new();
    for (list, kind, port) in [(&a.tacacs, "TACACS+", 49), (&a.radius, "RADIUS", 1812)] {
        for s in list {
            out.push(format!(
                "{kind} {}: {} port {}, key {}",
                s.name,
                if s.address.is_empty() { "-" } else { &s.address },
                s.port_or(port),
                if s.key.is_empty() {
                    "-"
                } else {
                    crate::assistant::mask::HIDDEN
                }
            ));
        }
    }
    if out.is_empty() {
        return text(tr("Inga AAA-servrar."));
    }
    text(out.join("\n"))
}

pub(super) fn show_accounting(e: &mut Env, _: &[String]) -> R {
    if e.s.vty.is_none() {
        return text(tr("Loggen finns i fönstret Kommandologg."));
    }
    Ok(Reply::Accounting)
}

/// Raderna för AAA i running-config (nycklarna är redan maskerade).
pub(super) fn running(aaa: &Aaa, out: &mut Vec<String>) {
    if !aaa.new_model {
        return;
    }
    out.push("aaa new-model".into());
    for (list, kind, radius) in [(&aaa.tacacs, "tacacs", false), (&aaa.radius, "radius", true)] {
        for s in list {
            out.push(format!("{kind} server {}", s.name));
            if !s.address.is_empty() {
                if radius && s.port != 0 {
                    out.push(format!(
                        " address ipv4 {} auth-port {} acct-port {}",
                        s.address,
                        s.port,
                        s.port.saturating_add(1)
                    ));
                } else {
                    out.push(format!(" address ipv4 {}", s.address));
                }
            }
            if !radius && s.port != 0 {
                out.push(format!(" port {}", s.port));
            }
            if !s.key.is_empty() {
                out.push(format!(" key {}", s.key));
            }
        }
    }
    for g in &aaa.groups {
        let kind = if g.radius { ALL_RADIUS } else { ALL_TACACS };
        out.push(format!("aaa group server {kind} {}", g.name));
        out.extend(g.servers.iter().map(|s| format!(" server name {s}")));
    }
    let list = |m: &[String]| {
        m.iter()
            .map(|m| {
                if m == LOCAL {
                    m.clone()
                } else {
                    format!("group {m}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    if !aaa.login.is_empty() {
        out.push(format!("aaa authentication login default {}", list(&aaa.login)));
    }
    if !aaa.exec_authorization.is_empty() {
        out.push(format!(
            "aaa authorization exec default {}",
            list(&aaa.exec_authorization)
        ));
    }
    if !aaa.command_authorization.is_empty() {
        out.push(format!(
            "aaa authorization commands 15 default {}",
            list(&aaa.command_authorization)
        ));
    }
    if !aaa.exec_accounting.is_empty() {
        out.push(format!(
            "aaa accounting exec default start-stop group {}",
            aaa.exec_accounting
        ));
    }
    if !aaa.command_accounting.is_empty() {
        out.push(format!(
            "aaa accounting commands 15 default start-stop group {}",
            aaa.command_accounting
        ));
    }
    out.push("!".into());
}
