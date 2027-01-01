//! SSH-kommandona: `username`, `enable secret`, `line vty`, `show ssh` med
//! flera. Inställningarna ligger i [`crate::model::Ssh`]; servern finns i
//! [`crate::ssh`].

use serde_json::json;

use super::config::{edits, last, num, text};
use super::{Env, Mode, Reply};
use crate::i18n::{tr, trf};
use crate::model::SshUser;

type R = Result<Reply, String>;

fn supported(e: &Env) -> Result<(), String> {
    if crate::ssh::supported(e.node().kind) {
        Ok(())
    } else {
        Err("% SSH finns bara på routrar och switchar.".into())
    }
}

fn set(e: &Env, ssh: serde_json::Value, note: &str) -> R {
    supported(e)?;
    edits(
        vec![json!({"op": "set_device", "name": e.node().name, "ssh": ssh})],
        note,
    )
}

/// `netconf-yang`, `restconf` och `gnxi` (se [`crate::prognat`]).
fn api(e: &Env, field: &str, on: bool) -> R {
    let note = if on && e.node().ssh.users.is_empty() {
        "Startar när det finns en användare (username NAMN privilege 15 secret LÖSENORD)."
    } else {
        ""
    };
    set(e, json!({ field: on }), note)
}

pub(super) fn netconf_on(e: &mut Env, _: &[String]) -> R {
    api(e, "netconf", true)
}

pub(super) fn netconf_off(e: &mut Env, _: &[String]) -> R {
    api(e, "netconf", false)
}

pub(super) fn restconf_on(e: &mut Env, _: &[String]) -> R {
    api(e, "restconf", true)
}

pub(super) fn restconf_off(e: &mut Env, _: &[String]) -> R {
    api(e, "restconf", false)
}

pub(super) fn gnxi_on(e: &mut Env, _: &[String]) -> R {
    api(e, "gnmi", true)
}

pub(super) fn gnxi_off(e: &mut Env, _: &[String]) -> R {
    api(e, "gnmi", false)
}

/// Lösenordet som det står efter `secret` eller `password`.
fn password(raw: &str) -> Result<String, String> {
    let p = match raw.split_once(' ') {
        Some(("0", rest)) => rest,
        Some(("5" | "7" | "8" | "9", _)) => {
            return Err("% Hashade lösenord stöds inte: skriv lösenordet i klartext.".into());
        }
        _ => raw,
    };
    if !crate::ssh::password_ok(p) {
        return Err("% Ogiltigt lösenord.".into());
    }
    Ok(p.to_string())
}

/// `username NAMN [privilege N] {secret|password} LÖSENORD`.
pub(super) fn username(e: &mut Env, w: &[String]) -> R {
    let name = w.get(1).cloned().unwrap_or_default();
    if !crate::ssh::user_name_ok(&name) {
        return Err("% Ogiltigt användarnamn (bokstäver a-z, siffror, punkt, streck).".into());
    }
    let privilege: u8 = if w.get(2).is_some_and(|x| x == "privilege") {
        num(w.get(3).map_or("", String::as_str))?
    } else {
        1
    };
    if privilege > 15 {
        return Err("% Nivån är 0-15.".into());
    }
    // Nycklarna finns kvar när lösenordet byts.
    let keys = e.node().ssh.users.iter().find(|u| u.name == name);
    let user = SshUser {
        name: name.clone(),
        password: password(last(w))?,
        privilege,
        keys: keys.map(|u| u.keys.clone()).unwrap_or_default(),
    };
    let mut users = e.node().ssh.users.clone();
    match users.iter_mut().find(|u| u.name == name) {
        Some(u) => *u = user,
        None => users.push(user),
    }
    set(e, json!({"users": users}), "")
}

pub(super) fn no_username(e: &mut Env, w: &[String]) -> R {
    let name = last(w);
    let mut users = e.node().ssh.users.clone();
    let before = users.len();
    users.retain(|u| u.name != name);
    if users.len() == before {
        return Err("% Det finns ingen sådan användare.".into());
    }
    set(e, json!({"users": users}), "")
}

pub(super) fn enable_secret(e: &mut Env, w: &[String]) -> R {
    set(e, json!({"enable_secret": password(last(w))?}), "")
}

pub(super) fn no_enable_secret(e: &mut Env, _: &[String]) -> R {
    set(e, json!({"enable_secret": ""}), "")
}

pub(super) fn ssh_version(_: &mut Env, w: &[String]) -> R {
    if last(w) != "2" {
        return Err("% Bara SSH version 2 finns.".into());
    }
    text("")
}

pub(super) fn generate_key(_: &mut Env, _: &[String]) -> R {
    text(tr(
        "Nätlabb skapar och sparar en ed25519-värdnyckel själv. Inget att göra.",
    ))
}

pub(super) fn login_local(_: &mut Env, _: &[String]) -> R {
    text("")
}

/// `transport input {ssh|none}` på `line vty`.
pub(super) fn transport_input(e: &mut Env, w: &[String]) -> R {
    if !e.s.vty_line {
        return Err("% transport input gäller line vty.".into());
    }
    let on = last(w) == "ssh";
    let note = if on && e.node().ssh.users.is_empty() {
        "SSH startar när det finns en användare (username NAMN secret LÖSENORD)."
    } else {
        ""
    };
    set(e, json!({"enabled": on}), note)
}

pub(super) fn line_mode(e: &mut Env, w: &[String]) -> R {
    e.s.vty_line = w.get(1).is_some_and(|x| x == "vty");
    e.s.mode = Mode::Line;
    text("")
}

pub(super) fn terminal_length(e: &mut Env, w: &[String]) -> R {
    e.s.length = Some(num(last(w))?);
    text("")
}

pub(super) fn terminal_width(_: &mut Env, w: &[String]) -> R {
    num::<u16>(last(w))?;
    text("")
}

pub(super) fn show_ip_ssh(e: &mut Env, _: &[String]) -> R {
    text(if crate::ssh::active(e.node()) {
        format!(
            "SSH Enabled - version 2.0\nAuthentication methods: publickey,password\nAuthentication timeout: {} secs; Authentication retries: {}",
            crate::ssh::server::LOGIN_SECS,
            crate::ssh::server::AUTH_TRIES
        )
    } else {
        "SSH Disabled - version 2.0".to_string()
    })
}

fn duration(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

pub(super) fn show_ssh(e: &mut Env, _: &[String]) -> R {
    let Some(v) = &e.s.vty else {
        return text("% Sessionerna syns bara i en SSH-session.");
    };
    let mut out = vec!["Connection Version Mode Encryption   State           Username".to_string()];
    for row in &v.sessions {
        out.push(format!(
            "{:<10} 2.0     IN/OUT {:<12} Session started {}",
            row.line, "aes/chacha", row.user
        ));
    }
    text(out.join("\n"))
}

pub(super) fn show_users(e: &mut Env, w: &[String]) -> R {
    let Some(v) = &e.s.vty else {
        return super::switching::users(e, w);
    };
    let mut out = vec!["    Line       User                 Idle       Location".to_string()];
    for row in &v.sessions {
        out.push(format!(
            "{}{:>3} vty {:<6} {:<20} {:<10} {}",
            if row.line == v.line { "*" } else { " " },
            row.line + 2,
            row.line,
            row.user,
            duration(row.idle),
            row.peer
        ));
    }
    text(out.join("\n"))
}

/// `show version` för en SSH-session: i den form verktygen tolkar, men det
/// står att det är Nätlabb och inte Cisco.
pub(super) fn version_text(name: &str, kind: &str, uptime: u64, ports: usize) -> String {
    let v = env!("CARGO_PKG_VERSION");
    trf(format!(
        "Nätlabb IOS-like CLI (inte Cisco-programvara), Version {v}, Nätlabb\n\
         {name} uptime is {} hours, {} minutes\n\
         System image file is \"natlabb:{v}\"\n\
         \n\
         Nätlabb {kind} (virtuell) processor with 0K bytes of memory.\n\
         Processor board ID NATLABB{ports:03}",
        uptime / 3600,
        uptime / 60 % 60
    ))
}

pub(super) fn show_cdp(_: &mut Env, _: &[String]) -> R {
    // `ios_facts` letar efter den engelska raden.
    text(format!(
        "% CDP is not enabled\n({})",
        tr("CDP finns inte i Nätlabb; se show lldp neighbors.")
    ))
}

pub(super) fn show_ipv6_interface(e: &mut Env, _: &[String]) -> R {
    // `ios_facts` tolkar varje rad som ett gränssnitt: hellre inget än ett fel.
    if e.s.vty.is_some() {
        return text("");
    }
    text(tr("Använd show ipv6 interface brief."))
}
