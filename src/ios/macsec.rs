//! MACsec på kommandoraden: `key chain ... macsec`, `mka policy`, `macsec` på
//! gränssnittet och `show macsec summary` / `show mka sessions`.

use serde_json::{Value, json};

use super::config::{current, last, num, one, text};
use super::{Env, Mode, Reply, Show};
use crate::macsec;

type R = Result<Reply, String>;

fn set(e: &Env, field: &str, value: Value) -> R {
    let iface = current(e)?;
    if iface.contains('.') {
        return Err("% MACsec ställs in på kabelns port, inte på ett undergränssnitt.".into());
    }
    one(json!({"op": "set_macsec", "device": e.node().name, "iface": iface, field: value}))
}

pub(super) fn enable(e: &mut Env, _: &[String]) -> R {
    set(e, "enabled", json!(true))
}

pub(super) fn disable(e: &mut Env, _: &[String]) -> R {
    set(e, "enabled", json!(false))
}

pub(super) fn encrypt(e: &mut Env, _: &[String]) -> R {
    set(e, "encrypt", json!(true))
}

pub(super) fn no_encrypt(e: &mut Env, _: &[String]) -> R {
    set(e, "encrypt", json!(false))
}

pub(super) fn cipher(e: &mut Env, w: &[String]) -> R {
    set(e, "cipher", json!(last(w)))
}

pub(super) fn window(e: &mut Env, w: &[String]) -> R {
    let n: u32 = num(last(w))?;
    let iface = current(e)?;
    one(json!({"op": "set_macsec", "device": e.node().name, "iface": iface, "replay": true, "window": n}))
}

pub(super) fn no_replay(e: &mut Env, _: &[String]) -> R {
    set(e, "replay", json!(false))
}

pub(super) fn policy(e: &mut Env, w: &[String]) -> R {
    set(e, "policy", json!(last(w)))
}

pub(super) fn key_chain_use(e: &mut Env, w: &[String]) -> R {
    set(e, "key_chain", json!(last(w)))
}

/// `mka pre-shared-key ckn <ckn> cak <cak>`
pub(super) fn pre_shared(e: &mut Env, w: &[String]) -> R {
    let iface = current(e)?;
    let (Some(ckn), cak) = (w.get(w.len().wrapping_sub(3)), last(w)) else {
        return Err("% Ange CKN och CAK.".into());
    };
    one(json!({"op": "set_macsec", "device": e.node().name, "iface": iface, "ckn": ckn, "local_cak": cak}))
}

pub(super) fn no_pre_shared(e: &mut Env, _: &[String]) -> R {
    set(e, "local_cak", json!(""))
}

fn chain_edit(e: &Env, name: &str) -> Value {
    json!({"op": "set_key_chain", "device": e.node().name, "name": name})
}

pub(super) fn key_chain(e: &mut Env, w: &[String]) -> R {
    // `key chain NAMN macsec`
    let name = w.get(w.len().wrapping_sub(2)).ok_or("% Ange ett namn.")?.clone();
    let edit = chain_edit(e, &name);
    let exists = e.node().mka.chains.iter().any(|c| c.name == name);
    e.s.mode = Mode::KeyChain(name);
    if exists { text("") } else { one(edit) }
}

pub(super) fn no_key_chain(e: &mut Env, w: &[String]) -> R {
    let name = w.get(3).ok_or("% Ange ett namn.")?;
    one(json!({"op": "set_key_chain", "device": e.node().name, "name": name, "remove": true}))
}

/// `key <ckn>` i en nyckelkedja.
pub(super) fn key(e: &mut Env, w: &[String]) -> R {
    let (Mode::KeyChain(name) | Mode::Key(name)) = &e.s.mode else {
        return Err("% Gå in i en nyckelkedja först.".into());
    };
    let name = name.clone();
    let ckn = last(w).to_string();
    if !macsec::ckn_ok(&ckn) {
        return Err("% CKN ska vara 2 till 64 hexsiffror i par.".into());
    }
    let mut edit = chain_edit(e, &name);
    edit["ckn"] = json!(ckn);
    e.s.mode = Mode::Key(name);
    one(edit)
}

pub(super) fn key_string(e: &mut Env, w: &[String]) -> R {
    let Mode::Key(name) = &e.s.mode else {
        return Err("% Välj en nyckel först: key <ckn>.".into());
    };
    let mut edit = chain_edit(e, name);
    edit["cak"] = json!(last(w));
    one(edit)
}

fn policy_edit(e: &Env, field: &str, value: Value) -> R {
    let Mode::MkaPolicy(name) = &e.s.mode else {
        return Err("% Gå in i en MKA-policy först.".into());
    };
    one(json!({"op": "set_mka_policy", "device": e.node().name, "name": name, field: value}))
}

pub(super) fn mka_policy(e: &mut Env, w: &[String]) -> R {
    let name = last(w).to_string();
    let exists = e.node().mka.policies.iter().any(|p| p.name == name);
    e.s.mode = Mode::MkaPolicy(name.clone());
    if exists {
        return text("");
    }
    one(json!({"op": "set_mka_policy", "device": e.node().name, "name": name}))
}

pub(super) fn no_mka_policy(e: &mut Env, w: &[String]) -> R {
    one(json!({"op": "set_mka_policy", "device": e.node().name, "name": last(w), "remove": true}))
}

pub(super) fn policy_cipher(e: &mut Env, w: &[String]) -> R {
    policy_edit(e, "cipher", json!(last(w)))
}

pub(super) fn policy_window(e: &mut Env, w: &[String]) -> R {
    let n: u32 = num(last(w))?;
    policy_edit(e, "window", json!(n))
}

pub(super) fn policy_no_replay(e: &mut Env, _: &[String]) -> R {
    policy_edit(e, "replay", json!(false))
}

pub(super) fn policy_integrity(e: &mut Env, _: &[String]) -> R {
    policy_edit(e, "encrypt", json!(false))
}

pub(super) fn policy_no_integrity(e: &mut Env, _: &[String]) -> R {
    policy_edit(e, "encrypt", json!(true))
}

/// Enhetens MACsec-portar i det byggda nätet: (portens namn, inställningar, avläsning).
fn ports(e: &Env) -> Result<Vec<(String, macsec::Macsec, Vec<String>)>, String> {
    let built = e.ctx.built.ok_or("% Nätet är inte byggt. Bygg det först.")?;
    let mut out = Vec::new();
    for l in built.links_of(e.s.node) {
        let Some(m) = macsec::of(built, l) else { continue };
        for end in macsec::ends(built, l) {
            if end.node != e.s.node {
                continue;
            }
            let argv = macsec::show_argv(end.ns.as_deref(), &end.dir, &end.under, &end.dev);
            out.push((super::ifname::display(built, e.s.node, &end.dev), m.clone(), argv));
        }
    }
    Ok(out)
}

fn show(e: &Env, head: &'static str, row: fn(&str, &macsec::Macsec, &macsec::Status) -> String) -> R {
    let ports = ports(e)?;
    if ports.is_empty() {
        return text("Ingen port med MACsec.");
    }
    let reads = ports.iter().map(|p| p.2.clone()).collect();
    Ok(Reply::Show(Show::new(reads, move |out| {
        let mut rows = vec![head.to_string()];
        for (i, (name, m, _)) in ports.iter().enumerate() {
            let status = match out.get(i) {
                Some(Ok(s)) => macsec::parse_status(s),
                _ => macsec::Status::default(),
            };
            rows.push(row(name, m, &status));
        }
        rows.join("\n")
    })))
}

pub(super) fn show_summary(e: &mut Env, _: &[String]) -> R {
    show(
        e,
        "Interface                Cipher       Mode       Status      Protected  Received  Dropped",
        |name, m, s| {
            format!(
                "{name:<24} {:<12} {:<10} {:<11} {:<10} {:<9} {}",
                m.cipher.label(),
                if m.encrypt { "encrypt" } else { "integrity" },
                if s.secured { "secured" } else { "not-secured" },
                s.out_protected,
                s.in_ok,
                s.in_dropped
            )
        },
    )
}

pub(super) fn show_sessions(e: &mut Env, _: &[String]) -> R {
    show(
        e,
        "Interface                Local-SCI           Peers  Key-Server  Status      CKN",
        |name, m, s| {
            let status = match (s.mode.as_str(), s.secured) {
                ("fast", _) => "Static-SAK",
                ("stoppad" | "", _) => "Stopped",
                (_, true) => "Secured",
                _ => "Pending",
            };
            format!(
                "{name:<24} {:<19} {:<6} {:<11} {status:<11} {}",
                if s.sci.is_empty() { "-" } else { &s.sci },
                s.peers,
                if s.key_server { "YES" } else { "NO" },
                m.name()
            )
        },
    )
}
