//! SSH till routrar och switchar: samma [kommandorad](crate::ios) som i
//! fönstret, så att Netmiko och Ansible kan öva mot labbet.
//!
//! - SSH-servern ([`server`]) körs i Nätlabbs vanliga process som vanlig
//!   användare, i fönstret eller i `natlabb ssh-server FIL`. Den använder
//!   `russh`: inget skal på datorn går att nå.
//! - I enhetens namnrymd kör planen reläet `natlabb ssh-rela` ([`relay`]) på
//!   port 22. Det lämnar root när porten är öppen och kopierar bara byte till
//!   ett unix-uttag som servern lyssnar på. Kör inte Nätlabb bryts
//!   förbindelsen direkt.
//! - Från den egna datorn lyssnar servern på 127.0.0.1, en port per enhet.
//! - En switch har ingen egen adress: reläet ligger i routern `namn-l3`, och
//!   den som når SVI:ts adress hamnar i switchens kommandorad.
//!
//! ```text
//! /tmp/natlabb-ssh-<uid>/<enhet>.sock   serverns uttag (0700 på katalogen)
//! /run/natlabb/svc/<nod>/ssh/           reläet: service.pid, error.log
//! <tillståndskatalogen>/natlabb/ssh/    värdnycklar och godkännanden (0600)
//! ```
//!
//! Inget startar av att en fil öppnas: en enhet serveras först när användaren
//! själv har ställt in SSH eller svarat ja på frågan vid Bygg ([`approve`]).

pub mod approve;
pub mod audit;
pub mod cli;
pub mod headless;
pub mod keys;
pub mod pubkey;
pub mod relay;
pub mod scope;
pub mod scp;
pub mod server;

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::model::{Node, NodeId, NodeKind, Ssh, Topology};
use crate::validate::Severity;

/// Underkommandot för reläet.
pub const RELAY_COMMAND: &str = "ssh-rela";
/// Underkommandot för reläet som frågar AAA-servrar.
pub const AAA_COMMAND: &str = "ssh-aaa";
/// Flest mål reläet får.
const DESTINATIONS_MAX: usize = 8;
/// Uid för reläet när ingen vanlig användare är känd (hela programmet är root).
pub const NOBODY: u32 = 65534;
/// Första porten på 127.0.0.1.
pub const FIRST_PORT: u16 = 2201;
/// Flest användare per enhet.
pub const USERS_MAX: usize = 16;

/// Får `name` vara ett användarnamn?
pub fn user_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Får `p` vara ett lösenord?
pub fn password_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.trim() == p
        && !p.chars().any(char::is_control)
        && p != crate::assistant::mask::HIDDEN
}

/// Har enheten en kommandorad att nå?
pub fn supported(kind: NodeKind) -> bool {
    crate::ios::has_cli(kind)
}

/// Porten för NETCONF, RESTCONF och gNMI på enhetens adresser.
pub const NETCONF_PORT: u16 = 830;
pub const RESTCONF_PORT: u16 = 443;
pub const GNMI_PORT: u16 = 9339;
/// Första porten på 127.0.0.1 för RESTCONF och gNMI.
pub const FIRST_REST_PORT: u16 = 8443;
pub const FIRST_GNMI_PORT: u16 = 9339;

/// Är någon tjänst på: SSH, NETCONF, RESTCONF eller gNMI?
pub fn wanted(s: &Ssh) -> bool {
    s.enabled || s.netconf || s.restconf || s.gnmi
}

/// Är något på, med någon som får logga in (här eller på en AAA-server)?
pub fn active(n: &Node) -> bool {
    supported(n.kind) && wanted(&n.ssh) && (!n.ssh.users.is_empty() || n.ssh.aaa.remote_login())
}

/// Portarna i enhetens namnrymd.
pub fn ports(s: &Ssh) -> Vec<u16> {
    [
        (s.enabled, 22),
        (s.restconf, RESTCONF_PORT),
        (s.netconf, NETCONF_PORT),
        (s.gnmi, GNMI_PORT),
    ]
    .into_iter()
    .filter_map(|(on, p)| on.then_some(p))
    .collect()
}

/// Uttagets ändelse för det protokoll porten har. NETCONF går genom SSH.
pub fn port_socket(port: u16) -> &'static str {
    match port {
        RESTCONF_PORT => "rest",
        GNMI_PORT => "gnmi",
        _ => "sock",
    }
}

/// Portlistan i reläets argument (`22,443`). `None` är bara port 22.
fn port_argument(s: &str) -> Option<Vec<u16>> {
    let ports = s
        .split(',')
        .map(|p| {
            [22, RESTCONF_PORT, NETCONF_PORT, GNMI_PORT]
                .into_iter()
                .find(|k| k.to_string() == p)
        })
        .collect::<Option<Vec<_>>>()?;
    let mut unique = ports.clone();
    unique.sort_unstable();
    unique.dedup();
    (unique.len() == ports.len() && ports != [22]).then_some(ports)
}

/// Vem reläet körs som: användaren bakom programmet, aldrig root.
pub fn relay_uid(owner: Option<u32>) -> u32 {
    owner.filter(|u| *u != 0).unwrap_or(NOBODY)
}

pub fn socket_dir(uid: u32) -> String {
    format!("/tmp/natlabb-ssh-{uid}")
}

pub fn socket_path(uid: u32, device: &str) -> String {
    port_path(uid, device, 22)
}

/// Uttaget för det reläet tar emot på `port`.
pub fn port_path(uid: u32, device: &str, port: u16) -> String {
    format!("{}/{device}.{}", socket_dir(uid), port_socket(port))
}

pub fn relay_dir(node: &str) -> String {
    format!("{}/ssh", crate::services::node_dir(node))
}

/// Ett enhetsnamn som får stå i en sökväg.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Enheten med namnrymd som tar emot SSH för `device`: routern själv, eller
/// switchens router.
pub fn relay_node(t: &Topology, device: NodeId) -> Option<NodeId> {
    let n = t.node(device)?;
    if n.kind.is_switch() {
        crate::l3switch::router_of(t, device)
    } else {
        n.netns().map(|_| device)
    }
}

/// Switchen som `router` är L3-delen av.
fn switch_of(t: &Topology, router: NodeId) -> Option<NodeId> {
    t.nodes
        .iter()
        .filter(|n| n.kind.is_switch())
        .find(|n| crate::l3switch::router_of(t, n.id) == Some(router))
        .map(|n| n.id)
}

/// Vilken enhets kommandorad man når på `router`s adresser. Switchen går före
/// sin router.
pub fn target_of(t: &Topology, router: NodeId) -> Option<NodeId> {
    if let Some(sw) = switch_of(t, router)
        && t.node(sw).is_some_and(active)
    {
        return Some(sw);
    }
    t.node(router).filter(|n| active(n)).map(|n| n.id)
}

/// Ett relä i planen.
#[derive(Debug, PartialEq)]
pub struct Setup {
    /// Noden vars namnrymd reläet lyssnar i.
    pub node: NodeId,
    pub name: String,
    pub start: Vec<String>,
}

/// Reläerna för ritningen. `owner` är användaren bakom programmet.
pub fn setups(t: &Topology, owner: Option<u32>) -> Vec<Setup> {
    let uid = relay_uid(owner);
    t.nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Router && n.netns().is_some() && t.is_here(n.id))
        // Uttaget finns bara på den här datorn.
        .filter(|n| n.machine.is_none_or(|m| m == crate::machines::LOCAL))
        .filter(|n| name_ok(&n.name))
        .filter_map(|n| {
            let device = t.node(target_of(t, n.id)?)?;
            if !name_ok(&device.name) {
                return None;
            }
            let mut start = vec![
                crate::rstpd::exe(),
                RELAY_COMMAND.into(),
                relay_dir(&n.name),
                device.name.clone(),
                uid.to_string(),
            ];
            let listen = ports(&device.ssh);
            if listen != [22] {
                let list: Vec<String> = listen.iter().map(u16::to_string).collect();
                start.push(list.join(","));
            }
            Some(Setup {
                node: n.id,
                name: n.name.clone(),
                start,
            })
        })
        .collect()
}

/// Katalogen, enheten, uid och portarna i reläets argument.
pub fn relay_args(args: &[String]) -> Option<(&str, &str, u32, Vec<u16>)> {
    let (dir, device, uid, ports) = match args {
        [dir, device, uid] => (dir, device, uid, vec![22]),
        [dir, device, uid, ports] => (dir, device, uid, port_argument(ports)?),
        _ => return None,
    };
    let node = dir
        .strip_prefix(crate::services::RUN_DIR)?
        .strip_prefix('/')?
        .strip_suffix("/ssh")?;
    let uid: u32 = uid.parse().ok()?;
    (name_ok(node) && name_ok(device) && uid != 0 && uid != u32::MAX).then_some((dir, device, uid, ports))
}

pub fn aaa_relay_dir(node: &str) -> String {
    format!("{}/aaa", crate::services::node_dir(node))
}

/// Uttaget där reläet tar emot serverns frågor.
pub fn aaa_socket_path(uid: u32, device: &str) -> String {
    format!("{}/{device}.aaa", socket_dir(uid))
}

/// Reläerna som frågar AAA-servrarna, för enheter vars metodlistor har servrar.
pub fn aaa_setups(t: &Topology, owner: Option<u32>) -> Vec<Setup> {
    let uid = relay_uid(owner);
    setups(t, owner)
        .into_iter()
        .filter_map(|s| {
            let device = t.node(target_of(t, s.node)?)?;
            let dests: Vec<String> = device
                .ssh
                .aaa
                .destinations()
                .into_iter()
                .take(DESTINATIONS_MAX)
                .map(|(a, port, udp)| {
                    format!(
                        "{}:{}",
                        if udp { "udp" } else { "tcp" },
                        SocketAddrV4::new(a, port)
                    )
                })
                .collect();
            if dests.is_empty() {
                return None;
            }
            let mut start = vec![
                crate::rstpd::exe(),
                AAA_COMMAND.into(),
                aaa_relay_dir(&s.name),
                device.name.clone(),
                uid.to_string(),
            ];
            start.extend(dests);
            Some(Setup {
                node: s.node,
                name: s.name,
                start,
            })
        })
        .collect()
}

/// Katalogen, enheten, uid och målen i AAA-reläets argument.
#[allow(clippy::type_complexity)]
pub fn aaa_relay_args(args: &[String]) -> Option<(&str, &str, u32, Vec<(bool, SocketAddrV4)>)> {
    let [dir, device, uid, dests @ ..] = args else {
        return None;
    };
    let node = dir
        .strip_prefix(crate::services::RUN_DIR)?
        .strip_prefix('/')?
        .strip_suffix("/aaa")?;
    let uid: u32 = uid.parse().ok()?;
    if !(1..=DESTINATIONS_MAX).contains(&dests.len()) {
        return None;
    }
    let allowed = dests
        .iter()
        .map(|d| relay::destination(d))
        .collect::<Option<Vec<_>>>()?;
    (name_ok(node) && name_ok(device) && uid != 0 && uid != u32::MAX).then_some((dir, device, uid, allowed))
}

/// argv som stoppar AAA-reläet.
pub fn aaa_stop_argv(node: &str) -> Vec<String> {
    let mut argv = stop_argv(node);
    if let Some(last) = argv.last_mut() {
        *last = format!("{}/service.pid", aaa_relay_dir(node));
    }
    argv
}

/// argv som stoppar reläet.
pub fn stop_argv(node: &str) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        format!("{}/service.pid", relay_dir(node)),
    ]
}

/// Tecknen en loggrad till loggservern får ha.
pub fn log_text_ok(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._:-".contains(c))
}

/// argv (utan `ip netns exec`) som skickar en rad till loggservern.
pub fn logger_argv(server: Ipv4Addr, text: &str) -> Vec<String> {
    [
        "logger",
        "--udp",
        "--server",
        &server.to_string(),
        "--port",
        "514",
        "--tag",
        "natlabb-ssh",
        "--",
        text,
    ]
    .map(String::from)
    .to_vec()
}

/// Argumenten efter `logger`, om de är [`logger_argv`]s.
pub fn logger_args_ok(args: &[String]) -> bool {
    matches!(args, [udp, flag, server, port, p, tag, name, end, text]
        if udp == "--udp" && flag == "--server" && server.parse::<Ipv4Addr>().is_ok()
            && port == "--port" && p == "514" && tag == "--tag" && name == "natlabb-ssh"
            && end == "--" && log_text_ok(text))
}

/// Namnet som det får visas i loggar: användarnamn i en inloggning är vad
/// klienten än skickade.
pub fn clean_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect();
    if out.is_empty() {
        out.push('?');
    }
    out
}

/// Enhetens IPv4-adresser att logga in på (en switch: SVI:ernas).
pub fn addresses(t: &Topology, device: NodeId) -> Vec<Ipv4Addr> {
    let Some(node) = relay_node(t, device) else {
        return Vec::new();
    };
    crate::flode::addresses(t, node)
        .iter()
        .filter_map(|a| match a.0 {
            std::net::IpAddr::V4(a) if !a.is_loopback() => Some(a),
            _ => None,
        })
        .collect()
}

/// Sitter enheten i ett segment som når värdens riktiga nät?
pub fn exposed(t: &Topology, reach: &crate::samtid::reach::Reach, device: NodeId) -> bool {
    reach.nodes.contains(&device) || relay_node(t, device).is_some_and(|r| reach.nodes.contains(&r))
}

fn check_config(n: &Node, ssh: &Ssh, out: &mut Vec<(Severity, String)>) {
    let mut bad = |m: String| out.push((Severity::Error, m));
    if ssh.users.len() > USERS_MAX {
        bad(format!("SSH på {}: högst {USERS_MAX} användare.", n.name));
    }
    let mut seen = std::collections::BTreeSet::new();
    for u in &ssh.users {
        let name = clean_name(&u.name);
        if !user_name_ok(&u.name) {
            bad(format!(
                "SSH på {}: användarnamnet \"{name}\" är ogiltigt (bokstäver a-z, siffror, punkt, streck).",
                n.name
            ));
        }
        if !seen.insert(u.name.as_str()) {
            bad(format!("SSH på {}: användaren {name} finns två gånger.", n.name));
        }
        let key_only = u.password.is_empty() && !u.keys.is_empty();
        if !key_only && !password_ok(&u.password) {
            bad(format!(
                "SSH på {}: användaren {name} behöver ett lösenord (inga mellanslag i kanterna) eller en nyckel.",
                n.name
            ));
        }
        if u.keys.len() > pubkey::KEYS_MAX || u.keys.iter().any(|k| !pubkey::ok(k)) {
            bad(format!(
                "SSH på {}: användaren {name} har en ogiltig nyckel (högst {}).",
                n.name,
                pubkey::KEYS_MAX
            ));
        }
        if u.privilege > 15 {
            bad(format!("SSH på {}: nivån är 0-15.", n.name));
        }
    }
    if !ssh.enable_secret.is_empty() && !password_ok(&ssh.enable_secret) {
        bad(format!("SSH på {}: enable-lösenordet är ogiltigt.", n.name));
    }
    for problem in ssh.aaa.problems() {
        bad(format!("AAA på {}: {problem}", n.name));
    }
}

/// Till `validate`.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    let mut reach = None;
    for n in t.nodes.iter().filter(|n| !n.ssh.is_empty()) {
        let mut found = Vec::new();
        check_config(n, &n.ssh, &mut found);
        if wanted(&n.ssh) {
            let mut warn = |m: String| found.push((Severity::Warning, m));
            if !supported(n.kind) {
                warn(format!(
                    "SSH finns bara på routrar och switchar, inte på {}.",
                    n.name
                ));
            } else {
                if !active(n) {
                    warn(format!(
                        "SSH på {} startar inte förrän det finns en användare.",
                        n.name
                    ));
                }
                let aaa = &n.ssh.aaa;
                if aaa.remote_login() && !aaa.login.iter().any(|m| m == crate::aaa::LOCAL) {
                    warn(format!(
                        "AAA på {} saknar local: svarar inte servern kan ingen logga in.",
                        n.name
                    ));
                }
                if aaa
                    .tacacs
                    .iter()
                    .chain(&aaa.radius)
                    .any(|s| aaa.new_model && (s.ip().is_none() || s.key.is_empty()))
                {
                    warn(format!(
                        "AAA på {}: en server saknar adress eller nyckel.",
                        n.name
                    ));
                }
                let reach = reach.get_or_insert_with(|| crate::samtid::reach::reach(t));
                if exposed(t, reach, n.id) {
                    warn(format!(
                        "SSH på {} går att nå från datorns riktiga nät. Använd starka lösenord.",
                        n.name
                    ));
                }
                if n.machine.is_some_and(|m| m != crate::machines::LOCAL) {
                    warn(format!(
                        "SSH på {} fungerar inte: enheten körs på en annan dator.",
                        n.name
                    ));
                }
                if n.kind.is_switch()
                    && crate::l3switch::router_of(t, n.id)
                        .and_then(|r| t.node(r))
                        .is_some_and(active)
                {
                    warn(format!(
                        "SSH på {}: adresserna i {}-l3 leder till switchen, inte till routern.",
                        n.name, n.name
                    ));
                }
            }
        }
        out.extend(found.into_iter().map(|(s, m)| (n.id, s, m)));
    }
    out
}

/// Färdiga exempel att klistra in. Lösenorden står aldrig med. Skripten går
/// mot porten på den egna datorn om den är känd.
pub fn examples(name: &str, user: &str, address: Option<Ipv4Addr>, port: Option<u16>) -> String {
    // Texten klistras in i en terminal, och namnen kan komma ur en fil.
    let user = if user_name_ok(user) { user } else { "admin" };
    let name = if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        name
    } else {
        "enhet"
    };
    let mut out = String::new();
    if let Some(p) = port {
        out.push_str(&format!("# Från den här datorn\nssh -p {p} {user}@127.0.0.1\n"));
    }
    if let Some(a) = address {
        out.push_str(&format!("# Från en dator i labbet\nssh {user}@{a}\n"));
    }
    let (host, port) = match (port, address) {
        (Some(p), _) => ("127.0.0.1".to_string(), p),
        (None, Some(a)) => (a.to_string(), 22),
        (None, None) => ("127.0.0.1".to_string(), FIRST_PORT),
    };
    let var: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    out.push_str(&format!(
        r#"
# Netmiko (pip install netmiko), lösenordet i NATLABB_SSH_PASSWORD
import os
from netmiko import ConnectHandler

d_{var} = ConnectHandler(device_type="cisco_ios", host="{host}", port={port},
    username="{user}", password=os.environ["NATLABB_SSH_PASSWORD"],
    secret=os.environ.get("NATLABB_SSH_SECRET", ""))
print(d_{var}.send_command("show ip interface brief"))

# Ansible (hosts.yml), lösenordet i NATLABB_SSH_PASSWORD
all:
  hosts:
    {name}:
      ansible_host: {host}
      ansible_port: {port}
      ansible_user: {user}
      ansible_password: "{{{{ lookup('env', 'NATLABB_SSH_PASSWORD') }}}}"
      ansible_connection: ansible.netcommon.network_cli
      ansible_network_os: cisco.ios.ios
"#
    ));
    out
}

#[cfg(test)]
mod tests;
