//! Gästportal (captive portal) på en routers gränssnitt.
//!
//! En gäst får adress och DNS, men allt annat är stängt tills den har öppnat
//! portalens webbsida och godkänt villkoren, skrivit en besökskod eller loggat
//! in. Därefter släpps just den datorn (IP-adress och MAC-adress) ut en viss
//! tid. Spärren är en egen nftables-tabell (`inet natlabb_portal`) i routerns
//! namnrymd:
//!
//! - `set g.GRÄNSSNITT` (`ipv4_addr . ether_addr`, med livstid): de
//!   inloggade. Kärnan tar bort dem när tiden går ut, även om portalen dött.
//! - `prerouting` (före NAT-tabellerna): HTTP från en okänd gäst styrs om till
//!   portalen.
//! - `input`: gästen når bara DHCP, DNS och portalen på routern.
//! - `forward` (före brandväggen): gästen når DNS-servrarna och undantagen; en
//!   inloggad gäst når allt utom lokala nät. Allt annat nekas direkt, IPv6 helt.
//!
//! Tabellen har `policy accept` och bara sina egna nekanden, så en brandvägg
//! eller access-lista som nekar i en annan tabell vinner alltid.
//!
//! Portalens program (`natlabb gastportal server`) körs som två processer, se
//! `server`: en med root som bara lägger till och tar bort i mängden, och en
//! som nobody som läser HTTP.
//!
//! ```text
//! /run/natlabb/svc/<nod>/portal/
//!     config.json    portalens inställningar och koder (0600)
//!     state          förbrukade engångskoder och sessioner (0600)
//!     portal.log     inloggningar, nekade koder och frånkopplingar
//!     service.pid
//! ```

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeKind, Topology};

pub mod server;
pub mod web;

#[cfg(test)]
mod tests;

/// Underkommandot (`natlabb gastportal ...`).
pub const COMMAND: &str = "gastportal";
/// `$0` i skriptet som skriver portalens filer.
pub const SETUP_NAME: &str = "natlabb-portal";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-portal-start";
/// Tabellen i routerns namnrymd.
pub const TABLE: &str = "natlabb_portal";
/// Portalens port.
pub const PORT: u16 = 8880;
/// Sessionens längd om inget annat anges, i minuter.
pub const DEFAULT_MINUTES: u32 = 60;
/// Längsta sessionen (en vecka).
pub const MAX_MINUTES: u32 = 7 * 24 * 60;
pub const MAX_PORTALS: usize = 8;
pub const MAX_CODES: usize = 200;
pub const MAX_ACCOUNTS: usize = 100;
pub const MAX_OPEN: usize = 32;
pub const MAX_TEXT: usize = 4000;
pub const MAX_TITLE: usize = 80;

/// Adresser som en inloggad gäst inte får nå om inte lokala nät är tillåtna.
pub const PRIVATE: &str =
    "10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16";

/// Hur en gäst får komma ut.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    /// Godkänn villkoren.
    #[default]
    Terms,
    /// Skriv en besökskod.
    Code,
    /// Logga in med ett konto.
    Account,
}

impl Method {
    pub const ALL: [Method; 3] = [Method::Terms, Method::Code, Method::Account];

    pub fn label(self) -> &'static str {
        match self {
            Method::Terms => "godkänn villkor",
            Method::Code => "besökskod",
            Method::Account => "konto",
        }
    }

    /// Ordet i filer och loggar.
    pub fn word(self) -> &'static str {
        match self {
            Method::Terms => "villkor",
            Method::Code => "kod",
            Method::Account => "konto",
        }
    }
}

/// En besökskod.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Code {
    pub code: String,
    /// Går bara att använda en gång.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub single: bool,
    /// Sista dagen koden gäller, `ÅÅÅÅ-MM-DD`. Tom = alltid.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub until: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    pub password: String,
}

/// Portalen på ett av routerns gränssnitt (även ett VLAN-undergränssnitt).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Portal {
    pub iface: String,
    pub method: Method,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub terms: String,
    /// Så länge är en gäst ute. 0 = `DEFAULT_MINUTES`.
    #[serde(skip_serializing_if = "is_zero")]
    pub minutes: u32,
    /// Flest samtidiga gäster. 0 = inget tak.
    #[serde(skip_serializing_if = "is_zero")]
    pub max_guests: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<Code>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<Account>,
    /// Adresser och nät som nås utan inloggning.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<String>,
    /// Inloggade gäster får även nå lokala (privata) nät.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

impl Portal {
    pub fn minutes(&self) -> u32 {
        match self.minutes {
            0 => DEFAULT_MINUTES,
            m => m.min(MAX_MINUTES),
        }
    }
}

/// Koden som den jämförs: versaler, utan mellanslag och bindestreck.
pub fn normalize_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// En kod: 4-32 av A-Z och 0-9.
pub fn code_ok(c: &str) -> bool {
    let n = normalize_code(c);
    (4..=32).contains(&n.len()) && n.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// `ÅÅÅÅ-MM-DD`, eller tomt.
pub fn date_ok(d: &str) -> bool {
    if d.is_empty() {
        return true;
    }
    let b = d.as_bytes();
    b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
        && d[5..7].parse::<u8>().is_ok_and(|m| (1..=12).contains(&m))
        && d[8..].parse::<u8>().is_ok_and(|d| (1..=31).contains(&d))
}

/// Ett kontonamn och lösenord som går att skriva i formuläret.
pub fn account_ok(a: &Account) -> bool {
    crate::zerotrust::user_ok(&a.user)
        && (1..=64).contains(&a.password.chars().count())
        && a.password.chars().all(|c| !c.is_control())
}

/// Ett undantag: en IPv4-adress eller ett IPv4-nät, i kanonisk form.
pub fn open_entry(s: &str) -> Option<String> {
    let s = s.trim();
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().ok().filter(|p| (1..=32).contains(p))?),
        None => (s, 32),
    };
    let ip: Ipv4Addr = a.parse().ok()?;
    let ip = Ipv4Addr::from(u32::from(ip) & u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0));
    Some(if p == 32 {
        ip.to_string()
    } else {
        format!("{ip}/{p}")
    })
}

/// Går gränssnittsnamnet att använda i portalen?
pub fn iface_ok(s: &str) -> bool {
    crate::nat::iface_ok(s) && !s.starts_with(['-', '.'])
}

/// Portalerna på noden som går att bygga: en router, ett välformat och unikt
/// gränssnitt.
pub fn active(n: &Node) -> Vec<&Portal> {
    let mut out: Vec<&Portal> = Vec::new();
    if n.kind != NodeKind::Router || !n.creates_netns() {
        return out;
    }
    for p in &n.ns.portals {
        if iface_ok(&p.iface) && !out.iter().any(|o| o.iface == p.iface) && out.len() < MAX_PORTALS {
            out.push(p);
        }
    }
    out
}

/// Har noden en portal?
pub fn enabled(n: &Node) -> bool {
    !active(n).is_empty()
}

/// Routerns gränssnitt: namn och adresser.
pub fn ifaces(t: &Topology, n: &Node) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for l in t.links_of(n.id) {
        let Some((me, peer)) = l.ends_for(n.id) else {
            continue;
        };
        let Some(p) = t.placement(me, peer) else { continue };
        out.push((p.ifname.clone(), me.iface.addrs.clone()));
        for sub in &me.iface.vlans {
            out.push((sub.name(&p.ifname), sub.addrs.clone()));
        }
    }
    out
}

/// Gränssnittets första IPv4-adress (utan prefix) och dess nät.
pub fn iface_ipv4(t: &Topology, n: &Node, iface: &str) -> Option<(Ipv4Addr, u8)> {
    ifaces(t, n)
        .into_iter()
        .filter(|(i, _)| i == iface)
        .flat_map(|(_, a)| a)
        .find_map(|a| crate::dhcp::split_cidr(a.trim()))
}

/// DNS-servrarna gästerna på gränssnittet får, från DHCP-poolerna.
pub fn dns_servers(n: &Node, iface: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let pools = n.ns.dhcp_servers.iter().filter(|s| s.iface == iface);
    for d in pools.flat_map(|s| s.dns.iter()).chain(n.ns.nameservers.iter()) {
        if let Ok(ip) = d.trim().parse::<Ipv4Addr>() {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Mängden med de inloggade på ett gränssnitt.
pub fn set_name(iface: &str) -> String {
    format!("g.{iface}")
}

/// nft-skriptet för nodens portaler. Går att köra om: mängderna med de
/// inloggade rörs inte, reglerna skrivs om i ett svep. Tomt = ingen portal.
/// `dns` ger labbets DNS-server när en pool inte anger någon.
pub fn script(n: &Node, dns: Option<&str>) -> String {
    let portals = active(n);
    if portals.is_empty() {
        return String::new();
    }
    let t = format!("inet {TABLE}");
    let mut s = format!("add table {t}\n");
    for p in &portals {
        s.push_str(&format!(
            "add set {t} {} {{ type ipv4_addr . ether_addr; flags timeout; }}\n",
            set_name(&p.iface)
        ));
    }
    // `add chain` på en kedja som finns ändrar ingenting; `flush` tömmer den.
    for (chain, hook) in [
        ("prerouting", "type nat hook prerouting priority -105"),
        ("input", "type filter hook input priority -5"),
        ("forward", "type filter hook forward priority -5"),
    ] {
        s.push_str(&format!("add chain {t} {chain} {{ {hook}; policy accept; }}\n"));
        s.push_str(&format!("flush chain {t} {chain}\n"));
    }
    for p in &portals {
        let i = format!("iifname \"{}\"", p.iface);
        let set = set_name(&p.iface);
        let open: Vec<String> = p
            .open
            .iter()
            .take(MAX_OPEN)
            .filter_map(|o| open_entry(o))
            .collect();
        let mut servers = dns_servers(n, &p.iface);
        if servers.is_empty()
            && let Some(d) = dns.and_then(|d| d.trim().parse::<Ipv4Addr>().ok())
        {
            servers.push(d.to_string());
        }
        let mut rule = |chain: &str, r: String| s.push_str(&format!("add rule {t} {chain} {r}\n"));
        for o in &open {
            rule("prerouting", format!("{i} ip daddr {o} return"));
        }
        rule(
            "prerouting",
            format!(
                "{i} meta nfproto ipv4 ip saddr . ether saddr != @{set} tcp dport 80 redirect to :{PORT}"
            ),
        );

        rule("input", format!("{i} meta nfproto ipv6 drop"));
        rule("input", format!("{i} ct state established,related accept"));
        rule("input", format!("{i} udp dport {{ 53, 67 }} accept"));
        rule("input", format!("{i} tcp dport {{ 53, {PORT} }} accept"));
        rule("input", format!("{i} meta l4proto tcp reject with tcp reset"));
        rule("input", format!("{i} drop"));

        rule("forward", format!("{i} meta nfproto ipv6 drop"));
        // Förnyelsen av ett lån går direkt till servern bakom DHCP-relät. Ingen annan får nås på
        // porten: då vore den en väg ut utan inloggning.
        if let Some(server) =
            n.ns.dhcp_relay
                .as_ref()
                .filter(|r| r.ifaces.contains(&p.iface))
                .and_then(|r| r.server.trim().parse::<Ipv4Addr>().ok())
        {
            rule("forward", format!("{i} ip daddr {server} udp dport 67 accept"));
        }
        for d in &servers {
            rule("forward", format!("{i} ip daddr {d} udp dport 53 accept"));
            rule("forward", format!("{i} ip daddr {d} tcp dport 53 accept"));
        }
        for o in &open {
            rule("forward", format!("{i} ip daddr {o} accept"));
        }
        let local = if p.local {
            String::new()
        } else {
            format!(" ip daddr != {{ {PRIVATE} }}")
        };
        rule(
            "forward",
            format!("{i} ip saddr . ether saddr @{set}{local} accept"),
        );
        rule("forward", format!("{i} meta l4proto tcp reject with tcp reset"));
        rule("forward", format!("{i} reject with icmpx admin-prohibited"));
    }
    s
}

/// Skriptet som tar bort tabellen (går även när den inte finns).
pub fn delete_script() -> String {
    format!("add table inet {TABLE}\ndelete table inet {TABLE}\n")
}

/// Tömmer de inloggade på ett gränssnitt (portalen är ny eller har bytt sätt).
pub fn flush_script(iface: &str) -> String {
    format!(
        "add table inet {TABLE}\nadd set inet {TABLE} {set} {{ type ipv4_addr . ether_addr; flags timeout; }}\nflush set inet {TABLE} {set}\n",
        set = set_name(iface)
    )
}

/// Portalens katalog.
pub fn dir(node: &str) -> String {
    format!("{}/portal", crate::services::node_dir(node))
}

pub fn pid_path(node: &str) -> String {
    format!("{}/service.pid", dir(node))
}

pub fn log_path(node: &str) -> String {
    format!("{}/portal.log", dir(node))
}

/// Är `d` katalogen `RUN_DIR/<nod>/portal`?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::services::RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/portal"))
        .is_some_and(|n| {
            !n.is_empty()
                && n != "."
                && n != ".."
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | ':' | '-'))
        })
}

/// Inställningarna portalens program läser.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub node: String,
    pub portals: Vec<Portal>,
}

/// Inställningarna för nodens portaler, med bara giltiga koder och konton.
pub fn config(n: &Node) -> Config {
    Config {
        node: n.name.clone(),
        portals: active(n)
            .into_iter()
            .map(|p| {
                let mut p = p.clone();
                p.title = p.title.chars().take(MAX_TITLE).collect();
                p.terms = p.terms.chars().take(MAX_TEXT).collect();
                p.minutes = p.minutes();
                p.codes.retain(|c| code_ok(&c.code) && date_ok(&c.until));
                p.codes.truncate(MAX_CODES);
                for c in &mut p.codes {
                    c.code = normalize_code(&c.code);
                }
                p.accounts.retain(account_ok);
                p.accounts.truncate(MAX_ACCOUNTS);
                p
            })
            .collect(),
    }
}

/// Skriptet som skriver portalens filer. Argument: katalogen och
/// inställningarna (base64). Förbrukade koder och loggen behålls.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver gästportalens filer.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "$d"
(umask 077; printf '%s' "$2" | base64 -d > "$d/config.json"; : >> "$d/state")
(umask 022; : >> "$d/portal.log")
chmod 600 "$d/config.json" "$d/state"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(n: &Node) -> Vec<String> {
    let json = serde_json::to_string(&config(n)).unwrap_or_default();
    [
        "sh",
        "-c",
        setup_script(),
        SETUP_NAME,
        &dir(&n.name),
        &crate::services::base64(&json),
    ]
    .map(String::from)
    .to_vec()
}

/// Startskriptet: startar portalen och håller loggen liten.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar gästportalen.
set -e
d="$1"
"$2" gastportal server "$d" </dev/null >>"$d/portal.log" 2>&1 &
p=$!
echo "$p" > "$d/service.pid"
i=0
while ! grep -q "^redo $p\$" "$d/portal.log"; do
    i=$((i + 1))
    if [ "$i" -gt 100 ] || ! kill -0 "$p" 2>/dev/null; then
        tail -n 5 "$d/portal.log" >&2
        echo "Nätlabb: gästportalen startade inte" >&2
        exit 1
    fi
    sleep 0.1
done
# Slutar när portalen är stoppad (filen borta) eller omstartad (en annan pid).
(
    while kill -0 "$p" 2>/dev/null && [ "$(cat "$d/service.pid" 2>/dev/null)" = "$p" ]; do
        if [ "$(stat -c %s "$d/portal.log" 2>/dev/null || echo 0)" -gt 524288 ]; then
            cp "$d/portal.log" "$d/portal.log.1"
            : > "$d/portal.log"
        fi
        sleep 2
    done
) </dev/null >/dev/null 2>&1 &
"#
}

/// argv (utan `ip netns exec`) som startar portalen.
pub fn start_argv(n: &Node) -> Vec<String> {
    [
        "sh",
        "-c",
        start_script(),
        START_NAME,
        &dir(&n.name),
        &crate::rstpd::exe(),
    ]
    .map(String::from)
    .to_vec()
}

/// Raden förhandsgranskningen visar när portalen startas.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == start_script() => {
            Some(format!("startar gästportalen på {ns}"))
        }
        _ => None,
    }
}

/// argv som stoppar portalen.
pub fn stop_argv(node: &str) -> Vec<String> {
    [
        "sh",
        "-c",
        crate::services::stop_script(),
        crate::services::STOP_NAME,
        &pid_path(node),
    ]
    .map(String::from)
    .to_vec()
}

/// argv (utan `ip netns exec`) som läser de inloggade som JSON.
pub fn show_argv(node: &str) -> Vec<String> {
    vec![crate::rstpd::exe(), COMMAND.into(), "visa".into(), dir(node)]
}

/// argv (utan `ip netns exec`) som kopplar från en gäst.
pub fn disconnect_argv(node: &str, iface: &str, ip: Ipv4Addr) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.into(),
        "koppla".into(),
        dir(node),
        iface.to_string(),
        ip.to_string(),
    ]
}

/// Argumenten till `natlabb gastportal` i en namnrymd (används av `allow`).
pub fn args_ok(args: &[String]) -> bool {
    match args {
        [op, d] if op == "server" || op == "visa" => dir_ok(d),
        [op, d, iface, ip] if op == "koppla" => {
            dir_ok(d) && iface_ok(iface) && ip.parse::<Ipv4Addr>().is_ok()
        }
        _ => false,
    }
}

/// Det som avgör om portalens program ska startas om: inställningarna och
/// reglerna.
pub fn signature(t: &Topology, n: &Node) -> (Vec<String>, String) {
    if !enabled(n) {
        return (Vec::new(), String::new());
    }
    let dns = crate::dns::lab_server_addr(t);
    (setup_argv(n), script(n, dns.as_deref()))
}

/// De gränssnitt vars inloggade ska kastas ut när noden går från `old` till
/// `new`: portalen är ny eller har bytt sätt att logga in.
pub fn flushed(old: &Node, new: &Node) -> Vec<String> {
    active(new)
        .into_iter()
        .filter(|p| {
            !active(old)
                .iter()
                .any(|o| o.iface == p.iface && o.method == p.method)
        })
        .map(|p| p.iface.clone())
        .collect()
}

/// En varning eller ett fel för `validate`.
#[derive(Debug, PartialEq, Eq)]
pub struct Problem {
    pub error: bool,
    pub text: String,
}

/// Problemen med nodens portaler.
pub fn problems(t: &Topology, n: &Node) -> Vec<Problem> {
    let mut out: Vec<Problem> = Vec::new();
    if n.ns.portals.is_empty() {
        return out;
    }
    let name = &n.name;
    let mut add = |error: bool, text: String| out.push(Problem { error, text });
    if n.kind != NodeKind::Router || !n.creates_netns() {
        add(true, format!("{name}: gästportalen finns bara på en router."));
        return out;
    }
    if n.ns.portals.len() > MAX_PORTALS {
        add(
            true,
            format!("{name}: högst {MAX_PORTALS} gränssnitt kan ha gästportal."),
        );
    }
    if !n.ns.forwarding {
        add(
            false,
            format!("{name}: gästportalen släpper ut gäster först när routern vidarebefordrar IP-trafik."),
        );
    }
    let ifaces = ifaces(t, n);
    let mut seen: Vec<&str> = Vec::new();
    for p in &n.ns.portals {
        let i = p.iface.as_str();
        if seen.contains(&i) {
            add(
                true,
                format!("{name}: gränssnittet \"{i}\" har två gästportaler."),
            );
            continue;
        }
        seen.push(i);
        if !iface_ok(i) || !ifaces.iter().any(|(x, _)| x == i) {
            add(
                true,
                format!("{name}: gästportalen står på \"{i}\", som inte är ett av routerns gränssnitt."),
            );
            continue;
        }
        if iface_ipv4(t, n, i).is_none() {
            add(
                true,
                format!("{name}: {i} har ingen IPv4-adress, så gästerna kan inte nå portalen."),
            );
        }
        if n.ns.nat_iface.trim() == i {
            add(
                true,
                format!(
                    "{name}: gästportalen står på WAN-gränssnittet {i}. Välj gränssnittet mot gästnätet."
                ),
            );
        }
        let special = t.links_of(n.id).any(|l| {
            l.ends_for(n.id).is_some_and(|(me, peer)| {
                t.placement(me, peer).is_some_and(|x| {
                    (x.ifname == i && (me.iface.bridged || !me.iface.vrf.is_empty()))
                        || me
                            .iface
                            .vlans
                            .iter()
                            .any(|s| s.name(&x.ifname) == i && !s.vrf.is_empty())
                })
            })
        });
        if special {
            add(
                true,
                format!("{name}: gästportalen går inte på {i}, som ligger i en brygga eller en VRF."),
            );
        }
        if ifaces.iter().any(|(x, _)| x.starts_with(&format!("{i}."))) {
            add(
                false,
                format!(
                    "{name}: {i} har VLAN-undergränssnitt. Portalen gäller bara det otaggade nätet på {i}."
                ),
            );
        }
        let dhcp = n.ns.dhcp_servers.iter().any(|s| s.iface == i)
            || n.ns
                .dhcp_relay
                .as_ref()
                .is_some_and(|r| r.ifaces.iter().any(|x| x == i));
        if !dhcp {
            add(
                false,
                format!("{name}: inget DHCP på gästnätet {i}. Gästerna får ingen adress av routern."),
            );
        }
        match p.method {
            Method::Code if !p.codes.iter().any(|c| code_ok(&c.code)) => add(
                true,
                format!("{name}: gästportalen på {i} kräver besökskod men har inga koder."),
            ),
            Method::Account if !p.accounts.iter().any(account_ok) => add(
                true,
                format!("{name}: gästportalen på {i} kräver konto men har inga konton."),
            ),
            _ => {}
        }
        if p.codes.iter().any(|c| !code_ok(&c.code) || !date_ok(&c.until)) {
            add(
                true,
                format!(
                    "{name}: en besökskod på {i} är ogiltig (4-32 bokstäver och siffror, datum ÅÅÅÅ-MM-DD)."
                ),
            );
        }
        if p.accounts.iter().any(|a| !account_ok(a)) {
            add(
                true,
                format!("{name}: ett konto på {i} har ett ogiltigt namn eller lösenord."),
            );
        }
        if p.codes.len() > MAX_CODES || p.accounts.len() > MAX_ACCOUNTS || p.open.len() > MAX_OPEN {
            add(
                true,
                format!("{name}: för många koder, konton eller undantag på {i}."),
            );
        }
        for o in p.open.iter().filter(|o| open_entry(o).is_none()) {
            add(
                false,
                format!("{name}: \"{o}\" är inte en IPv4-adress eller ett nät, så undantaget lämnas bort."),
            );
        }
    }
    for s in &n.ns.services {
        let port = crate::services::port(s);
        if port == PORT {
            add(true, format!("{name}: port {PORT} behövs av gästportalen."));
        } else if port == 80 {
            add(
                false,
                format!(
                    "{name}: port 80 används av en annan tjänst på routern. Gäster når portalen i stället för den."
                ),
            );
        }
    }
    out
}

/// De inloggade per router, så som kommandoraden och fönstret visar dem.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RouterGuest {
    pub router: String,
    #[serde(flatten)]
    pub guest: server::Guest,
}

/// Läser de inloggade på alla portaler i det byggda nätet. `run` kör ett
/// kommando som root.
pub fn live(
    t: &Topology,
    run: &dyn Fn(&[String]) -> anyhow::Result<String>,
) -> anyhow::Result<Vec<RouterGuest>> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| enabled(n)) {
        let argv = in_ns(&n.name, show_argv(&n.name));
        let text = run(&argv)?;
        let guests: Vec<server::Guest> = serde_json::from_str(text.trim())?;
        out.extend(guests.into_iter().map(|guest| RouterGuest {
            router: n.name.clone(),
            guest,
        }));
    }
    Ok(out)
}

pub fn in_ns(ns: &str, argv: Vec<String>) -> Vec<String> {
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(argv);
    v
}

/// `3600` blir `1 h 0 min`.
pub fn time_left(secs: u64) -> String {
    match (secs / 3600, secs % 3600 / 60) {
        (0, 0) => format!("{secs} s"),
        (0, m) => format!("{m} min"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// Listan som text.
pub fn guest_lines(guests: &[RouterGuest]) -> Vec<String> {
    if guests.is_empty() {
        return vec!["Inga gäster är inloggade.".into()];
    }
    guests
        .iter()
        .map(|g| {
            let user = if g.guest.user.is_empty() {
                String::new()
            } else {
                format!(" ({})", g.guest.user)
            };
            format!(
                "{} {}: {} {} {}{user}, {} kvar",
                g.router,
                g.guest.iface,
                g.guest.ip,
                g.guest.mac,
                g.guest.method,
                time_left(g.guest.left)
            )
        })
        .collect()
}

/// argv som kopplar från gästen `ip` på routern `router`.
pub fn disconnect(
    t: &Topology,
    guests: &[RouterGuest],
    router: &str,
    ip: Ipv4Addr,
) -> Result<Vec<String>, String> {
    let n = t
        .nodes
        .iter()
        .find(|n| n.name == router && enabled(n))
        .ok_or_else(|| format!("Det finns ingen router med gästportal som heter {router}."))?;
    let g = guests
        .iter()
        .find(|g| g.router == router && g.guest.ip == ip.to_string())
        .ok_or_else(|| format!("{ip} är inte inloggad på {router}."))?;
    Ok(in_ns(&n.name, disconnect_argv(&n.name, &g.guest.iface, ip)))
}

/// Tecknen i en slumpad kod: inga som går att förväxla.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// En ny kod på 8 tecken.
pub fn new_code() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut out = String::new();
    let mut byte = [0u8; 1];
    while out.len() < 8 {
        rng.fill(&mut byte).expect("kärnan ger inga slumptal");
        // Bara hela varv av alfabetet, så att alla tecken är lika troliga.
        if usize::from(byte[0]) < 256 - 256 % ALPHABET.len() {
            out.push(ALPHABET[usize::from(byte[0]) % ALPHABET.len()] as char);
        }
    }
    out
}

/// Lägger `count` nya koder i portalen på `router` och ger dem.
pub fn add_codes(
    t: &mut Topology,
    router: &str,
    iface: Option<&str>,
    count: usize,
    single: bool,
    until: &str,
) -> Result<Vec<String>, String> {
    if !date_ok(until) {
        return Err("Datumet skrivs ÅÅÅÅ-MM-DD.".into());
    }
    let n = t
        .nodes
        .iter_mut()
        .find(|n| n.name == router)
        .ok_or_else(|| format!("Det finns ingen router som heter {router}."))?;
    let mut found: Vec<&mut Portal> =
        n.ns.portals
            .iter_mut()
            .filter(|p| iface.is_none_or(|i| p.iface == i))
            .collect();
    if found.len() > 1 {
        return Err(format!("{router} har flera portaler. Välj gränssnitt."));
    }
    let p = found
        .pop()
        .ok_or_else(|| format!("{router} har ingen gästportal där."))?;
    if count == 0 || p.codes.len() + count > MAX_CODES {
        return Err(format!("En portal tar högst {MAX_CODES} koder."));
    }
    let new: Vec<String> = (0..count).map(|_| new_code()).collect();
    p.codes.extend(new.iter().map(|c| Code {
        code: c.clone(),
        single,
        until: until.to_string(),
    }));
    Ok(new)
}

/// Ligger `ip` bland portalens undantag?
pub fn is_open(p: &Portal, ip: std::net::IpAddr) -> bool {
    let std::net::IpAddr::V4(ip) = ip else {
        return false;
    };
    p.open.iter().filter_map(|o| open_entry(o)).any(|o| {
        let cidr = if o.contains('/') { o } else { format!("{o}/32") };
        crate::dhcp::ip_in_subnet(&ip.to_string(), &cidr)
    })
}
