//! NAT64 med `tayga` och DNS64 i Bind9: datorer med bara IPv6 når servrar med
//! bara IPv4.
//!
//! En router med NAT64 får ett TUN-gränssnitt (`nat64`) i sin namnrymd, där
//! `tayga` översätter paketen utan egna kärnmoduler. Rutten för
//! översättningsprefixet och rutten för IPv4-poolen går till gränssnittet, och
//! paketen ur poolen maskeras bakom routerns vanliga IPv4-adress, så att
//! servrarna inte behöver någon rutt tillbaka till poolen.
//!
//! Förvalt prefix är `fd64:ff9b::/96`, inte det välkända `64:ff9b::/96`: RFC
//! 6052 förbjuder att det används för privata IPv4-adresser, och `tayga`
//! håller på det (även dokumentationsnäten räknas som privata). Labbar har
//! nästan alltid sådana adresser.
//!
//! DNS64 (`Service::dns64`) låter Bind9 svara med en AAAA-adress i prefixet
//! för namn som bara har en A-adress.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, ServiceEngine, ServiceKind, Topology};

pub const DEFAULT_PREFIX: &str = "fd64:ff9b::/96";
pub const WELL_KNOWN: Ipv6Addr = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);
pub const DEFAULT_POOL: &str = "192.168.255.0/24";
/// TUN-gränssnittet i routerns namnrymd.
pub const TUN: &str = "nat64";
pub const TABLE: &str = "natlabb_nat64";
pub const RUN_DIR: &str = "/run/natlabb/nat64";
pub const START_NAME: &str = "natlabb-nat64-start";
pub const STOP_NAME: &str = "natlabb-nat64-stop";
pub const SHOW_NAME: &str = "natlabb-nat64-show";

/// NAT64-inställningarna för en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Nat64 {
    /// Översättningsprefixet, ett /96 (tom = `fd64:ff9b::/96`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    /// IPv4-poolen som IPv6-datorerna får adresser ur (tom = `192.168.255.0/24`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool: String,
}

/// NAT64 i en nod, om den kan köra det.
pub fn of(n: &Node) -> Option<&Nat64> {
    n.ns.nat64.as_ref().filter(|_| n.creates_netns())
}

/// Prefixet som text (`addr/96`, eller bara adressen).
pub fn parse_prefix(s: &str) -> Option<Ipv6Addr> {
    let s = s.trim();
    let s = if s.is_empty() { DEFAULT_PREFIX } else { s };
    let (a, len) = match s.split_once('/') {
        Some((a, len)) => (a, len.parse::<u8>().ok()?),
        None => (s, 96),
    };
    let a: Ipv6Addr = a.parse().ok()?;
    let seg = a.segments();
    // `tayga` tar bara /96 som slutar på nollor, inga reserverade adresser
    // (`::/8` utom det välkända prefixet), inga länklokala eller multicast.
    let reserved = seg[0] >> 8 == 0 && a != WELL_KNOWN;
    let ok = len == 96
        && seg[6] == 0
        && seg[7] == 0
        && !reserved
        && !a.is_multicast()
        && !a.is_unicast_link_local();
    ok.then_some(a)
}

/// Poolen som (nät, längd): ett IPv4-nät från /16 till /28.
pub fn parse_pool(s: &str) -> Option<(Ipv4Addr, u8)> {
    let s = s.trim();
    let s = if s.is_empty() { DEFAULT_POOL } else { s };
    let (a, len) = s.split_once('/')?;
    let (a, len): (Ipv4Addr, u8) = (a.parse().ok()?, len.parse().ok()?);
    if !(16..=28).contains(&len) || a.is_unspecified() || a.is_loopback() || a.is_multicast() {
        return None;
    }
    let net = Ipv4Addr::from(u32::from(a) & (u32::MAX << (32 - len)));
    (net == a).then_some((net, len))
}

/// Prefixet och poolen för en router, om båda går att använda.
pub fn config_of(n: &Node) -> Option<(Ipv6Addr, (Ipv4Addr, u8))> {
    let c = of(n)?;
    Some((parse_prefix(&c.prefix)?, parse_pool(&c.pool)?))
}

pub fn prefix_text(p: Ipv6Addr) -> String {
    format!("{p}/96")
}

fn pool_text((net, len): (Ipv4Addr, u8)) -> String {
    format!("{net}/{len}")
}

/// IPv4-adressen inbäddad i prefixet.
pub fn embed(prefix: Ipv6Addr, v4: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(prefix) | u128::from(u32::from(v4)))
}

/// IPv4-adressen i `a`, om den ligger i prefixet.
pub fn extract(prefix: Ipv6Addr, a: Ipv6Addr) -> Option<Ipv4Addr> {
    let low = u128::from(a) as u32;
    (u128::from(a) >> 32 == u128::from(prefix) >> 32).then(|| Ipv4Addr::from(low))
}

/// Prefixet som DNS64 får när inget är angivet: den första NAT64-routerns.
pub fn lab_prefix(t: &Topology) -> Ipv6Addr {
    t.nodes
        .iter()
        .filter_map(config_of)
        .map(|c| c.0)
        .next()
        .unwrap_or_else(|| parse_prefix("").unwrap())
}

/// Raden i `named.conf` som slår på DNS64, om tjänsten har det.
pub fn dns64_conf(prefix: Option<&str>) -> String {
    match prefix.and_then(parse_prefix) {
        Some(p) => format!("    dns64 {} {{ clients {{ any; }}; }};\n", prefix_text(p)),
        None => String::new(),
    }
}

// ------------------------------------------------------------------ bygge

pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Är `d` katalogen för en nod (`RUN_DIR/<nod>`)? Används av `allow`.
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|node| crate::frr::iface_name_ok(node) && node != "." && node != "..")
}

/// `tayga.conf` för en router.
pub fn tayga_conf(node: &str, prefix: Ipv6Addr, pool: (Ipv4Addr, u8)) -> String {
    let own = Ipv4Addr::from(u32::from(pool.0) + 1);
    format!(
        "tun-device {TUN}\n\
         ipv4-addr {own}\n\
         ipv6-addr fd64:ff9b:1::1\n\
         prefix {prefix}\n\
         dynamic-pool {pool}\n\
         data-dir {dir}/data\n",
        prefix = prefix_text(prefix),
        pool = pool_text(pool),
        dir = node_dir(node),
    )
}

/// Det fasta skriptet som skriver konfigurationen, skapar TUN-gränssnittet med
/// rutterna och startar `tayga`. Körs i routerns namnrymd.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar NAT64 (tayga) i en router.
set -e
d="$1"
mkdir -p "$d/data"
printf '%s' "$2" | base64 -d > "$d/tayga.conf"
tayga -c "$d/tayga.conf" --mktun
ip link set nat64 up
ip route replace "$3" dev nat64
ip -6 route replace "$4" dev nat64
tayga -c "$d/tayga.conf" -p "$d/tayga.pid"
"#
}

/// argv (utan `ip netns exec`) för [`start_script`]. `None` utan giltiga
/// inställningar.
pub fn start_argv(n: &Node) -> Option<Vec<String>> {
    let (prefix, pool) = config_of(n)?;
    let conf = crate::services::base64(&tayga_conf(&n.name, prefix, pool));
    Some(vec![
        "sh".into(),
        "-c".into(),
        start_script().into(),
        START_NAME.into(),
        node_dir(&n.name),
        conf,
        pool_text(pool),
        prefix_text(prefix),
    ])
}

/// Raden i förhandsgranskningen för startkommandot.
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["ip", "netns", "exec", ns, "sh", "-c", script, ..] if *script == start_script() => {
            Some(format!("startar NAT64 (tayga) på {ns}"))
        }
        _ => None,
    }
}

/// Skriptet som stoppar nodens `tayga` (bara den som läser nodens fil).
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar NAT64 (tayga) på en nod.
d="$1"
p=$(cat "$d/tayga.pid" 2>/dev/null) || exit 0
grep -qzx -- "$d/tayga[.]conf" "/proc/$p/cmdline" 2>/dev/null || exit 0
kill "$p" 2>/dev/null
i=0
while [ -d "/proc/$p" ] && [ "$i" -lt 20 ]; do
    sleep 0.1
    i=$((i + 1))
done
kill -9 "$p" 2>/dev/null
exit 0
"#
}

pub fn stop_argv(node: &str) -> Vec<String> {
    ["sh", "-c", stop_script(), STOP_NAME, &node_dir(node)]
        .map(String::from)
        .to_vec()
}

/// Maskeringen av poolen bakom routerns egna adresser.
pub fn nft_script(n: &Node) -> String {
    let Some((_, pool)) = config_of(n) else {
        return String::new();
    };
    format!(
        "add table ip {TABLE}\nflush table ip {TABLE}\ntable ip {TABLE} {{\n  chain postrouting {{\n    \
         type nat hook postrouting priority 100; policy accept;\n    \
         ip saddr {pool} oifname != \"{TUN}\" masquerade\n  }}\n}}\n",
        pool = pool_text(pool)
    )
}

// ------------------------------------------------------------------ live

/// Skriptet som säger om `tayga` kör och skriver dess adresstabell.
pub fn show_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: läser NAT64-läget.
d="$1"
p=$(cat "$d/tayga.pid" 2>/dev/null)
if [ -n "$p" ] && grep -qzx -- "$d/tayga[.]conf" "/proc/$p/cmdline" 2>/dev/null; then
    echo "kör"
else
    echo "stoppad"
fi
ip -s -o link show nat64 2>/dev/null
grep -v '^#' "$d/data/dynamic.map" 2>/dev/null
exit 0
"#
}

pub fn show_argv(node: &str) -> Vec<String> {
    let dir = node_dir(node);
    [
        "ip",
        "netns",
        "exec",
        node,
        "sh",
        "-c",
        show_script(),
        SHOW_NAME,
        &dir,
    ]
    .map(String::from)
    .to_vec()
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Live {
    pub running: bool,
    /// Paket in till och ut ur översättaren.
    pub packets: (u64, u64),
    /// (IPv6-dator, IPv4-adress ur poolen), ur den adresstabell `tayga`
    /// skriver då och då.
    pub mappings: Vec<(Ipv6Addr, Ipv4Addr)>,
}

/// Tolkar utskriften av [`show_script`].
pub fn parse_show(out: &str) -> Live {
    let mut live = Live::default();
    for line in out.lines() {
        if line.trim() == "kör" {
            live.running = true;
        } else if line.contains("link/none") {
            // `ip -s -o` skriver RX- och TX-raderna efter `\` på samma rad.
            let count = |key: &str| {
                line.split(key)
                    .nth(1)
                    .and_then(|r| r.split('\\').nth(1))
                    .and_then(|r| r.split_whitespace().nth(1))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0)
            };
            live.packets = (count("RX:"), count("TX:"));
        } else {
            let mut f = line.split_whitespace();
            if let (Some(a), Some(b)) = (f.next(), f.next())
                && let (Ok(v4), Ok(v6)) = (a.parse(), b.parse())
            {
                live.mappings.push((v6, v4));
            }
        }
    }
    live.mappings.sort();
    live
}

// ------------------------------------------------------------------ kontroll

/// IPv4-adresserna i ritningen (gränssnitt och kablar).
fn v4_addrs(t: &Topology) -> Vec<(Ipv4Addr, u8)> {
    t.nodes
        .iter()
        .flat_map(|n| crate::frr::interfaces(t, n))
        .flat_map(|(_, addrs)| addrs)
        .filter_map(|a| {
            let (ip, len) = a.trim().split_once('/')?;
            Some((ip.parse().ok()?, len.parse().ok()?))
        })
        .collect()
}

fn overlap(a: (Ipv4Addr, u8), b: (Ipv4Addr, u8)) -> bool {
    let len = a.1.min(b.1);
    let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
    u32::from(a.0) & mask == u32::from(b.0) & mask
}

/// Får `tayga` använda det välkända prefixet för adressen (RFC 6052)?
fn global(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] == 0
        || o[0] >= 224)
}

/// Fel (`true`) och varningar om NAT64 och DNS64.
pub fn problems(t: &Topology) -> Vec<(bool, NodeId, String)> {
    let mut out = Vec::new();
    for n in &t.nodes {
        let name = &n.name;
        for s in &n.ns.services {
            let p = &s.dns64;
            if p.is_empty() {
                continue;
            }
            if s.kind != ServiceKind::Dns || s.engine != ServiceEngine::Bind9 {
                out.push((
                    true,
                    n.id,
                    format!("DNS64 i `{name}` kräver en DNS-server med Bind9."),
                ));
            } else if !p.trim().is_empty() && parse_prefix(p).is_none() {
                out.push((
                    true,
                    n.id,
                    format!("DNS64-prefixet \"{p}\" i `{name}` ska vara ett IPv6-nät med längden 96."),
                ));
            } else if t.nodes.iter().all(|n| of(n).is_none()) {
                out.push((
                    false,
                    n.id,
                    format!("`{name}` har DNS64, men ingen router har NAT64, så adresserna når ingen."),
                ));
            }
        }
        let Some(c) = &n.ns.nat64 else { continue };
        let mut push = |error: bool, m: String| out.push((error, n.id, m));
        if !n.creates_netns() {
            push(
                true,
                format!("NAT64 kräver en router med egen namnrymd, inte `{name}`."),
            );
            continue;
        }
        let prefix = parse_prefix(&c.prefix);
        let pool = parse_pool(&c.pool);
        if prefix.is_none() {
            push(
                true,
                format!(
                    "NAT64-prefixet \"{}\" i `{name}` ska vara ett IPv6-nät med längden 96, t.ex. \
                     {DEFAULT_PREFIX}.",
                    c.prefix
                ),
            );
        }
        match pool {
            None => push(
                true,
                format!(
                    "IPv4-poolen \"{}\" i `{name}` ska vara ett nät från /16 till /28.",
                    c.pool
                ),
            ),
            Some(pool) => {
                if let Some(a) = v4_addrs(t).into_iter().find(|a| overlap(*a, pool)) {
                    push(
                        true,
                        format!(
                            "IPv4-poolen {} i `{name}` krockar med adressen {}/{} i labbet.",
                            pool_text(pool),
                            a.0,
                            a.1
                        ),
                    );
                }
            }
        }
        if prefix == Some(WELL_KNOWN)
            && let Some(a) = v4_addrs(t).into_iter().find(|a| !global(a.0))
        {
            push(
                false,
                format!(
                    "64:ff9b::/96 i `{name}` får enligt RFC 6052 inte användas för privata IPv4-adresser \
                     (t.ex. {}): de går inte att nå. Lämna prefixet tomt för att få {DEFAULT_PREFIX}.",
                    a.0
                ),
            );
        }
        if !n.ns.forwarding {
            push(
                true,
                format!("`{name}` har NAT64 men vidarebefordrar inte trafik."),
            );
        }
        if !t.ipv6_on(n.id) {
            push(
                true,
                format!("`{name}` har NAT64 men IPv6 är avstängt, eller så saknas en IPv6-adress."),
            );
        }
        let v4 = crate::frr::interfaces(t, n).iter().flat_map(|i| &i.1).any(|a| {
            a.split('/')
                .next()
                .is_some_and(|a| a.trim().parse::<Ipv4Addr>().is_ok())
        });
        if !v4 {
            push(
                false,
                format!("`{name}` har NAT64 men ingen IPv4-adress att översätta till."),
            );
        }
        if !n.ns.firewall_zones.is_empty() || !n.ns.firewall_rules.is_empty() {
            push(
                false,
                format!(
                    "`{name}` har både NAT64 och brandväggszoner: översatta paket går in och ut genom \
                     gränssnittet nat64, som inte hör till någon zon."
                ),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests;
