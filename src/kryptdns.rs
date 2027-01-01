//! Krypterad DNS (DoT och DoH) och hur ett företag styr den.
//!
//! - **Servern** (Bind9) svarar även på DoT (port 853) och DoH
//!   (`/dns-query`) med certifikat från labbets CA (se `crate::webcert`), och
//!   kan svara NXDOMAIN på kanariedomänen så att webbläsare låter bli DoH.
//! - **Datorn** kan fråga krypterat: en `dnsdist` i datorns namnrymd lyssnar på
//!   127.0.0.1 och skickar frågorna vidare över DoT eller DoH till datorns
//!   namnservrar. Den kontrollerar certifikatet mot labbets CA och svarar inte
//!   alls när det är fel (aldrig tillbaka till vanlig DNS).
//! - **Routern** kan spärra krypterad DNS utåt och skicka all vanlig DNS till
//!   den egna servern. Vem som försöker står i mängder i nft-tabellen
//!   [`TABLE`].

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::model::{Node, NodeId, Service, ServiceEngine, ServiceKind, Topology};

/// `$0` i skriptet som startar datorns vidarebefordrare.
pub const FWD_NAME: &str = "natlabb-dnsfwd";
/// Mappen för vidarebefordrarnas filer, en katalog per dator.
pub const FWD_DIR: &str = "/run/natlabb/dnsfwd";
/// Routerns nft-tabell.
pub const TABLE: &str = "natlabb_dnsp";
/// Domänen webbläsare frågar efter innan de väljer DoH själva.
pub const CANARY: &str = "use-application-dns.net";
/// Bind9:s fil med kanariedomänens svar.
pub const CANARY_FILE: &str = "canary.rpz";
/// DoT-porten.
pub const DOT_PORT: u16 = 853;
/// Datorns egen CA-lista.
const SYSTEM_CA: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Sökvägen DoH svarar på.
pub const DOH_PATH: &str = "/dns-query";

/// DNS-serverns val. Tomt = bara vanlig DNS.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct DnsTls {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dot: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub doh: bool,
    /// 0 = 443.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub doh_port: u16,
    /// Svara NXDOMAIN på [`CANARY`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub canary: bool,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

/// Hur en dator frågar sina namnservrar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsVia {
    #[default]
    Plain,
    Dot,
    Doh,
}

impl DnsVia {
    pub const ALL: [DnsVia; 3] = [DnsVia::Plain, DnsVia::Dot, DnsVia::Doh];

    pub fn label(self) -> &'static str {
        match self {
            DnsVia::Plain => "Vanlig DNS",
            DnsVia::Dot => "DoT",
            DnsVia::Doh => "DoH",
        }
    }

    pub fn is_plain(&self) -> bool {
        *self == DnsVia::Plain
    }
}

/// Routerns regler för DNS.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct DnsPolicy {
    /// Företagets egen DNS-server (IPv4).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// Spärra krypterad DNS genom routern till annat än [`DnsPolicy::server`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block: bool,
    /// Skicka all vanlig DNS genom routern till [`DnsPolicy::server`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect: bool,
    /// Kända DoH-servrar (IPv4). Tom = alla i ritningen utom den egna.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_servers: Vec<String>,
}

pub fn tls_of(s: &Service) -> DnsTls {
    s.dns_tls.as_deref().cloned().unwrap_or_default()
}

/// Svarar tjänsten på DoT eller DoH (och behöver certifikat)?
pub fn serves_tls(s: &Service) -> bool {
    let c = tls_of(s);
    s.kind == ServiceKind::Dns && s.engine == ServiceEngine::Bind9 && (c.dot || c.doh)
}

pub fn doh_port(c: &DnsTls) -> u16 {
    if c.doh_port == 0 { 443 } else { c.doh_port }
}

/// Är vidarebefordraren installerad?
pub fn installed() -> bool {
    crate::deps::find_in_path("dnsdist").is_some()
}

/// Namnet i serverns certifikat.
pub fn cert_name(node: &str) -> String {
    format!("{}.natlabb", crate::ipsec_cert::label(node))
}

/// DNS-servern på adressen `addr`.
pub fn find_server(t: &Topology, addr: IpAddr) -> Option<(&Node, &Service)> {
    t.nodes.iter().filter(|n| n.creates_netns()).find_map(|n| {
        let s = n.ns.services.iter().find(|s| s.kind == ServiceKind::Dns)?;
        crate::zerotrust::node_addrs(t, n)
            .contains(&addr)
            .then_some((n, s))
    })
}

/// Svarar DNS-servern på `addr` på `via`?
pub fn answers(t: &Topology, addr: IpAddr, via: DnsVia) -> bool {
    find_server(t, addr).is_some_and(|(_, s)| {
        let c = tls_of(s);
        match via {
            DnsVia::Plain => true,
            DnsVia::Dot => serves_tls(s) && c.dot,
            DnsVia::Doh => serves_tls(s) && c.doh,
        }
    })
}

fn addresses(n: &Node) -> Vec<IpAddr> {
    n.ns.nameservers
        .iter()
        .filter_map(|a| a.trim().parse().ok())
        .collect()
}

/// Frågar noden krypterat (och har någon att fråga)?
pub fn forwards(n: &Node) -> bool {
    n.creates_netns() && !n.ns.dns_via.is_plain() && !addresses(n).is_empty()
}

/// Namnservrarna som ska stå i nodens `resolv.conf`.
pub fn resolv_servers(n: &Node) -> Vec<String> {
    if forwards(n) {
        vec!["127.0.0.1".into()]
    } else {
        n.ns.nameservers.clone()
    }
}

fn socket(a: IpAddr, port: u16) -> String {
    std::net::SocketAddr::new(a, port).to_string()
}

/// dnsdist.conf för noden. Utan certifikat i ritningen finns ingen CA i
/// labbet; då prövas servern mot datorns CA-lista och nekas.
pub fn conf(t: &Topology, n: &Node) -> String {
    let ca = if crate::webcert::used(t) {
        crate::webcert::CA_FILE
    } else {
        SYSTEM_CA
    };
    let mut o = format!(
        "-- Nätlabb: krypterad DNS för {}.\n\
         setLocal(\"127.0.0.1:53\")\n\
         setSecurityPollSuffix(\"\")\n",
        n.name
    );
    for a in addresses(n) {
        let server = find_server(t, a);
        let tls = server.map(|(_, s)| tls_of(s)).unwrap_or_default();
        let name = server.map_or_else(|| "okand.natlabb".into(), |(m, _)| cert_name(&m.name));
        let (port, path) = match n.ns.dns_via {
            DnsVia::Doh => (doh_port(&tls), format!(", dohPath=\"{DOH_PATH}\"")),
            _ => (DOT_PORT, String::new()),
        };
        // `setUp` stänger av hälsokontrollen, som frågar efter namn på internet.
        o.push_str(&server_line(&socket(a, port), &name, ca, &path));
    }
    o
}

fn server_line(addr: &str, name: &str, ca: &str, path: &str) -> String {
    format!(
        "newServer({{address=\"{addr}\", tls=\"openssl\", subjectName=\"{name}\", \
         caStore=\"{ca}\", validateCertificates=true{path}}}):setUp()\n"
    )
}

/// Är det en konfiguration som [`conf`] skriver? dnsdist läser den som ett
/// program (Lua) innan den lämnar root, så inget annat får stå där.
fn conf_ok(text: &str) -> bool {
    let between = |l: &str, a: &str| -> Option<String> {
        let (_, rest) = l.split_once(a)?;
        Some(rest.split_once('"')?.0.to_string())
    };
    let server = |l: &str| -> Option<bool> {
        let addr = between(l, "address=\"")?;
        let name = between(l, "subjectName=\"")?;
        let ca = between(l, "caStore=\"")?;
        let path = match between(l, "dohPath=\"") {
            Some(p) if p == DOH_PATH => format!(", dohPath=\"{p}\""),
            Some(_) => return None,
            None => String::new(),
        };
        let plain = addr.parse::<std::net::SocketAddr>().is_ok()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            && [crate::webcert::CA_FILE, SYSTEM_CA].contains(&ca.as_str());
        Some(plain && server_line(&addr, &name, &ca, &path).trim_end() == l)
    };
    let mut lines = text.split('\n');
    lines
        .next()
        .is_some_and(|l| l.starts_with("-- Nätlabb: ") && !l.contains('\r'))
        && lines.next() == Some("setLocal(\"127.0.0.1:53\")")
        && lines.next() == Some("setSecurityPollSuffix(\"\")")
        && lines.all(|l| l.is_empty() || server(l) == Some(true))
}

/// Vidarebefordrarens katalog för noden.
pub fn dir(node: &str) -> String {
    format!("{FWD_DIR}/{node}")
}

pub fn pid_file(node: &str) -> String {
    format!("{}/service.pid", dir(node))
}

pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(FWD_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(|n| {
            !n.is_empty()
                && !n.starts_with(['.', '-'])
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.@:-".contains(c))
        })
}

/// Skriptet: `$1` är katalogen och `$2` konfigurationen i base64.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar datorns vidarebefordrare för krypterad DNS.
set -e
d="$1"
(umask 022; mkdir -p "$d")
printf '%s' "$2" | base64 -d > "$d/dnsdist.conf"
chmod 644 "$d/dnsdist.conf"
dnsdist -C "$d/dnsdist.conf" --supervised --disable-syslog -u nobody -g nogroup </dev/null >"$d/dnsdist.log" 2>&1 &
echo $! > "$d/service.pid"
"#
}

/// argv (utan `ip netns exec`) som startar nodens vidarebefordrare.
pub fn start_argv(t: &Topology, n: &Node) -> Option<Vec<String>> {
    forwards(n).then(|| {
        vec![
            "sh".into(),
            "-c".into(),
            start_script().into(),
            FWD_NAME.into(),
            dir(&n.name),
            crate::services::base64(&conf(t, n)),
        ]
    })
}

pub fn start_args_ok(args: &[String]) -> bool {
    matches!(args, [d, c] if dir_ok(d)
        && c.len() < 16 * 1024
        && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && crate::services::unbase64(c).is_some_and(|t| conf_ok(&t)))
}

pub fn stop_argv(node: &str) -> Vec<String> {
    ["pkill", "-F", &pid_file(node)].map(String::from).to_vec()
}

pub fn rm_argv(node: &str) -> Vec<String> {
    ["rm", "-rf", &dir(node)].map(String::from).to_vec()
}

fn policy_of(n: &Node) -> Option<(&DnsPolicy, Option<std::net::Ipv4Addr>)> {
    let p = n.ns.dns_policy.as_deref()?;
    (n.creates_netns() && (p.block || p.redirect)).then(|| (p, p.server.trim().parse().ok()))
}

/// De kända DoH-servrarna och deras portar som spärren gäller.
pub fn doh_targets(t: &Topology, p: &DnsPolicy) -> Vec<(std::net::Ipv4Addr, u16)> {
    let own: Option<std::net::Ipv4Addr> = p.server.trim().parse().ok();
    let port_of = |a: std::net::Ipv4Addr| find_server(t, a.into()).map_or(443, |(_, s)| doh_port(&tls_of(s)));
    let listed: Vec<std::net::Ipv4Addr> = if p.doh_servers.is_empty() {
        t.nodes
            .iter()
            .filter(|n| n.creates_netns() && n.ns.services.iter().any(|s| serves_tls(s) && tls_of(s).doh))
            .flat_map(|n| crate::zerotrust::node_addrs(t, n))
            .filter_map(|a| match a {
                IpAddr::V4(a) => Some(a),
                IpAddr::V6(_) => None,
            })
            .collect()
    } else {
        p.doh_servers
            .iter()
            .filter_map(|a| a.trim().parse().ok())
            .collect()
    };
    let mut out: Vec<(std::net::Ipv4Addr, u16)> = listed
        .into_iter()
        .filter(|a| Some(*a) != own)
        .map(|a| (a, port_of(a)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Routerns nft-skript. Tomt när det inte finns någon regel.
pub fn policy_script(t: &Topology, n: &Node) -> Option<String> {
    let (p, own) = policy_of(n)?;
    let set = |name: &str| format!("  set {name} {{\n    type ipv4_addr; flags dynamic; size 1024;\n  }}\n");
    let mut o = format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n{}{}{}",
        set("dot"),
        set("doh"),
        set("vanlig")
    );
    if p.block {
        o.push_str("  chain forward {\n    type filter hook forward priority -5; policy accept;\n");
        if let Some(a) = own {
            o.push_str(&format!("    ip daddr {a} accept\n"));
        }
        o.push_str(&format!(
            "    tcp dport {DOT_PORT} update @dot {{ ip saddr counter }} log prefix \"natlabb dns dot \" reject with tcp reset\n\
             \x20   udp dport {DOT_PORT} update @dot {{ ip saddr counter }} drop\n\
             \x20   meta nfproto ipv6 tcp dport {DOT_PORT} reject with tcp reset\n"
        ));
        for (a, port) in doh_targets(t, p) {
            o.push_str(&format!(
                "    ip daddr {a} tcp dport {port} update @doh {{ ip saddr counter }} log prefix \"natlabb dns doh \" reject with tcp reset\n\
                 \x20   ip daddr {a} udp dport {port} update @doh {{ ip saddr counter }} drop\n"
            ));
        }
        o.push_str("  }\n");
    }
    if p.redirect
        && let Some(a) = own
    {
        o.push_str("  chain prerouting {\n    type nat hook prerouting priority -105; policy accept;\n");
        for proto in ["udp", "tcp"] {
            o.push_str(&format!(
                "    ip saddr != {a} ip daddr != {a} {proto} dport 53 update @vanlig {{ ip saddr counter }} \
                 log prefix \"natlabb dns omstyrd \" dnat ip to {a}\n"
            ));
        }
        // Svaret måste gå tillbaka genom routern även när servern står i
        // samma nät som datorn.
        o.push_str(&format!(
            "  }}\n  chain postrouting {{\n    type nat hook postrouting priority 95; policy accept;\n\
             \x20   ip daddr {a} meta l4proto {{ tcp, udp }} th dport 53 ct status dnat masquerade\n  }}\n"
        ));
    }
    o.push_str("}\n");
    Some(o)
}

/// argv (utan `ip netns exec`) som skriver routerns regler, eller tar bort dem.
pub fn policy_argv(t: &Topology, n: &Node) -> Vec<String> {
    let script =
        policy_script(t, n).unwrap_or_else(|| format!("table inet {TABLE}\ndelete table inet {TABLE}\n"));
    vec!["nft".into(), script]
}

/// argv som läser vem som har försökt.
pub fn attempts_argv(ns: &str) -> Vec<String> {
    ["ip", "netns", "exec", ns, "nft", "list", "table", "inet", TABLE]
        .map(String::from)
        .to_vec()
}

/// Ett försök routern stoppade eller styrde om.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Attempt {
    pub client: String,
    /// `dot`, `doh` eller `vanlig`.
    pub kind: &'static str,
    pub packets: u64,
}

impl Attempt {
    pub fn line(&self) -> String {
        let (client, n) = (&self.client, self.packets);
        match self.kind {
            "dot" => format!("{client} försökte DoT utåt, spärrat ({n} paket)."),
            "doh" => format!("{client} försökte DoH mot en känd server, spärrat ({n} paket)."),
            _ => format!("{client} frågade en annan DNS-server, omstyrt ({n} paket)."),
        }
    }
}

/// Tolkar `nft list table inet natlabb_dnsp`.
pub fn parse_attempts(text: &str) -> Vec<Attempt> {
    let mut out = Vec::new();
    let mut kind: Option<&'static str> = None;
    let mut elements = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("set ") {
            kind = ["dot", "doh", "vanlig"]
                .into_iter()
                .find(|k| rest.split_whitespace().next() == Some(k));
        }
        if line.starts_with("elements = {") {
            elements = true;
        }
        let Some(kind) = kind.filter(|_| elements) else {
            continue;
        };
        for e in line.trim_start_matches("elements = {").split(',') {
            let mut w = e.split_whitespace();
            let Some(client) = w.next().filter(|a| a.parse::<IpAddr>().is_ok()) else {
                continue;
            };
            let packets = w
                .skip_while(|x| *x != "packets")
                .nth(1)
                .and_then(|x| x.parse().ok())
                .unwrap_or(0);
            out.push(Attempt {
                client: client.into(),
                kind,
                packets,
            });
        }
        if line.ends_with('}') {
            elements = false;
        }
    }
    out
}

/// Läser försöken på alla routrar med regler i det byggda nätet.
pub fn read_attempts(t: &Topology, run: &crate::speedtest::Runner) -> Result<Vec<(String, Attempt)>, String> {
    let mut out = Vec::new();
    let mut any = false;
    for n in t.nodes.iter().filter(|n| policy_of(n).is_some()) {
        let Some(ns) = n.netns() else { continue };
        any = true;
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let o = run(&attempts_argv(ns), std::time::Duration::from_secs(10), &cancel);
        if o.code != Some(0) {
            return Err(format!(
                "Reglerna på {} går inte att läsa. Är nätet byggt?",
                n.name
            ));
        }
        out.extend(parse_attempts(&o.stdout).into_iter().map(|a| (n.name.clone(), a)));
    }
    if !any {
        return Err("Ingen router i ritningen har regler för DNS.".into());
    }
    Ok(out)
}

/// Varningar om krypterad DNS.
pub fn problems(t: &Topology) -> Vec<(NodeId, String)> {
    let mut out = Vec::new();
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        for s in n.ns.services.iter().filter(|s| s.kind == ServiceKind::Dns) {
            let c = tls_of(s);
            if s.engine != ServiceEngine::Bind9 && (c.dot || c.doh) {
                out.push((n.id, format!("DoT och DoH på {} kräver motorn Bind9.", n.name)));
            }
        }
        if !n.ns.dns_via.is_plain() {
            let via = n.ns.dns_via.label();
            if addresses(n).is_empty() {
                out.push((
                    n.id,
                    format!("{} frågar med {via} men har ingen namnserver.", n.name),
                ));
            } else if !installed() {
                out.push((
                    n.id,
                    format!("{} frågar med {via}, men dnsdist är inte installerat.", n.name),
                ));
            }
            for a in addresses(n) {
                if !answers(t, a, n.ns.dns_via) {
                    out.push((
                        n.id,
                        format!(
                            "{} frågar {a} med {via}, men ingen DNS-server där svarar på {via}. Namnen går inte att slå upp.",
                            n.name
                        ),
                    ));
                }
            }
        }
        if let Some((p, own)) = policy_of(n) {
            if !n.ns.forwarding {
                out.push((
                    n.id,
                    format!("{} har regler för DNS men vidarebefordrar ingen trafik.", n.name),
                ));
            }
            if p.redirect && own.is_none() {
                out.push((
                    n.id,
                    format!("{} ska styra om DNS men har ingen egen server angiven.", n.name),
                ));
            }
            if !p.server.trim().is_empty() && own.is_none() {
                out.push((
                    n.id,
                    format!("\"{}\" är ingen giltig IPv4-adress för DNS-servern.", p.server),
                ));
            }
        }
    }
    out
}

/// Kort beskrivning av nodens val, för rapporten och `show`.
pub fn describe(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    for s in n.ns.services.iter().filter(|s| s.kind == ServiceKind::Dns) {
        let c = tls_of(s);
        if c.dot {
            out.push("DoT på port 853".to_string());
        }
        if c.doh {
            out.push(format!("DoH på port {}", doh_port(&c)));
        }
        if c.canary {
            out.push("kanariedomänen ger NXDOMAIN".to_string());
        }
    }
    if !n.ns.dns_via.is_plain() {
        out.push(format!("frågar med {}", n.ns.dns_via.label()));
    }
    if let Some((p, _)) = policy_of(n) {
        if p.block {
            out.push("spärrar krypterad DNS utåt".to_string());
        }
        if p.redirect {
            out.push(format!("skickar all vanlig DNS till {}", p.server));
        }
    }
    out
}

#[cfg(test)]
#[path = "kryptdns_tests.rs"]
mod tests;
