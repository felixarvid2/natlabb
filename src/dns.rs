//! DNS-tjänster i labben: Bind9 och dnsmasq.
//!
//! En DNS-tjänst är en vanlig L3-nod med `ServiceKind::Dns` i `ns.services`.
//! Nätlabb skriver konfigurationen i tjänstens katalog och startar värdens
//! eget program inuti nodens namnrymd, som webbservern i `crate::services`:
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     named.conf     Bind9:s konfiguration
//!     named          en kopia av /usr/sbin/named (se nedan)
//!     zones/z0.zone  en zonfil per zon (Bind9)
//!     dnsmasq.conf   dnsmasq-konfigurationen
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     dns.log        serverns logg
//! ```
//!
//! Bind9 körs som en kopia i tjänstekatalogen. Ubuntus AppArmor-profil för
//! `/usr/sbin/named` tillåter bara läsning under `/etc/bind`, `/var/lib/bind`
//! och `/var/cache/bind`; kopian har ingen profil och läser labbets egen
//! konfiguration. Session-nyckeln och de hanterade nycklarna ligger också i
//! tjänstekatalogen, så inget på datorn ändras.
//!
//! Namnrymden har egna portar, så en DNS-server på port 53 i labbet krockar
//! aldrig med datorns egen. dnsmasq får `--conf-file` och `--pid-file` i
//! tjänstekatalogen; DHCP-serverns dnsmasq (se `crate::dhcp`) har en egen
//! form i `crate::allow`.
//!
//! Zonerna skrivs bara när namnen, adresserna och posterna är välformade.
//! Allt annat lämnas bort, så att en labbfil aldrig kan smyga in egna rader
//! i konfigurationen. `crate::validate` varnar för dem före bygget.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{DnsRecord, DnsRecordKind, Node, Service, ServiceEngine, ServiceKind, Zone};
use crate::services;

/// `$0` i skalskriptet, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-dns";
/// Standardporten för en DNS-server (`Service::port` 0).
pub const PORT: u16 = 53;

/// Filerna för tjänst `index` på noden `node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub dir: String,
    /// `named.conf` eller `dnsmasq.conf`.
    pub conf: String,
    pub pid: String,
    pub log: String,
    /// Kopian av `named` (bara Bind9).
    pub named: String,
    /// Mappen med zonfilerna (bara Bind9).
    pub zones: String,
}

/// Porten tjänsten lyssnar på (`0` = standardporten 53).
pub fn port(s: &Service) -> u16 {
    s.port()
}

pub fn paths(node: &str, index: usize, engine: ServiceEngine) -> Paths {
    let dir = services::paths(node, index).dir;
    let conf = match engine {
        ServiceEngine::Dnsmasq => format!("{dir}/dnsmasq.conf"),
        _ => format!("{dir}/named.conf"),
    };
    Paths {
        conf,
        pid: format!("{dir}/service.pid"),
        log: format!("{dir}/dns.log"),
        named: format!("{dir}/named"),
        zones: format!("{dir}/zones"),
        dir,
    }
}

/// Pid-filen för tjänst `index` (samma namn som webbserverns).
pub fn pid_path(node: &str, index: usize) -> String {
    services::pid_path(node, index)
}

/// Om `p` är kopian av `named`: katalogen den ligger i.
pub fn named_copy_dir(p: &str) -> Option<&str> {
    let dir = p.strip_suffix("/named")?;
    services::dir_ok(dir).then_some(dir)
}

/// Är `p` dnsmasq-konfigurationen i tjänstekatalogen `dir`?
pub fn conf_ok(dir: &str, p: &str) -> bool {
    services::dir_ok(dir) && p == format!("{dir}/dnsmasq.conf")
}

// ------------------------------------------------------------- namn och adresser

/// Ett värdnamn eller zonnamn: bokstäver, siffror, `-`, `_` och punkter.
fn domain_ok(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty() && s.len() <= 253 && s.split('.').all(label_ok)
}

fn label_ok(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && !l.starts_with('-')
        && !l.ends_with('-')
        && l.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

/// Namnet på en post: `@`, en jokerteckenetikett eller ett värdnamn.
fn record_name_ok(s: &str) -> bool {
    let s = s.trim();
    s == "@" || (!s.is_empty() && s.len() <= 253 && s.split('.').all(|l| l == "*" || label_ok(l)))
}

fn zone_ok(z: &Zone) -> bool {
    domain_ok(z.name.trim())
}

fn ipv4_ok(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn ipv6_ok(s: &str) -> bool {
    s.parse::<Ipv6Addr>().is_ok()
}

fn record_ok(r: &DnsRecord) -> bool {
    if !record_name_ok(&r.name) {
        return false;
    }
    let v = r.value.trim();
    match r.kind {
        DnsRecordKind::A => ipv4_ok(v),
        DnsRecordKind::Aaaa => ipv6_ok(v),
        DnsRecordKind::Cname | DnsRecordKind::Mx | DnsRecordKind::Ptr => domain_ok(v),
    }
}

/// Zonens namn utan avslutande punkt.
fn zone_name(z: &Zone) -> String {
    z.name.trim().trim_end_matches('.').to_string()
}

/// Ett namn i zonen, absolut och med avslutande punkt (som i en zonfil).
fn absolute(v: &str, zone: &str) -> String {
    let v = v.trim();
    if v.ends_with('.') {
        v.to_string()
    } else if v.contains('.') {
        format!("{v}.")
    } else {
        format!("{v}.{zone}.")
    }
}

/// Samma namn utan avslutande punkt (som dnsmasq vill ha det).
fn unqualified(v: &str, zone: &str) -> String {
    let v = v.trim();
    if v.ends_with('.') {
        v.trim_end_matches('.').to_string()
    } else if v.contains('.') {
        v.to_string()
    } else {
        format!("{v}.{zone}")
    }
}

/// Postens namn i zonen som ett fullständigt namn (dnsmasq).
fn record_fqdn(name: &str, zone: &str) -> String {
    let name = name.trim();
    if name.is_empty() || name == "@" {
        zone.to_string()
    } else if name.ends_with('.') {
        name.trim_end_matches('.').to_string()
    } else {
        format!("{name}.{zone}")
    }
}

// ------------------------------------------------------------- konfigurationerna

/// Konfigurationen för tjänst `index` på `n`. Zonfilerna (som behöver
/// nodens adress) skrivs av `zone_texts`.
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    match s.engine {
        ServiceEngine::Dnsmasq => dnsmasq_conf(n, index),
        _ => bind9_conf(n, index),
    }
}

fn bind9_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = paths(&n.name, index, s.engine);
    let port = port(s);
    let listen = s.listen.trim();
    let parsed = listen.parse::<IpAddr>().ok();
    let v4 = match parsed {
        Some(IpAddr::V4(ip)) => ip.to_string(),
        Some(IpAddr::V6(_)) => "none".to_string(),
        None => "any".to_string(),
    };
    let v6 = match parsed {
        Some(IpAddr::V6(ip)) => ip.to_string(),
        Some(IpAddr::V4(_)) => "none".to_string(),
        None if n.ns.disable_ipv6 => "none".to_string(),
        None => "any".to_string(),
    };
    let forwarders: Vec<String> = s
        .forwarders
        .iter()
        .map(|f| f.trim())
        .filter(|f| f.parse::<IpAddr>().is_ok())
        .map(String::from)
        .collect();
    let forward = if forwarders.is_empty() {
        "    recursion no;\n".to_string()
    } else {
        format!(
            "    recursion yes;\n    forward only;\n    forwarders {{ {} }};\n",
            forwarders
                .iter()
                .map(|f| format!("{f};"))
                .collect::<Vec<_>>()
                .join(" ")
        )
    };
    let mut zones = String::new();
    for (k, z) in s.zones.iter().filter(|z| zone_ok(z)).enumerate() {
        zones.push_str(&format!(
            "zone \"{}\" {{\n    type master;\n    file \"{}/z{}.zone\";\n}};\n",
            zone_name(z),
            p.zones,
            k
        ));
    }
    format!(
        "// Nätlabb: DNS-servern (Bind9) på {node}.\n\
         options {{\n\
         \x20   directory \"{dir}\";\n\
         \x20   pid-file \"{pid}\";\n\
         \x20   session-keyfile \"{dir}/session.key\";\n\
         \x20   managed-keys-directory \"{dir}\";\n\
         \x20   listen-on port {port} {{ {v4}; }};\n\
         \x20   listen-on-v6 port {port} {{ {v6}; }};\n\
         {forward}\
         \x20   allow-query {{ any; }};\n\
         \x20   allow-transfer {{ none; }};\n\
         \x20   dnssec-validation no;\n\
         }};\n\
         logging {{\n\
         \x20   channel natlabb {{ file \"{log}\"; severity info; print-time yes; }};\n\
         \x20   category default {{ natlabb; }};\n\
         }};\n\
         {zones}",
        node = n.name,
        dir = p.dir,
        pid = p.pid,
        log = p.log,
        port = port,
        v4 = v4,
        v6 = v6,
        forward = forward,
        zones = zones,
    )
}

fn dnsmasq_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = paths(&n.name, index, s.engine);
    let mut out = format!(
        "# Nätlabb: DNS-servern (dnsmasq) på {node}.\n\
         port={port}\n\
         user=root\n\
         group=root\n\
         no-resolv\n\
         no-hosts\n\
         log-facility={log}\n",
        node = n.name,
        port = port(s),
        log = p.log,
    );
    if let Ok(ip) = s.listen.trim().parse::<IpAddr>() {
        out.push_str(&format!("listen-address={ip}\nbind-interfaces\n"));
    }
    let zones: Vec<Zone> = s.zones.iter().filter(|z| zone_ok(z)).cloned().collect();
    for z in &zones {
        out.push_str(&format!("local=/{}/\n", zone_name(z)));
    }
    for f in s
        .forwarders
        .iter()
        .map(|f| f.trim())
        .filter(|f| f.parse::<IpAddr>().is_ok())
    {
        out.push_str(&format!("server={f}\n"));
    }
    for z in &zones {
        let zone = zone_name(z);
        for r in z.records.iter().filter(|r| record_ok(r)) {
            let name = r.name.trim();
            // dnsmasq känner inte jokertecken; de finns bara i Bind9.
            if name.contains('*') {
                continue;
            }
            match r.kind {
                DnsRecordKind::A | DnsRecordKind::Aaaa => {
                    out.push_str(&format!(
                        "host-record={},{}\n",
                        record_fqdn(name, &zone),
                        r.value.trim()
                    ));
                }
                DnsRecordKind::Cname => {
                    out.push_str(&format!(
                        "cname={},{}\n",
                        record_fqdn(name, &zone),
                        unqualified(&r.value, &zone)
                    ));
                }
                DnsRecordKind::Mx => {
                    out.push_str(&format!(
                        "mx-host={},{},{}\n",
                        zone,
                        unqualified(&r.value, &zone),
                        r.priority
                    ));
                }
                DnsRecordKind::Ptr => {
                    out.push_str(&format!(
                        "ptr-record={},{}\n",
                        record_fqdn(name, &zone),
                        unqualified(&r.value, &zone)
                    ));
                }
            }
        }
    }
    out
}

/// Zonfilerna för Bind9, i samma ordning som `bind9_conf` numrerar dem.
pub fn zone_texts(n: &Node, index: usize, addr: &str) -> Vec<String> {
    let s = &n.ns.services[index];
    if s.engine == ServiceEngine::Dnsmasq {
        return Vec::new();
    }
    // Namnserverns adress: nodens adress, annars den lyssnande adressen,
    // annars loopback.
    let ns = if ipv4_ok(addr.trim()) {
        addr.trim().to_string()
    } else if ipv4_ok(s.listen.trim()) {
        s.listen.trim().to_string()
    } else {
        "127.0.0.1".to_string()
    };
    s.zones
        .iter()
        .filter(|z| zone_ok(z))
        .map(|z| zone_text(z, &ns))
        .collect()
}

fn zone_text(zone: &Zone, addr: &str) -> String {
    let z = zone_name(zone);
    let mut out = format!(
        "$TTL 300\n\
         @\tIN\tSOA\tns.{z}. hostmaster.{z}. (\n\
         \t\t1\t; serienummer\n\
         \t\t3600\t; uppdatering\n\
         \t\t900\t; nyförsök\n\
         \t\t604800\t; förfaller\n\
         \t\t300 )\t; minsta TTL\n\
         @\tIN\tNS\tns.{z}.\n",
        z = z
    );
    // Namnservern behöver en adress. En post som redan heter `ns` skrivs
    // nedan, annars används nodens adress (eller loopback).
    let har_ns = zone
        .records
        .iter()
        .any(|r| r.kind == DnsRecordKind::A && r.name.trim() == "ns" && record_ok(r));
    if !har_ns {
        out.push_str(&format!("ns\tIN\tA\t{addr}\n"));
    }
    for r in zone.records.iter().filter(|r| record_ok(r)) {
        let name = r.name.trim();
        let line = match r.kind {
            DnsRecordKind::A => format!("{name}\tIN\tA\t{}", r.value.trim()),
            DnsRecordKind::Aaaa => format!("{name}\tIN\tAAAA\t{}", r.value.trim()),
            DnsRecordKind::Cname => format!("{name}\tIN\tCNAME\t{}", absolute(&r.value, &z)),
            DnsRecordKind::Mx => format!("{name}\tIN\tMX\t{}\t{}", r.priority, absolute(&r.value, &z)),
            DnsRecordKind::Ptr => format!("{name}\tIN\tPTR\t{}", absolute(&r.value, &z)),
        };
        out.push_str(&line);
        out.push('\n');
    }
    out
}

// ------------------------------------------------------------- start och stopp

/// Skalskriptet som skriver konfigurationen, zonfilerna och kopian av Bind9.
/// Det är alltid samma text; filerna kommer base64-kodade som argument.
pub fn setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver DNS-serverns konfiguration och zoner.\n\
     set -e\n\
     d=\"$1\"\n\
     e=\"$2\"\n\
     mkdir -p \"$d/zones\"\n\
     if [ \"$e\" = \"named\" ]; then\n\
     \x20   p=\"$(command -v named || true)\"\n\
     \x20   if [ -z \"$p\" ]; then\n\
     \x20       echo \"named saknas\" >&2\n\
     \x20       exit 1\n\
     \x20   fi\n\
     \x20   cp \"$p\" \"$d/named\"\n\
     \x20   chmod 755 \"$d/named\"\n\
     \x20   printf '%s' \"$3\" | base64 -d > \"$d/named.conf\"\n\
     \x20   shift 3\n\
     \x20   i=0\n\
     \x20   for z in \"$@\"; do\n\
     \x20       printf '%s' \"$z\" | base64 -d > \"$d/zones/z$i.zone\"\n\
     \x20       i=$((i+1))\n\
     \x20   done\n\
     else\n\
     \x20   printf '%s' \"$3\" | base64 -d > \"$d/dnsmasq.conf\"\n\
     fi\n"
}

/// argv (utan `ip netns exec`, som planen lägger till) som skriver
/// konfigurationen, zonfilerna och kopian av Bind9. `addr` hamnar i zonen
/// som namnserverns adress när zonen inte har någon egen.
pub fn setup_argv(n: &Node, index: usize, addr: &str) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = paths(&n.name, index, s.engine);
    let mut a: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        p.dir,
        s.engine.program().into(),
        services::base64(&config(n, index)),
    ];
    for z in zone_texts(n, index, addr) {
        a.push(services::base64(&z));
    }
    a
}

/// argv (utan `ip netns exec`) som startar DNS-servern i bakgrunden.
/// Programmet skriver sin pid-fil i tjänstens katalog.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = paths(&n.name, index, s.engine);
    match s.engine {
        ServiceEngine::Dnsmasq => vec![
            "dnsmasq".to_string(),
            format!("--conf-file={}", p.conf),
            format!("--pid-file={}", p.pid),
        ],
        _ => vec![p.named, "-c".to_string(), p.conf],
    }
}

/// argv som stoppar DNS-servern (ignorera fel).
pub fn stop_argv(node: &str, index: usize) -> Vec<String> {
    services::stop_argv(node, index)
}

/// argv som kontrollerar om DNS-servern kör: `pkill -0 -F` mot pid-filen.
pub fn check_argv(node: &str, index: usize) -> Vec<String> {
    services::check_argv(node, index)
}

/// argv som startar om DNS-servern: först stoppet, sedan starten.
pub fn restart_argv(n: &Node, index: usize) -> (Vec<String>, Vec<String>) {
    (stop_argv(&n.name, index), start_argv(n, index))
}

/// `argv` inuti nodens namnrymd (`ip netns exec NS`).
pub fn in_ns(n: &Node, argv: Vec<String>) -> Vec<String> {
    services::in_ns(n, argv)
}

/// Är `p` en DNS-server som startas (`named`-kopian eller `dnsmasq`)?
pub fn is_start(p: &str) -> bool {
    named_copy_dir(p).is_some() || p == ServiceEngine::Dnsmasq.program()
}

/// Raden förhandsgranskningen visar för en DNS-server som startas, t.ex.
/// "startar DNS-servern (Bind9) på pc1".
pub fn start_line(argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (ns, prog) = match a.as_slice() {
        ["ip", "netns", "exec", ns, prog, ..] => (*ns, *prog),
        _ => return None,
    };
    let e = if named_copy_dir(prog).is_some() {
        ServiceEngine::Bind9
    } else {
        ServiceEngine::from_program(prog)?
    };
    if e.kind() != ServiceKind::Dns {
        return None;
    }
    Some(format!("startar {} ({}) på {ns}", e.kind().label(), e.label()))
}

/// En textrad som sammanfattar tjänsten, t.ex. "DNS-servern (Bind9) på port 53".
pub fn describe(s: &Service) -> String {
    format!("{} ({}) på port {}", s.kind.label(), s.engine.label(), port(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "pc1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine,
            ..Service::default()
        }];
        n
    }

    fn zon(name: &str, records: Vec<DnsRecord>) -> Zone {
        Zone {
            name: name.into(),
            records,
        }
    }

    fn post(name: &str, kind: DnsRecordKind, value: &str) -> DnsRecord {
        DnsRecord {
            name: name.into(),
            kind,
            value: value.into(),
            priority: 0,
        }
    }

    fn full() -> Node {
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![zon(
            "example.se",
            vec![
                post("www", DnsRecordKind::A, "10.50.0.2"),
                post("www", DnsRecordKind::Aaaa, "fd00::2"),
                post("alias", DnsRecordKind::Cname, "www"),
                DnsRecord {
                    name: "@".into(),
                    kind: DnsRecordKind::Mx,
                    value: "mail".into(),
                    priority: 10,
                },
                post("1", DnsRecordKind::Ptr, "www"),
            ],
        )];
        n.ns.services[0].forwarders = vec!["10.50.0.1".into()];
        n.ns.services[0].listen = "10.50.0.1".into();
        n
    }

    #[test]
    fn filerna_ligger_i_tjanstekatalogen() {
        let p = paths("pc1", 0, ServiceEngine::Bind9);
        assert_eq!(p.dir, "/run/natlabb/svc/pc1/s0");
        assert_eq!(p.conf, "/run/natlabb/svc/pc1/s0/named.conf");
        assert_eq!(p.pid, "/run/natlabb/svc/pc1/s0/service.pid");
        assert_eq!(p.zones, "/run/natlabb/svc/pc1/s0/zones");
        assert_eq!(p.named, "/run/natlabb/svc/pc1/s0/named");
        let p = paths("pc1", 2, ServiceEngine::Dnsmasq);
        assert_eq!(p.conf, "/run/natlabb/svc/pc1/s2/dnsmasq.conf");
        assert_eq!(pid_path("pc1", 2), "/run/natlabb/svc/pc1/s2/service.pid");
    }

    #[test]
    fn bara_kopian_av_named_och_dnsmasq_raknas() {
        assert_eq!(
            named_copy_dir("/run/natlabb/svc/pc1/s0/named"),
            Some("/run/natlabb/svc/pc1/s0")
        );
        assert_eq!(named_copy_dir("/usr/sbin/named"), None);
        assert_eq!(named_copy_dir("/run/natlabb/svc/pc1/named"), None);
        assert!(conf_ok(
            "/run/natlabb/svc/pc1/s0",
            "/run/natlabb/svc/pc1/s0/dnsmasq.conf"
        ));
        assert!(!conf_ok(
            "/run/natlabb/svc/pc1/s0",
            "/run/natlabb/svc/pc1/s0/named.conf"
        ));
        assert!(!conf_ok("/etc", "/etc/dnsmasq.conf"));
    }

    #[test]
    fn bind9_konfigurationen() {
        let n = full();
        let c = config(&n, 0);
        assert!(c.contains("// Nätlabb: DNS-servern (Bind9) på pc1."));
        assert!(c.contains("directory \"/run/natlabb/svc/pc1/s0\";"));
        assert!(c.contains("pid-file \"/run/natlabb/svc/pc1/s0/service.pid\";"));
        assert!(c.contains("listen-on port 53 { 10.50.0.1; };"));
        assert!(c.contains("listen-on-v6 port 53 { none; };"));
        assert!(c.contains("forward only;") && c.contains("forwarders { 10.50.0.1; };"));
        assert!(c.contains("dnssec-validation no;"));
        assert!(c.contains("zone \"example.se\" {"));
        assert!(c.contains("file \"/run/natlabb/svc/pc1/s0/zones/z0.zone\";"));
        assert!(c.contains("session-keyfile"));
        // Utan vidarebefordran slås rekursionen av.
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones.clear();
        let c = config(&n, 0);
        assert!(c.contains("recursion no;") && !c.contains("forwarders"));
    }

    #[test]
    fn zonfilen_har_alla_posttyper() {
        let n = full();
        let z = &zone_texts(&n, 0, "10.50.0.1")[0];
        assert!(z.starts_with("$TTL 300"));
        assert!(z.contains("@\tIN\tSOA\tns.example.se. hostmaster.example.se."));
        assert!(z.contains("@\tIN\tNS\tns.example.se."));
        assert!(z.contains("ns\tIN\tA\t10.50.0.1"));
        assert!(z.contains("www\tIN\tA\t10.50.0.2"));
        assert!(z.contains("www\tIN\tAAAA\tfd00::2"));
        assert!(z.contains("alias\tIN\tCNAME\twww.example.se."));
        assert!(z.contains("@\tIN\tMX\t10\tmail.example.se."));
        assert!(z.contains("1\tIN\tPTR\twww.example.se."));
        // En post som heter ns ger namnserverns adress själv.
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![zon("example.se", vec![post("ns", DnsRecordKind::A, "10.0.0.9")])];
        let z = &zone_texts(&n, 0, "10.0.0.1")[0];
        assert!(z.contains("ns\tIN\tA\t10.0.0.9"));
        assert!(!z.contains("10.0.0.1"));
        // Utan nodadress används den lyssnande adressen.
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![zon("example.se", vec![post("www", DnsRecordKind::A, "10.0.0.2")])];
        n.ns.services[0].listen = "10.0.0.5".into();
        let z = &zone_texts(&n, 0, "")[0];
        assert!(z.contains("ns\tIN\tA\t10.0.0.5"));
        assert!(!z.contains("ns\tIN\tA\t10.0.0.2"));
    }

    #[test]
    fn dnsmasq_konfigurationen() {
        let mut n = full();
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        let c = config(&n, 0);
        assert!(c.contains("port=53") && c.contains("user=root") && c.contains("no-hosts"));
        assert!(c.contains("log-facility=/run/natlabb/svc/pc1/s0/dns.log"));
        assert!(c.contains("listen-address=10.50.0.1"));
        assert!(c.contains("local=/example.se/"));
        assert!(c.contains("server=10.50.0.1"));
        assert!(c.contains("host-record=www.example.se,10.50.0.2"));
        assert!(c.contains("host-record=www.example.se,fd00::2"));
        assert!(c.contains("cname=alias.example.se,www.example.se"));
        assert!(c.contains("mx-host=example.se,mail.example.se,10"));
        assert!(c.contains("ptr-record=1.example.se,www.example.se"));
        assert!(zone_texts(&n, 0, "").is_empty());
    }

    #[test]
    fn fula_namn_och_adresser_lamn_as_bort() {
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![
            zon("example.se\" ; include \"/etc/shadow", vec![]),
            zon(
                "example.se",
                vec![
                    post("www", DnsRecordKind::A, "10.0.0.2\ninclude \"/etc/shadow\""),
                    post("x.y", DnsRecordKind::Cname, "a b"),
                    post("ok", DnsRecordKind::A, "10.0.0.3"),
                ],
            ),
        ];
        let c = config(&n, 0);
        assert!(!c.contains("include") && !c.contains("shadow"));
        assert!(c.contains("zone \"example.se\""));
        assert!(c.contains("file \"/run/natlabb/svc/pc1/s0/zones/z0.zone\";"));
        assert!(!c.contains("z1.zone"));
        let z = &zone_texts(&n, 0, "")[0];
        assert!(!z.contains("include") && !z.contains("a b"));
        assert!(z.contains("ok\tIN\tA\t10.0.0.3"));
        // dnsmasq får inte heller några fula rader.
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        let c = config(&n, 0);
        assert!(!c.contains("include") && !c.contains("shadow") && !c.contains("a b"));
    }

    #[test]
    fn skriptet_skriver_filerna() {
        let s = setup_script();
        assert!(s.starts_with("#!/bin/sh"));
        assert!(s.contains("cp \"$p\" \"$d/named\""));
        assert!(s.contains("base64 -d > \"$d/named.conf\""));
        assert!(s.contains("base64 -d > \"$d/zones/z$i.zone\""));
        assert!(s.contains("base64 -d > \"$d/dnsmasq.conf\""));
        let n = full();
        let a = setup_argv(&n, 0, "10.50.0.1");
        assert_eq!(&a[..4], ["sh", "-c", s, "natlabb-dns"]);
        assert_eq!(a[4], "/run/natlabb/svc/pc1/s0");
        assert_eq!(a[5], "named");
        // Konfigurationen och zonen är base64.
        assert_eq!(a.len(), 8);
        for x in &a[6..] {
            assert!(
                x.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        let n = node(ServiceEngine::Dnsmasq);
        let a = setup_argv(&n, 0, "");
        assert_eq!(a[5], "dnsmasq");
        assert_eq!(a.len(), 7);
    }

    #[test]
    fn start_stopp_och_omstart() {
        let n = full();
        let a = start_argv(&n, 0);
        assert_eq!(
            a,
            [
                "/run/natlabb/svc/pc1/s0/named",
                "-c",
                "/run/natlabb/svc/pc1/s0/named.conf"
            ]
            .map(String::from)
            .to_vec()
        );
        assert_eq!(
            stop_argv("pc1", 0),
            ["pkill", "-F", "/run/natlabb/svc/pc1/s0/service.pid"]
                .map(String::from)
                .to_vec()
        );
        assert_eq!(
            check_argv("pc1", 0),
            ["pkill", "-0", "-F", "/run/natlabb/svc/pc1/s0/service.pid"]
                .map(String::from)
                .to_vec()
        );
        let mut d = full();
        d.ns.services[0].engine = ServiceEngine::Dnsmasq;
        let a = start_argv(&d, 0);
        assert_eq!(
            a,
            [
                "dnsmasq",
                "--conf-file=/run/natlabb/svc/pc1/s0/dnsmasq.conf",
                "--pid-file=/run/natlabb/svc/pc1/s0/service.pid"
            ]
            .map(String::from)
            .to_vec()
        );
        let (stop, start) = restart_argv(&d, 0);
        assert_eq!(stop, stop_argv("pc1", 0));
        assert_eq!(start, start_argv(&d, 0));
        // I en namnrymd läggs `ip netns exec` framför.
        let a = in_ns(&d, start.clone());
        assert_eq!(&a[..4], ["ip", "netns", "exec", "pc1"]);
        assert_eq!(&a[4..], start.as_slice());
    }

    #[test]
    fn forhandsgranskningens_rad() {
        let n = full();
        let mut argv: Vec<String> = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(start_argv(&n, 0));
        assert_eq!(
            start_line(&argv).as_deref(),
            Some("startar DNS-servern (Bind9) på pc1")
        );
        let d = node(ServiceEngine::Dnsmasq);
        let mut argv: Vec<String> = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(start_argv(&d, 0));
        assert_eq!(
            start_line(&argv).as_deref(),
            Some("startar DNS-servern (Dnsmasq) på pc1")
        );
        // webbserverns start är inte en DNS-server.
        assert!(start_line(&["ip", "netns", "exec", "pc1", "nginx"].map(String::from)).is_none());
        assert!(start_line(&["ip", "addr"].map(String::from)).is_none());
        assert!(is_start("/run/natlabb/svc/pc1/s0/named"));
        assert!(is_start("dnsmasq"));
        assert!(!is_start("nginx"));
        assert_eq!(describe(&n.ns.services[0]), "DNS-servern (Bind9) på port 53");
        assert_eq!(port(&n.ns.services[0]), 53);
    }
}
