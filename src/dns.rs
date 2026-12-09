//! DNS-tjänster i labben: Bind9 och dnsmasq.
//!
//! En DNS-server är en vanlig tjänst (`crate::model::Service` med
//! `ServiceKind::Dns`) på en nod med egen namnrymd. Nätlabb skriver
//! konfigurationen i tjänstekatalogen under `/run/natlabb/svc/<nod>/s<nummer>/`
//! och startar värdens eget program inuti nodens namnrymd:
//!
//! - **Bind9:** `named.conf` med `listen-on`, vidarebefordran och en zon per
//!   postslag, samt en zonfil per zon (`zones/db.<zon>`).
//! - **dnsmasq:** `dnsmasq.conf` med `host-record`, `cname`, `mx-host` och
//!   `ptr-record` (och `server=` för vidarebefordran), utan DHCP.
//!
//! Filerna skrivs av ett fast skalskript med base64-kodat innehåll, som
//! tjänsterna i `crate::services`. Skriptet körs av hjälpprocessen som root.
//!
//! # Varför en kopia av `named`
//!
//! Ubuntus paket `bind9` har en AppArmor-profil för `/usr/sbin/named` som bara
//! tillåter läsning under `/etc/bind`, `/var/lib/bind` och `/var/cache/bind`.
//! Därför kopierar skriptet programmet till tjänstekatalogen och startar
//! kopian: en kopia har ingen profil och kan läsa labbens egen konfiguration.
//! Ingen inställning på datorn ändras, och inget utanför tjänstekatalogen rörs.
//!
//! Namnrymden har egna portar, så en DNS-server på port 53 i labbet krockar
//! aldrig med en DNS-server på datorn.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{DnsRecord, DnsRecordKind, Node, Service, ServiceEngine, Zone};
use crate::services;

/// Porten en DNS-server lyssnar på.
pub const DNS_PORT: u16 = 53;
/// `$0` i skalskriptet, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-dns";
/// Namnet på kopian av `named` i tjänstekatalogen.
pub const NAMED_COPY: &str = "named";

/// Skalskriptet som skriver konfigurationen och zonfilerna.
pub fn setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver DNS-serverns konfiguration och zoner.\n\
     set -e\n\
     e=\"$1\"\n\
     d=\"$2\"\n\
     conf=\"$3\"\n\
     shift 3\n\
     mkdir -p \"$d/zones\"\n\
     printf '%s' \"$conf\" | base64 -d > \"$d/service.conf\"\n\
     if [ \"$e\" = named ]; then\n\
     \x20 src=$(command -v named || echo /usr/sbin/named)\n\
     \x20 cp \"$src\" \"$d/named\"\n\
     \x20 chmod 755 \"$d/named\"\n\
     fi\n\
     while [ \"$#\" -gt 1 ]; do\n\
     \x20 f=\"$1\"\n\
     \x20 c=\"$2\"\n\
     \x20 shift 2\n\
     \x20 printf '%s' \"$c\" | base64 -d > \"$d/zones/$f\"\n\
     done\n"
}

/// Är `p` en tjänstekonfiguration (`.../service.conf` i en tjänstekatalog)?
pub fn conf_path_ok(p: &str) -> bool {
    p.strip_suffix("/service.conf").is_some_and(services::dir_ok)
}

/// Är `p` en kopia av `named` i en tjänstekatalog?
pub fn named_path_ok(p: &str) -> bool {
    p.strip_suffix("/named")
        .is_some_and(|d| !d.is_empty() && services::dir_ok(d))
}

/// Går det att använda `name` som zonnamn (utan avslutande punkt)?
pub fn zone_name_ok(name: &str) -> bool {
    let n = zone_name(name);
    !n.is_empty()
        && n.len() <= 100
        && !n.starts_with('-')
        && !n.contains("..")
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Zonens namn utan blanksteg och avslutande punkt.
pub fn zone_name(name: &str) -> &str {
    name.trim().trim_end_matches('.')
}

/// Filnamnet för en zons poster (`db.<zon>`), bara bokstäver, siffror, punkt
/// och bindestreck.
pub fn zone_file_name(name: &str) -> String {
    let mut out = String::from("db.");
    for c in zone_name(name).to_ascii_lowercase().chars() {
        out.push(if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
            c
        } else {
            '_'
        });
    }
    out
}

/// Får filnamnet skrivas i `zones/`? (Det skriptet tar emot.)
pub fn zone_file_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_'))
        && !name.starts_with('.')
        && !name.contains("..")
}

/// Ett namn eller värde utan tecken som skulle bryta mot konfigurationen.
fn safe_name(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

/// Ett värde som får stå i en zonfil (adress eller namn).
fn safe_value(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 255
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

fn listen_ips(s: &Service) -> (String, String) {
    match s.listen.trim() {
        "" => ("any".into(), "any".into()),
        x => match x.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => (x.to_string(), "none".into()),
            Ok(IpAddr::V6(_)) => ("none".into(), x.to_string()),
            Err(_) => ("any".into(), "any".into()),
        },
    }
}

fn forwarders(s: &Service) -> Vec<String> {
    s.forwarders
        .iter()
        .map(|f| f.trim())
        .filter(|f| f.parse::<IpAddr>().is_ok())
        .map(String::from)
        .collect()
}

/// Zonerna som går att skriva (namnet måste vara giltigt).
fn zones(s: &Service) -> impl Iterator<Item = &Zone> {
    s.zones.iter().filter(|z| zone_name_ok(&z.name))
}

/// Konfigurationen för tjänst `index` på `n` (Bind9 eller dnsmasq).
pub fn config(n: &Node, index: usize) -> String {
    config_with(n, index, "")
}

/// Som `config`, men `addr` blir `ns`-postens adress i zonfilerna (som
/// `setup_argv` skriver).
pub fn config_with(n: &Node, index: usize, _addr: &str) -> String {
    let s = &n.ns.services[index];
    match s.engine {
        ServiceEngine::Bind9 => named_conf(n, index),
        ServiceEngine::Dnsmasq => dnsmasq_conf(n, index),
        ServiceEngine::Nginx | ServiceEngine::Apache => String::new(),
    }
}

fn named_conf(n: &Node, index: usize) -> String {
    let p = services::paths(&n.name, index);
    let s = &n.ns.services[index];
    let (v4, v6) = listen_ips(s);
    let fw = forwarders(s);
    let recursion = if fw.is_empty() { "no" } else { "yes" };
    let mut c = format!(
        "options {{\n\
         \x20   directory \"{dir}\";\n\
         \x20   pid-file \"{pid}\";\n\
         \x20   listen-on port {port} {{ {v4}; }};\n\
         \x20   listen-on-v6 port {port} {{ {v6}; }};\n\
         \x20   recursion {recursion};\n\
         \x20   allow-query {{ any; }};\n\
         \x20   dnssec-validation no;\n\
         \x20   session-keyfile \"{dir}/session.key\";\n\
         \x20   managed-keys-directory \"{dir}\";\n",
        dir = p.dir,
        pid = p.pid,
        port = DNS_PORT,
    );
    if !fw.is_empty() {
        c.push_str("    forward only;\n    forwarders {\n");
        for f in &fw {
            c.push_str(&format!("        {f};\n"));
        }
        c.push_str("    };\n");
    }
    c.push_str("};\n");
    c.push_str(&format!(
        "logging {{\n\
         \x20   channel lab {{ file \"{}\"; severity info; }};\n\
         \x20   category default {{ lab; }};\n\
         }};\n",
        p.log
    ));
    for z in zones(s) {
        c.push_str(&format!(
            "zone \"{}.\" {{ type master; file \"{}/zones/{}\"; }};\n",
            zone_name(&z.name),
            p.dir,
            zone_file_name(&z.name)
        ));
    }
    c
}

fn dnsmasq_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let mut c = format!(
        "# DNS-server på {}\n\
         port={}\n\
         no-resolv\n\
         no-hosts\n\
         no-poll\n\
         user=root\n\
         group=root\n\
         bind-interfaces\n",
        n.name, DNS_PORT
    );
    if let Ok(ip) = s.listen.trim().parse::<IpAddr>() {
        c.push_str(&format!("listen-address={ip}\n"));
    }
    for f in forwarders(s) {
        c.push_str(&format!("server={f}\n"));
    }
    for z in zones(s) {
        for r in &z.records {
            c.push_str(&dnsmasq_record(r, zone_name(&z.name)));
        }
    }
    c
}

fn dnsmasq_record(r: &DnsRecord, zone: &str) -> String {
    if !safe_name(&r.name) || !safe_value(&r.value) {
        return String::new();
    }
    let name = fqdn(&r.name, zone);
    if !safe_name(&name) {
        return String::new();
    }
    let value = r.value.trim().trim_end_matches('.');
    match r.kind {
        DnsRecordKind::A if value.parse::<Ipv4Addr>().is_ok() => {
            format!("host-record={name},{value}\n")
        }
        DnsRecordKind::Aaaa if value.parse::<Ipv6Addr>().is_ok() => {
            format!("host-record={name},,{value}\n")
        }
        DnsRecordKind::Cname => format!("cname={name},{value}\n"),
        DnsRecordKind::Mx => format!("mx-host={name},{value},{}\n", r.priority),
        DnsRecordKind::Ptr => format!("ptr-record={name},{value}\n"),
        _ => String::new(),
    }
}

/// Fullständigt namn i en zon: `@` blir zonen själv, ett namn som redan
/// slutar på zonen eller med punkt lämnas, annars läggs zonen efter.
fn fqdn(name: &str, zone: &str) -> String {
    let raw = name.trim();
    let n = raw.trim_end_matches('.');
    if n.is_empty() || n == "@" {
        return zone.to_string();
    }
    let lower = n.to_ascii_lowercase();
    let z = zone.to_ascii_lowercase();
    if raw.ends_with('.') || lower == z || lower.ends_with(&format!(".{z}")) {
        n.to_string()
    } else {
        format!("{n}.{zone}")
    }
}

/// Namnet som det skrivs i en Bind9-zonfil. `www.example.se` blir `www` (allt
/// i zonen är relativt), ett namn som slutar med punkt lämnas.
fn bind_name(name: &str, zone: &str) -> String {
    let n = name.trim();
    if n.is_empty() || n == "@" {
        return "@".into();
    }
    if n.ends_with('.') {
        return n.to_string();
    }
    let lower = n.to_ascii_lowercase();
    let z = zone.to_ascii_lowercase();
    if lower == z {
        return "@".into();
    }
    match lower.strip_suffix(&format!(".{z}")) {
        Some(prefix) => n[..prefix.len()].to_string(),
        None => n.to_string(),
    }
}

/// Ett målnamn i en zonfil. Ett namn med punkt i blir fullständigt.
fn bind_target(value: &str) -> String {
    let v = value.trim();
    if v.ends_with('.') || !v.contains('.') {
        v.to_string()
    } else {
        format!("{v}.")
    }
}

/// Zonfilen för `zone`, med SOA, NS och posterna. `addr` blir `ns`-posten.
pub fn zone_file(zone: &Zone, addr: &str) -> String {
    let z = zone_name(&zone.name);
    let mut s = format!(
        "$TTL 300\n\
         @ IN SOA ns.{z}. hostmaster.{z}. (\n\
         \x20   1 3600 600 86400 300 )\n\
         @ IN NS ns.{z}.\n"
    );
    match addr.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => s.push_str(&format!("ns IN A {a}\n")),
        Ok(IpAddr::V6(a)) => s.push_str(&format!("ns IN AAAA {a}\n")),
        Err(_) => {}
    }
    for r in &zone.records {
        if !safe_name(&r.name) || !safe_value(&r.value) {
            continue;
        }
        let name = bind_name(&r.name, z);
        let value = r.value.trim();
        match r.kind {
            DnsRecordKind::A if value.parse::<Ipv4Addr>().is_ok() => {
                s.push_str(&format!("{name} IN A {value}\n"));
            }
            DnsRecordKind::Aaaa if value.parse::<Ipv6Addr>().is_ok() => {
                s.push_str(&format!("{name} IN AAAA {value}\n"));
            }
            DnsRecordKind::Cname => {
                s.push_str(&format!("{name} IN CNAME {}\n", bind_target(value)));
            }
            DnsRecordKind::Mx => {
                s.push_str(&format!("{name} IN MX {} {}\n", r.priority, bind_target(value)));
            }
            DnsRecordKind::Ptr => {
                s.push_str(&format!("{name} IN PTR {}\n", bind_target(value)));
            }
            _ => {}
        }
    }
    s
}

/// argv (utan `ip netns exec`, som planen lägger till) som skriver
/// konfigurationen och zonfilerna, och kopierar `named` för Bind9.
pub fn setup_argv(n: &Node, index: usize, addr: &str) -> Vec<String> {
    let p = services::paths(&n.name, index);
    let s = &n.ns.services[index];
    let mut a: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        p.dir.clone(),
        s.engine.program().to_string(),
        services::base64(&config_with(n, index, addr)),
    ]
    .to_vec();
    if s.engine == ServiceEngine::Bind9 {
        for z in zones(s) {
            a.push(zone_file_name(&z.name));
            a.push(services::base64(&zone_file(z, addr)));
        }
    }
    a
}

/// argv (utan `ip netns exec`) som startar DNS-servern. Bind9 startas som
/// kopian i tjänstekatalogen (se modulens inledning), dnsmasq som vanligt.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = services::paths(&n.name, index);
    match n.ns.services[index].engine {
        ServiceEngine::Bind9 => vec![format!("{}/{}", p.dir, NAMED_COPY), "-c".to_string(), p.conf],
        ServiceEngine::Dnsmasq => vec![
            "dnsmasq".to_string(),
            format!("--conf-file={}", p.conf),
            format!("--pid-file={}", p.pid),
            format!("--log-facility={}", p.log),
        ],
        ServiceEngine::Nginx | ServiceEngine::Apache => Vec::new(),
    }
}

/// Varningar för en DNS-tjänst, på svenska. Tomt = inget att varna för.
pub fn problems(n: &Node, index: usize, addr: Option<&str>) -> Vec<String> {
    let s = &n.ns.services[index];
    let who = format!("DNS-servern ({}) i {}", s.engine.label(), n.name);
    let mut v = Vec::new();
    if addr.is_none() {
        v.push(format!(
            "{who} har ingen adress att lyssna på. Ge enheten en adress."
        ));
    }
    if !s.listen.trim().is_empty() && s.listen.trim().parse::<IpAddr>().is_err() {
        v.push(format!(
            "{who}: den lyssnande adressen \"{}\" är ingen giltig IP-adress.",
            s.listen.trim()
        ));
    }
    for f in &s.forwarders {
        if f.trim().parse::<IpAddr>().is_err() {
            v.push(format!(
                "{who}: vidarebefordran \"{}\" är ingen giltig IP-adress.",
                f.trim()
            ));
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for z in &s.zones {
        let name = zone_name(&z.name).to_ascii_lowercase();
        if !zone_name_ok(&z.name) {
            v.push(format!(
                "{who}: zonen \"{}\" är inget giltigt zonnamn.",
                z.name.trim()
            ));
            continue;
        }
        if seen.contains(&name) {
            v.push(format!(
                "{who}: zonen {} finns med två gånger.",
                zone_name(&z.name)
            ));
        } else {
            seen.push(name);
        }
        if z.records.is_empty() {
            v.push(format!(
                "{who}: zonen {} har inga poster. Lägg till minst en post.",
                zone_name(&z.name)
            ));
        }
        for r in &z.records {
            let what = format!("{} {} i {}", r.kind.label(), r.name.trim(), zone_name(&z.name));
            match r.kind {
                DnsRecordKind::A if r.value.trim().parse::<Ipv4Addr>().is_err() => {
                    v.push(format!("{who}: posten {what} har ingen giltig IPv4-adress."));
                }
                DnsRecordKind::Aaaa if r.value.trim().parse::<Ipv6Addr>().is_err() => {
                    v.push(format!("{who}: posten {what} har ingen giltig IPv6-adress."));
                }
                DnsRecordKind::Cname | DnsRecordKind::Mx | DnsRecordKind::Ptr
                    if r.value.trim().is_empty() =>
                {
                    v.push(format!("{who}: posten {what} saknar ett mål."));
                }
                DnsRecordKind::Cname | DnsRecordKind::Mx | DnsRecordKind::Ptr if !safe_value(&r.value) => {
                    v.push(format!("{who}: posten {what} har ett ogiltigt mål."));
                }
                _ if !safe_name(&r.name) => {
                    v.push(format!("{who}: posten {what} har ett ogiltigt namn."));
                }
                _ => {}
            }
        }
    }
    v
}

/// Sökvägen till `named`-kopian i tjänstekatalogen.
pub fn named_path(n: &Node, index: usize) -> String {
    format!("{}/{}", services::paths(&n.name, index).dir, NAMED_COPY)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "dns1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine,
            listen: "10.66.0.1".into(),
            forwarders: vec!["10.66.0.53".into()],
            zones: vec![Zone {
                name: "example.se".into(),
                records: vec![
                    DnsRecord {
                        kind: DnsRecordKind::A,
                        name: "www".into(),
                        value: "10.66.0.10".into(),
                        ..DnsRecord::default()
                    },
                    DnsRecord {
                        kind: DnsRecordKind::Aaaa,
                        name: "v6".into(),
                        value: "fd00::10".into(),
                        ..DnsRecord::default()
                    },
                    DnsRecord {
                        kind: DnsRecordKind::Cname,
                        name: "alias".into(),
                        value: "www.example.se".into(),
                        ..DnsRecord::default()
                    },
                    DnsRecord {
                        kind: DnsRecordKind::Mx,
                        name: "@".into(),
                        value: "mail.example.se".into(),
                        priority: 10,
                    },
                    DnsRecord {
                        kind: DnsRecordKind::Ptr,
                        name: "10".into(),
                        value: "www.example.se".into(),
                        ..DnsRecord::default()
                    },
                ],
            }],
            ..Service::default()
        }];
        n
    }

    #[test]
    fn zonnamn_och_filer() {
        assert!(zone_name_ok("example.se"));
        assert!(zone_name_ok("Example.SE."));
        assert!(!zone_name_ok(""));
        assert!(!zone_name_ok("ex/empel"));
        assert_eq!(zone_name("Example.SE."), "Example.SE");
        assert_eq!(zone_file_name("Example.SE."), "db.example.se");
        assert!(zone_file_ok("db.example.se"));
        assert!(!zone_file_ok("../x") && !zone_file_ok("x/y") && !zone_file_ok("X"));
        assert!(conf_path_ok("/run/natlabb/svc/dns1/s0/service.conf"));
        assert!(!conf_path_ok("/etc/service.conf"));
        assert!(named_path_ok("/run/natlabb/svc/dns1/s0/named"));
        assert!(!named_path_ok("/usr/sbin/named"));
    }

    #[test]
    fn bind9_konfigurationen() {
        let n = node(ServiceEngine::Bind9);
        let p = services::paths("dns1", 0);
        let c = config(&n, 0);
        assert!(c.contains(&format!("directory \"{}\";", p.dir)));
        assert!(c.contains(&format!("pid-file \"{}\";", p.pid)));
        assert!(c.contains("listen-on port 53 { 10.66.0.1; };"));
        assert!(c.contains("listen-on-v6 port 53 { none; };"));
        assert!(c.contains("forward only;") && c.contains("forwarders {\n        10.66.0.53;\n"));
        assert!(c.contains("recursion yes;"));
        assert!(c.contains(&format!("file \"{}\";", p.log)));
        assert!(c.contains("zone \"example.se.\" { type master;"));
        // Zonfilen har SOA, NS och alla poster.
        let z = &n.ns.services[0].zones[0];
        let f = zone_file(z, "10.66.0.1");
        assert!(f.contains("@ IN SOA ns.example.se. hostmaster.example.se."));
        assert!(f.contains("@ IN NS ns.example.se."));
        assert!(f.contains("ns IN A 10.66.0.1"));
        assert!(f.contains("www IN A 10.66.0.10"));
        assert!(f.contains("v6 IN AAAA fd00::10"));
        assert!(f.contains("alias IN CNAME www.example.se."));
        assert!(f.contains("@ IN MX 10 mail.example.se."));
        assert!(f.contains("10 IN PTR www.example.se."));
        // Ett fullständigt namn i zonen skrivs relativt.
        assert_eq!(bind_name("www.example.se", "example.se"), "www");
        assert_eq!(bind_name("example.se", "example.se"), "@");
        assert_eq!(
            bind_name("other.example.org.", "example.se"),
            "other.example.org."
        );
        // Utan vidarebefordran slås rekursion av.
        let mut u = n.clone();
        u.ns.services[0].forwarders.clear();
        assert!(config(&u, 0).contains("recursion no;") && !config(&u, 0).contains("forwarders"));
    }

    #[test]
    fn dnsmasq_konfigurationen() {
        let n = node(ServiceEngine::Dnsmasq);
        let c = config(&n, 0);
        assert!(c.starts_with("# DNS-server på dns1\nport=53\n"));
        assert!(c.contains("no-resolv") && c.contains("no-hosts") && c.contains("no-poll"));
        assert!(c.contains("user=root") && c.contains("group=root"));
        assert!(c.contains("listen-address=10.66.0.1"));
        assert!(c.contains("server=10.66.0.53"));
        assert!(c.contains("host-record=www.example.se,10.66.0.10"));
        assert!(c.contains("host-record=v6.example.se,,fd00::10"));
        assert!(c.contains("cname=alias.example.se,www.example.se"));
        assert!(c.contains("mx-host=example.se,mail.example.se,10"));
        assert!(c.contains("ptr-record=10.example.se,www.example.se"));
        assert!(!c.contains("dhcp"));
        // Namnet blir fullständigt när zonen läggs efter.
        assert_eq!(fqdn("@", "example.se"), "example.se");
        assert_eq!(fqdn("www.example.se", "example.se"), "www.example.se");
        assert_eq!(fqdn("www", "example.se"), "www.example.se");
        assert_eq!(fqdn("www.", "example.se"), "www");
    }

    #[test]
    fn skriptet_och_starten() {
        let n = node(ServiceEngine::Bind9);
        let p = services::paths("dns1", 0);
        let a = setup_argv(&n, 0, "10.66.0.1");
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), "natlabb-dns"]);
        assert_eq!(a[4], p.dir);
        assert_eq!(a[5], "named");
        // Konfigurationen och zonfilen är base64.
        for x in &a[6..] {
            if x == "db.example.se" {
                continue;
            }
            assert!(
                x.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')),
                "{x}"
            );
        }
        let s = start_argv(&n, 0);
        assert_eq!(s[0], "/run/natlabb/svc/dns1/s0/named");
        assert_eq!(s[1], "-c");
        assert_eq!(s[2], p.conf);

        let d = node(ServiceEngine::Dnsmasq);
        let s = start_argv(&d, 0);
        assert_eq!(s[0], "dnsmasq");
        assert!(s.contains(&format!("--conf-file={}", p.conf)));
        assert!(s.contains(&format!("--pid-file={}", p.pid)));
        assert!(s.contains(&format!("--log-facility={}", p.log)));
        assert!(
            setup_argv(&d, 0, "10.66.0.1")[5..]
                .iter()
                .all(|x| x != "db.example.se")
        );
    }

    #[test]
    fn varningarna() {
        let n = node(ServiceEngine::Bind9);
        assert!(problems(&n, 0, Some("10.66.0.1")).is_empty());
        let mut bad = n.clone();
        bad.ns.services[0].listen = "inte en adress".into();
        bad.ns.services[0].forwarders = vec!["nonsens".into()];
        bad.ns.services[0].zones[0].name = "fel/namn".into();
        let v = problems(&bad, 0, Some("10.66.0.1")).join(" ");
        assert!(v.contains("lyssnande adressen") && v.contains("vidarebefordran"));
        assert!(v.contains("inget giltigt zonnamn"));
        // Utan adress och utan lyssnande adress varnas det.
        let mut noaddr = n.clone();
        noaddr.ns.services[0].listen.clear();
        let v = problems(&noaddr, 0, None).join(" ");
        assert!(v.contains("ingen adress att lyssna på"));
        // En A-post med fel värde och en tom CNAME varnas.
        let mut r = n.clone();
        r.ns.services[0].zones[0].records = vec![
            DnsRecord {
                kind: DnsRecordKind::A,
                name: "x".into(),
                value: "inte-en-adress".into(),
                ..DnsRecord::default()
            },
            DnsRecord {
                kind: DnsRecordKind::Cname,
                name: "y".into(),
                value: String::new(),
                ..DnsRecord::default()
            },
        ];
        let v = problems(&r, 0, Some("10.66.0.1")).join(" ");
        assert!(v.contains("ingen giltig IPv4-adress") && v.contains("saknar ett mål"));
        // Två zoner med samma namn varnas.
        let mut d = n.clone();
        let z = d.ns.services[0].zones[0].clone();
        d.ns.services[0].zones.push(z);
        assert!(
            problems(&d, 0, Some("10.66.0.1"))
                .join(" ")
                .contains("finns med två gånger")
        );
    }
}
