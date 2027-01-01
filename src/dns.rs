//! DNS-server i labben: Bind9 och dnsmasq.
//!
//! En DNS-tjänst är en vanlig L3-nod med `ns.services`, som webbservern i
//! `crate::services`. Nätlabb skriver konfigurationen i tjänstens katalog och
//! startar värdens eget program inuti nodens namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/      dnsmasq
//! /var/cache/bind/natlabb/<nod>/s<nummer>/  Bind9 (se nedan)
//!     service.conf      named.conf eller dnsmasq.conf
//!     zones/<zon>.zone  en zonfil per zon (bara Bind9)
//!     service.pid       pid-filen som stoppet och liveinfon läser
//!     error.log         loggraderna liveinfon visar (bara Bind9)
//! ```
//!
//! Bind9 körs direkt som `/usr/sbin/named`, inte som en kopia. Ubuntus
//! AppArmor-profil för `/usr/sbin/named` tillåter bara läsning och skrivning
//! under `/etc/bind`, `/var/lib/bind` och `/var/cache/bind`, så dess
//! konfiguration, zoner, pid-fil, session-nyckel och logg ligger i
//! `/var/cache/bind/natlabb/` (se `crate::services::BIND_DIR`). dnsmasq har
//! ingen profil och skriver i `/run/natlabb/svc` som förut.
//!
//! Zonnamn, postnamn och adresser kontrolleras innan de skrivs. En labbfil
//! kan därför inte smyga in egna rader i konfigurationen: en post som inte är
//! välformad lämnas bort.

use crate::model::{DnsRecordKind, Node, Service, ServiceEngine, ServiceKind, Topology, Zone};
use std::net::IpAddr;

/// `$0` i det fasta skalskriptet, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-dns";

/// `$0` i skriptet som skriver nodens egen `resolv.conf`.
pub const RESOLV_NAME: &str = "natlabb-resolv";

/// Bind9:s program. Det körs direkt: AppArmors profil för `named` gäller för
/// just den sökvägen, och en kopia i tjänstekatalogen fick köras utan profil.
pub const BIND9_PROGRAM: &str = "/usr/sbin/named";

/// Katalogen en DNS-tjänst skriver i: `BIND_DIR` för Bind9 (se
/// `crate::services`), annars tjänstekatalogen under `RUN_DIR`.
pub fn dir_ok(d: &str) -> bool {
    crate::services::dir_ok(d) || crate::services::bind_dir_ok(d)
}

/// Filerna för DNS-tjänst `index` på `n`.
fn paths(n: &Node, index: usize) -> crate::services::Paths {
    crate::services::paths_of(&n.name, &n.ns.services[index], index)
}

/// Zonens namn utan avslutande punkt, om det är välformat.
fn zone_name(z: &Zone) -> Option<String> {
    let n = z.name.trim_end_matches('.');
    domain_ok(n).then(|| n.to_ascii_lowercase())
}

/// Ett etikett i ett DNS-namn. `*` tillåts som egen etikett (jokertecken).
fn label_ok(l: &str, wildcard: bool) -> bool {
    if l.is_empty() || l.len() > 63 {
        return false;
    }
    if wildcard && l == "*" {
        return true;
    }
    !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Ett postnamn: ett domännamn, `@` för zonen själv eller ett jokertecken.
pub fn name_ok(s: &str) -> bool {
    if s == "@" {
        return true;
    }
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty() && s.len() <= 253 && s.split('.').all(|l| label_ok(l, true))
}

/// Ett zonnamn eller värdnamn: ett domännamn utan `@` och jokertecken.
pub fn domain_ok(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty() && s.len() <= 253 && s.split('.').all(|l| label_ok(l, false))
}

/// Det fullständiga namnet (med avslutande punkt) för `name` i `zone`.
/// `@` betyder zonen själv, och ett namn som redan ligger i zonen lämnas.
pub(crate) fn fqdn(name: &str, zone: &str) -> Option<String> {
    if !name_ok(name) {
        return None;
    }
    if name == "@" {
        return Some(format!("{zone}."));
    }
    let n = name.strip_suffix('.').unwrap_or(name);
    if name.ends_with('.') || n == zone || n.ends_with(&format!(".{zone}")) {
        Some(format!("{n}."))
    } else {
        Some(format!("{n}.{zone}."))
    }
}

/// Adressen om den är välformad och har rätt familj.
fn ip_ok(s: &str, v6: bool) -> bool {
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => !v6,
        Ok(IpAddr::V6(_)) => v6,
        Err(_) => false,
    }
}

/// Zonens postnamn i en zonfil (`@` för zonen själv).
fn owner(name: &str, zone: &str) -> Option<String> {
    let f = fqdn(name, zone)?;
    if f == format!("{zone}.") {
        Some("@".to_string())
    } else {
        Some(f)
    }
}

/// Zonens primära namnserver som ett fullständigt namn.
fn primary(z: &Zone, zone: &str) -> String {
    if z.primary.is_empty() {
        return format!("ns1.{zone}.");
    }
    fqdn(&z.primary, zone).unwrap_or_else(|| format!("ns1.{zone}."))
}

/// SOA-postens e-postadress som ett domännamn.
fn email(z: &Zone, zone: &str) -> String {
    let e = if z.email.is_empty() {
        format!("hostmaster.{zone}")
    } else {
        z.email.replace('@', ".")
    };
    let e = e.trim_end_matches('.');
    if domain_ok(e) {
        format!("{e}.")
    } else {
        format!("hostmaster.{zone}.")
    }
}

/// Zonerna som är välformade, utan dubbletter (första vinner).
fn zones(s: &Service) -> Vec<(&Zone, String)> {
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for z in &s.zones {
        let Some(name) = zone_name(z) else {
            continue;
        };
        if seen.contains(&name) {
            continue;
        }
        seen.push(name.clone());
        out.push((z, name));
    }
    out
}

/// Namnen på tjänstens välformade zoner.
pub fn zone_names(s: &Service) -> Vec<String> {
    zones(s).into_iter().map(|(_, n)| n).collect()
}

/// De välformade vidarebefordrarna.
fn forwarders(s: &Service) -> Vec<String> {
    s.forwarders
        .iter()
        .filter(|a| a.parse::<IpAddr>().is_ok())
        .cloned()
        .collect()
}

/// Den lyssnande adressen, om den är välformad. Tom = alla adresser.
fn listen(s: &Service) -> Option<IpAddr> {
    s.listen.parse::<IpAddr>().ok()
}

/// Porten tjänsten lyssnar på (0 = 53).
fn port(s: &Service) -> u16 {
    if s.port == 0 { s.kind.port() } else { s.port }
}

/// Katalogen för nodens egna filer i `/etc/netns`.
pub fn resolv_dir(node: &str) -> String {
    format!("/etc/netns/{node}")
}

/// Sökvägen till nodens egen `resolv.conf`. `ip netns exec` använder filen
/// i stället för datorns `/etc/resolv.conf` inuti nodens namnrymd.
pub fn resolv_path(node: &str) -> String {
    format!("{}/resolv.conf", resolv_dir(node))
}

/// Det fasta skriptet som skriver nodens `resolv.conf`. Det tar nodens namn
/// och sedan namnservrarnas adresser. Filen ligger under `/etc/netns`, så
/// datorns egen `/etc/resolv.conf` rörs aldrig.
pub fn resolv_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en nods egen resolv.conf.
set -e
n="$1"
shift
case "$n" in
  ""|.|..|*[!A-Za-z0-9_.@:-]*) echo "ogiltigt namn" >&2; exit 1 ;;
esac
d="/etc/netns/$n"
mkdir -p "$d"
f="$d/resolv.conf"
: > "$f"
for a in "$@"; do
    printf 'nameserver %s\n' "$a" >> "$f"
done
"#
}

/// argv (utan `ip netns exec`, som läggs till av planen) som skriver nodens
/// `resolv.conf`. Bara välformade adresser skrivs, och utan dem blir det
/// ingen fil (`None`): då behåller noden den vanliga `/etc/resolv.conf`.
pub fn resolv_argv(node: &str, servers: &[String]) -> Option<Vec<String>> {
    let addrs: Vec<&str> = servers
        .iter()
        .map(|s| s.trim())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .collect();
    if addrs.is_empty() {
        return None;
    }
    let mut v: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        resolv_script().into(),
        RESOLV_NAME.into(),
        node.to_string(),
    ];
    v.extend(addrs.into_iter().map(String::from));
    Some(v)
}

/// Namnet skriptet för sökdomänen får som `$0`.
pub const SEARCH_NAME: &str = "natlabb-resolv-search";

/// Lägger `search DOMÄN` sist i den `resolv.conf` som [`resolv_script`] skrev.
pub fn search_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: lägger sökdomänen i en nods egen resolv.conf.
set -e
case "$1" in
  ""|.|..|*[!A-Za-z0-9_.@:-]*) echo "ogiltigt namn" >&2; exit 1 ;;
esac
printf 'search %s\n' "$2" >> "/etc/netns/$1/resolv.conf"
"#
}

/// argv för `ip domain-name`. Utan namnservrar finns det ingen egen
/// `resolv.conf` att skriva i.
pub fn search_argv(node: &str, servers: &[String], domain: &str) -> Option<Vec<String>> {
    resolv_argv(node, servers)?;
    domain_ok(domain).then(|| {
        ["sh", "-c", search_script(), SEARCH_NAME, node, domain]
            .map(String::from)
            .to_vec()
    })
}

/// argv som tar bort nodens egen `resolv.conf` (ignorera fel).
pub fn resolv_rm_argv(node: &str) -> Vec<String> {
    ["rm", "-f", &resolv_path(node)].map(String::from).to_vec()
}

/// Adressen till labbets DNS-server: den första noden med en DNS-tjänst, helst
/// tjänstens lyssnande adress, annars nodens första adress. DHCP-servern
/// föreslår den när dess egen DNS-lista är tom.
pub fn lab_server_addr(t: &Topology) -> Option<String> {
    for n in t.nodes.iter().filter(|n| n.creates_netns()) {
        let mut has = false;
        for s in
            n.ns.services
                .iter()
                .filter(|s| s.kind == ServiceKind::Dns && s.engine.kind() == ServiceKind::Dns)
        {
            has = true;
            if let Ok(a) = s.listen.trim().parse::<IpAddr>()
                && !a.is_unspecified()
            {
                return Some(a.to_string());
            }
        }
        if has && let Some(a) = crate::services::node_addr(t, n) {
            return Some(a);
        }
    }
    None
}

/// Problem i tjänstens zoner, poster, vidarebefordran och lyssnande adress.
/// `validate` visar dem som varningar: det som inte är välformat lämnas bort.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for z in &s.zones {
        let Some(name) = zone_name(z) else {
            out.push(format!(
                "Zonen \"{}\" är inte ett giltigt domännamn, så den lämnas bort.",
                z.name
            ));
            continue;
        };
        if seen.contains(&name) {
            out.push(format!(
                "Zonen \"{name}\" finns flera gånger, så bara den första används."
            ));
            continue;
        }
        seen.push(name.clone());
        for r in &z.records {
            if !name_ok(&r.name) {
                out.push(format!(
                    "Posten \"{}\" i zonen {name} har ett ogiltigt namn, så den lämnas bort.",
                    r.name
                ));
                continue;
            }
            let ok = match r.kind {
                DnsRecordKind::A => ip_ok(&r.value, false),
                DnsRecordKind::Aaaa => ip_ok(&r.value, true),
                _ => fqdn(&r.value, &name).is_some(),
            };
            if !ok {
                out.push(format!(
                    "Posten \"{}\" i zonen {name} har ett ogiltigt värde för {}, så den lämnas bort.",
                    r.name,
                    r.kind.label()
                ));
            }
        }
    }
    for f in &s.forwarders {
        if f.parse::<IpAddr>().is_err() {
            out.push(format!(
                "\"{f}\" är inte en giltig adress, så den används inte som vidarebefordran."
            ));
        }
    }
    if !s.listen.is_empty() && listen(s).is_none() {
        out.push(format!(
            "\"{}\" är inte en giltig adress att lyssna på, så servern lyssnar på alla adresser.",
            s.listen
        ));
    }
    out
}

/// Har zonen redan en giltig A- eller AAAA-post för `owner`?
fn has_address(z: &Zone, zone: &str, owner_name: &str) -> bool {
    z.records.iter().any(|r| {
        let same = fqdn(&r.name, zone).as_deref() == Some(owner_name);
        same && match r.kind {
            DnsRecordKind::A => ip_ok(&r.value, false),
            DnsRecordKind::Aaaa => ip_ok(&r.value, true),
            _ => false,
        }
    })
}

/// Zonfilens SOA, NS och posterna. Bind9 laddar inte zonen utan en adress
/// till den primära namnservern, så en sådan läggs till när posterna saknar
/// den. Den lyssnande adressen används; utan den blir det `127.0.0.1`.
pub fn zone_file(z: &Zone, zone: &str, listen: Option<IpAddr>) -> String {
    let ns = primary(z, zone);
    let mut out = format!(
        "$TTL 3600\n\
         @   IN SOA {ns} {mail} (\n\
         \x20       1       ; serial\n\
         \x20       3600    ; refresh\n\
         \x20       900     ; retry\n\
         \x20       1209600 ; expire\n\
         \x20       300 )   ; minimum\n\
         \x20   IN NS {ns}\n",
        ns = ns,
        mail = email(z, zone)
    );
    if !has_address(z, zone, &ns) {
        let (kind, addr) = match listen {
            Some(IpAddr::V4(a)) => ("A", a.to_string()),
            Some(IpAddr::V6(a)) => ("AAAA", a.to_string()),
            None => ("A", "127.0.0.1".to_string()),
        };
        out.push_str(&format!("{ns} IN {kind} {addr}\n"));
    }
    for r in &z.records {
        let Some(owner) = owner(&r.name, zone) else {
            continue;
        };
        let line = match r.kind {
            DnsRecordKind::A if ip_ok(&r.value, false) => {
                format!("{owner} IN A {}\n", r.value)
            }
            DnsRecordKind::Aaaa if ip_ok(&r.value, true) => {
                format!("{owner} IN AAAA {}\n", r.value)
            }
            DnsRecordKind::Cname => match fqdn(&r.value, zone) {
                Some(t) => format!("{owner} IN CNAME {t}\n"),
                None => continue,
            },
            DnsRecordKind::Mx => match fqdn(&r.value, zone) {
                Some(t) => {
                    let p = if r.priority == 0 { 10 } else { r.priority };
                    format!("{owner} IN MX {p} {t}\n")
                }
                None => continue,
            },
            DnsRecordKind::Ptr => match fqdn(&r.value, zone) {
                Some(t) => format!("{owner} IN PTR {t}\n"),
                None => continue,
            },
            _ => continue,
        };
        out.push_str(&line);
    }
    out
}

/// `listen-on`-raderna för DoT och DoH, indragna som i `options`.
fn tls_listen(s: &Service, v4: &str, v6: &str) -> String {
    let c = crate::kryptdns::tls_of(s);
    let mut o = String::new();
    let mut add = |port: u16, http: &str| {
        for (kind, addr) in [("listen-on", v4), ("listen-on-v6", v6)] {
            o.push_str(&format!(
                "    {kind} port {port} tls natlabb{http} {{ {addr}; }};\n"
            ));
        }
    };
    if c.dot {
        add(crate::kryptdns::DOT_PORT, "");
    }
    if c.doh {
        add(crate::kryptdns::doh_port(&c), " http natlabb-doh");
    }
    o
}

/// named.conf för Bind9.
fn named_conf(n: &Node, index: usize) -> String {
    let p = paths(n, index);
    let s = &n.ns.services[index];
    let port = port(s);
    // Bind9 lyssnar på alla adresser om ingen är angiven. En IPv4-adress
    // stänger av IPv6 och tvärtom, så bara den valda familjen svarar.
    let (v4, v6) = match listen(s) {
        Some(IpAddr::V4(a)) => (a.to_string(), "none".to_string()),
        Some(IpAddr::V6(a)) => ("none".to_string(), a.to_string()),
        None => ("any".to_string(), "any".to_string()),
    };
    let mut out = format!(
        "// Nätlabb: named.conf för {node}\n\
         options {{\n\
         \x20   directory \"{dir}\";\n\
         \x20   pid-file \"{pid}\";\n\
         \x20   session-keyfile \"{dir}/session.key\";\n\
         \x20   managed-keys-directory \"{dir}\";\n\
         \x20   dump-file \"{dir}/cache_dump.db\";\n\
         \x20   statistics-file \"{dir}/named.stats\";\n\
         \x20   memstatistics-file \"{dir}/named.memstats\";\n\
         \x20   recursing-file \"{dir}/named.recursing\";\n\
         \x20   secroots-file \"{dir}/named.secroots\";\n\
         \x20   listen-on port {port} {{ {v4}; }};\n\
         \x20   listen-on-v6 port {port} {{ {v6}; }};\n\
         {encrypted}\
         \x20   allow-query {{ any; }};\n\
         \x20   recursion yes;\n\
         \x20   dnssec-validation {validation};\n",
        node = n.name,
        dir = p.dir,
        pid = p.pid,
        port = port,
        v4 = v4,
        v6 = v6,
        encrypted = tls_listen(s, &v4, &v6),
        validation = if s.dnssec_validate { "yes" } else { "no" }
    );
    let dns64 = Some(s.dns64.as_str()).filter(|p| !p.trim().is_empty());
    out.push_str(&crate::nat64::dns64_conf(dns64));
    let fwd = forwarders(s);
    if !fwd.is_empty() {
        out.push_str(&format!("    forwarders {{ {}; }};\n", fwd.join("; ")));
    }
    let tls = crate::kryptdns::tls_of(s);
    if tls.canary {
        out.push_str(
            "    response-policy { zone \"natlabb.canary\"; } qname-wait-recurse no break-dnssec yes;\n",
        );
    }
    out.push_str("};\n");
    if tls.canary {
        out.push_str(&format!(
            "zone \"natlabb.canary\" {{\n\
             \x20   type master;\n\
             \x20   file \"{}/{}\";\n\
             \x20   allow-query {{ none; }};\n\
             }};\n",
            p.dir,
            crate::kryptdns::CANARY_FILE
        ));
    }
    if crate::kryptdns::serves_tls(s) {
        out.push_str(&format!(
            "tls natlabb {{\n\
             \x20   cert-file \"{d}/tls/web.pem\";\n\
             \x20   key-file \"{d}/tls/web.key\";\n\
             }};\n",
            d = p.dir
        ));
        if tls.doh {
            out.push_str(&format!(
                "http natlabb-doh {{\n    endpoints {{ \"{}\"; }};\n}};\n",
                crate::kryptdns::DOH_PATH
            ));
        }
    }
    out.push_str(&format!(
        "logging {{\n\
         \x20   channel default_log {{\n\
         \x20       file \"{error}\";\n\
         \x20       severity info;\n\
         \x20       print-time yes;\n\
         \x20   }};\n\
         \x20   category default {{ default_log; }};\n\
         }};\n",
        error = p.error
    ));
    // Signerade zoner laddas ur filen som `crate::dnssec` skriver.
    let signed = if s.dnssec_sign { ".signed" } else { "" };
    for (_, name) in zones(s) {
        out.push_str(&format!(
            "zone \"{name}\" {{\n\
             \x20   type master;\n\
             \x20   file \"{dir}/zones/{name}.zone{signed}\";\n\
             }};\n",
            name = name,
            dir = p.dir
        ));
    }
    // Tillitsankarna och forward-zonerna skrivs av DNSSEC-skriptet.
    if s.dnssec_validate {
        out.push_str(&format!("include \"{}/{}\";\n", p.dir, crate::dnssec::CONF_FILE));
    }
    out
}

/// dnsmasq.conf för dnsmasq. dnsmasq tar hand om SOA och NS själv när
/// zonen är en `auth-zone`, och posterna skrivs som egna rader.
fn dnsmasq_conf(n: &Node, index: usize) -> String {
    let p = paths(n, index);
    let s = &n.ns.services[index];
    let mut out = format!(
        "# Nätlabb: dnsmasq.conf för {node}\n\
         port={port}\n\
         no-resolv\n\
         no-hosts\n\
         user=root\n\
         pid-file={pid}\n\
         log-facility={dir}/dnsmasq.log\n",
        node = n.name,
        port = port(s),
        pid = p.pid,
        dir = p.dir
    );
    let lis = listen(s);
    if let Some(a) = lis {
        out.push_str(&format!("listen-address={a}\nbind-interfaces\n"));
    }
    for f in forwarders(s) {
        out.push_str(&format!("server={f}\n"));
    }
    if crate::kryptdns::tls_of(s).canary {
        out.push_str(&format!("local=/{}/\n", crate::kryptdns::CANARY));
    }
    // dnsmasq svarar ur sin egen konfiguration och frågar aldrig vidare
    // inom zonen. Den kan bara vara auktoritativ för en zon per process, så
    // SOA och NS skrivs bara av Bind9; posterna nedan svarar den ändå på.
    for (z, zone) in zones(s) {
        out.push_str(&format!("local=/{zone}/\n"));
        for r in &z.records {
            let Some(name) = fqdn(&r.name, &zone) else {
                continue;
            };
            let name = name.trim_end_matches('.');
            let line = match r.kind {
                DnsRecordKind::A if ip_ok(&r.value, false) => {
                    format!("host-record={name},{}", r.value)
                }
                DnsRecordKind::Aaaa if ip_ok(&r.value, true) => {
                    format!("host-record={name},{}", r.value)
                }
                DnsRecordKind::Cname => match fqdn(&r.value, &zone) {
                    Some(t) => format!("cname={name},{}", t.trim_end_matches('.')),
                    None => continue,
                },
                DnsRecordKind::Mx => match fqdn(&r.value, &zone) {
                    Some(t) => {
                        let p = if r.priority == 0 { 10 } else { r.priority };
                        format!("mx-host={name},{},{}", t.trim_end_matches('.'), p)
                    }
                    None => continue,
                },
                DnsRecordKind::Ptr => match fqdn(&r.value, &zone) {
                    Some(t) => format!("ptr-record={name},{}", t.trim_end_matches('.')),
                    None => continue,
                },
                _ => continue,
            };
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Konfigurationen för DNS-tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Bind9 => named_conf(n, index),
        ServiceEngine::Dnsmasq => dnsmasq_conf(n, index),
        _ => String::new(),
    }
}

/// Filerna skriptet skriver: konfigurationen och, för Bind9, en zonfil per zon.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let mut v = vec![("service.conf".to_string(), config(n, index))];
    if s.engine == ServiceEngine::Bind9 {
        for (z, name) in zones(s) {
            v.push((format!("zones/{name}.zone"), zone_file(z, &name, listen(s))));
        }
        if crate::kryptdns::tls_of(s).canary {
            // `CNAME .` i en svarspolicy betyder NXDOMAIN.
            v.push((
                crate::kryptdns::CANARY_FILE.to_string(),
                format!(
                    "$TTL 60\n@ IN SOA localhost. admin.localhost. 1 60 60 60 60\n@ IN NS localhost.\n{} CNAME .\n",
                    crate::kryptdns::CANARY
                ),
            ));
        }
    }
    v
}

/// Det fasta skalskriptet. Det tar tjänstekatalogen och sedan par av
/// filnamn och base64-kodat innehåll.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en DNS-servers konfiguration och zonfiler.
set -e
d="$1"
mkdir -p "$d/zones"
shift
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    shift 2
done
"#
}

/// argv (utan `ip netns exec`, som planen lägger till) som skriver
/// konfigurationen och zonfilerna.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let p = paths(n, index);
    let mut v: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        p.dir,
    ];
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// argv (utan `ip netns exec`) som startar DNS-servern. Bind9 kör
/// `/usr/sbin/named` direkt (AppArmors profil gäller den sökvägen) som root
/// inuti namnrymden; dnsmasq får pid-filen med `-x`, så att stoppet hittar den.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = paths(n, index);
    match n.ns.services[index].engine {
        ServiceEngine::Bind9 => vec![
            BIND9_PROGRAM.into(),
            "-c".into(),
            p.conf,
            "-u".into(),
            "root".into(),
        ],
        ServiceEngine::Dnsmasq => vec!["dnsmasq".into(), "-C".into(), p.conf, "-x".into(), p.pid],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsRecord, NodeKind, ServiceKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "dns1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine,
            listen: "10.0.0.53".into(),
            forwarders: vec!["10.0.0.1".into(), "inte-en-adress".into()],
            ..Service::default()
        }];
        n
    }

    fn record(kind: DnsRecordKind, name: &str, value: &str) -> DnsRecord {
        DnsRecord {
            kind,
            name: name.into(),
            value: value.into(),
            priority: 0,
        }
    }

    #[test]
    fn namn_och_adresser_kontrolleras() {
        assert!(name_ok("www.exempel.se") && name_ok("@") && name_ok("*.exempel.se"));
        assert!(!name_ok("www exempel") && !name_ok("a..b") && !name_ok("-a.b"));
        assert!(!name_ok("www;zone") && !name_ok("x\ny"));
        assert!(domain_ok("exempel.se") && !domain_ok("@") && !domain_ok("*.se"));
        assert!(ip_ok("10.0.0.1", false) && !ip_ok("fd00::1", false));
        assert!(ip_ok("fd00::1", true) && !ip_ok("10.0.0.1", true));
        assert_eq!(fqdn("www", "exempel.se").as_deref(), Some("www.exempel.se."));
        assert_eq!(fqdn("@", "exempel.se").as_deref(), Some("exempel.se."));
        assert_eq!(
            fqdn("www.exempel.se", "exempel.se").as_deref(),
            Some("www.exempel.se.")
        );
    }

    #[test]
    fn problem_i_zoner_poster_och_adresser() {
        let n = node(ServiceEngine::Bind9);
        let mut clean = n.ns.services[0].clone();
        clean.forwarders.clear();
        assert!(problems(&clean).is_empty());
        let mut s = n.ns.services[0].clone();
        s.zones = vec![
            Zone {
                name: "exempel.se".into(),
                records: vec![
                    record(DnsRecordKind::A, "ont namn", "10.0.0.2"),
                    record(DnsRecordKind::A, "www", "10.0.0.999"),
                    record(DnsRecordKind::Aaaa, "www", "10.0.0.2"),
                    record(DnsRecordKind::Cname, "alias", "ont;namn"),
                ],
                ..Zone::default()
            },
            Zone {
                name: "Exempel.se".into(),
                ..Zone::default()
            },
            Zone {
                name: "ont namn".into(),
                ..Zone::default()
            },
        ];
        s.forwarders = vec!["10.0.0.1".into(), "inte-en-adress".into()];
        s.listen = "inte-en-adress".into();
        let p = problems(&s);
        assert!(
            p.iter()
                .any(|x| x.contains("Posten \"ont namn\"") && x.contains("ogiltigt namn")),
            "{p:?}"
        );
        assert!(
            p.iter()
                .any(|x| x.contains("\"www\"") && x.contains("ogiltigt värde för A"))
        );
        assert!(
            p.iter()
                .any(|x| x.contains("\"www\"") && x.contains("ogiltigt värde för AAAA")),
            "{p:?}"
        );
        assert!(
            p.iter()
                .any(|x| x.contains("\"alias\"") && x.contains("ogiltigt värde"))
        );
        assert!(p.iter().any(|x| x.contains("finns flera gånger")));
        assert!(p.iter().any(|x| x.contains("inte ett giltigt domännamn")));
        assert!(
            p.iter()
                .any(|x| x.contains("inte en giltig adress, så den används inte som vidarebefordran"))
        );
        assert!(
            p.iter()
                .any(|x| x.contains("inte en giltig adress att lyssna på"))
        );
        // En tom lyssnaradress betyder alla adresser och varnar inte.
        s.listen.clear();
        assert!(!problems(&s).iter().any(|x| x.contains("lyssna på")));
    }

    #[test]
    fn nodens_resolv_conf() {
        let a = resolv_argv(
            "pc1",
            &[
                "10.0.0.53".into(),
                "fd00::53".into(),
                "inte-en-adress".into(),
                " ".into(),
            ],
        )
        .unwrap();
        assert_eq!(&a[..5], ["sh", "-c", resolv_script(), RESOLV_NAME, "pc1"]);
        assert_eq!(&a[5..], ["10.0.0.53", "fd00::53"]);
        // Utan välformade adresser blir det ingen fil.
        assert!(resolv_argv("pc1", &["inte-en-adress".into()]).is_none());
        assert!(resolv_argv("pc1", &[]).is_none());
        assert_eq!(resolv_path("pc1"), "/etc/netns/pc1/resolv.conf");
        assert_eq!(
            resolv_rm_argv("pc1"),
            ["rm", "-f", "/etc/netns/pc1/resolv.conf"]
                .map(String::from)
                .to_vec()
        );
        // Skriptet skriver bara under /etc/netns, aldrig datorns egen fil.
        let s = resolv_script();
        assert!(s.contains("d=\"/etc/netns/$n\""));
        assert!(s.contains("mkdir -p \"$d\""));
        assert!(s.contains("nameserver %s"));
        assert!(!s.lines().any(|l| l.trim() == "> /etc/resolv.conf"));
    }

    #[test]
    fn labbets_dns_server() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = "dns1".into();
        t.node_mut(id).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            listen: "10.0.0.53".into(),
            ..Service::default()
        }];
        assert_eq!(lab_server_addr(&t).as_deref(), Some("10.0.0.53"));
        // 0.0.0.0 betyder alla adresser och används inte som namnserver.
        t.node_mut(id).unwrap().ns.services[0].listen = "0.0.0.0".into();
        assert!(lab_server_addr(&t).is_none());
        // Utan lyssnande adress används nodens första adress.
        t.node_mut(id).unwrap().ns.services[0].listen.clear();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let l = t.add_link(sw, id);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.53/24".into()];
        assert_eq!(lab_server_addr(&t).as_deref(), Some("10.0.0.53"));
        // En nod utan DNS-tjänst föreslås inte.
        t.node_mut(id).unwrap().ns.services[0].kind = ServiceKind::Web;
        t.node_mut(id).unwrap().ns.services[0].engine = ServiceEngine::Nginx;
        assert!(lab_server_addr(&t).is_none());
    }

    #[test]
    fn zonfilen_har_soa_ns_och_posterna() {
        let z = Zone {
            name: "exempel.se".into(),
            records: vec![
                record(DnsRecordKind::A, "www", "10.0.0.2"),
                record(DnsRecordKind::Aaaa, "www", "fd00::2"),
                record(DnsRecordKind::Cname, "alias", "www"),
                record(DnsRecordKind::Mx, "@", "mail"),
                record(DnsRecordKind::Ptr, "1.0.0.10", "www"),
                record(DnsRecordKind::A, "fel", "10.0.0.999"),
                record(DnsRecordKind::A, "ont\nnamn", "10.0.0.3"),
            ],
            ..Zone::default()
        };
        let f = zone_file(&z, "exempel.se", None);
        assert!(f.contains("$TTL 3600"));
        assert!(f.contains("@   IN SOA ns1.exempel.se. hostmaster.exempel.se."));
        assert!(f.contains("IN NS ns1.exempel.se."));
        // Bind9 kräver en adress till den primära namnservern.
        assert!(f.contains("ns1.exempel.se. IN A 127.0.0.1"));
        assert!(f.contains("www.exempel.se. IN A 10.0.0.2"));
        assert!(f.contains("www.exempel.se. IN AAAA fd00::2"));
        assert!(f.contains("alias.exempel.se. IN CNAME www.exempel.se."));
        assert!(f.contains("@ IN MX 10 mail.exempel.se."));
        assert!(f.contains("1.0.0.10.exempel.se. IN PTR www.exempel.se."));
        // Felformade poster och namn lämnas bort.
        assert!(!f.contains("10.0.0.999"));
        assert!(!f.contains("ont"));
    }

    #[test]
    fn zoner_utan_dubbletter() {
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![
            Zone {
                name: "Exempel.se".into(),
                ..Zone::default()
            },
            Zone {
                name: "exempel.se".into(),
                ..Zone::default()
            },
            Zone {
                name: "ont namn".into(),
                ..Zone::default()
            },
        ];
        let c = config(&n, 0);
        assert_eq!(c.matches("zone \"").count(), 1);
        assert!(c.contains("zone \"exempel.se\""));
    }

    #[test]
    fn namnserverns_adress_laggs_bara_till_en_gang() {
        let z = Zone {
            name: "exempel.se".into(),
            records: vec![record(DnsRecordKind::A, "ns1", "10.0.0.53")],
            ..Zone::default()
        };
        let f = zone_file(&z, "exempel.se", Some("10.0.0.53".parse().unwrap()));
        assert_eq!(f.matches("ns1.exempel.se. IN A").count(), 1);
        // En IPv6-adress till namnservern blir AAAA.
        let z = Zone {
            name: "exempel.se".into(),
            ..Zone::default()
        };
        let f = zone_file(&z, "exempel.se", Some("fd00::1".parse().unwrap()));
        assert!(f.contains("ns1.exempel.se. IN AAAA fd00::1"));
    }

    #[test]
    fn named_conf_och_zonfilerna() {
        let mut n = node(ServiceEngine::Bind9);
        n.ns.services[0].zones = vec![
            Zone {
                name: "exempel.se".into(),
                primary: "ns.exempel.se".into(),
                email: "admin@exempel.se".into(),
                records: vec![record(DnsRecordKind::A, "www", "10.0.0.2")],
            },
            Zone {
                name: "ont namn".into(),
                ..Zone::default()
            },
        ];
        let c = config(&n, 0);
        let p = paths(&n, 0);
        // Bind9 skriver under /var/cache/bind, som AppArmors profil tillåter.
        assert_eq!(p.dir, "/var/cache/bind/natlabb/dns1/s0");
        assert!(c.contains(&format!("directory \"{}\";", p.dir)));
        assert!(c.contains(&format!("pid-file \"{}\";", p.pid)));
        assert!(c.contains("listen-on port 53 { 10.0.0.53; };"));
        assert!(c.contains("listen-on-v6 port 53 { none; };"));
        assert!(c.contains("forwarders { 10.0.0.1; };"));
        assert!(c.contains("zone \"exempel.se\""));
        assert!(c.contains(&format!("file \"{}/zones/exempel.se.zone\";", p.dir)));
        assert!(!c.contains("ont namn"));
        let fs = files(&n, 0);
        assert_eq!(fs[0].0, "service.conf");
        assert_eq!(fs[1].0, "zones/exempel.se.zone");
        assert!(fs[1].1.contains("ns.exempel.se. admin.exempel.se."));
        // Den lyssnande adressen blir adressen till namnservern.
        assert!(fs[1].1.contains("ns.exempel.se. IN A 10.0.0.53"));
        assert_eq!(fs.len(), 2);
    }

    #[test]
    fn dnsmasq_conf_med_poster() {
        let mut n = node(ServiceEngine::Dnsmasq);
        n.ns.services[0].zones = vec![Zone {
            name: "exempel.se".into(),
            email: "admin@exempel.se".into(),
            records: vec![
                record(DnsRecordKind::A, "www", "10.0.0.2"),
                record(DnsRecordKind::Aaaa, "www", "fd00::2"),
                record(DnsRecordKind::Cname, "alias", "www"),
                record(DnsRecordKind::Mx, "@", "mail"),
                record(DnsRecordKind::Ptr, "1.0.0.10", "www"),
            ],
            ..Zone::default()
        }];
        let c = config(&n, 0);
        let p = crate::services::paths("dns1", 0);
        assert!(c.contains("port=53"));
        assert!(c.contains("no-resolv") && c.contains("no-hosts"));
        assert!(c.contains(&format!("pid-file={}", p.pid)));
        assert!(c.contains("listen-address=10.0.0.53"));
        assert!(c.contains("server=10.0.0.1") && !c.contains("inte-en-adress"));
        // dnsmasq svarar ur den egna konfigurationen i stället för att fråga vidare.
        assert!(c.contains("local=/exempel.se/"));
        assert!(c.contains("host-record=www.exempel.se,10.0.0.2"));
        assert!(c.contains("cname=alias.exempel.se,www.exempel.se"));
        assert!(c.contains("mx-host=exempel.se,mail.exempel.se,10"));
        assert!(c.contains("ptr-record=1.0.0.10.exempel.se,www.exempel.se"));
        // dnsmasq behöver inga zonfiler.
        assert_eq!(files(&n, 0).len(), 1);
    }

    #[test]
    fn skriptet_och_starten() {
        let n = node(ServiceEngine::Bind9);
        let a = setup_argv(&n, 0);
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), "natlabb-dns"]);
        assert_eq!(a[4], "/var/cache/bind/natlabb/dns1/s0");
        // Skriptet kopierar inte längre `named`.
        assert!(!setup_script().contains("cp "));
        assert_eq!(a[5], "service.conf");
        // Bara base64-kodat innehåll efter filnamnen.
        for x in a[6..].iter().step_by(2) {
            assert!(
                x.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        assert!(a[5].ends_with("service.conf"));
        let s = start_argv(&n, 0);
        // Bind9 körs direkt, inte som en kopia i tjänstekatalogen.
        assert_eq!(s[0], "/usr/sbin/named");
        assert_eq!(s[0], BIND9_PROGRAM);
        assert_eq!(&s[1..3], ["-c", "/var/cache/bind/natlabb/dns1/s0/service.conf"]);
        assert_eq!(&s[3..], ["-u", "root"]);
        let mut d = node(ServiceEngine::Dnsmasq);
        d.ns.services[0].listen.clear();
        let s = start_argv(&d, 0);
        assert_eq!(
            s,
            [
                "dnsmasq",
                "-C",
                "/run/natlabb/svc/dns1/s0/service.conf",
                "-x",
                "/run/natlabb/svc/dns1/s0/service.pid"
            ]
            .map(String::from)
            .to_vec()
        );
        let c = config(&d, 0);
        assert!(!c.contains("listen-address"));
        // Felformad lyssnaradress lämnas bort (alla adresser).
        d.ns.services[0].listen = "inte-en-adress".into();
        assert!(!config(&d, 0).contains("listen-address"));
    }
}
