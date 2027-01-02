//! Tjänster i labben: program som körs inuti en nods namnrymd.
//!
//! En tjänst (t.ex. en webbserver) är en vanlig L3-nod med `ns.services`.
//! Nätlabb startar värdens eget program inuti nodens namnrymd
//! (`ip netns exec NOD ...`), precis som DHCP-servern i `crate::dhcp`. Inget
//! i datorns `/etc` rörs och varje instans får egna filer:
//!
//! ```text
//! /run/natlabb/svc/<nod>/<tjänst>/
//!     service.conf   konfigurationen (nginx.conf, apache2.conf, squid.conf ...)
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     access.log     de senaste anropen
//!     error.log      fel och startmeddelanden
//!     www/index.html startsidan med nodens namn och IP
//! ```
//!
//! Konfigurationen och startsidan skickas base64-kodade till ett litet
//! skalskript (`setup_script`) som skriver filerna. Då behöver hjälpprocessen
//! bara tillåta ett fast skript och filer under `RUN_DIR` (se `crate::allow`).
//!
//! Namnrymden har egna portar, så en webbserver på port 80 i labbet krockar
//! aldrig med en webbserver på datorn.
//!
//! DNS-servern (Bind9 och dnsmasq) använder samma start och stopp, men egna
//! filer; se `crate::dns`. Bind9 skriver under `BIND_DIR` i stället, eftersom
//! AppArmors profil för `named` bara tillåter skrivning under `/var/cache/bind`.

use crate::model::{Node, Service, ServiceEngine, ServiceKind, Topology};

/// Mappen (som root) för tjänsternas filer.
pub const RUN_DIR: &str = "/run/natlabb/svc";
/// Mappen ovanför `RUN_DIR`, som tas bort när den blir tom.
pub const RUN_PARENT: &str = "/run/natlabb";
/// Mappen för Bind9:s filer. Ubuntus AppArmor-profil för `/usr/sbin/named`
/// tillåter läsning och skrivning under `/var/cache/bind`, men inte under
/// `RUN_DIR`, så DNS-servern med Bind9 skriver konfiguration, zoner, pid-fil,
/// session-nyckel och logg här.
pub const BIND_DIR: &str = "/var/cache/bind/natlabb";
/// `$0` i skalskriptet, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-service";
/// `$0` i stoppskriptet, så att `allow` känner igen det.
pub const STOP_NAME: &str = "natlabb-stop";

/// Skriptet som stoppar tjänsten och väntar tills processen har gått.
/// Nginx och Apache tar bort sin pid-fil när de stänger ner. Startas en ny
/// process direkt kan den gamla därför ta bort den nya pid-filen, och då går
/// den nya processen inte att stoppa. Väntan gör en omstart säker. En process
/// som inte har gått efter fem sekunder avslutas hårt: annars lever den kvar,
/// håller nodens namnrymd vid liv och nästa bygge stannar.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar tjänsten och väntar tills processen har gått.
# När processen startade. Tomt när den är borta. Pid-filen går inte att lita på:
# många program tar bort den strax innan de avslutas, medan porten är upptagen.
born() { sed -n 's/.*) \([^ZX]\) /\1 /p' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; }
f="$1"
[ -f "$f" ] || exit 0
p=$(head -n 1 "$f" | tr -dc 0-9)
b=$(born "$p")
pkill -F "$f" || true
i=0
while [ -n "$b" ] && [ "$(born "$p")" = "$b" ]; do
    i=$((i + 1))
    if [ "$i" -eq 100 ]; then
        kill -KILL "$p" 2>/dev/null || true
    fi
    if [ "$i" -ge 140 ]; then
        break
    fi
    sleep 0.05
done
exit 0
"#
}

/// Tjänstens port, eller tjänsteslagets standardport (80 eller 53) om den är 0.
/// En VPN-gateway använder motorns port (WireGuard 51820, OpenVPN 1194).
pub fn port(s: &Service) -> u16 {
    if s.kind == ServiceKind::Mqtt {
        return crate::iot::broker::port(s);
    }
    if s.kind == ServiceKind::Vpn {
        return crate::vpn::port(s);
    }
    // Filserverns portar är fasta: klienterna frågar standardporten.
    if s.kind == ServiceKind::Fileserver {
        return s.engine.port();
    }
    if s.port == 0 { s.kind.port() } else { s.port }
}

/// Filerna för tjänst `index` på noden `node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub dir: String,
    pub conf: String,
    pub pid: String,
    pub log: String,
    pub error: String,
    pub www: String,
    pub page: String,
}

/// Katalogen för nodens tjänster (`/run/natlabb/svc/<nod>`).
pub fn node_dir(node: &str) -> String {
    format!("{RUN_DIR}/{node}")
}

/// Katalogen för nodens Bind9-tjänster (`/var/cache/bind/natlabb/<nod>`).
pub fn bind_node_dir(node: &str) -> String {
    format!("{BIND_DIR}/{node}")
}

/// Katalogen för en DNS-server med Bind9 (`/var/cache/bind/natlabb/<nod>/s<nummer>`).
pub fn bind_dir(node: &str, index: usize) -> String {
    format!("{BIND_DIR}/{node}/s{index}")
}

/// Filerna i katalogen `dir`.
fn paths_in(dir: &str) -> Paths {
    Paths {
        conf: format!("{dir}/service.conf"),
        pid: format!("{dir}/service.pid"),
        log: format!("{dir}/access.log"),
        error: format!("{dir}/error.log"),
        www: format!("{dir}/www"),
        page: format!("{dir}/www/index.html"),
        dir: dir.to_string(),
    }
}

/// Filerna för tjänst `index` på noden `node` (alltid under `RUN_DIR`).
pub fn paths(node: &str, index: usize) -> Paths {
    paths_in(&format!("{RUN_DIR}/{node}/s{index}"))
}

/// Filerna för tjänsten `s`: Bind9 skriver under `BIND_DIR` (se den
/// konstanta beskrivningen ovan), alla andra motorer under `RUN_DIR`.
pub fn paths_of(node: &str, s: &Service, index: usize) -> Paths {
    if s.engine == ServiceEngine::Bind9 {
        paths_in(&bind_dir(node, index))
    } else {
        paths(node, index)
    }
}

/// Pid-filen för tjänst `index` (som stoppet och liveinfon läser).
pub fn pid_path(n: &Node, index: usize) -> String {
    paths_of(&n.name, &n.ns.services[index], index).pid
}

/// Ligger `p` i Nätlabbs tjänstemapp (eller är den själva roten)?
/// Används av `allow`; en avslutande `/` (nginx `-p`) tillåts.
pub fn path_ok(p: &str) -> bool {
    under_dir(p, RUN_DIR)
}

/// Ligger `p` i Nätlabbs Bind9-mapp (eller är den själva roten)?
pub fn bind_path_ok(p: &str) -> bool {
    under_dir(p, BIND_DIR)
}

/// Ligger `p` under mappen `root` (eller är den själva roten)?
fn under_dir(p: &str, root: &str) -> bool {
    if p.contains(' ') || p.chars().any(|c| c.is_control()) {
        return false;
    }
    let p = p.strip_suffix('/').unwrap_or(p);
    let Some(rest) = p.strip_prefix(root) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    if !rest.starts_with('/') || rest.len() < 2 {
        return false;
    }
    !p.split('/')
        .skip(1)
        .any(|c| c.is_empty() || c == "." || c == "..")
}

/// Är `d` katalogen för en enskild tjänst (`MAPP/<nod>/s<tal>`)?
fn service_dir_ok(d: &str, root: &str) -> bool {
    if !under_dir(d, root) {
        return false;
    }
    let Some(rest) = d.strip_prefix(root).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 2
        && !parts[0].is_empty()
        && parts[1]
            .strip_prefix('s')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Är `d` katalogen för en enskild tjänst (`RUN_DIR/<nod>/s<tal>`)?
pub fn dir_ok(d: &str) -> bool {
    service_dir_ok(d, RUN_DIR)
}

/// Är `d` katalogen för en enskild Bind9-tjänst (`BIND_DIR/<nod>/s<tal>`)?
pub fn bind_dir_ok(d: &str) -> bool {
    service_dir_ok(d, BIND_DIR)
}

/// Första adressen (utan prefix, helst IPv4) på noden, till startsidan.
/// `None` om noden inte har någon adress än.
pub fn node_addr(t: &Topology, n: &Node) -> Option<String> {
    let mut other: Option<String> = None;
    for l in t.links_of(n.id) {
        let Some((me, peer)) = l.ends_for(n.id) else {
            continue;
        };
        // En VM-ände har inget eget gränssnitt; då finns ingen adress här.
        if t.placement(me, peer).is_none() {
            continue;
        }
        let addrs = me
            .iface
            .addrs
            .iter()
            .chain(me.iface.vlans.iter().flat_map(|s| s.addrs.iter()));
        for a in addrs {
            let Some((ip, _)) = a.trim().split_once('/') else {
                continue;
            };
            // IPv4 först; en nod med bara IPv6 får visa den i stället.
            if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                return Some(ip.to_string());
            }
            other.get_or_insert_with(|| ip.to_string());
        }
    }
    other
}

/// Kort HTML-escape för nodnamn och adresser.
fn esc(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '&' => "&amp;".chars().collect::<Vec<_>>(),
            '<' => "&lt;".chars().collect(),
            '>' => "&gt;".chars().collect(),
            '"' => "&quot;".chars().collect(),
            c => vec![c],
        })
        .collect()
}

/// Startsidans HTML. `custom` (användarens egen HTML) används ordagrant om
/// den inte är tom; annars en enkel sida med nodens namn och IP.
pub fn page_html(node: &str, addr: &str, custom: &str) -> String {
    if !custom.is_empty() {
        return custom.to_string();
    }
    let addr = if addr.is_empty() { "ingen adress" } else { addr };
    format!(
        "<!doctype html>\n\
         <html lang=\"sv\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <title>{node}</title>\n\
         </head>\n\
         <body>\n\
         <h1>{node}</h1>\n\
         <p>Webbserver på Nätlabb. Nodens adress är {addr}.</p>\n\
         </body>\n\
         </html>\n",
        node = esc(node),
        addr = esc(addr)
    )
}

fn nginx_conf(p: &Paths, port: u16, https: bool) -> String {
    let tls = if https { nginx_tls(p) } else { String::new() };
    format!(
        "worker_processes 1;\n\
         pid {pid};\n\
         error_log {error} warn;\n\
         \n\
         events {{\n\
         \x20   worker_connections 64;\n\
         }}\n\
         \n\
         http {{\n\
         \x20   access_log {log};\n\
         \x20   default_type text/html;\n\
         \x20   root {www};\n\
         \x20   index index.html;\n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         {tls}\
         \x20       server_name _;\n\
         \x20       location / {{\n\
         \x20           try_files $uri $uri/ =404;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        pid = p.pid,
        error = p.error,
        log = p.log,
        www = p.www,
        port = port,
        tls = tls
    )
}

/// Raderna i ett `server`-block som lägger till HTTPS (se `crate::webcert`).
pub(crate) fn nginx_tls(p: &Paths) -> String {
    format!(
        "        listen {port} ssl;\n\
         \x20       ssl_certificate {dir}/tls/web.pem;\n\
         \x20       ssl_certificate_key {dir}/tls/web.key;\n",
        port = crate::webcert::HTTPS_PORT,
        dir = p.dir
    )
}

/// Apaches HTTPS-del (se `crate::webcert`).
fn apache_tls(p: &Paths) -> String {
    format!(
        "LoadModule ssl_module {m}/mod_ssl.so\n\
         Listen {port}\n\
         <VirtualHost *:{port}>\n\
         \x20   SSLEngine on\n\
         \x20   SSLCertificateFile \"{dir}/tls/web.pem\"\n\
         \x20   SSLCertificateKeyFile \"{dir}/tls/web.key\"\n\
         </VirtualHost>\n",
        m = APACHE_MODULES,
        port = crate::webcert::HTTPS_PORT,
        dir = p.dir
    )
}

/// Modulkatalogen i Debians och Ubuntus apache2-paket.
pub const APACHE_MODULES: &str = "/usr/lib/apache2/modules";

fn apache_conf(p: &Paths, port: u16, https: bool) -> String {
    let m = APACHE_MODULES;
    // `unixd` och `log_config` är inbyggda i Debians och Ubuntus apache2, så
    // de laddas inte (det går inte att ladda en inbyggd modul). `mime` lämnas
    // bort eftersom den kräver en `mime.types`-fil; sidan serveras ändå.
    let mut conf = format!(
        "ServerRoot \"{dir}\"\n\
         PidFile \"{pid}\"\n\
         ErrorLog \"{error}\"\n\
         LogLevel warn\n\
         \n\
         LoadModule mpm_event_module {m}/mod_mpm_event.so\n\
         LoadModule authz_core_module {m}/mod_authz_core.so\n\
         LoadModule dir_module {m}/mod_dir.so\n\
         \n\
         Listen {port}\n\
         ServerName localhost\n\
         \n\
         DocumentRoot \"{www}\"\n\
         <Directory \"{www}\">\n\
         \x20   Require all granted\n\
         </Directory>\n\
         DirectoryIndex index.html\n\
         CustomLog \"{log}\" \"%h %l %u %t \\\"%r\\\" %>s %b\"\n",
        dir = p.dir,
        pid = p.pid,
        error = p.error,
        www = p.www,
        log = p.log,
        m = m,
        port = port
    );
    if https {
        conf.push_str(&apache_tls(p));
    }
    conf
}

/// Konfigurationen för tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    if s.kind == ServiceKind::Balancer {
        return crate::balance::config(n, index);
    }
    if s.kind == ServiceKind::Dns {
        return crate::dns::config(n, index);
    }
    if crate::postgres::is_database(s) {
        return crate::postgres::config(n, index);
    }
    if s.kind == ServiceKind::Proxy {
        return crate::proxy::config(n, index);
    }
    if crate::ids::is_ids(s) {
        return crate::ids::config(n, index);
    }
    if crate::ntp::is_ntp(s) {
        return crate::ntp::server_config(n, index);
    }
    if crate::syslog::is_syslog(s) {
        return crate::syslog::server_config(n);
    }
    if crate::siem::is_siem(s) {
        return crate::siem::config_text(s);
    }
    // TACACS+-serverns fil skrivs av `crate::aaa::service`; insamlaren har ingen.
    if crate::flode::is_collector(s) || crate::aaa::service::is_tacacs(s) {
        return String::new();
    }
    // Gatewayens och webbrandväggens konfiguration behöver ritningen; planen
    // anropar dem.
    if crate::zerotrust::is_gateway(s) || crate::waf::is_waf(s) {
        return String::new();
    }
    if crate::monitor::is_agent(s) {
        return crate::monitor::agent_config(n, index);
    }
    if crate::monitor::is_monitor(s) {
        return crate::monitor::monitor_config(n, index);
    }
    if crate::matvarden::is_prometheus(s) {
        return crate::matvarden::config(n, index);
    }
    // Mailserverns filer behöver ritningen; planen anropar `crate::mail`.
    if crate::mail::is_mail(s)
        || crate::ldap::is_ldap(s)
        || crate::fileserver::is_files(s)
        || crate::ad::is_ad(s)
        || crate::radius::is_radius(s)
        || s.kind == ServiceKind::Pbx
        || s.kind == ServiceKind::Mqtt
    {
        return String::new();
    }
    if crate::rpki::is_server(s) {
        return crate::rpki::json(s);
    }
    let p = paths_of(&n.name, s, index);
    match s.engine {
        ServiceEngine::Nginx => nginx_conf(&p, port(s), s.https),
        ServiceEngine::Apache => apache_conf(&p, port(s), s.https),
        _ => String::new(),
    }
}

/// Skalskriptet som skriver konfigurationen och startsidan. Det är alltid
/// samma text; filerna kommer base64-kodade som argument.
pub fn setup_script() -> &'static str {
    "#!/bin/sh\n\
     # Nätlabb: skriver en tjänsts konfiguration och startsida.\n\
     set -e\n\
     d=\"$1\"\n\
     mkdir -p \"$d/www\"\n\
     printf '%s' \"$2\" | base64 -d > \"$d/service.conf\"\n\
     printf '%s' \"$3\" | base64 -d > \"$d/www/index.html\"\n"
}

/// Base64 (RFC 4648, med `=`) så att filernas innehåll får plats som
/// vanliga argument utan radbrytningar eller skaltecken.
pub fn base64(text: &str) -> String {
    base64_bytes(text.as_bytes())
}

/// Som `base64`, för godtyckliga byte.
/// Texten i ett base64-kodat innehåll, som [`base64`] skrev det.
pub fn unbase64(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for c in s.trim_end_matches('=').as_bytes().chunks(4) {
        let mut n = 0u32;
        for i in 0..4 {
            let v = match c.get(i) {
                None => 0,
                Some(b @ b'A'..=b'Z') => b - b'A',
                Some(b @ b'a'..=b'z') => b - b'a' + 26,
                Some(b @ b'0'..=b'9') => b - b'0' + 52,
                Some(b'+') => 62,
                Some(b'/') => 63,
                Some(_) => return None,
            };
            n = n << 6 | u32::from(v);
        }
        out.extend_from_slice(&n.to_be_bytes()[1..c.len()]);
    }
    String::from_utf8(out).ok().filter(|t| base64(t) == s)
}

pub fn base64_bytes(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// argv (utan `ip netns exec`, som planen lägger till) som skriver tjänstens
/// konfiguration och startsida. `addr` hamnar på startsidan.
pub fn setup_argv(n: &Node, index: usize, addr: &str) -> Vec<String> {
    let s = &n.ns.services[index];
    if s.kind == ServiceKind::Dns {
        return crate::dns::setup_argv(n, index);
    }
    if crate::postgres::is_database(s) {
        return crate::postgres::setup_argv(n, index);
    }
    if crate::proxy::is_proxy(s) {
        return crate::proxy::setup_argv(n, index);
    }
    if crate::ids::is_ids(s) {
        return crate::ids::setup_argv(n, index);
    }
    if crate::ntp::is_ntp(s) {
        return crate::ntp::setup_argv(n, index);
    }
    if crate::syslog::is_syslog(s) {
        return crate::syslog::setup_argv(n, index);
    }
    if crate::aaa::service::is_tacacs(s) {
        return crate::aaa::service::setup_argv(n, index);
    }
    // Insamlarna skapar själva sina kataloger.
    if crate::flode::is_collector(s) || crate::siem::is_siem(s) {
        return Vec::new();
    }
    // Gatewayen och webbrandväggen behöver ritningen; planen anropar dem.
    if crate::zerotrust::is_gateway(s) || crate::waf::is_waf(s) {
        return Vec::new();
    }
    if crate::monitor::is_agent(s) || crate::monitor::is_monitor(s) {
        return crate::monitor::setup_argv(n, index);
    }
    if crate::rpki::is_server(s) {
        return crate::rpki::setup_argv(n, index);
    }
    if crate::matvarden::is_prometheus(s) {
        return crate::matvarden::setup_argv(n, index);
    }
    // Filservern och e-posten behöver labbets namn; planen anropar dem själv.
    if crate::mail::is_mail(s)
        || crate::radius::is_radius(s)
        || crate::fileserver::is_files(s)
        || crate::ad::is_ad(s)
        || s.kind == ServiceKind::Pbx
        || s.kind == ServiceKind::Mqtt
    {
        return Vec::new();
    }
    if crate::ldap::is_ldap(s) {
        return crate::ldap::setup_argv(n, index);
    }
    let p = paths_of(&n.name, s, index);
    let page = page_html(&n.name, addr, &s.page);
    [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        p.dir,
        base64(&config(n, index)),
        base64(&page),
    ]
    .to_vec()
}

/// Motorn för ett startprogram. Bind9 körs direkt som `crate::dns::BIND9_PROGRAM`
/// (`/usr/sbin/named`), inte som en kopia i tjänstekatalogen.
fn engine_of(program: &str) -> Option<ServiceEngine> {
    if let Some(e) = ServiceEngine::from_program(program) {
        return Some(e);
    }
    (program == crate::dns::BIND9_PROGRAM).then_some(ServiceEngine::Bind9)
}

/// Är `p` ett tjänsteprogram (nginx, apache2, named eller dnsmasq)?
pub fn is_start(p: &str) -> bool {
    engine_of(p).is_some()
}

/// Är motorns program installerat? PostgreSQL ligger under
/// `/usr/lib/postgresql/<version>/bin` och finns därför inte i `PATH`.
pub fn installed(e: ServiceEngine) -> bool {
    if e == ServiceEngine::Postgres {
        crate::postgres::installed()
    } else if e == ServiceEngine::Strongswan {
        crate::ipsec::installed()
    } else if e == ServiceEngine::Postfix {
        crate::mail::installed()
    } else if e == ServiceEngine::Slapd {
        crate::ldap::installed()
    } else if e == ServiceEngine::SambaAd {
        crate::ad::installed()
    } else if matches!(e, ServiceEngine::Samba | ServiceEngine::Ganesha) {
        crate::fileserver::installed(e)
    } else if e == ServiceEngine::Freeradius {
        crate::radius::installed()
    } else if matches!(
        e,
        ServiceEngine::Flowcollector | ServiceEngine::Siem | ServiceEngine::Tacacs
    ) {
        true
    } else if e == ServiceEngine::Asterisk {
        crate::voip::pbx::installed()
    } else if e == ServiceEngine::Mosquitto {
        crate::iot::broker::installed()
    } else {
        crate::deps::find_in_path(e.program()).is_some()
    }
}

/// argv (utan `ip netns exec`) som startar tjänsten i bakgrunden. Programmet
/// skriver sin pid-fil i tjänstens katalog.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    if s.kind == ServiceKind::Dns {
        return crate::dns::start_argv(n, index);
    }
    if crate::postgres::is_database(s) {
        return crate::postgres::start_argv(n, index);
    }
    if crate::proxy::is_proxy(s) {
        return crate::proxy::start_argv(n, index);
    }
    if crate::ids::is_ids(s) {
        return crate::ids::start_argv(n, index);
    }
    if crate::ntp::is_ntp(s) {
        return crate::ntp::start_argv(n, index);
    }
    if crate::syslog::is_syslog(s) {
        return crate::syslog::start_argv(n, index);
    }
    if crate::flode::is_collector(s) {
        return crate::flode::collector_start_argv(&n.name, index);
    }
    if crate::aaa::service::is_tacacs(s) {
        return crate::aaa::service::start_argv(n, index);
    }
    if crate::zerotrust::is_gateway(s) {
        return crate::zerotrust::start_argv(n, index);
    }
    if crate::waf::is_waf(s) {
        return crate::waf::start_argv(n, index);
    }
    if crate::siem::is_siem(s) {
        return crate::siem::start_argv(n, index);
    }
    if crate::monitor::is_agent(s) || crate::monitor::is_monitor(s) {
        return crate::monitor::start_argv(n, index);
    }
    if crate::matvarden::is_prometheus(s) {
        return crate::matvarden::start_argv(n, index);
    }
    if crate::vpn::is_openvpn(s) {
        return crate::vpn::openvpn_start_argv(n, index);
    }
    if crate::ipsec::is_ipsec(s) {
        return crate::ipsec::start_argv(n, index);
    }
    if crate::mail::is_mail(s) {
        return crate::mail::start_argv(n, index);
    }
    if crate::ldap::is_ldap(s) {
        return crate::ldap::start_argv(n, index);
    }
    if crate::fileserver::is_files(s) {
        return crate::fileserver::start_argv(n, index);
    }
    if crate::ad::is_ad(s) {
        return crate::ad::start_argv(n, index);
    }
    if crate::radius::is_radius(s) {
        return crate::radius::start_argv(n, index);
    }
    if s.kind == ServiceKind::Pbx {
        return crate::voip::pbx::start_argv(n, index);
    }
    if crate::rpki::is_server(s) {
        return crate::rpki::start_argv(n, index);
    }
    if s.kind == ServiceKind::Mqtt {
        return crate::iot::broker::start_argv(n, index);
    }
    let p = paths_of(&n.name, s, index);
    match s.engine {
        ServiceEngine::Nginx => vec![
            "nginx".to_string(),
            "-c".to_string(),
            p.conf,
            "-p".to_string(),
            format!("{}/", p.dir),
            "-e".to_string(),
            p.error,
        ],
        ServiceEngine::Apache => vec![
            "apache2".to_string(),
            "-d".to_string(),
            p.dir,
            "-f".to_string(),
            p.conf,
        ],
        // HAProxy startar i bakgrunden (`-D`) och skriver sin pid-fil själv.
        ServiceEngine::Haproxy => vec![
            "haproxy".to_string(),
            "-f".to_string(),
            p.conf,
            "-p".to_string(),
            p.pid,
            "-D".to_string(),
        ],
        _ => Vec::new(),
    }
}

/// argv som stoppar tjänsten och väntar tills processen har gått (ignorera fel).
pub fn stop_argv(n: &Node, index: usize) -> Vec<String> {
    stop_argv_for(&n.name, &n.ns.services[index], index)
}

/// Som `stop_argv`, men för en tjänst som redan är lånad (inspektorn).
pub fn stop_argv_for(node: &str, s: &Service, index: usize) -> Vec<String> {
    if crate::postgres::is_database(s) {
        return crate::postgres::stop_argv(node, s, index);
    }
    // WireGuard-tunneln är ett gränssnitt, så stoppet är `wg-quick down` inuti
    // nodens namnrymd (det finns ingen pid-fil att stoppa).
    if crate::vpn::is_wireguard(s) {
        return crate::vpn::stop_argv(node, s, index);
    }
    [
        "sh".to_string(),
        "-c".to_string(),
        stop_script().to_string(),
        STOP_NAME.to_string(),
        paths_of(node, s, index).pid,
    ]
    .to_vec()
}

/// argv som kontrollerar om tjänsten kör: `pkill -0 -F` mot pid-filen.
/// Kommandot lyckas bara när processen i pid-filen finns.
pub fn check_argv(n: &Node, index: usize) -> Vec<String> {
    check_argv_for(&n.name, &n.ns.services[index], index)
}

/// Som `check_argv`, men för en tjänst som redan är lånad (inspektorn).
pub fn check_argv_for(node: &str, s: &Service, index: usize) -> Vec<String> {
    // WireGuard-tunneln är ett gränssnitt och har ingen pid-fil: den kör när
    // gränssnittet `wg0` finns i nodens namnrymd.
    if crate::vpn::is_wireguard(s) {
        let mut v: Vec<String> = ["ip", "netns", "exec", node].map(String::from).to_vec();
        v.extend(
            ["ip", "link", "show", crate::vpn::iface(s)]
                .map(String::from)
                .to_vec(),
        );
        return v;
    }
    vec![
        "pkill".to_string(),
        "-0".to_string(),
        "-F".to_string(),
        paths_of(node, s, index).pid,
    ]
}

/// Loggfilerna liveinfon visar för tjänst `index`: namn och sökväg. Webbservern
/// och proxyservern skriver `access.log` och `error.log`; Bind9:s `logging` går
/// till `error.log` och dnsmasq loggar i `dnsmasq.log`.
pub fn log_paths(n: &Node, index: usize) -> Vec<(&'static str, String)> {
    log_paths_for(&n.name, &n.ns.services[index], index)
}

/// Som `log_paths`, men för en nod vars tjänster redan är lånade (inspektorn).
pub fn log_paths_for(node: &str, s: &Service, index: usize) -> Vec<(&'static str, String)> {
    let p = paths_of(node, s, index);
    if s.kind == ServiceKind::Dns {
        return match s.engine {
            ServiceEngine::Bind9 => vec![("error.log", p.error)],
            ServiceEngine::Dnsmasq => vec![("dnsmasq.log", format!("{}/dnsmasq.log", p.dir))],
            _ => Vec::new(),
        };
    }
    if crate::postgres::is_database(s) {
        return vec![("error.log", p.error)];
    }
    if crate::mail::is_mail(s) {
        return crate::mail::log_paths(&p.dir);
    }
    if crate::ldap::is_ldap(s) {
        return crate::ldap::log_paths(&p.dir);
    }
    if crate::fileserver::is_files(s) {
        return crate::fileserver::log_paths(s.engine, &p.dir);
    }
    if crate::ad::is_ad(s) {
        return crate::ad::log_paths(&p.dir);
    }
    if crate::radius::is_radius(s) {
        return crate::radius::log_paths(&p.dir);
    }
    if s.kind == ServiceKind::Pbx {
        return crate::voip::pbx::log_paths(&p.dir);
    }
    if s.kind == ServiceKind::Mqtt {
        return crate::iot::broker::log_paths(&p.dir);
    }
    // WireGuard skriver ingen loggfil; `wg-quick` skriver i byggloggen.
    if crate::vpn::is_wireguard(s) {
        return Vec::new();
    }
    // charon loggar till `run/charon.log` (se `crate::ipsec::strongswan_conf`);
    // `error.log` har startskriptets och swanctl:s utskrifter.
    if crate::ipsec::is_ipsec(s) {
        return vec![
            ("charon.log", format!("{}/run/charon.log", p.dir)),
            ("error.log", p.error),
        ];
    }
    if crate::ntp::is_ntp(s) {
        return vec![
            ("chronyd.log", format!("{}/log/chrony/chronyd.log", p.dir)),
            ("error.log", p.error),
        ];
    }
    if crate::monitor::is_agent(s) || crate::monitor::is_monitor(s) || crate::rpki::is_server(s) {
        return vec![("error.log", p.error)];
    }
    if crate::aaa::service::is_tacacs(s) {
        return crate::aaa::service::log_paths(&p.dir);
    }
    if crate::flode::is_collector(s) || crate::matvarden::is_prometheus(s) {
        return vec![("error.log", p.error)];
    }
    // Beslutsloggen skickas till loggservern av loggsändaren.
    if crate::zerotrust::is_gateway(s) {
        return vec![
            (
                crate::zerotrust::LOG_FILE,
                format!("{}/{}", p.dir, crate::zerotrust::LOG_FILE),
            ),
            ("error.log", p.error),
        ];
    }
    // Händelserna skickas till loggservern av loggsändaren.
    if crate::waf::is_waf(s) {
        return vec![
            (
                crate::waf::EVENT_LOG,
                format!("{}/{}", p.dir, crate::waf::EVENT_LOG),
            ),
            ("error.log", p.error),
        ];
    }
    if crate::siem::is_siem(s) {
        return vec![("error.log", p.error)];
    }
    // Den samlade loggen visas i egen ruta med filter på nod.
    if crate::syslog::is_syslog(s) {
        return vec![("error.log", p.error)];
    }
    // IDS/IPS skriver larm (Suricatas `eve.json`, Snorts `alert`) och motorns
    // egna meddelanden.
    if s.kind == ServiceKind::Ids {
        return vec![crate::ids::alert_file(node, s, index), ("error.log", p.error)];
    }
    vec![("access.log", p.log), ("error.log", p.error)]
}

/// argv som startar om tjänsten: först stoppet, sedan starten.
pub fn restart_argv(n: &Node, index: usize) -> (Vec<String>, Vec<String>) {
    (stop_argv(n, index), start_argv(n, index))
}

/// `argv` inuti nodens namnrymd (`ip netns exec NS`), eller oförändrad när
/// noden kör i datorns egen namnrymd (en `Host` som är datorn själv).
pub fn in_ns(n: &Node, argv: Vec<String>) -> Vec<String> {
    let Some(ns) = n.netns() else {
        return argv;
    };
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(argv);
    v
}

/// Pid-filen som ett start- eller stoppkommando gäller, om det är en tjänst.
/// `annotate` använder den för att ge starten ett ångra-kommando.
pub fn pid_in_argv(argv: &[&str]) -> Option<String> {
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::kryptdns::start_script()
        && *name == crate::kryptdns::FWD_NAME
        && crate::kryptdns::dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Databasserverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::postgres::start_script()
        && *name == crate::postgres::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Proxyserverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::proxy::start_script()
        && *name == crate::proxy::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // IPsec-gatewayns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::ipsec::start_script()
        && *name == crate::ipsec::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // E-postserverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::mail::start_script()
        && *name == crate::mail::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Katalogserverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::ldap::start_script()
        && *name == crate::ldap::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // RADIUS-serverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::radius::start_script()
        && *name == crate::radius::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Telefonväxelns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::voip::pbx::start_script()
        && *name == crate::voip::pbx::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // RPKI-serverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::rpki::start_script()
        && *name == crate::rpki::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // IP-telefonens startskript också.
    if let ["sh", "-c", script, name, dir] = argv
        && *script == crate::voip::phone::start_script()
        && *name == crate::voip::phone::START_NAME
        && crate::voip::phone::dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // MQTT-mäklarens startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::iot::broker::start_script()
        && *name == crate::iot::broker::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // IoT-enheternas startskript också.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::iot::device::start_script()
        && *name == crate::iot::device::START_NAME
        && crate::iot::device::dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Styrenheten, panelen och Modbusfiltret också.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::modbus::device::start_script()
        && *name == crate::modbus::device::START_NAME
        && crate::modbus::device::dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Filserverns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && crate::fileserver::start_engine(script, name).is_some()
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Domänkontrollantens och domänfilserverns startskript skriver pid-filen
    // i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && ((*script == crate::ad::start_script() && *name == crate::ad::START_NAME)
            || (*script == crate::ad::member_start_script() && *name == crate::ad::MEMBER_START_NAME))
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // IDS/IPS-motorns startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::ids::start_script()
        && *name == crate::ids::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Tidsserverns och tidsklientens startskript skriver pid-filen i katalogen.
    if let ["sh", "-c", script, name, dir] = argv
        && *script == crate::ntp::start_script()
        && *name == crate::ntp::START_NAME
        && crate::ntp::dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Åtkomstgatewayens nginx skriver pid-filen i katalogen.
    if let ["sh", "-c", script, name, dir] = argv
        && *script == crate::zerotrust::start_script()
        && *name == crate::zerotrust::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Webbrandväggens nginx och logg-programmet.
    if let ["sh", "-c", script, name, dir] = argv
        && *script == crate::waf::start_script()
        && *name == crate::waf::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    if let [_, c, dir] = argv
        && *c == crate::waf::LOG_COMMAND
        && crate::waf::log_args_ok(std::slice::from_ref(&dir.to_string()))
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Flödesinsamlaren skriver pid-filen i katalogen.
    if let [_, c, dir] = argv
        && (*c == crate::flode::COLLECTOR_COMMAND || *c == crate::aaa::service::COMMAND)
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // SIEM:ets insamlare skriver pid-filen i katalogen.
    if let [_, c, dir, _] = argv
        && *c == crate::siem::COLLECTOR_COMMAND
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Loggserverns och loggsändarens startskript skriver pid-filen i katalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::syslog::start_script()
        && *name == crate::syslog::START_NAME
        && crate::syslog::node_of(dir).is_some()
    {
        return Some(format!("{dir}/service.pid"));
    }
    // SNMP-agentens och övervakarens startskript skriver pid-filen i katalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && ((*script == crate::monitor::agent_start_script() && *name == crate::monitor::AGENT_START_NAME)
            || (*script == crate::monitor::start_script() && *name == crate::monitor::START_NAME))
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // Prometheus startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::matvarden::start_script()
        && *name == crate::matvarden::START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    // OpenVPN:s startskript skriver pid-filen i tjänstekatalogen.
    if let ["sh", "-c", script, name, dir, ..] = argv
        && *script == crate::vpn::openvpn_start_script()
        && *name == crate::vpn::OPENVPN_START_NAME
        && dir_ok(dir)
    {
        return Some(format!("{dir}/service.pid"));
    }
    if !argv.first().is_some_and(|p| is_start(p)) {
        return None;
    }
    for w in argv.windows(2) {
        // dnsmasq får pid-filen direkt med `-x`.
        if w[0] == "-x" && w[1].ends_with(".pid") && (path_ok(w[1]) || bind_path_ok(w[1])) {
            return Some(w[1].to_string());
        }
        // HAProxy får pid-filen direkt med `-p` (`-f` är konfigurationen).
        if w[0] == "-p" && w[1].ends_with("/service.pid") && (path_ok(w[1]) || bind_path_ok(w[1])) {
            return Some(w[1].to_string());
        }
        // Nginx, Apache, dnsmasq och Bind9 får katalogen med `-c`/`-p`/`-d`.
        if matches!(w[0], "-c" | "-p" | "-d") && (path_ok(w[1]) || bind_path_ok(w[1])) {
            let d = w[1].trim_end_matches('/');
            let d = d.strip_suffix("/service.conf").unwrap_or(d);
            return Some(format!("{d}/service.pid"));
        }
    }
    None
}

/// Raden förhandsgranskningen visar för en tjänst som startas, t.ex.
/// "startar webbservern (Nginx) på pc1". Slaget hämtas från nodens tjänst i
/// `t`, så att Nginx som lastbalanserare visas som lastbalanseraren.
pub fn start_line(t: &Topology, argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (ns, prog) = match a.as_slice() {
        ["ip", "netns", "exec", ns, prog, ..] => (*ns, *prog),
        _ => return None,
    };
    // Åtkomstgatewayen startar med ett fast skript.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::zerotrust::start_script()
        && *name == crate::zerotrust::START_NAME
    {
        return Some(format!("startar åtkomstgatewayen (nginx) på {ns}"));
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::waf::start_script()
        && *name == crate::waf::START_NAME
    {
        return Some(format!("startar webbrandväggen (nginx med ModSecurity) på {ns}"));
    }
    if a.get(5) == Some(&crate::waf::LOG_COMMAND) {
        return Some(format!("startar webbrandväggens händelselogg på {ns}"));
    }
    // Flödesinsamlaren och exportörerna är Nätlabbs egna.
    if prog == crate::rstpd::exe() {
        return match a.get(5).copied() {
            Some(crate::flode::COLLECTOR_COMMAND) => Some(format!("startar flödesinsamlaren på {ns}")),
            Some(crate::aaa::service::COMMAND) => Some(format!("startar TACACS+-servern på {ns}")),
            Some(crate::ssh::AAA_COMMAND) => Some(format!("startar reläet mot AAA-servrarna på {ns}")),
            Some(crate::flode::EXPORT_COMMAND) => Some(format!("startar flödesexporten på {ns}")),
            Some(crate::siem::COLLECTOR_COMMAND) => Some(format!("startar SIEM:et på {ns}")),
            Some(crate::siem::SOURCE_COMMAND) => Some(format!("startar loggkällan till SIEM på {ns}")),
            Some(crate::matvarden::EXPORTER_COMMAND) => Some(format!("startar mätvärdesexportören på {ns}")),
            _ => None,
        };
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::matvarden::start_script()
        && *name == crate::matvarden::START_NAME
    {
        return Some(format!("startar Prometheus på {ns}"));
    }
    // Databasservern startar med ett fast skript (den får inte köras som root).
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::postgres::start_script()
        && *name == crate::postgres::START_NAME
    {
        let kind = ServiceKind::Database;
        let e = ServiceEngine::Postgres;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // Proxyservern startar också med ett fast skript, som tar programmet.
    if let ["sh", "-c", script, name, _, prog] = &a[4..]
        && *script == crate::proxy::start_script()
        && *name == crate::proxy::START_NAME
        && let Some(e) = ServiceEngine::from_program(prog)
    {
        let kind = service_kind(t, ns, e, &a).unwrap_or_else(|| e.kind());
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // E-postservern startar Postfix och Dovecot med ett fast skript.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::mail::start_script()
        && *name == crate::mail::START_NAME
    {
        let kind = ServiceKind::Mail;
        let e = ServiceEngine::Postfix;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // Katalogservern startar med ett fast skript (egen mountnamnrymd).
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::ldap::start_script()
        && *name == crate::ldap::START_NAME
    {
        let kind = ServiceKind::Ldap;
        let e = ServiceEngine::Slapd;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // RADIUS-servern startar med ett fast skript.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::radius::start_script()
        && *name == crate::radius::START_NAME
    {
        let kind = ServiceKind::Radius;
        let e = ServiceEngine::Freeradius;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // Telefonväxeln och IP-telefonerna startar med fasta skript.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::voip::pbx::start_script()
        && *name == crate::voip::pbx::START_NAME
    {
        let kind = ServiceKind::Pbx;
        let e = ServiceEngine::Asterisk;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::voip::phone::start_script()
        && *name == crate::voip::phone::START_NAME
    {
        return Some(format!("startar IP-telefonen (baresip) på {ns}"));
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::rpki::start_script()
        && *name == crate::rpki::START_NAME
    {
        let kind = ServiceKind::Rpki;
        let e = ServiceEngine::Stayrtr;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // MQTT-mäklaren och IoT-enheterna startar med fasta skript.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::iot::broker::start_script()
        && *name == crate::iot::broker::START_NAME
    {
        let kind = ServiceKind::Mqtt;
        let e = ServiceEngine::Mosquitto;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::iot::device::start_script()
        && *name == crate::iot::device::START_NAME
    {
        return Some(format!("startar IoT-enheten på {ns}"));
    }
    if let ["sh", "-c", script, name, _, _, role] = &a[4..]
        && *script == crate::modbus::device::start_script()
        && *name == crate::modbus::device::START_NAME
    {
        return Some(match *role {
            "plc" => format!("startar styrenheten på {ns}"),
            "hmi" => format!("startar operatörspanelen på {ns}"),
            _ => format!("startar Modbusfiltret på {ns}"),
        });
    }
    // Filservern startar med ett fast skript per motor.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && let Some(e) = crate::fileserver::start_engine(script, name)
    {
        let kind = ServiceKind::Fileserver;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // Domänkontrollanten och filservern i domänen.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::ad::start_script()
        && *name == crate::ad::START_NAME
    {
        return Some(format!("startar domänkontrollanten (Samba AD) på {ns}"));
    }
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::ad::member_start_script()
        && *name == crate::ad::MEMBER_START_NAME
    {
        return Some(format!("går med i domänen och startar filservern på {ns}"));
    }
    // IDS/IPS startar också med ett fast skript, som tar programmet och läget.
    if let ["sh", "-c", script, name, _, prog, ..] = &a[4..]
        && *script == crate::ids::start_script()
        && *name == crate::ids::START_NAME
        && let Some(e) = ServiceEngine::from_program(prog)
    {
        return Some(format!(
            "startar {} ({}) på {ns}",
            ServiceKind::Ids.label(),
            e.label()
        ));
    }
    // VPN-gatewayn startar sin tunnel med `wg-quick` i stället för en
    // bakgrundsprocess.
    if let ["wg-quick", "up", ..] = &a[4..] {
        let kind = ServiceKind::Vpn;
        let e = ServiceEngine::Wireguard;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // chronyd startas med ett fast skript, både som server och klient.
    if let ["sh", "-c", script, name, dir] = &a[4..]
        && *script == crate::ntp::start_script()
        && *name == crate::ntp::START_NAME
    {
        if dir.ends_with("/ntp") {
            return Some(format!("startar tidssynken (chrony) på {ns}"));
        }
        let e = ServiceEngine::Chrony;
        return Some(format!(
            "startar {} ({}) på {ns}",
            ServiceKind::Ntp.label(),
            e.label()
        ));
    }
    // rsyslogd startas med ett fast skript, både som server och sändare.
    if let ["sh", "-c", script, name, _, _, role] = &a[4..]
        && *script == crate::syslog::start_script()
        && *name == crate::syslog::START_NAME
    {
        if *role == "sender" {
            return Some(format!("startar loggsändaren (rsyslog) på {ns}"));
        }
        let e = ServiceEngine::Rsyslog;
        return Some(format!(
            "startar {} ({}) på {ns}",
            ServiceKind::Syslog.label(),
            e.label()
        ));
    }
    // SNMP-agenten och övervakaren startas med fasta skript.
    if let ["sh", "-c", script, ..] = &a[4..] {
        let what = if *script == crate::monitor::agent_start_script() {
            Some((ServiceKind::Snmp, ServiceEngine::Snmpd))
        } else if *script == crate::monitor::start_script() {
            Some((ServiceKind::Monitor, ServiceEngine::Netsnmp))
        } else {
            None
        };
        if let Some((kind, e)) = what {
            return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
        }
    }
    // IPsec startar charon med ett fast skript i tjänstekatalogen.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::ipsec::start_script()
        && *name == crate::ipsec::START_NAME
    {
        let kind = ServiceKind::Vpn;
        let e = ServiceEngine::Strongswan;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    // OpenVPN startar med ett fast skript i tjänstekatalogen.
    if let ["sh", "-c", script, name, ..] = &a[4..]
        && *script == crate::vpn::openvpn_start_script()
        && *name == crate::vpn::OPENVPN_START_NAME
    {
        let kind = ServiceKind::Vpn;
        let e = ServiceEngine::Openvpn;
        return Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()));
    }
    let e = engine_of(prog)?;
    let kind = service_kind(t, ns, e, &a).unwrap_or_else(|| e.kind());
    Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()))
}

/// Tjänsteslaget för kommandot `a` (som startar `e` i `ns`), om noden och
/// tjänsten finns i `t`. Pid-filen skiljer två tjänster med samma motor åt.
fn service_kind(t: &Topology, ns: &str, e: ServiceEngine, a: &[&str]) -> Option<ServiceKind> {
    let n = t.nodes.iter().find(|n| n.netns() == Some(ns))?;
    let pid = pid_in_argv(a);
    n.ns.services.iter().enumerate().find_map(|(i, s)| {
        let same_pid = pid.as_deref().is_none_or(|p| paths_of(&n.name, s, i).pid == p);
        (s.engine == e && same_pid).then_some(s.kind)
    })
}

/// Pid:en i en pid-fils första rad, om den går att läsa.
pub fn parse_pid(text: &str) -> Option<u32> {
    text.lines().next()?.trim().parse().ok().filter(|p| *p > 0)
}

/// En textrad som sammanfattar tjänsten, t.ex. "webbservern (Nginx) på port 80".
pub fn describe(s: &Service) -> String {
    if s.kind == ServiceKind::Ids {
        let mode = match s.ids_mode {
            crate::model::IdsMode::Ids => "IDS-läge",
            crate::model::IdsMode::Ips => "IPS-läge",
        };
        return format!("{} ({}) i {mode}", s.kind.label(), s.engine.label());
    }
    if s.kind == ServiceKind::Monitor {
        return format!("{} ({})", s.kind.label(), s.engine.label());
    }
    format!("{} ({}) på port {}", s.kind.label(), s.engine.label(), port(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Service, ServiceKind};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "pc1".into();
        n.ns.services = vec![Service::default()];
        n
    }

    /// En process som struntar i stoppsignalen får inte leva kvar.
    #[test]
    fn stoppskriptet_avslutar_en_envis_process() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::process::Command::new("sh")
            .args(["-c", "trap '' TERM; echo klar; while :; do sleep 0.2; done"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Signalen skickas först när processen ignorerar den.
        let mut ready = [0u8; 4];
        std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut ready).unwrap();
        let pid = std::env::temp_dir().join(format!("natlabb-envis-{}.pid", std::process::id()));
        std::fs::write(&pid, format!("{}\n", child.id())).unwrap();
        let mut stop = std::process::Command::new("sh")
            .args(["-c", stop_script(), STOP_NAME, pid.to_str().unwrap()])
            .spawn()
            .unwrap();
        let status = child.wait().unwrap();
        assert!(stop.wait().unwrap().success());
        let _ = std::fs::remove_file(&pid);
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn base64_med_kanda_varden() {
        assert_eq!(base64(""), "");
        assert_eq!(base64("a"), "YQ==");
        assert_eq!(base64("hej"), "aGVq");
        assert_eq!(base64("Nätlabb"), "TsOkdGxhYmI=");
    }

    #[test]
    fn filerna_ligger_under_run_natlabb_svc() {
        let n = node();
        let p = paths("pc1", 0);
        assert_eq!(p.dir, "/run/natlabb/svc/pc1/s0");
        assert_eq!(p.conf, "/run/natlabb/svc/pc1/s0/service.conf");
        assert_eq!(p.pid, "/run/natlabb/svc/pc1/s0/service.pid");
        assert_eq!(p.page, "/run/natlabb/svc/pc1/s0/www/index.html");
        assert_eq!(node_dir("pc1"), "/run/natlabb/svc/pc1");
        // Webbservern skriver under /run/natlabb/svc.
        assert_eq!(pid_path(&n, 0), "/run/natlabb/svc/pc1/s0/service.pid");
        assert!(dir_ok("/run/natlabb/svc/pc1/s0"));
        assert!(!dir_ok("/run/natlabb/svc/pc1"));
        assert!(!dir_ok("/run/natlabb/svc/pc1/x0"));
        assert!(!dir_ok("/tmp/s0"));
    }

    #[test]
    fn bind9_skriver_under_var_cache_bind() {
        let mut n = node();
        n.ns.services[0] = Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            ..Service::default()
        };
        // AppArmors profil för `named` tillåter bara skrivning under /var/cache/bind.
        let p = paths_of(&n.name, &n.ns.services[0], 2);
        assert_eq!(p.dir, "/var/cache/bind/natlabb/pc1/s2");
        assert_eq!(p.conf, "/var/cache/bind/natlabb/pc1/s2/service.conf");
        assert_eq!(p.pid, "/var/cache/bind/natlabb/pc1/s2/service.pid");
        assert_eq!(pid_path(&n, 0), "/var/cache/bind/natlabb/pc1/s0/service.pid");
        assert_eq!(bind_node_dir("pc1"), "/var/cache/bind/natlabb/pc1");
        assert!(bind_path_ok("/var/cache/bind/natlabb"));
        assert!(bind_path_ok("/var/cache/bind/natlabb/pc1/s0/service.conf"));
        assert!(bind_path_ok("/var/cache/bind/natlabb/pc1/s0/"));
        assert!(!bind_path_ok("/var/cache/bind"));
        assert!(!bind_path_ok("/var/cache/bind/natlabb/../etc"));
        assert!(!bind_path_ok("/etc/bind/named.conf"));
        assert!(bind_dir_ok("/var/cache/bind/natlabb/pc1/s0"));
        assert!(!bind_dir_ok("/var/cache/bind/natlabb/pc1"));
        assert!(!bind_dir_ok("/var/cache/bind/natlabb/pc1/x0"));
        assert!(!bind_dir_ok("/run/natlabb/svc/pc1/s0"));
        // dnsmasq har ingen profil och skriver kvar under /run/natlabb/svc.
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        assert_eq!(
            paths_of(&n.name, &n.ns.services[0], 0).dir,
            "/run/natlabb/svc/pc1/s0"
        );
    }

    #[test]
    fn bara_vagar_under_tjanstemappen() {
        assert!(path_ok("/run/natlabb/svc"));
        assert!(path_ok("/run/natlabb/svc/pc1/s0/service.conf"));
        assert!(path_ok("/run/natlabb/svc/pc1/s0/"));
        assert!(!path_ok("/run/natlabb/svc2/pc1"));
        assert!(!path_ok("/run/natlabb/svc/../etc/passwd"));
        assert!(!path_ok("/run/natlabb/svc/pc1/./s0"));
        assert!(!path_ok("/etc/nginx/nginx.conf"));
        assert!(!path_ok("/run/natlabb/svc/pc 1/s0"));
    }

    #[test]
    fn adressen_till_startsidan() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let l = t.add_link(sw, pc);
        t.link_mut(l).unwrap().b.iface.addrs = vec!["fd00::1/64".into()];
        assert_eq!(node_addr(&t, t.node(pc).unwrap()).as_deref(), Some("fd00::1"));
        // IPv4 väljs före IPv6, även när IPv6 står först.
        t.link_mut(l).unwrap().b.iface.addrs = vec!["fd00::1/64".into(), "10.0.0.1/24".into()];
        assert_eq!(node_addr(&t, t.node(pc).unwrap()).as_deref(), Some("10.0.0.1"));
        // En nod utan adress ger ingen.
        t.link_mut(l).unwrap().b.iface.addrs.clear();
        assert!(node_addr(&t, t.node(pc).unwrap()).is_none());
    }

    #[test]
    fn startsidan_och_egen_html() {
        let h = page_html("pc1", "10.50.0.1", "");
        assert!(h.contains("<title>pc1</title>") && h.contains("10.50.0.1"));
        assert!(h.contains("<!doctype html>") && h.contains("lang=\"sv\""));
        assert!(page_html("x<y", "", "").contains("x&lt;y"));
        assert_eq!(page_html("pc1", "10.0.0.1", "<b>hej</b>"), "<b>hej</b>");
    }

    #[test]
    fn konfigurationen_for_bada_motorerna() {
        let mut n = node();
        let p = paths("pc1", 0);
        let c = config(&n, 0);
        assert!(c.contains(&format!("pid {};", p.pid)));
        assert!(c.contains("listen 80;") && c.contains(&format!("root {};", p.www)));
        assert!(c.contains(&format!("access_log {};", p.log)));
        n.ns.services[0] = Service {
            engine: ServiceEngine::Apache,
            port: 8080,
            ..Service::default()
        };
        let c = config(&n, 0);
        assert!(c.contains(&format!("PidFile \"{}\"", p.pid)));
        assert!(c.contains("Listen 8080"));
        assert!(c.contains("LoadModule mpm_event_module"));
        assert!(c.contains(&format!("DocumentRoot \"{}\"", p.www)));
        assert!(!c.contains("/etc/apache2"));
    }

    #[test]
    fn start_och_stopp() {
        let n = node();
        let a = start_argv(&n, 0);
        assert_eq!(&a[..2], ["nginx", "-c"]);
        assert!(a.contains(&"/run/natlabb/svc/pc1/s0/service.conf".to_string()));
        assert!(
            a.contains(&"/run/natlabb/svc/pc1/s0/".to_string())
                && a.contains(&"/run/natlabb/svc/pc1/s0/error.log".to_string())
        );
        // Stoppet väntar tills processen har gått, så att en omstart inte
        // tappar bort den nya pid-filen.
        let stop = stop_argv(&n, 0);
        assert_eq!(&stop[..4], ["sh", "-c", stop_script(), "natlabb-stop"]);
        assert_eq!(stop[4], "/run/natlabb/svc/pc1/s0/service.pid");
        let sv: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        let mut n2 = node();
        n2.ns.services[0].engine = ServiceEngine::Apache;
        let a = start_argv(&n2, 0);
        assert_eq!(&a[..2], ["apache2", "-d"]);
        let sv: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        assert!(pid_in_argv(&["dnsmasq", "--pid-file=/x.pid"]).is_none());
    }

    #[test]
    fn dns_tjansternas_kommandon() {
        let mut n = node();
        n.ns.services[0] = Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            ..Service::default()
        };
        // Konfigurationen och zonfilerna skrivs av DNS-skriptet.
        let a = setup_argv(&n, 0, "10.0.0.1");
        assert_eq!(&a[..4], ["sh", "-c", crate::dns::setup_script(), "natlabb-dns"]);
        // Bind9 skriver under /var/cache/bind, som AppArmors profil tillåter.
        assert_eq!(a[4], "/var/cache/bind/natlabb/pc1/s0");
        // Bind9 körs direkt. Förhandsgranskningen känner igen den och stoppet
        // hittar pid-filen; den gamla kopian i tjänstekatalogen är inte längre
        // ett tjänsteprogram.
        let s = start_argv(&n, 0);
        assert_eq!(s[0], "/usr/sbin/named");
        assert!(is_start(&s[0]));
        assert!(!is_start("/run/natlabb/svc/pc1/s0/named"));
        let sv: Vec<&str> = s.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/var/cache/bind/natlabb/pc1/s0/service.pid")
        );
        let mut argv = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(s);
        assert_eq!(
            start_line(&Topology::default(), &argv).as_deref(),
            Some("startar DNS-servern (Bind9) på pc1")
        );
        // dnsmasq får pid-filen med `-x`, som stoppet hittar.
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        let s = start_argv(&n, 0);
        assert_eq!(
            s,
            [
                "dnsmasq",
                "-C",
                "/run/natlabb/svc/pc1/s0/service.conf",
                "-x",
                "/run/natlabb/svc/pc1/s0/service.pid"
            ]
            .map(String::from)
            .to_vec()
        );
        let sv: Vec<&str> = s.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        assert_eq!(describe(&n.ns.services[0]), "DNS-servern (Dnsmasq) på port 53");
        let mut argv = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(s);
        assert_eq!(
            start_line(&Topology::default(), &argv).as_deref(),
            Some("startar DNS-servern (Dnsmasq) på pc1")
        );
    }

    #[test]
    fn loggfilerna_for_varje_tjanst() {
        let mut n = node();
        assert_eq!(
            log_paths(&n, 0),
            vec![
                ("access.log", "/run/natlabb/svc/pc1/s0/access.log".to_string()),
                ("error.log", "/run/natlabb/svc/pc1/s0/error.log".to_string()),
            ]
        );
        // Bind9 loggar i error.log (under /var/cache/bind) och dnsmasq i
        // dnsmasq.log (under /run/natlabb/svc).
        n.ns.services[0] = Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            ..Service::default()
        };
        assert_eq!(
            log_paths(&n, 0),
            vec![(
                "error.log",
                "/var/cache/bind/natlabb/pc1/s0/error.log".to_string()
            )]
        );
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        assert_eq!(
            log_paths(&n, 0),
            vec![("dnsmasq.log", "/run/natlabb/svc/pc1/s0/dnsmasq.log".to_string())]
        );
    }

    #[test]
    fn kontroll_och_omstart() {
        let n = node();
        assert_eq!(
            check_argv(&n, 0),
            ["pkill", "-0", "-F", "/run/natlabb/svc/pc1/s0/service.pid"]
                .map(String::from)
                .to_vec()
        );
        let (stop, start) = restart_argv(&n, 0);
        assert_eq!(stop, stop_argv(&n, 0));
        assert_eq!(start, start_argv(&n, 0));
        // I en namnrymd läggs `ip netns exec` framför.
        let a = in_ns(&n, start.clone());
        assert_eq!(&a[..4], ["ip", "netns", "exec", "pc1"]);
        assert_eq!(&a[4..], start.as_slice());
        // En värd som är datorn själv har ingen namnrymd.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Host, [0.0, 0.0]);
        let host = t.node_mut(id).unwrap();
        host.name = "vard".into();
        host.ns.in_root = true;
        assert_eq!(in_ns(host, start.clone()), start);
    }

    #[test]
    fn lastbalanserarens_kommandon() {
        let mut n = node();
        n.ns.services[0] = Service {
            kind: ServiceKind::Balancer,
            engine: ServiceEngine::Nginx,
            ..Service::default()
        };
        // Nginx som lastbalanserare får lastbalanserns konfiguration.
        assert!(config(&n, 0).contains("upstream backend"));
        n.ns.services[0].engine = ServiceEngine::Haproxy;
        let c = config(&n, 0);
        assert!(c.contains("frontend http") && c.contains("backend servers"));
        let a = start_argv(&n, 0);
        assert_eq!(
            a,
            [
                "haproxy",
                "-f",
                "/run/natlabb/svc/pc1/s0/service.conf",
                "-p",
                "/run/natlabb/svc/pc1/s0/service.pid",
                "-D"
            ]
            .map(String::from)
            .to_vec()
        );
        assert!(is_start(&a[0]));
        let sv: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        // Stoppet hittar pid-filen som HAProxy skrev.
        let stop = stop_argv(&n, 0);
        assert_eq!(stop[4], "/run/natlabb/svc/pc1/s0/service.pid");
        // Förhandsgranskningen visar lastbalanseraren även för Nginx, eftersom
        // tjänsteslaget hämtas från nodens tjänst.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut lb = t.node(id).unwrap().clone();
        lb.name = "pc1".into();
        lb.ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine: ServiceEngine::Nginx,
            ..Service::default()
        }];
        *t.node_mut(id).unwrap() = lb.clone();
        let mut argv = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(start_argv(&lb, 0));
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar lastbalanseraren (Nginx) på pc1")
        );
    }

    #[test]
    fn proxyserverns_kommandon() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut px = t.node(id).unwrap().clone();
        px.name = "pc1".into();
        px.ns.services = vec![Service {
            kind: ServiceKind::Proxy,
            engine: ServiceEngine::Tinyproxy,
            allowed_networks: vec!["10.60.0.0/24".into()],
            blocked_domains: vec!["exempel.se".into()],
            ..Service::default()
        }];
        *t.node_mut(id).unwrap() = px.clone();
        // Filerna skrivs med det fasta skriptet, och starten kör programmet.
        let setup = setup_argv(&px, 0, "10.60.0.1");
        assert_eq!(
            &setup[..4],
            ["sh", "-c", crate::proxy::setup_script(), "natlabb-proxy"]
        );
        assert_eq!(&setup[4..6], ["/run/natlabb/svc/pc1/s0", "tinyproxy"]);
        let start = start_argv(&px, 0);
        assert_eq!(
            &start[..4],
            ["sh", "-c", crate::proxy::start_script(), "natlabb-proxy-start"]
        );
        assert_eq!(&start[4..], ["/run/natlabb/svc/pc1/s0", "tinyproxy"]);
        let sv: Vec<&str> = start.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        // Stoppet är tjänsternas vanliga skript och hittar pid-filen.
        let stop = stop_argv(&px, 0);
        assert_eq!(stop[4], "/run/natlabb/svc/pc1/s0/service.pid");
        // Liveinfon läser åtkomst- och felloggen.
        assert_eq!(
            log_paths(&px, 0),
            vec![
                ("access.log", "/run/natlabb/svc/pc1/s0/access.log".to_string()),
                ("error.log", "/run/natlabb/svc/pc1/s0/error.log".to_string()),
            ]
        );
        let mut argv = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(start);
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar proxyservern (Tinyproxy) på pc1")
        );
        // En annan motor ger ingen proxykonfiguration.
        px.ns.services[0].engine = ServiceEngine::Nginx;
        assert!(config(&px, 0).is_empty());
    }

    #[test]
    fn vpn_tunnelns_kommandon() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "vpn1".into();
        n.ns.forwarding = true;
        n.ns.services = vec![Service {
            kind: ServiceKind::Vpn,
            engine: ServiceEngine::Wireguard,
            vpn_address: "10.99.0.1/24".into(),
            ..Service::default()
        }];
        *t.node_mut(id).unwrap() = n.clone();
        // Tunneln stoppas med `wg-quick down` inuti nodens namnrymd, eftersom
        // gränssnittet och dess rutter finns där.
        assert_eq!(
            stop_argv(&n, 0),
            ["wg-quick", "down", "/run/natlabb/svc/vpn1/s0/wg0.conf"]
                .map(String::from)
                .to_vec()
        );
        // Den som stoppar tunneln lägger till namnrymden.
        assert_eq!(
            in_ns(&n, stop_argv(&n, 0)),
            [
                "ip",
                "netns",
                "exec",
                "vpn1",
                "wg-quick",
                "down",
                "/run/natlabb/svc/vpn1/s0/wg0.conf"
            ]
            .map(String::from)
            .to_vec()
        );
        let stop = stop_argv(&n, 0);
        let sv: Vec<&str> = stop.iter().map(String::as_str).collect();
        // Det finns ingen pid-fil att stoppa.
        assert!(pid_in_argv(&sv).is_none());
        // Läget läses från gränssnittet i nodens namnrymd.
        assert_eq!(
            check_argv(&n, 0),
            ["ip", "netns", "exec", "vpn1", "ip", "link", "show", "wg0"]
                .map(String::from)
                .to_vec()
        );
        // Liveinfon visar ingen loggfil för tunneln.
        assert!(log_paths(&n, 0).is_empty());
        // Förhandsgranskningen visar VPN-gatewayn.
        let mut argv = ["ip", "netns", "exec", "vpn1"].map(String::from).to_vec();
        argv.extend(crate::vpn::start_argv(&n, 0));
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar VPN-gatewayn (WireGuard) på vpn1")
        );
        // En annan motor har ingen tunnel här: tjänsternas vanliga stoppskript.
        n.ns.services[0].engine = ServiceEngine::Openvpn;
        let stop = stop_argv(&n, 0);
        assert_eq!(&stop[..3], ["sh", "-c", stop_script()]);
        // OpenVPN startas och stoppas med pid-filen som de andra tjänsterna.
        assert_eq!(start_argv(&n, 0), crate::vpn::openvpn_start_argv(&n, 0));
        let mut start = ["ip", "netns", "exec", "vpn1"].map(String::from).to_vec();
        start.extend(start_argv(&n, 0));
        assert_eq!(
            start_line(&t, &start).as_deref(),
            Some("startar VPN-gatewayn (OpenVPN) på vpn1")
        );
        let start_argv = start_argv(&n, 0);
        let sv: Vec<&str> = start_argv.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/vpn1/s0/service.pid")
        );
        assert_eq!(
            log_paths(&n, 0),
            vec![
                ("access.log", "/run/natlabb/svc/vpn1/s0/access.log".to_string()),
                ("error.log", "/run/natlabb/svc/vpn1/s0/error.log".to_string()),
            ]
        );
    }

    #[test]
    fn ids_tjanstens_kommandon() {
        use crate::model::IdsMode;
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "r1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Ids,
            engine: ServiceEngine::Snort,
            ids_mode: IdsMode::Ids,
            ids_rules: crate::ids::default_rules(),
            ..Service::default()
        }];
        *t.node_mut(id).unwrap() = n.clone();
        // Filerna skrivs med det fasta skriptet och starten kör programmet.
        let setup = setup_argv(&n, 0, "10.0.0.1");
        assert_eq!(
            &setup[..4],
            ["sh", "-c", crate::ids::setup_script(), "natlabb-ids"]
        );
        assert_eq!(setup[4], "/run/natlabb/svc/r1/s0");
        assert_eq!(setup[5], "service.conf");
        assert!(config(&n, 0).contains("output alert_fast: alert"));
        let start = start_argv(&n, 0);
        assert_eq!(
            &start[..4],
            ["sh", "-c", crate::ids::start_script(), "natlabb-ids-start"]
        );
        assert_eq!(&start[4..], ["/run/natlabb/svc/r1/s0", "snort", "ids", "eth0"]);
        let sv: Vec<&str> = start.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/r1/s0/service.pid")
        );
        // Stoppet är tjänsternas vanliga skript och hittar pid-filen.
        assert_eq!(stop_argv(&n, 0)[4], "/run/natlabb/svc/r1/s0/service.pid");
        // Liveinfon läser larmfilen och felloggen.
        assert_eq!(
            log_paths(&n, 0),
            vec![
                ("alert", "/run/natlabb/svc/r1/s0/alert".to_string()),
                ("error.log", "/run/natlabb/svc/r1/s0/error.log".to_string()),
            ]
        );
        n.ns.services[0].engine = ServiceEngine::Suricata;
        assert_eq!(log_paths(&n, 0)[0].0, "eve.json");
        let mut argv = ["ip", "netns", "exec", "r1"].map(String::from).to_vec();
        argv.extend(start);
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar IDS/IPS-tjänsten (Snort) på r1")
        );
        assert_eq!(
            describe(&n.ns.services[0]),
            "IDS/IPS-tjänsten (Suricata) i IDS-läge"
        );
        n.ns.services[0].ids_mode = IdsMode::Ips;
        assert_eq!(
            describe(&n.ns.services[0]),
            "IDS/IPS-tjänsten (Suricata) i IPS-läge"
        );
        // En annan motor ger ingen IDS-konfiguration.
        n.ns.services[0].engine = ServiceEngine::Nginx;
        assert!(config(&n, 0).is_empty() || !config(&n, 0).contains("alert_fast"));
    }

    #[test]
    fn skriptet_skriver_bada_filerna() {
        let s = setup_script();
        assert!(s.starts_with("#!/bin/sh"));
        assert!(s.contains("mkdir -p \"$d/www\""));
        assert!(s.contains("base64 -d > \"$d/service.conf\""));
        assert!(s.contains("base64 -d > \"$d/www/index.html\""));
        let n = node();
        let a = setup_argv(&n, 0, "10.50.0.1");
        assert_eq!(&a[..4], ["sh", "-c", s, "natlabb-service"]);
        assert_eq!(a[4], "/run/natlabb/svc/pc1/s0");
        // Innehållet är base64, alltså bara vanliga tecken.
        for x in &a[5..] {
            assert!(
                x.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
    }

    #[test]
    fn forhandsgranskningens_rad() {
        let n = node();
        let mut argv = vec![
            "ip".to_string(),
            "netns".to_string(),
            "exec".to_string(),
            n.name.clone(),
        ];
        argv.extend(start_argv(&n, 0));
        assert_eq!(
            start_line(&Topology::default(), &argv).as_deref(),
            Some("startar webbservern (Nginx) på pc1")
        );
        assert!(start_line(&Topology::default(), &["ip".to_string(), "addr".to_string()]).is_none());
    }

    #[test]
    fn databasserverns_kommandon() {
        let mut n = node();
        n.ns.services[0] = Service {
            kind: ServiceKind::Database,
            engine: ServiceEngine::Postgres,
            database: "skolan".into(),
            db_user: "lisa".into(),
            db_password: "hemlig".into(),
            allowed_networks: vec!["10.80.1.0/24".into()],
            ..Service::default()
        };
        // Konfigurationen skrivs av det fasta skriptet.
        let a = setup_argv(&n, 0, "10.80.1.1");
        if crate::postgres::bin_dir().is_none() {
            assert!(a.is_empty() && start_argv(&n, 0).is_empty());
            return;
        }
        assert_eq!(
            &a[..4],
            ["sh", "-c", crate::postgres::setup_script(), "natlabb-postgres"]
        );
        let s = start_argv(&n, 0);
        assert_eq!(
            &s[..4],
            [
                "sh",
                "-c",
                crate::postgres::start_script(),
                "natlabb-postgres-start"
            ]
        );
        let sv: Vec<&str> = s.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
        );
        // Stoppet stoppar serverprocessen med pid-filen.
        let stop = stop_argv(&n, 0);
        assert_eq!(
            &stop[..4],
            [
                "sh",
                "-c",
                crate::postgres::stop_script(),
                "natlabb-postgres-stop"
            ]
        );
        assert_eq!(stop[4], "/run/natlabb/svc/pc1/s0/service.pid");
        assert_eq!(
            log_paths(&n, 0),
            vec![("error.log", "/run/natlabb/svc/pc1/s0/error.log".to_string())]
        );
        assert_eq!(
            describe(&n.ns.services[0]),
            "databasservern (PostgreSQL) på port 5432"
        );
        let mut argv = ["ip", "netns", "exec", "pc1"].map(String::from).to_vec();
        argv.extend(s);
        assert_eq!(
            start_line(&Topology::default(), &argv).as_deref(),
            Some("startar databasservern (PostgreSQL) på pc1")
        );
        assert!(installed(ServiceEngine::Postgres) || crate::postgres::bin_dir().is_none());
    }

    #[test]
    fn pid_ur_pidfilen() {
        assert_eq!(parse_pid("1234\n"), Some(1234));
        assert_eq!(parse_pid("0\n"), None);
        assert_eq!(parse_pid(""), None);
        assert_eq!(parse_pid("inte ett tal"), None);
    }

    #[test]
    fn beskrivningen() {
        let s = Service::default();
        assert_eq!(describe(&s), "webbservern (Nginx) på port 80");
        assert_eq!(ServiceKind::Web.label(), "webbservern");
    }
}
