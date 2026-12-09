//! Tjänster i labben: program som körs inuti en nods namnrymd.
//!
//! En tjänst (t.ex. en webbserver) är en vanlig L3-nod med `ns.services`.
//! Nätlabb startar värdens eget program inuti nodens namnrymd
//! (`ip netns exec NOD ...`), precis som DHCP-servern i `crate::dhcp`. Inget
//! i datorns `/etc` rörs och varje instans får egna filer:
//!
//! ```text
//! /run/natlabb/svc/<nod>/<tjänst>/
//!     service.conf   konfigurationen (nginx.conf eller apache2.conf)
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
//! DNS-servern (Bind9 och dnsmasq) använder samma katalog och samma start och
//! stopp, men egna filer; se `crate::dns`.

use crate::model::{Node, Service, ServiceEngine, ServiceKind, Topology};

/// Mappen (som root) för tjänsternas filer.
pub const RUN_DIR: &str = "/run/natlabb/svc";
/// Mappen ovanför `RUN_DIR`, som tas bort när den blir tom.
pub const RUN_PARENT: &str = "/run/natlabb";
/// `$0` i skalskriptet, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-service";
/// `$0` i stoppskriptet, så att `allow` känner igen det.
pub const STOP_NAME: &str = "natlabb-stop";

/// Skriptet som stoppar tjänsten och väntar tills processen har gått.
/// Nginx och Apache tar bort sin pid-fil när de stänger ner. Startas en ny
/// process direkt kan den gamla därför ta bort den nya pid-filen, och då går
/// den nya processen inte att stoppa. Väntan gör en omstart säker.
pub fn stop_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: stoppar tjänsten och väntar tills processen har gått.
f="$1"
[ -f "$f" ] || exit 0
pkill -F "$f" || true
i=0
while pkill -0 -F "$f" 2>/dev/null; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        break
    fi
    sleep 0.05
done
exit 0
"#
}

/// Tjänstens port, eller tjänsteslagets standardport (80 eller 53) om den är 0.
pub fn port(s: &Service) -> u16 {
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

pub fn paths(node: &str, index: usize) -> Paths {
    let dir = format!("{}/{node}/s{index}", RUN_DIR);
    Paths {
        conf: format!("{dir}/service.conf"),
        pid: format!("{dir}/service.pid"),
        log: format!("{dir}/access.log"),
        error: format!("{dir}/error.log"),
        www: format!("{dir}/www"),
        page: format!("{dir}/www/index.html"),
        dir,
    }
}

/// Pid-filen för tjänst `index` (som stoppet och liveinfon läser).
pub fn pid_path(node: &str, index: usize) -> String {
    paths(node, index).pid
}

/// Ligger `p` i Nätlabbs tjänstemapp (eller är den själva roten)?
/// Används av `allow`; en avslutande `/` (nginx `-p`) tillåts.
pub fn path_ok(p: &str) -> bool {
    if p.contains(' ') || p.chars().any(|c| c.is_control()) {
        return false;
    }
    let p = p.strip_suffix('/').unwrap_or(p);
    let Some(rest) = p.strip_prefix(RUN_DIR) else {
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

/// Är `d` katalogen för en enskild tjänst (`RUN_DIR/<nod>/s<tal>`)?
pub fn dir_ok(d: &str) -> bool {
    if !path_ok(d) {
        return false;
    }
    let Some(rest) = d.strip_prefix(RUN_DIR).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    parts.len() == 2
        && !parts[0].is_empty()
        && parts[1]
            .strip_prefix('s')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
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

fn nginx_conf(p: &Paths, port: u16) -> String {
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
        port = port
    )
}

/// Modulkatalogen i Debians och Ubuntus apache2-paket.
pub const APACHE_MODULES: &str = "/usr/lib/apache2/modules";

fn apache_conf(p: &Paths, port: u16) -> String {
    let m = APACHE_MODULES;
    // `unixd` och `log_config` är inbyggda i Debians och Ubuntus apache2, så
    // de laddas inte (det går inte att ladda en inbyggd modul). `mime` lämnas
    // bort eftersom den kräver en `mime.types`-fil; sidan serveras ändå.
    format!(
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
    )
}

/// Konfigurationen för tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    if s.kind == ServiceKind::Dns {
        return crate::dns::config(n, index);
    }
    if s.kind == ServiceKind::Balancer {
        return crate::balance::config(n, index);
    }
    let p = paths(&n.name, index);
    match s.engine {
        ServiceEngine::Nginx => nginx_conf(&p, port(s)),
        ServiceEngine::Apache => apache_conf(&p, port(s)),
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
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = text.as_bytes();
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
    let p = paths(&n.name, index);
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

/// Motorn för ett startprogram. Bind9 körs som en kopia i tjänstekatalogen
/// (`<katalog>/named`), som också räknas som `named`.
fn engine_of(program: &str) -> Option<ServiceEngine> {
    if let Some(e) = ServiceEngine::from_program(program) {
        return Some(e);
    }
    let name = program.rsplit('/').next()?;
    let e = ServiceEngine::from_program(name)?;
    (e == ServiceEngine::Bind9 && path_ok(program)).then_some(e)
}

/// Är `p` ett tjänsteprogram (nginx, apache2, named eller dnsmasq)?
pub fn is_start(p: &str) -> bool {
    engine_of(p).is_some()
}

/// argv (utan `ip netns exec`) som startar tjänsten i bakgrunden. Programmet
/// skriver sin pid-fil i tjänstens katalog.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    if s.kind == ServiceKind::Dns {
        return crate::dns::start_argv(n, index);
    }
    if s.kind == ServiceKind::Balancer {
        return crate::balance::start_argv(n, index);
    }
    web_start_argv(n, index)
}

/// argv som startar en webbserver (Nginx eller Apache) i bakgrunden.
pub(crate) fn web_start_argv(n: &Node, index: usize) -> Vec<String> {
    let p = paths(&n.name, index);
    match n.ns.services[index].engine {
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
        _ => Vec::new(),
    }
}

/// argv som stoppar tjänsten och väntar tills processen har gått (ignorera fel).
pub fn stop_argv(node: &str, index: usize) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        stop_script().to_string(),
        STOP_NAME.to_string(),
        pid_path(node, index),
    ]
    .to_vec()
}

/// argv som kontrollerar om tjänsten kör: `pkill -0 -F` mot pid-filen.
/// Kommandot lyckas bara när processen i pid-filen finns.
pub fn check_argv(node: &str, index: usize) -> Vec<String> {
    vec![
        "pkill".to_string(),
        "-0".to_string(),
        "-F".to_string(),
        pid_path(node, index),
    ]
}

/// Loggfilerna liveinfon visar för tjänst `index`: namn och sökväg. Webbservern
/// skriver `access.log` och `error.log`; Bind9:s `logging` går till `error.log`
/// och dnsmasq loggar i `dnsmasq.log`.
pub fn log_paths(n: &Node, index: usize) -> Vec<(&'static str, String)> {
    log_paths_for(&n.name, &n.ns.services[index], index)
}

/// Som `log_paths`, men för en nod vars tjänster redan är lånade (inspektorn).
pub fn log_paths_for(node: &str, s: &Service, index: usize) -> Vec<(&'static str, String)> {
    let p = paths(node, index);
    if s.kind == ServiceKind::Dns {
        return match s.engine {
            ServiceEngine::Bind9 => vec![("error.log", p.error)],
            ServiceEngine::Dnsmasq => vec![("dnsmasq.log", format!("{}/dnsmasq.log", p.dir))],
            _ => Vec::new(),
        };
    }
    // HAProxy skriver till syslog, inte till någon fil i tjänstekatalogen.
    if s.engine == ServiceEngine::Haproxy {
        return Vec::new();
    }
    vec![("access.log", p.log), ("error.log", p.error)]
}

/// argv som startar om tjänsten: först stoppet, sedan starten.
pub fn restart_argv(n: &Node, index: usize) -> (Vec<String>, Vec<String>) {
    (stop_argv(&n.name, index), start_argv(n, index))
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
    if !argv.first().is_some_and(|p| is_start(p)) {
        return None;
    }
    for w in argv.windows(2) {
        // dnsmasq får pid-filen direkt med `-x`.
        if w[0] == "-x" && w[1].ends_with(".pid") && path_ok(w[1]) {
            return Some(w[1].to_string());
        }
        // HAProxy får pid-filen direkt med `-p`, till skillnad från Nginx,
        // där `-p` är katalogen.
        if w[0] == "-p" && w[1].ends_with(".pid") && path_ok(w[1]) {
            return Some(w[1].to_string());
        }
        if matches!(w[0], "-c" | "-p" | "-d") && path_ok(w[1]) {
            let d = w[1].trim_end_matches('/');
            let d = d.strip_suffix("/service.conf").unwrap_or(d);
            return Some(format!("{d}/service.pid"));
        }
    }
    None
}

/// Numret i en tjänstekatalog (`.../s<tal>`) ur en sökväg i argv.
fn dir_index(p: &str) -> Option<usize> {
    let p = p.strip_suffix('/').unwrap_or(p);
    let p = p.strip_suffix("/service.conf").unwrap_or(p);
    if !dir_ok(p) {
        return None;
    }
    p.rsplit('/').next()?.strip_prefix('s')?.parse().ok()
}

/// Tjänsteslaget i topologin för startkommandot. Det behövs för att Nginx
/// som lastbalanserare ska visas som lastbalanseraren, inte som webbservern.
fn service_kind(t: &Topology, ns: &str, args: &[&str]) -> Option<ServiceKind> {
    let index = args.iter().find_map(|w| dir_index(w))?;
    let n = t.nodes.iter().find(|n| n.name == ns)?;
    Some(n.ns.services.get(index)?.kind)
}

/// Raden förhandsgranskningen visar för en tjänst som startas, t.ex.
/// "startar webbservern (Nginx) på pc1". Tjänsteslaget hämtas från
/// topologin, så att Nginx som lastbalanserare visas rätt.
pub fn start_line(t: &Topology, argv: &[String]) -> Option<String> {
    let a: Vec<&str> = argv.iter().map(String::as_str).collect();
    let (ns, prog) = match a.as_slice() {
        ["ip", "netns", "exec", ns, prog, ..] => (*ns, *prog),
        _ => return None,
    };
    let e = engine_of(prog)?;
    let kind = service_kind(t, ns, &a[5..]).unwrap_or_else(|| e.kind());
    Some(format!("startar {} ({}) på {ns}", kind.label(), e.label()))
}

/// Pid:en i en pid-fils första rad, om den går att läsa.
pub fn parse_pid(text: &str) -> Option<u32> {
    text.lines().next()?.trim().parse().ok().filter(|p| *p > 0)
}

/// En textrad som sammanfattar tjänsten, t.ex. "webbservern (Nginx) på port 80".
pub fn describe(s: &Service) -> String {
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

    #[test]
    fn base64_med_kanda_varden() {
        assert_eq!(base64(""), "");
        assert_eq!(base64("a"), "YQ==");
        assert_eq!(base64("hej"), "aGVq");
        assert_eq!(base64("Nätlabb"), "TsOkdGxhYmI=");
    }

    #[test]
    fn filerna_ligger_under_run_natlabb_svc() {
        let p = paths("pc1", 0);
        assert_eq!(p.dir, "/run/natlabb/svc/pc1/s0");
        assert_eq!(p.conf, "/run/natlabb/svc/pc1/s0/service.conf");
        assert_eq!(p.pid, "/run/natlabb/svc/pc1/s0/service.pid");
        assert_eq!(p.page, "/run/natlabb/svc/pc1/s0/www/index.html");
        assert_eq!(node_dir("pc1"), "/run/natlabb/svc/pc1");
        assert_eq!(pid_path("pc1", 2), "/run/natlabb/svc/pc1/s2/service.pid");
        assert!(dir_ok("/run/natlabb/svc/pc1/s0"));
        assert!(!dir_ok("/run/natlabb/svc/pc1"));
        assert!(!dir_ok("/run/natlabb/svc/pc1/x0"));
        assert!(!dir_ok("/tmp/s0"));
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
        let stop = stop_argv("pc1", 0);
        assert_eq!(&stop[..4], ["sh", "-c", stop_script(), "natlabb-stop"]);
        assert_eq!(stop[4], "/run/natlabb/svc/pc1/s0/service.pid");
        assert!(stop_script().contains("pkill -0 -F"));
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
        assert_eq!(a[4], "/run/natlabb/svc/pc1/s0");
        // Bind9 startas som kopian i tjänstekatalogen. Förhandsgranskningen
        // känner igen den och stoppet hittar pid-filen.
        let s = start_argv(&n, 0);
        assert_eq!(s[0], "/run/natlabb/svc/pc1/s0/named");
        assert!(is_start(&s[0]));
        assert!(!is_start("/usr/bin/named"));
        let sv: Vec<&str> = s.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/pc1/s0/service.pid")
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
        // Bind9 loggar i error.log och dnsmasq i dnsmasq.log.
        n.ns.services[0] = Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            ..Service::default()
        };
        assert_eq!(
            log_paths(&n, 0),
            vec![("error.log", "/run/natlabb/svc/pc1/s0/error.log".to_string())]
        );
        n.ns.services[0].engine = ServiceEngine::Dnsmasq;
        assert_eq!(
            log_paths(&n, 0),
            vec![("dnsmasq.log", "/run/natlabb/svc/pc1/s0/dnsmasq.log".to_string())]
        );
    }

    #[test]
    fn kontroll_och_omstart() {
        assert_eq!(
            check_argv("pc1", 0),
            ["pkill", "-0", "-F", "/run/natlabb/svc/pc1/s0/service.pid"]
                .map(String::from)
                .to_vec()
        );
        let n = node();
        let (stop, start) = restart_argv(&n, 0);
        assert_eq!(stop, stop_argv("pc1", 0));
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
        assert_eq!(
            describe(&Service {
                kind: ServiceKind::Balancer,
                engine: ServiceEngine::Haproxy,
                ..Service::default()
            }),
            "lastbalanseraren (HAProxy) på port 80"
        );
    }

    #[test]
    fn lastbalanserarens_kommandon() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = "lb1".into();
        t.node_mut(id).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine: ServiceEngine::Haproxy,
            backends: vec![crate::model::Backend {
                addr: "10.0.0.2".into(),
                port: 0,
            }],
            ..Service::default()
        }];
        let n = t.node(id).unwrap().clone();
        let s = start_argv(&n, 0);
        assert_eq!(
            s,
            [
                "haproxy",
                "-f",
                "/run/natlabb/svc/lb1/s0/service.conf",
                "-p",
                "/run/natlabb/svc/lb1/s0/service.pid",
                "-D"
            ]
            .map(String::from)
            .to_vec()
        );
        let sv: Vec<&str> = s.iter().map(String::as_str).collect();
        assert_eq!(
            pid_in_argv(&sv).as_deref(),
            Some("/run/natlabb/svc/lb1/s0/service.pid")
        );
        assert!(config(&n, 0).contains("bind *:80") && config(&n, 0).contains("balance roundrobin"));
        // HAProxy skriver inga loggfiler i tjänstekatalogen.
        assert!(log_paths(&n, 0).is_empty());
        let mut argv = ["ip", "netns", "exec", "lb1"].map(String::from).to_vec();
        argv.extend(s);
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar lastbalanseraren (HAProxy) på lb1")
        );
        // Nginx som lastbalanserare startas som Nginx men visas som lastbalanseraren.
        t.node_mut(id).unwrap().ns.services[0].engine = ServiceEngine::Nginx;
        let n = t.node(id).unwrap().clone();
        let s = start_argv(&n, 0);
        assert_eq!(&s[..3], ["nginx", "-c", "/run/natlabb/svc/lb1/s0/service.conf"]);
        assert!(config(&n, 0).contains("upstream backends"));
        let mut argv = ["ip", "netns", "exec", "lb1"].map(String::from).to_vec();
        argv.extend(s);
        assert_eq!(
            start_line(&t, &argv).as_deref(),
            Some("startar lastbalanseraren (Nginx) på lb1")
        );
    }
}
