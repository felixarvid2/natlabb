//! Proxyserver i labben: Squid och Tinyproxy.
//!
//! En proxyserver är en vanlig L3-nod med `ns.services` och
//! `ServiceKind::Proxy`, som webbservern i `crate::services`. Nätlabb skriver
//! tjänstens konfiguration och startar värdens eget program inuti nodens
//! namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf   squid.conf eller tinyproxy.conf
//!     blocked.txt    blockerade domäner som reguljära uttryck (bara Tinyproxy)
//!     service.pid    pid-filen som stoppet och liveinfon läser
//!     access.log     anropen liveinfon visar
//!     error.log      fel och startmeddelanden
//! ```
//!
//! Bara de nät användaren anger får använda proxyn. En tom lista betyder alla
//! nät, eftersom en proxy utan klienter inte gör någon nytta. Blockerade
//! domäner nekas före tillåtelsen, så en blockerads klient når aldrig fram
//! genom proxyn.
//!
//! Nät och domännamn kontrolleras innan de skrivs. Ett nät eller ett namn som
//! inte är välformat lämnas bort, så en labbfil kan inte smyga in egna rader i
//! konfigurationen. Skriptet som skriver filerna ger katalogen till motorns
//! användare (`proxy` eller `tinyproxy`), så att loggarna och pid-filen kan
//! skrivas inuti namnrymden. Båda programmen skriver sin pid-fil själva;
//! startskriptet väntar tills den finns.

use crate::model::{Node, Service, ServiceEngine};

/// Filen med de blockerade domänerna (Tinyproxy läser den).
pub const FILTER_FILE: &str = "blocked.txt";

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-proxy";
/// `$0` i skriptet som startar proxyservern, så att `allow` känner igen det.
pub const START_NAME: &str = "natlabb-proxy-start";

/// Användaren som äger tjänstekatalogen och kör programmet: Squid kör som
/// `proxy` och Tinyproxy som `tinyproxy`.
pub fn user(s: &Service) -> &'static str {
    match s.engine {
        ServiceEngine::Squid => "proxy",
        ServiceEngine::Tinyproxy => "tinyproxy",
        _ => "",
    }
}

/// Är `u` en av användarna en proxyserver kör som?
pub fn user_ok(u: &str) -> bool {
    u == "proxy" || u == "tinyproxy"
}

/// Är `p` ett av programmen en proxyserver startas med?
pub fn program_ok(p: &str) -> bool {
    p == ServiceEngine::Squid.program() || p == ServiceEngine::Tinyproxy.program()
}

/// Är `s` en proxyserver som ska startas med Squid eller Tinyproxy?
pub fn is_proxy(s: &Service) -> bool {
    s.kind == crate::model::ServiceKind::Proxy
        && matches!(s.engine, ServiceEngine::Squid | ServiceEngine::Tinyproxy)
}

/// De välformade näten som får använda proxyn, utan dubbletter.
pub fn networks(s: &Service) -> Vec<String> {
    crate::postgres::networks(s)
}

/// De välformade blockerade domänerna, gemener och utan dubbletter.
pub fn blocked(s: &Service) -> Vec<String> {
    clean_blocked(&s.blocked_domains)
}

/// De välformade namnen i `list`, gemener, utan avslutande punkt och utan
/// dubbletter. Ett namn som inte är välformat lämnas bort.
pub fn clean_blocked(list: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in list {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain_ok(&d) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Ett domännamn som går att blockera: välformat och med en toppdomän som
/// inte bara är siffror, så att en adress som `10.0.0.1` inte tas för ett namn.
pub fn domain_ok(d: &str) -> bool {
    crate::dns::domain_ok(d)
        && d.rsplit('.')
            .next()
            .is_some_and(|t| t.chars().any(|c| c.is_ascii_alphabetic()))
}

/// Konfigurationen för proxyservern i tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Squid => squid_conf(n, index),
        ServiceEngine::Tinyproxy => tinyproxy_conf(n, index),
        _ => String::new(),
    }
}

/// Squid:s konfiguration. `http_access` nekar de blockerade domänerna före
/// tillåtelsen, och en tom nätlista betyder att alla får använda proxyn.
/// Cachen är avstängd, så servern behöver ingen cachekatalog. Den stänger
/// snabbt (`shutdown_lifetime 1 seconds`), så att en omstart inte behöver
/// vänta en halv minut.
fn squid_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut out = format!(
        "# Nätlabb: proxyserver (Squid) på {node}.\n\
         http_port {port}\n\
         visible_hostname {node}\n\
         pid_filename {pid}\n\
         access_log stdio:{log}\n\
         cache_log {error}\n\
         cache deny all\n\
         shutdown_lifetime 1 seconds\n",
        node = n.name,
        port = crate::services::port(s),
        pid = p.pid,
        log = p.log,
        error = p.error
    );
    let nets = networks(s);
    let blocked = blocked(s);
    for net in &nets {
        out.push_str(&format!("acl allowed src {net}\n"));
    }
    for d in &blocked {
        out.push_str(&format!("acl blocked dstdomain .{d}\n"));
    }
    if !blocked.is_empty() {
        out.push_str("http_access deny blocked\n");
    }
    if nets.is_empty() {
        out.push_str("http_access allow all\n");
    } else {
        out.push_str("http_access allow allowed\nhttp_access deny all\n");
    }
    out
}

/// Tinyproxy:s konfiguration. Utan `Allow`-rader får alla använda proxyn.
/// Med blockerade domäner läser Tinyproxy `blocked.txt` med utökade reguljära
/// uttryck, och `FilterDefaultDeny No` betyder att bara träffarna nekas.
fn tinyproxy_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut out = format!(
        "# Nätlabb: proxyserver (Tinyproxy) på {node}.\n\
         User tinyproxy\n\
         Group tinyproxy\n\
         Port {port}\n\
         Timeout 600\n\
         PidFile \"{pid}\"\n\
         LogFile \"{log}\"\n\
         LogLevel Connect\n",
        node = n.name,
        port = crate::services::port(s),
        pid = p.pid,
        log = p.log
    );
    let blocked = blocked(s);
    for net in networks(s) {
        out.push_str(&format!("Allow {net}\n"));
    }
    if !blocked.is_empty() {
        out.push_str(&format!(
            "Filter \"{dir}/{FILTER_FILE}\"\n\
             FilterType ere\n\
             FilterDefaultDeny No\n",
            dir = p.dir
        ));
    }
    out
}

/// Innehållet i `blocked.txt`: ett reguljärt uttryck per domän som matchar
/// domänen själv och alla dess underdomäner.
pub fn filter_file(s: &Service) -> String {
    let mut out = String::from("# Nätlabb: blockerade domäner.\n");
    for d in blocked(s) {
        out.push_str(&format!("^(.+\\.)?{}$\n", d.replace('.', "\\.")));
    }
    out
}

/// Filerna skriptet skriver. Tinyproxy får `blocked.txt` utöver
/// konfigurationen.
pub fn files(n: &Node, index: usize) -> Vec<(String, String)> {
    let s = &n.ns.services[index];
    let mut out = vec![("service.conf".to_string(), config(n, index))];
    if s.engine == ServiceEngine::Tinyproxy {
        out.push((FILTER_FILE.to_string(), filter_file(s)));
    }
    out
}

/// Får skriptet skriva filen `name`?
pub fn file_ok(name: &str) -> bool {
    name == "service.conf" || name == FILTER_FILE
}

/// Det fasta skalskriptet som skriver filerna. Det tar tjänstekatalogen,
/// användaren som äger den och par av filnamn och base64-kodat innehåll.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en proxyservers filer.
set -e
d="$1"
u="$2"
shift 2
mkdir -p "$d"
while [ "$#" -ge 2 ]; do
    printf '%s' "$2" | base64 -d > "$d/$1"
    shift 2
done
: > "$d/access.log"
: > "$d/error.log"
chown -R "$u:$u" "$d"
chmod 700 "$d"
"#
}

/// argv (utan `ip netns exec`) som skriver filerna.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut v: Vec<String> = vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        p.dir.clone(),
        user(s).to_string(),
    ];
    for (name, content) in files(n, index) {
        v.push(name);
        v.push(crate::services::base64(&content));
    }
    v
}

/// Det fasta skalskriptet som startar proxyservern. Squid körs utan att
/// daemonisera i bakgrunden, Tinyproxy daemoniserar själv. Båda skriver
/// pid-filen i tjänstekatalogen, och skriptet väntar tills den finns så att
/// ett misslyckat program ger ett fel i planen i stället för tystnad.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar proxyservern i tjänstekatalogen.
set -e
d="$1"
p="$2"
rm -f "$d/service.pid"
case "$p" in
    squid)
        squid -f "$d/service.conf" -N >>"$d/error.log" 2>&1 &
        ;;
    tinyproxy)
        tinyproxy -c "$d/service.conf" >>"$d/error.log" 2>&1
        ;;
    *)
        echo "Nätlabb: okänt proxyprogram $p" >>"$d/error.log"
        exit 1
        ;;
esac
i=0
while [ ! -s "$d/service.pid" ]; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
        echo "Nätlabb: proxyservern startade inte" >>"$d/error.log"
        exit 1
    fi
    sleep 0.1
done
"#
}

/// argv (utan `ip netns exec`) som startar proxyservern. Programmet är
/// kontrollerat (`program_ok`), så en labbfil kan inte köra något annat.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    vec![
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        p.dir,
        s.engine.program().to_string(),
    ]
}

/// Problem med proxyns nät och blockerade domäner. `validate` visar dem som
/// varningar: det som inte är välformat lämnas bort.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    for n in &s.allowed_networks {
        if !n.trim().is_empty() && crate::postgres::network_ok(n).is_none() {
            out.push(format!(
                "\"{n}\" är inte ett giltigt nät (t.ex. 10.0.0.0/24), så ingen får använda \
                 proxyn från det."
            ));
        }
    }
    for d in &s.blocked_domains {
        let name = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if !name.is_empty() && !domain_ok(&name) {
            out.push(format!(
                "\"{d}\" är inte ett giltigt domännamn, så den blockeras inte."
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceKind, Topology};

    fn node() -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "proxy1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Proxy,
            engine: ServiceEngine::Squid,
            allowed_networks: vec!["10.70.0.0/24".into()],
            blocked_domains: vec!["exempel.se".into()],
            ..Service::default()
        }];
        n
    }

    #[test]
    fn squid_konfigurationen() {
        let n = node();
        let p = crate::services::paths("proxy1", 0);
        let c = config(&n, 0);
        assert!(c.contains("http_port 3128"));
        assert!(c.contains("visible_hostname proxy1"));
        assert!(c.contains(&format!("pid_filename {}", p.pid)));
        assert!(c.contains(&format!("access_log stdio:{}", p.log)));
        assert!(c.contains(&format!("cache_log {}", p.error)));
        assert!(c.contains("cache deny all"));
        // Servern stänger snabbt, så att en omstart inte fastnar.
        assert!(c.contains("shutdown_lifetime 1 seconds"));
        assert!(c.contains("acl allowed src 10.70.0.0/24"));
        assert!(c.contains("acl blocked dstdomain .exempel.se"));
        // Nekan står före tillåtelsen.
        let deny = c.find("http_access deny blocked").unwrap();
        let allow = c.find("http_access allow allowed").unwrap();
        assert!(deny < allow);
        assert!(c.contains("http_access deny all"));
        // En egen port och ett eget nät.
        let mut n2 = n.clone();
        n2.ns.services[0].port = 8080;
        n2.ns.services[0].allowed_networks = vec!["fd00::/64".into()];
        let c = config(&n2, 0);
        assert!(c.contains("http_port 8080"));
        assert!(c.contains("acl allowed src fd00::/64"));
    }

    #[test]
    fn tinyproxy_konfigurationen() {
        let mut n = node();
        n.ns.services[0].engine = ServiceEngine::Tinyproxy;
        let p = crate::services::paths("proxy1", 0);
        let c = config(&n, 0);
        assert!(c.contains("User tinyproxy"));
        assert!(c.contains("Group tinyproxy"));
        assert!(c.contains("Port 3128"));
        assert!(c.contains("Timeout 600"));
        assert!(c.contains(&format!("PidFile \"{}\"", p.pid)));
        assert!(c.contains(&format!("LogFile \"{}\"", p.log)));
        assert!(c.contains("LogLevel Connect"));
        assert!(c.contains("Allow 10.70.0.0/24"));
        assert!(c.contains(&format!("Filter \"{}/blocked.txt\"", p.dir)));
        assert!(c.contains("FilterType ere"));
        assert!(c.contains("FilterDefaultDeny No"));
        // Filterfilen matchar domänen och alla underdomäner.
        let f = filter_file(&n.ns.services[0]);
        assert!(f.contains(r"^(.+\.)?exempel\.se$"));
        // En egen port.
        n.ns.services[0].port = 8888;
        assert!(config(&n, 0).contains("Port 8888"));
    }

    #[test]
    fn tomma_listor_oppnar_for_alla() {
        let mut n = node();
        n.ns.services[0].allowed_networks.clear();
        n.ns.services[0].blocked_domains.clear();
        let c = config(&n, 0);
        // Utan nät får alla använda Squid, och ingen acl skrivs.
        assert!(c.contains("http_access allow all"));
        assert!(!c.contains("acl allowed") && !c.contains("acl blocked"));
        n.ns.services[0].engine = ServiceEngine::Tinyproxy;
        let c = config(&n, 0);
        assert!(!c.contains("Allow ") && !c.contains("Filter "));
        // Utan blockerade domäner nekas ingenting.
        n.ns.services[0].blocked_domains = vec!["   ".into()];
        assert!(blocked(&n.ns.services[0]).is_empty());
    }

    #[test]
    fn blockerade_domaner_filtreras() {
        let mut s = node().ns.services[0].clone();
        s.blocked_domains = vec![
            "Exempel.SE.".into(),
            "exempel.se".into(),
            "ond.example".into(),
            "inte en domän".into(),
            "10.0.0.1".into(),
        ];
        // Gemener, utan avslutande punkt och utan dubbletter. Ett namn med
        // mellanslag eller bara siffror lämnas bort.
        assert_eq!(blocked(&s), vec!["exempel.se", "ond.example"]);
        let f = filter_file(&s);
        assert!(f.contains(r"^(.+\.)?exempel\.se$"));
        assert!(f.contains(r"^(.+\.)?ond\.example$"));
        assert!(!f.contains("inte en domän"));
        assert!(!f.contains("10.0.0.1"));
        // Felformade nät lämnas bort.
        s.allowed_networks = vec!["10.70.0.7/24".into(), "ont-nat".into(), "fd00::/64".into()];
        assert_eq!(networks(&s), vec!["10.70.0.0/24", "fd00::/64"]);
    }

    #[test]
    fn bada_motorernas_filer() {
        let mut n = node();
        let written = files(&n, 0);
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].0, "service.conf");
        assert_eq!(written[0].1, config(&n, 0));
        // Tinyproxy får filterfilen också.
        n.ns.services[0].engine = ServiceEngine::Tinyproxy;
        let written = files(&n, 0);
        assert_eq!(written.len(), 2);
        assert_eq!(written[1].0, FILTER_FILE);
        assert_eq!(written[1].1, filter_file(&n.ns.services[0]));
        for name in ["service.conf", FILTER_FILE] {
            assert!(file_ok(name));
        }
        assert!(!file_ok("squid.conf"));
        assert!(!file_ok("../service.conf"));
    }

    #[test]
    fn problemen_lämnas_bort() {
        let mut s = node().ns.services[0].clone();
        assert!(problems(&s).is_empty());
        s.allowed_networks = vec!["ont-nat".into(), "10.70.0.0/24".into()];
        s.blocked_domains = vec!["exempel.se".into(), "fel namn".into()];
        let p = problems(&s);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p[0].contains("giltigt nät"));
        assert!(p[1].contains("giltigt domännamn"));
    }

    #[test]
    fn bara_proxymodulen_anvander_motorerna() {
        let mut n = node();
        assert_eq!(config(&n, 0), squid_conf(&n, 0));
        n.ns.services[0].engine = ServiceEngine::Nginx;
        // En annan motor ger ingen proxykonfiguration.
        assert!(config(&n, 0).is_empty());
    }

    #[test]
    fn anvandaren_och_programmet_kontrolleras() {
        let n = node();
        assert_eq!(user(&n.ns.services[0]), "proxy");
        let mut s = n.ns.services[0].clone();
        s.engine = ServiceEngine::Tinyproxy;
        assert_eq!(user(&s), "tinyproxy");
        assert!(user_ok("proxy") && user_ok("tinyproxy"));
        assert!(!user_ok("root") && !user_ok("") && !user_ok("proxy "));
        assert!(program_ok("squid") && program_ok("tinyproxy"));
        assert!(!program_ok("nginx") && !program_ok("sh") && !program_ok(""));
        assert!(is_proxy(&n.ns.services[0]));
        // Bara proxyservern med Squid eller Tinyproxy startas av modulen.
        s.kind = ServiceKind::Web;
        assert!(!is_proxy(&s));
        s.kind = ServiceKind::Proxy;
        s.engine = ServiceEngine::Nginx;
        assert!(!is_proxy(&s));
    }

    #[test]
    fn skripten_ar_fasta_och_tar_egna_argument() {
        assert!(setup_script().starts_with("#!/bin/sh"));
        assert!(setup_script().contains("chown -R \"$u:$u\" \"$d\""));
        assert!(setup_script().contains("chmod 700 \"$d\""));
        assert!(start_script().starts_with("#!/bin/sh"));
        assert!(start_script().contains("rm -f \"$d/service.pid\""));
        assert!(start_script().contains("squid -f \"$d/service.conf\" -N"));
        assert!(start_script().contains("tinyproxy -c \"$d/service.conf\""));
        assert!(start_script().contains("while [ ! -s \"$d/service.pid\" ]"));

        let mut n = node();
        let a = setup_argv(&n, 0);
        assert_eq!(&a[..4], ["sh", "-c", setup_script(), SETUP_NAME]);
        assert_eq!(a[4], "/run/natlabb/svc/proxy1/s0");
        assert_eq!(a[5], "proxy");
        // Filerna kommer som par av namn och base64-kodat innehåll.
        let written = files(&n, 0);
        assert_eq!((a.len() - 6) / 2, written.len());
        for pair in a[6..].chunks(2) {
            assert!(file_ok(&pair[0]));
            assert!(
                pair[1]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        let s = start_argv(&n, 0);
        assert_eq!(&s[..4], ["sh", "-c", start_script(), START_NAME]);
        assert_eq!(&s[4..], ["/run/natlabb/svc/proxy1/s0", "squid"]);
        // Tinyproxy startas i stället för Squid.
        n.ns.services[0].engine = ServiceEngine::Tinyproxy;
        assert_eq!(setup_argv(&n, 0)[5], "tinyproxy");
        assert_eq!(start_argv(&n, 0)[5], "tinyproxy");
    }
}
