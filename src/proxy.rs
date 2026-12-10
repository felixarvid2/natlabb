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
//!     error.log      fel och startmeddelanden (bara Squid)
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
//! skrivas inuti namnrymden.

use crate::model::{Node, Service, ServiceEngine};

/// Filen med de blockerade domänerna (Tinyproxy läser den).
pub const FILTER_FILE: &str = "blocked.txt";

/// `$0` i skriptet som skriver filerna, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-proxy";

/// De välformade näten som får använda proxyn, utan dubbletter.
pub fn networks(s: &Service) -> Vec<String> {
    crate::postgres::networks(s)
}

/// De välformade blockerade domänerna, gemener och utan dubbletter.
pub fn blocked(s: &Service) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for d in &s.blocked_domains {
        let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain_ok(&d) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

/// Ett domännamn som går att blockera: välformat och med en toppdomän som
/// inte bara är siffror, så att en adress som `10.0.0.1` inte tas för ett namn.
fn domain_ok(d: &str) -> bool {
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
/// Cachen är avstängd, så servern behöver ingen cachekatalog.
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
         cache deny all\n",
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
}
