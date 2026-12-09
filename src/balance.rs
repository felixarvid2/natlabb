//! Lastbalanserare i labben: HAProxy och Nginx.
//!
//! En lastbalanserare är en vanlig L3-nod med `ns.services`, som webbservern i
//! `crate::services`. Nätlabb skriver konfigurationen i tjänstens katalog
//! (`/run/natlabb/svc/<nod>/s<nummer>/`) och startar värdens eget program
//! inuti nodens namnrymd.
//!
//! Backend-adresserna kontrolleras innan de skrivs. En adress som inte är
//! välformad lämnas bort, så en labbfil inte kan smyga in egna rader i
//! konfigurationen. IPv6 skrivs med hakparenteser.

use crate::model::{Backend, BalanceAlgorithm, Node, Service, ServiceEngine, ServiceKind};
use std::net::{IpAddr, SocketAddr};

/// Porten lastbalanseraren lyssnar på (0 = lastbalanserarens standardport 80).
fn port(s: &Service) -> u16 {
    if s.port == 0 {
        ServiceKind::Balancer.port()
    } else {
        s.port
    }
}

/// Backend-servrarnas adress och port. En adress som inte är välformad
/// lämnas bort, och port 0 blir 80. `SocketAddr` skriver IPv6 med
/// hakparenteser, t.ex. `[fd00::2]:80`.
fn endpoints(backends: &[Backend]) -> Vec<SocketAddr> {
    backends
        .iter()
        .filter_map(|b| {
            let ip: IpAddr = b.address.trim().parse().ok()?;
            Some(SocketAddr::new(ip, b.port()))
        })
        .collect()
}

/// HAProxy:s namn på algoritmen.
fn balance(algorithm: BalanceAlgorithm) -> &'static str {
    match algorithm {
        BalanceAlgorithm::Roundrobin => "roundrobin",
        BalanceAlgorithm::Leastconn => "leastconn",
        BalanceAlgorithm::Source => "source",
    }
}

fn haproxy_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let port = port(s);
    let balance = balance(s.algorithm);
    let mut out = format!(
        "# Nätlabb: lastbalanserare med HAProxy för {node}.\n\
         defaults\n\
         \x20   mode http\n\
         \x20   timeout connect 5s\n\
         \x20   timeout client 30s\n\
         \x20   timeout server 30s\n\
         \n\
         frontend natlabb\n\
         \x20   bind *:{port}\n\
         \x20   default_backend natlabb\n\
         \n\
         backend natlabb\n\
         \x20   balance {balance}\n",
        node = n.name
    );
    for (i, a) in endpoints(&s.backends).iter().enumerate() {
        let check = if s.health_check { " check" } else { "" };
        out.push_str(&format!("    server s{} {a}{check}\n", i + 1));
    }
    out
}

fn nginx_conf(n: &Node, index: usize) -> String {
    let p = crate::services::paths(&n.name, index);
    let s = &n.ns.services[index];
    let mut out = format!(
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
         \n\
         \x20   upstream natlabb {{\n",
        pid = p.pid,
        error = p.error,
        log = p.log
    );
    // Varvtur är Nginx standard och behöver ingen rad.
    match s.algorithm {
        BalanceAlgorithm::Leastconn => out.push_str("        least_conn;\n"),
        BalanceAlgorithm::Source => out.push_str("        ip_hash;\n"),
        BalanceAlgorithm::Roundrobin => {}
    }
    for a in endpoints(&s.backends) {
        let fails = if s.health_check { "" } else { " max_fails=0" };
        out.push_str(&format!("        server {a}{fails};\n"));
    }
    out.push_str(&format!(
        "    }}\n\
         \n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         \x20       server_name _;\n\
         \x20       location / {{\n\
         \x20           proxy_pass http://natlabb;\n\
         \x20           proxy_set_header Host $host;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        port = port(s)
    ));
    out
}

/// Konfigurationen för lastbalanserare `index` på `n`. Motorn väljer filens
/// form: HAProxy eller Nginx.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Haproxy => haproxy_conf(n, index),
        ServiceEngine::Nginx => nginx_conf(n, index),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    fn node(engine: ServiceEngine, backends: Vec<Backend>) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "lb1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine,
            backends,
            ..Service::default()
        }];
        n
    }

    fn backend(address: &str, port: u16) -> Backend {
        Backend {
            address: address.into(),
            port,
        }
    }

    #[test]
    fn haproxy_defaults_frontend_och_backend() {
        let n = node(
            ServiceEngine::Haproxy,
            vec![backend("10.0.0.2", 0), backend("10.0.0.3", 8080)],
        );
        let c = config(&n, 0);
        assert!(c.contains("defaults"));
        assert!(c.contains("mode http"));
        assert!(c.contains("timeout connect 5s"));
        assert!(c.contains("timeout client 30s"));
        assert!(c.contains("timeout server 30s"));
        assert!(c.contains("frontend natlabb"));
        assert!(c.contains("bind *:80"));
        assert!(c.contains("default_backend natlabb"));
        assert!(c.contains("backend natlabb"));
        assert!(c.contains("balance roundrobin"));
        assert!(c.contains("server s1 10.0.0.2:80 check"));
        assert!(c.contains("server s2 10.0.0.3:8080 check"));
    }

    #[test]
    fn haproxy_algoritmer_och_halsofiltret() {
        let mut n = node(ServiceEngine::Haproxy, vec![backend("10.0.0.2", 0)]);
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        assert!(config(&n, 0).contains("balance leastconn"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("balance source"));
        // Hälsokontroll av: servern skrivs utan `check`.
        n.ns.services[0].health_check = false;
        let c = config(&n, 0);
        assert!(c.contains("server s1 10.0.0.2:80\n"));
        assert!(!c.contains("check"));
    }

    #[test]
    fn nginx_upstream_proxy_och_loggar() {
        let n = node(ServiceEngine::Nginx, vec![backend("10.0.0.2", 0)]);
        let c = config(&n, 0);
        assert!(c.contains("pid /run/natlabb/svc/lb1/s0/service.pid;"));
        assert!(c.contains("error_log /run/natlabb/svc/lb1/s0/error.log warn;"));
        assert!(c.contains("access_log /run/natlabb/svc/lb1/s0/access.log;"));
        assert!(c.contains("upstream natlabb {"));
        assert!(c.contains("server 10.0.0.2:80;"));
        assert!(c.contains("listen 80;"));
        assert!(c.contains("proxy_pass http://natlabb;"));
        // Varvtur är Nginx standard och behöver ingen rad.
        assert!(!c.contains("least_conn"));
        assert!(!c.contains("ip_hash"));
    }

    #[test]
    fn nginx_algoritmer_och_halsofiltret() {
        let mut n = node(ServiceEngine::Nginx, vec![backend("fd00::2", 0)]);
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        let c = config(&n, 0);
        assert!(c.contains("least_conn;"));
        assert!(c.contains("server [fd00::2]:80;"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("ip_hash;"));
        // Hälsokontroll av: Nginx ska inte stänga av en backend.
        n.ns.services[0].health_check = false;
        assert!(config(&n, 0).contains("server [fd00::2]:80 max_fails=0;"));
    }

    #[test]
    fn standardporten_och_egen_port() {
        let mut n = node(ServiceEngine::Haproxy, Vec::new());
        assert!(config(&n, 0).contains("bind *:80"));
        n.ns.services[0].port = 8080;
        assert!(config(&n, 0).contains("bind *:8080"));
        // Backendens port 0 blir 80 även för Nginx.
        n.ns.services[0].engine = ServiceEngine::Nginx;
        n.ns.services[0].backends = vec![backend("10.0.0.2", 0)];
        assert!(config(&n, 0).contains("server 10.0.0.2:80;"));
    }

    #[test]
    fn felformade_adresser_lammnas_bort() {
        let n = node(
            ServiceEngine::Haproxy,
            vec![
                backend("fd00::2", 0),
                backend("inte-en-adress", 80),
                backend("10.0.0.4:80", 80),
                backend(" 10.0.0.5 ", 0),
                backend("10.0.0.6\nbackend annan", 0),
            ],
        );
        let c = config(&n, 0);
        // Bara de välformade adresserna skrivs, i tur och ordning.
        assert!(c.contains("server s1 [fd00::2]:80 check"));
        assert!(c.contains("server s2 10.0.0.5:80 check"));
        assert!(!c.contains("inte-en-adress"));
        assert!(!c.contains("10.0.0.4"));
        assert!(!c.contains("backend annan"));
        // Nginx filtrerar på samma sätt.
        let n = node(ServiceEngine::Nginx, n.ns.services[0].backends.clone());
        let c = config(&n, 0);
        assert!(c.contains("server [fd00::2]:80;"));
        assert!(c.contains("server 10.0.0.5:80;"));
        assert!(!c.contains("inte-en-adress"));
        assert!(!c.contains("backend annan"));
    }
}
