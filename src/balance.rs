//! Lastbalanserare i labben: HAProxy och Nginx.
//!
//! En lastbalanserare är en vanlig L3-nod med `ns.services`, som webbservern i
//! `crate::services`. Nätlabb skriver konfigurationen i tjänstens katalog
//! (`/run/natlabb/svc/<nod>/s<nummer>/service.conf`) och startar värdens eget
//! program inuti nodens namnrymd. HAProxy startas med `-f service.conf`, Nginx
//! med `-c service.conf`, precis som webbservern.
//!
//! HAProxy får en `frontend` som lyssnar på tjänstens port och en `backend`
//! med `balance` och ett `server`-mål per backend. Nginx får en `upstream` med
//! samma algoritm (`least_conn` eller `ip_hash`) och proxar till den.
//!
//! Backend-adresser kontrolleras innan de skrivs. En adress som inte är
//! välformad lämnas bort, så en labbfil kan inte smyga in egna rader i
//! konfigurationen. IPv6-adresser skrivs med hakparenteser, som båda
//! programmen kräver.

use crate::model::{Backend, BalanceAlgorithm, Node, Service, ServiceEngine};
use std::net::{IpAddr, SocketAddr};

/// Namnet på frontend, backend och upstream i konfigurationerna.
const NAME: &str = "natlabb";

/// Adressen och porten för en backend, om adressen är välformad.
fn backend_addr(b: &Backend) -> Option<SocketAddr> {
    let ip: IpAddr = b.address.trim().parse().ok()?;
    Some(SocketAddr::new(ip, b.port()))
}

/// HAProxy:s algoritmnamn.
fn haproxy_balance(a: BalanceAlgorithm) -> &'static str {
    match a {
        BalanceAlgorithm::Roundrobin => "roundrobin",
        BalanceAlgorithm::Leastconn => "leastconn",
        BalanceAlgorithm::Source => "source",
    }
}

/// HAProxy:s konfiguration för lastbalanseraren.
fn haproxy_conf(s: &Service) -> String {
    let mut out = format!(
        "# Nätlabb: lastbalanseraren HAProxy\n\
         defaults\n\
         \x20   mode http\n\
         \x20   timeout connect 5s\n\
         \x20   timeout client 30s\n\
         \x20   timeout server 30s\n\
         \n\
         frontend {name}\n\
         \x20   bind *:{port}\n\
         \x20   default_backend {name}\n\
         \n\
         backend {name}\n\
         \x20   balance {algo}\n",
        name = NAME,
        port = crate::services::port(s),
        algo = haproxy_balance(s.algorithm)
    );
    for (i, b) in s.backends.iter().enumerate() {
        let Some(addr) = backend_addr(b) else {
            continue;
        };
        // Utan hälsokontroll lämnas `check` bort, så att en server som inte
        // svarar ändå får trafik.
        let check = if s.health_check { " check" } else { "" };
        out.push_str(&format!("    server s{} {}{}\n", i + 1, addr, check));
    }
    out
}

/// Nginx:s konfiguration för lastbalanseraren. Algoritmen står som en rad i
/// `upstream`; varvtur är Nginx standard och behöver ingen rad.
fn nginx_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths(&n.name, index);
    let algo = match s.algorithm {
        BalanceAlgorithm::Roundrobin => String::new(),
        BalanceAlgorithm::Leastconn => "        least_conn;\n".to_string(),
        BalanceAlgorithm::Source => "        ip_hash;\n".to_string(),
    };
    let mut servers = String::new();
    for b in &s.backends {
        let Some(addr) = backend_addr(b) else {
            continue;
        };
        // `max_fails=0` stänger av hälsokontrollen: en server som inte
        // svarar tas aldrig bort.
        let fails = if s.health_check { "" } else { " max_fails=0" };
        servers.push_str(&format!("        server {}{};\n", addr, fails));
    }
    format!(
        "# Nätlabb: lastbalanseraren Nginx\n\
         worker_processes 1;\n\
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
         \x20   upstream {name} {{\n\
         {algo}{servers}\
         \x20   }}\n\
         \n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         \x20       server_name _;\n\
         \x20       location / {{\n\
         \x20           proxy_pass http://{name};\n\
         \x20           proxy_set_header Host $host;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        pid = p.pid,
        error = p.error,
        log = p.log,
        name = NAME,
        algo = algo,
        servers = servers,
        port = crate::services::port(s)
    )
}

/// Konfigurationen för lastbalanserar-tjänst `index` på `n`. En motor som
/// inte är en lastbalanserare ger en tom text.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Haproxy => haproxy_conf(&n.ns.services[index]),
        ServiceEngine::Nginx => nginx_conf(n, index),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, ServiceKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "lb1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine,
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
    fn haproxy_konfigurationen() {
        let mut n = node(ServiceEngine::Haproxy);
        n.ns.services[0].port = 8080;
        n.ns.services[0].backends = vec![
            backend("10.0.0.2", 0),
            backend("fd00::2", 8080),
            backend("inte-en-adress", 80),
            backend("10.0.0.3 fel", 80),
        ];
        let c = config(&n, 0);
        assert!(c.contains("defaults"));
        assert!(c.contains("mode http"));
        assert!(c.contains("frontend natlabb"));
        assert!(c.contains("bind *:8080"));
        assert!(c.contains("backend natlabb"));
        assert!(c.contains("balance roundrobin"));
        assert!(c.contains("server s1 10.0.0.2:80 check"));
        assert!(c.contains("server s2 [fd00::2]:8080 check"));
        // Felformade adresser lämnas bort.
        assert!(!c.contains("inte-en-adress"));
        assert!(!c.contains("fel"));
        assert_eq!(c.matches("server s").count(), 2);
    }

    #[test]
    fn haproxy_algoritmer_och_halsokontroll() {
        let mut n = node(ServiceEngine::Haproxy);
        n.ns.services[0].backends = vec![backend("10.0.0.2", 0)];
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        assert!(config(&n, 0).contains("balance leastconn"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("balance source"));
        // Utan hälsokontroll lämnas `check` bort.
        n.ns.services[0].health_check = false;
        let c = config(&n, 0);
        assert!(c.contains("server s1 10.0.0.2:80\n"));
        assert!(!c.contains(" check"));
    }

    #[test]
    fn nginx_konfigurationen() {
        let mut n = node(ServiceEngine::Nginx);
        n.ns.services[0].backends = vec![
            backend("10.0.0.2", 0),
            backend("fd00::2", 8080),
            backend("inte-en-adress", 80),
        ];
        let p = crate::services::paths("lb1", 0);
        let c = config(&n, 0);
        assert!(c.contains(&format!("pid {};", p.pid)));
        assert!(c.contains(&format!("error_log {} warn;", p.error)));
        assert!(c.contains(&format!("access_log {};", p.log)));
        assert!(c.contains("upstream natlabb {"));
        // Varvtur är Nginx standard, alltså ingen algoritmrad.
        assert!(!c.contains("least_conn") && !c.contains("ip_hash"));
        assert!(c.contains("server 10.0.0.2:80;"));
        assert!(c.contains("server [fd00::2]:8080;"));
        assert!(!c.contains("inte-en-adress"));
        assert!(c.contains("listen 80;"));
        assert!(c.contains("proxy_pass http://natlabb;"));
    }

    #[test]
    fn nginx_algoritmer_och_halsokontroll() {
        let mut n = node(ServiceEngine::Nginx);
        n.ns.services[0].backends = vec![backend("10.0.0.2", 0)];
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        assert!(config(&n, 0).contains("least_conn;"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("ip_hash;"));
        // `max_fails=0` stänger av hälsokontrollen.
        assert!(config(&n, 0).contains("server 10.0.0.2:80;"));
        n.ns.services[0].health_check = false;
        let c = config(&n, 0);
        assert!(c.contains("server 10.0.0.2:80 max_fails=0;"));
        // Port 0 betyder standardporten 80.
        n.ns.services[0].port = 0;
        assert!(config(&n, 0).contains("listen 80;"));
    }

    #[test]
    fn andra_motorer_ger_ingen_konfiguration() {
        let mut n = node(ServiceEngine::Haproxy);
        n.ns.services[0].engine = ServiceEngine::Apache;
        assert!(config(&n, 0).is_empty());
        n.ns.services[0].engine = ServiceEngine::Bind9;
        assert!(config(&n, 0).is_empty());
    }
}
