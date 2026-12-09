//! Lastbalanserare i labben: HAProxy och Nginx.
//!
//! En lastbalanserare är en vanlig L3-nod med `ns.services`, som webbservern i
//! `crate::services`. Nätlabb skriver konfigurationen i tjänstens katalog
//! (`/run/natlabb/svc/<nod>/s<nummer>/service.conf`) och startar värdens eget
//! program inuti nodens namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/<tjänst>/
//!     service.conf      haproxy.cfg eller nginx.conf
//!     service.pid       pid-filen som stoppet och liveinfon läser
//!     access.log        de senaste anropen (bara Nginx)
//!     error.log         fel och startmeddelanden (bara Nginx)
//! ```
//!
//! Backend-adresser, portar och algoritmen kontrolleras innan de skrivs. En
//! labbfil kan därför inte smyga in egna rader i konfigurationen: en adress
//! som inte är välformad lämnas bort.

use crate::model::{Backend, Node, Service, ServiceEngine};
use std::net::IpAddr;

/// Backendens adress, om den är välformad.
pub fn address(b: &Backend) -> Option<IpAddr> {
    b.addr.trim().parse().ok()
}

/// `adress:port` så som båda motorerna skriver den; IPv6 får hakparenteser.
fn host_port(b: &Backend) -> Option<String> {
    let ip = address(b)?;
    let port = b.port();
    Some(match ip {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    })
}

/// De backends som går att skriva, utan adresser som inte är välformade.
fn backends(s: &Service) -> Vec<String> {
    s.backends.iter().filter_map(host_port).collect()
}

/// HAProxy:s konfiguration: en frontend på tjänstens port och en backend med
/// vald algoritm och hälsokontroll.
fn haproxy_conf(s: &Service, port: u16) -> String {
    let mut out = String::from(
        "global\n\
         \x20   maxconn 64\n\
         \n\
         defaults\n\
         \x20   mode http\n\
         \x20   timeout connect 5s\n\
         \x20   timeout client 30s\n\
         \x20   timeout server 30s\n\
         \n",
    );
    out.push_str(&format!(
        "frontend lastbalans\n\
         \x20   bind *:{port}\n\
         \x20   default_backend backends\n\
         \n\
         backend backends\n\
         \x20   balance {algorithm}\n",
        algorithm = s.algorithm.haproxy()
    ));
    for (i, b) in backends(s).into_iter().enumerate() {
        out.push_str(&format!("    server backend{} {}", i + 1, b));
        if s.health_check {
            out.push_str(" check");
        }
        out.push('\n');
    }
    out
}

/// Nginx-konfiguration: ett `upstream` med vald algoritm och hälsokontroll,
/// och en server som skickar vidare till det.
fn nginx_conf(dir: &str, s: &Service, port: u16) -> String {
    let mut out = format!(
        "worker_processes 1;\n\
         pid {dir}/service.pid;\n\
         error_log {dir}/error.log warn;\n\
         \n\
         events {{\n\
         \x20   worker_connections 64;\n\
         }}\n\
         \n\
         http {{\n\
         \x20   access_log {dir}/access.log;\n\
         \x20   upstream natlabb {{\n",
    );
    if let Some(directive) = s.algorithm.nginx() {
        out.push_str(&format!("        {};\n", directive));
    }
    for b in backends(s) {
        // `max_fails=0` stänger av den passiva hälsokontrollen.
        let health = if s.health_check {
            " max_fails=3 fail_timeout=5s"
        } else {
            " max_fails=0"
        };
        out.push_str(&format!("        server {}{};\n", b, health));
    }
    out.push_str(&format!(
        "    }}\n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         \x20       location / {{\n\
         \x20           proxy_pass http://natlabb;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n"
    ));
    out
}

/// Konfigurationen för lastbalanserare `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let port = crate::services::port(s);
    match s.engine {
        ServiceEngine::Haproxy => haproxy_conf(s, port),
        ServiceEngine::Nginx => nginx_conf(&crate::services::paths(&n.name, index).dir, s, port),
        _ => String::new(),
    }
}

/// Problem med lastbalanserarens backends, algoritm och motor. Det som inte är
/// välformat lämnas bort när konfigurationen skrivs, så det varnas här.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if !s.engine.suits(crate::model::ServiceKind::Balancer) {
        out.push(format!(
            "Motorn {} passar inte en lastbalanserare. Välj HAProxy eller Nginx.",
            s.engine.label()
        ));
    }
    if s.backends.is_empty() {
        out.push(
            "Lastbalanseraren har ingen backend att skicka anropen vidare till. Lägg till en adress.".into(),
        );
    }
    for b in &s.backends {
        if address(b).is_none() {
            out.push(format!(
                "Backenden \"{}\" är inte en giltig adress, så den används inte.",
                b.addr.trim()
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BalanceAlgorithm, NodeKind, ServiceKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "lb1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine,
            health_check: true,
            backends: vec![
                Backend {
                    addr: "10.60.0.2".into(),
                    port: 0,
                },
                Backend {
                    addr: "10.60.0.3".into(),
                    port: 8080,
                },
                Backend {
                    addr: "inte-en-adress".into(),
                    port: 80,
                },
            ],
            ..Service::default()
        }];
        n
    }

    #[test]
    fn haproxy_konfigurationen() {
        let mut n = node(ServiceEngine::Haproxy);
        let c = config(&n, 0);
        assert!(c.contains("frontend lastbalans"));
        assert!(c.contains("bind *:80"));
        assert!(c.contains("default_backend backends"));
        assert!(c.contains("balance roundrobin"));
        assert!(c.contains("server backend1 10.60.0.2:80 check"));
        assert!(c.contains("server backend2 10.60.0.3:8080 check"));
        // En adress som inte är välformad lämnas bort.
        assert!(!c.contains("inte-en-adress"));
        assert!(!c.contains("backend3"));
        // Utan hälsokontroll står `check` inte kvar.
        n.ns.services[0].health_check = false;
        let c = config(&n, 0);
        assert!(!c.contains(" check"));
        // Algoritmen följer valet, och porten är tjänstens.
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        n.ns.services[0].port = 8080;
        let c = config(&n, 0);
        assert!(c.contains("balance leastconn") && c.contains("bind *:8080"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("balance source"));
    }

    #[test]
    fn nginx_konfigurationen() {
        let mut n = node(ServiceEngine::Nginx);
        let p = crate::services::paths("lb1", 0);
        let c = config(&n, 0);
        assert!(c.contains(&format!("pid {}/service.pid;", p.dir)));
        assert!(c.contains(&format!("error_log {}/error.log warn;", p.dir)));
        assert!(c.contains(&format!("access_log {}/access.log;", p.dir)));
        assert!(c.contains("upstream natlabb"));
        assert!(c.contains("server 10.60.0.2:80 max_fails=3 fail_timeout=5s;"));
        assert!(c.contains("server 10.60.0.3:8080 max_fails=3 fail_timeout=5s;"));
        assert!(c.contains("listen 80;"));
        assert!(c.contains("proxy_pass http://natlabb;"));
        // Varvtur är standard och står inte som eget direktiv.
        assert!(!c.contains("least_conn") && !c.contains("ip_hash"));
        assert!(!c.contains("inte-en-adress"));
        // Hälsokontrollen stängs av med `max_fails=0`, och algoritmerna
        // har Nginx egna direktiv.
        n.ns.services[0].health_check = false;
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        let c = config(&n, 0);
        assert!(c.contains("least_conn;") && c.contains("max_fails=0"));
        assert!(!c.contains("max_fails=3"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        let c = config(&n, 0);
        assert!(c.contains("ip_hash;") && !c.contains("least_conn"));
    }

    #[test]
    fn ipv6_backends_och_problem() {
        let mut n = node(ServiceEngine::Haproxy);
        n.ns.services[0].backends = vec![
            Backend {
                addr: "fd00::2".into(),
                port: 0,
            },
            Backend {
                addr: " tomt ".into(),
                port: 80,
            },
        ];
        assert!(config(&n, 0).contains("server backend1 [fd00::2]:80 check"));
        let p = problems(&n.ns.services[0]);
        assert!(p.iter().any(|x| x.contains("inte en giltig adress")), "{p:?}");
        assert!(!p.iter().any(|x| x.contains("ingen backend")), "{p:?}");
        // En tom lista varnas.
        n.ns.services[0].backends.clear();
        let p = problems(&n.ns.services[0]);
        assert!(p.iter().any(|x| x.contains("ingen backend")), "{p:?}");
        // En motor som inte passar lastbalanseraren varnas.
        n.ns.services[0].engine = ServiceEngine::Apache;
        let p = problems(&n.ns.services[0]);
        assert!(
            p.iter().any(|x| x.contains("passar inte en lastbalanserare")),
            "{p:?}"
        );
    }

    #[test]
    fn stodjer_bada_motorerna() {
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Balancer),
            vec![ServiceEngine::Nginx, ServiceEngine::Haproxy]
        );
        assert!(ServiceEngine::Nginx.suits(ServiceKind::Balancer));
        assert!(ServiceEngine::Haproxy.suits(ServiceKind::Balancer));
        assert!(!ServiceEngine::Apache.suits(ServiceKind::Balancer));
        assert_eq!(BalanceAlgorithm::ALL.len(), 3);
        assert_eq!(BalanceAlgorithm::Leastconn.label(), "minst antal anslutningar");
    }
}
