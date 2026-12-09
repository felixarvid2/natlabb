//! Lastbalanserare i labben: HAProxy och Nginx.
//!
//! En lastbalanserare är en vanlig L3-nod med `ns.services`, som webbservern
//! i `crate::services`. Nätlabb skriver konfigurationen i tjänstens katalog
//! (`/run/natlabb/svc/<nod>/s<nummer>/service.conf`) och startar värdens eget
//! program inuti nodens namnrymd.
//!
//! ```text
//! /run/natlabb/svc/<nod>/<tjänst>/
//!     service.conf      haproxy.cfg eller nginx.conf
//!     service.pid       pid-filen som stoppet och liveinfon läser
//! ```
//!
//! HAProxy skickar varje anslutning vidare till en av backend-servrarna
//! (`balance roundrobin`, `leastconn` eller `source`). Nginx gör samma sak med
//! ett `upstream`-block i `http` (`least_conn`, `ip_hash` eller varvtur) och
//! `proxy_pass`.
//!
//! Adresser som inte är välformade lämnas bort, så en labbfil kan inte smyga
//! in egna rader i konfigurationen. En IPv6-adress skrivs med hakparenteser
//! (`[fd00::2]:80`).

use crate::model::{BalanceAlgorithm, Node, Service, ServiceEngine};
use std::net::IpAddr;

/// Backend-addresserna som är välformade, med sin port (0 = 80).
fn backends(s: &Service) -> Vec<(IpAddr, u16)> {
    s.backends
        .iter()
        .filter_map(|b| {
            let addr = b.addr.trim().parse::<IpAddr>().ok()?;
            Some((addr, b.port()))
        })
        .collect()
}

/// Adressen och porten som en backend skrivs i konfigurationen. En IPv6-adress
/// får hakparenteser.
fn host(addr: &IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V4(a) => format!("{a}:{port}"),
        IpAddr::V6(a) => format!("[{a}]:{port}"),
    }
}

/// Algoritmen som HAProxy:s `balance`-rad.
fn haproxy_algorithm(a: BalanceAlgorithm) -> &'static str {
    match a {
        BalanceAlgorithm::RoundRobin => "roundrobin",
        BalanceAlgorithm::LeastConnections => "leastconn",
        BalanceAlgorithm::Source => "source",
    }
}

/// Nginx-konfigurationen för lastbalanseraren. Hälsokontrollen av stängs av
/// med `max_fails=0`, så att en backend som inte svarar ändå får trafik.
fn nginx_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths(&n.name, index);
    let port = crate::services::port(s);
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
         \x20   upstream backends {{\n",
        pid = p.pid,
        error = p.error,
        log = p.log
    );
    match s.algorithm {
        BalanceAlgorithm::LeastConnections => out.push_str("        least_conn;\n"),
        BalanceAlgorithm::Source => out.push_str("        ip_hash;\n"),
        BalanceAlgorithm::RoundRobin => {}
    }
    let fails = if s.health_check { "" } else { " max_fails=0" };
    for (addr, port) in backends(s) {
        out.push_str(&format!("        server {}{};\n", host(&addr, port), fails));
    }
    out.push_str(&format!(
        "\x20   }}\n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         \x20       location / {{\n\
         \x20           proxy_pass http://backends;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        port = port
    ));
    out
}

/// HAProxy-konfigurationen för lastbalanseraren.
fn haproxy_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let port = crate::services::port(s);
    let check = if s.health_check { " check" } else { "" };
    let mut out = format!(
        "defaults\n\
         \x20   mode http\n\
         \x20   timeout connect 5s\n\
         \x20   timeout client 5s\n\
         \x20   timeout server 5s\n\
         \n\
         frontend lastbalanserare\n\
         \x20   bind *:{port}\n\
         \x20   default_backend backends\n\
         \n\
         backend backends\n\
         \x20   balance {algo}\n",
        port = port,
        algo = haproxy_algorithm(s.algorithm)
    );
    for (i, (addr, port)) in backends(s).into_iter().enumerate() {
        out.push_str(&format!("    server s{} {}{}\n", i + 1, host(&addr, port), check));
    }
    out
}

/// Konfigurationen för lastbalanseraren `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Haproxy => haproxy_conf(n, index),
        ServiceEngine::Nginx => nginx_conf(n, index),
        _ => String::new(),
    }
}

/// Problem i lastbalanserarens backends. `validate` visar dem som varningar:
/// det som inte är välformat lämnas bort när konfigurationen skrivs.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if s.backends.is_empty() {
        out.push(format!(
            "{} har inga backends, så den skickar ingen trafik.",
            s.kind.label()
        ));
    }
    for b in &s.backends {
        if b.addr.trim().parse::<IpAddr>().is_err() {
            out.push(format!(
                "\"{}\" är inte en giltig adress, så den används inte som backend.",
                b.addr
            ));
        }
    }
    out
}

/// argv (utan `ip netns exec`, som planen lägger till) som startar
/// lastbalanseraren i bakgrunden. Programmet skriver sin pid-fil.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    if s.engine != ServiceEngine::Haproxy {
        return crate::services::web_start_argv(n, index);
    }
    let p = crate::services::paths(&n.name, index);
    [
        "haproxy".to_string(),
        "-f".to_string(),
        p.conf,
        "-p".to_string(),
        p.pid,
        "-D".to_string(),
    ]
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Backend, NodeKind, ServiceKind, Topology};

    fn node(engine: ServiceEngine) -> Node {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "lb1".into();
        n.ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine,
            backends: vec![
                Backend {
                    addr: "10.0.0.2".into(),
                    port: 0,
                },
                Backend {
                    addr: "10.0.0.3".into(),
                    port: 8080,
                },
                Backend {
                    addr: "inte-en-adress".into(),
                    port: 0,
                },
                Backend {
                    addr: "fd00::2".into(),
                    port: 0,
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
        assert!(c.contains("mode http"));
        assert!(c.contains("bind *:80"));
        assert!(c.contains("default_backend backends"));
        assert!(c.contains("balance roundrobin"));
        assert!(c.contains("server s1 10.0.0.2:80"));
        assert!(c.contains("server s2 10.0.0.3:8080"));
        assert!(c.contains("server s3 [fd00::2]:80"));
        assert!(!c.contains("inte-en-adress"));
        // Hälsokontrollen av skriver ingen `check`.
        assert!(!c.contains(" check"));
        n.ns.services[0].health_check = true;
        assert!(config(&n, 0).contains("server s1 10.0.0.2:80 check"));
        n.ns.services[0].algorithm = BalanceAlgorithm::LeastConnections;
        n.ns.services[0].port = 8080;
        let c = config(&n, 0);
        assert!(c.contains("bind *:8080"));
        assert!(c.contains("balance leastconn"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("balance source"));
        n.ns.services[0].health_check = false;
        assert!(!config(&n, 0).contains(" check"));
    }

    #[test]
    fn nginx_konfigurationen() {
        let mut n = node(ServiceEngine::Nginx);
        let p = crate::services::paths("lb1", 0);
        let c = config(&n, 0);
        assert!(c.contains(&format!("pid {};", p.pid)));
        assert!(c.contains("upstream backends"));
        assert!(c.contains(&format!("access_log {};", p.log)));
        assert!(c.contains("listen 80;") && c.contains("proxy_pass http://backends;"));
        // Varvtur skriver ingen algoritmrad.
        assert!(!c.contains("least_conn") && !c.contains("ip_hash"));
        // Hälsokontrollen av betyder `max_fails=0`.
        assert!(c.contains("server 10.0.0.2:80 max_fails=0;"));
        assert!(c.contains("server [fd00::2]:80 max_fails=0;"));
        n.ns.services[0].health_check = true;
        assert!(!config(&n, 0).contains("max_fails"));
        n.ns.services[0].algorithm = BalanceAlgorithm::LeastConnections;
        assert!(config(&n, 0).contains("least_conn;"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        assert!(config(&n, 0).contains("ip_hash;"));
    }

    #[test]
    fn starten_och_problemen() {
        let n = node(ServiceEngine::Haproxy);
        assert_eq!(
            start_argv(&n, 0),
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
        let n = node(ServiceEngine::Nginx);
        assert_eq!(&start_argv(&n, 0)[..2], ["nginx", "-c"]);
        // Ett välformat backend utan port får 80.
        assert_eq!(Backend::default().port(), 80);
        let s = &node(ServiceEngine::Haproxy).ns.services[0];
        let p = problems(s);
        assert!(p.iter().any(|x| x.contains("inte en giltig adress")));
        assert!(!p.iter().any(|x| x.contains("inga backends")));
        let mut empty = s.clone();
        empty.backends.clear();
        assert!(problems(&empty).iter().any(|x| x.contains("inga backends")));
    }
}
