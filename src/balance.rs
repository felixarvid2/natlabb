//! Lastbalanserare i labben: HAProxy och Nginx.
//!
//! En lastbalanserare är en vanlig L3-nod med `ns.services` och
//! `ServiceKind::Balancer`, som webbservern i `crate::services`. Modulen
//! skriver tjänstens konfiguration: HAProxy:s `haproxy.cfg` eller Nginx:s
//! `nginx.conf` med ett `upstream`-block.
//!
//! Backend-servrarnas adresser kontrolleras innan de skrivs. En adress som
//! inte är välformad lämnas bort, så en labbfil kan inte smyga in egna rader
//! i konfigurationen. En IPv6-adress skrivs inom hakparenteser (`[fd00::2]:80`),
//! som både HAProxy och Nginx kräver.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     service.conf   haproxy.cfg eller nginx.conf
//!     service.pid    pid-filen som stoppet och liveinfon läser
//! ```

use std::net::IpAddr;

use crate::model::{Backend, BalanceAlgorithm, Node, Service, ServiceEngine, ServiceKind, Topology};

/// Konfigurationen för lastbalanseraren i tjänst `index` på `n`.
pub fn config(n: &Node, index: usize) -> String {
    match n.ns.services[index].engine {
        ServiceEngine::Haproxy => haproxy_conf(n, index),
        ServiceEngine::Nginx => nginx_conf(n, index),
        _ => String::new(),
    }
}

/// Problem med lastbalanserarens backends. En adress som inte är välformad
/// lämnas bort när konfigurationen skrivs, så den varnas om här.
pub fn problems(s: &Service) -> Vec<String> {
    let mut out = Vec::new();
    if s.backends.is_empty() {
        out.push(
            "Lastbalanseraren har inga backends, så den kan inte skicka vidare någon trafik. \
             Lägg till servrarna den ska dela trafiken mellan."
                .into(),
        );
    }
    for b in &s.backends {
        if b.address.trim().parse::<IpAddr>().is_err() {
            out.push(format!(
                "\"{}\" är inte en giltig adress för en backend, så den lämnas bort.",
                b.address
            ));
        }
    }
    out
}

/// Backendarnas adress och port som de skrivs i konfigurationen, med
/// hakparenteser runt IPv6. En adress som inte är välformad lämnas bort.
fn backend_addr(b: &Backend) -> Option<(String, u16)> {
    let addr: IpAddr = b.address.trim().parse().ok()?;
    let host = match addr {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    };
    Some((host, b.port()))
}

/// De välformade backend-servrarna (adress och port), i tjänstens ordning.
fn backends(s: &Service) -> Vec<(String, u16)> {
    s.backends.iter().filter_map(backend_addr).collect()
}

/// HAProxy:s namn på en algoritm.
fn haproxy_balance(a: BalanceAlgorithm) -> &'static str {
    match a {
        BalanceAlgorithm::Roundrobin => "roundrobin",
        BalanceAlgorithm::Leastconn => "leastconn",
        BalanceAlgorithm::Source => "source",
    }
}

/// HAProxy:s konfiguration. `frontend` lyssnar på tjänstens port och skickar
/// vidare till `backend servers`, som väljer backend efter algoritmen och
/// hälsokontrollerar dem när inställningen är på.
fn haproxy_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut out = format!(
        "# Nätlabb: HAProxy för {node}\n\
         global\n\
         \x20   daemon\n\
         \x20   pidfile {pid}\n\
         \n\
         defaults\n\
         \x20   mode http\n\
         \x20   timeout connect 5s\n\
         \x20   timeout client 30s\n\
         \x20   timeout server 30s\n\
         \n\
         frontend http\n\
         \x20   bind *:{port}\n\
         {tls}\
         \x20   default_backend servers\n\
         \n\
         backend servers\n\
         \x20   balance {algo}\n",
        node = n.name,
        pid = p.pid,
        port = crate::services::port(s),
        tls = if s.https {
            format!(
                "    bind *:{} ssl crt {}/tls/bundle.pem\n",
                crate::webcert::HTTPS_PORT,
                p.dir
            )
        } else {
            String::new()
        },
        algo = haproxy_balance(s.algorithm)
    );
    for (i, (addr, port)) in backends(s).iter().enumerate() {
        out.push_str(&format!("    server s{i} {addr}:{port}", i = i + 1));
        if s.health_check {
            out.push_str(" check");
        }
        out.push('\n');
    }
    out
}

/// Nginx:s konfiguration. `upstream backend` väljer backend efter algoritmen;
/// varvtur är Nginx standard och skrivs inte. Med hälsokontrollen av får varje
/// server `max_fails=0`, så att Nginx inte tar bort den ur rullningen.
fn nginx_conf(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let p = crate::services::paths_of(&n.name, s, index);
    let mut out = format!(
        "# Nätlabb: Nginx för {node}\n\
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
         \x20   upstream backend {{\n",
        node = n.name,
        pid = p.pid,
        error = p.error,
        log = p.log
    );
    match s.algorithm {
        BalanceAlgorithm::Leastconn => out.push_str("        least_conn;\n"),
        BalanceAlgorithm::Source => out.push_str("        ip_hash;\n"),
        BalanceAlgorithm::Roundrobin => {}
    }
    for (addr, port) in backends(s) {
        out.push_str(&format!("        server {addr}:{port}"));
        if !s.health_check {
            out.push_str(" max_fails=0");
        }
        out.push_str(";\n");
    }
    out.push_str(&format!(
        "    }}\n\
         \n\
         \x20   server {{\n\
         \x20       listen {port};\n\
         {tls}\
         \x20       server_name _;\n\
         \x20       location / {{\n\
         \x20           proxy_pass http://backend;\n\
         \x20       }}\n\
         \x20   }}\n\
         }}\n",
        port = crate::services::port(s),
        tls = if s.https {
            crate::services::nginx_tls(&p)
        } else {
            String::new()
        }
    ));
    out
}

/// En webbserver i labbet som en lastbalanserare kan skicka trafik till.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Nodens namn, för listan i inspektorn.
    pub name: String,
    /// Nodens första adress (utan prefix).
    pub address: String,
    /// Porten servern svarar på.
    pub port: u16,
}

/// Webbservrarna i labbet med sin första adress, i nodernas ordning.
/// Inspektorn låter dem bli backends med ett klick.
pub fn candidates(t: &Topology) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for n in &t.nodes {
        for s in &n.ns.services {
            if s.kind != ServiceKind::Web {
                continue;
            }
            let Some(address) = crate::services::node_addr(t, n) else {
                continue;
            };
            let c = Candidate {
                name: n.name.clone(),
                address,
                port: crate::services::port(s),
            };
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// Lägger `address`:`port` som backend om den inte redan finns. `true` när
/// den lades till, `false` när den redan stod där.
pub fn add_backend(s: &mut Service, address: &str, port: u16) -> bool {
    let b = Backend {
        address: address.to_string(),
        port,
    };
    if s.backends.contains(&b) {
        return false;
    }
    s.backends.push(b);
    true
}

/// argv som frågar en backend om den svarar. Kommandot körs i
/// lastbalanserarens namnrymd (`ns`) genom hjälpprocessen, så att det når
/// samma nät som lastbalanseraren. `None` om adressen inte är välformad.
pub fn check_argv(ns: Option<&str>, b: &Backend) -> Option<Vec<String>> {
    let (host, port) = backend_addr(b)?;
    let argv = vec![
        "curl".to_string(),
        "-s".to_string(),
        "-o".to_string(),
        "/dev/null".to_string(),
        "--max-time".to_string(),
        "2".to_string(),
        "-w".to_string(),
        "%{http_code}".to_string(),
        format!("http://{host}:{port}/"),
    ];
    let Some(ns) = ns else {
        return Some(argv);
    };
    let mut v: Vec<String> = ["ip", "netns", "exec", ns].map(String::from).to_vec();
    v.extend(argv);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Appliance, NodeKind, ServiceKind, Topology};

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
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        n.ns.services[0].backends = vec![
            backend("10.0.0.2", 0),
            backend("10.0.0.3", 8080),
            backend("fd00::2", 0),
        ];
        let c = config(&n, 0);
        let p = crate::services::paths("lb1", 0);
        assert!(c.contains(&format!("pidfile {}", p.pid)));
        assert!(c.contains("defaults") && c.contains("frontend http"));
        assert!(c.contains("bind *:8080"));
        assert!(c.contains("default_backend servers"));
        assert!(c.contains("balance leastconn"));
        assert!(c.contains("server s1 10.0.0.2:80 check"));
        assert!(c.contains("server s2 10.0.0.3:8080 check"));
        // IPv6 skrivs med hakparenteser.
        assert!(c.contains("server s3 [fd00::2]:80 check"));
        // Hälsokontrollen av: inget `check` på serverraderna.
        n.ns.services[0].health_check = false;
        let c = config(&n, 0);
        assert!(!c.contains(" check"));
        // Algoritmerna skrivs som HAProxy vill ha dem.
        for (a, name) in [
            (BalanceAlgorithm::Roundrobin, "roundrobin"),
            (BalanceAlgorithm::Source, "source"),
        ] {
            n.ns.services[0].algorithm = a;
            assert!(config(&n, 0).contains(&format!("balance {name}")));
        }
    }

    #[test]
    fn nginx_konfigurationen() {
        let mut n = node(ServiceEngine::Nginx);
        n.ns.services[0].algorithm = BalanceAlgorithm::Source;
        n.ns.services[0].health_check = false;
        n.ns.services[0].backends = vec![backend("10.0.0.2", 0), backend("fd00::2", 8080)];
        let c = config(&n, 0);
        let p = crate::services::paths("lb1", 0);
        assert!(c.contains(&format!("pid {};", p.pid)));
        assert!(c.contains("upstream backend {"));
        assert!(c.contains("ip_hash;"));
        assert!(c.contains("server 10.0.0.2:80 max_fails=0;"));
        // IPv6 skrivs med hakparenteser.
        assert!(c.contains("server [fd00::2]:8080 max_fails=0;"));
        assert!(c.contains("listen 80;"));
        assert!(c.contains("proxy_pass http://backend;"));
        // Hälsokontrollen på: ingen `max_fails=0`.
        n.ns.services[0].health_check = true;
        assert!(!config(&n, 0).contains("max_fails"));
        // Varvtur är Nginx standard och skrivs inte.
        n.ns.services[0].algorithm = BalanceAlgorithm::Roundrobin;
        let c = config(&n, 0);
        assert!(!c.contains("ip_hash") && !c.contains("least_conn"));
        n.ns.services[0].algorithm = BalanceAlgorithm::Leastconn;
        assert!(config(&n, 0).contains("least_conn;"));
        // Tjänstens egen port används i stället för standardporten.
        n.ns.services[0].port = 8081;
        assert!(config(&n, 0).contains("listen 8081;"));
    }

    #[test]
    fn felformade_adresser_lamnas_bort() {
        let mut n = node(ServiceEngine::Haproxy);
        n.ns.services[0].backends = vec![
            backend("inte-en-adress", 80),
            backend("", 80),
            backend("10.0.0.2; ont", 80),
            backend("10.0.0.9", 0),
        ];
        let c = config(&n, 0);
        assert!(c.contains("server s1 10.0.0.9:80 check"));
        assert!(!c.contains("s2"));
        assert!(!c.contains("inte-en-adress"));
        assert!(!c.contains("; ont"));
        // En tom adress ger ingen serverrad.
        let mut e = node(ServiceEngine::Nginx);
        e.ns.services[0].backends = vec![backend("", 80), backend(" ", 80)];
        assert!(!config(&e, 0).contains(":80"));
        // En motor som inte passar lastbalanseraren ger ingen konfiguration.
        let a = node(ServiceEngine::Apache);
        assert!(config(&a, 0).is_empty());
    }

    #[test]
    fn problem_med_backends() {
        let mut n = node(ServiceEngine::Haproxy);
        // En lastbalanserare utan backends kan inte skicka vidare något.
        let p = problems(&n.ns.services[0]);
        assert_eq!(p.len(), 1);
        assert!(p[0].contains("inga backends"));
        // Bara de felformade adresserna varnas om.
        n.ns.services[0].backends = vec![
            backend("10.0.0.2", 0),
            backend("inte-en-adress", 80),
            backend("", 0),
        ];
        let p = problems(&n.ns.services[0]);
        assert_eq!(p.len(), 2, "{p:?}");
        assert!(p.iter().all(|m| m.contains("lämnas bort")));
    }

    #[test]
    fn webbservrarna_i_labbet_kan_bli_backends() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let web = t.add_appliance(Appliance::Webbserver, [10.0, 0.0]);
        t.node_mut(web).unwrap().name = "web1".into();
        let pc = t.add_node(NodeKind::Pc, [20.0, 0.0]);
        t.node_mut(pc).unwrap().name = "pc1".into();
        let lb = t.add_appliance(Appliance::Lastbalanserare, [30.0, 0.0]);
        t.node_mut(lb).unwrap().name = "lb1".into();
        for n in [web, pc, lb] {
            t.add_link(sw, n);
        }
        // Bara webbservern har en adress, så bara den blir ett förslag.
        let link = t.links_of(web).next().unwrap().id;
        let l = t.link_mut(link).unwrap();
        let ep = if l.a.node == web { &mut l.a } else { &mut l.b };
        ep.iface.addrs = vec!["10.0.0.2/24".into()];
        let c = candidates(&t);
        assert_eq!(c.len(), 1, "{c:?}");
        assert_eq!(c[0].name, "web1");
        assert_eq!(c[0].address, "10.0.0.2");
        assert_eq!(c[0].port, 80);
        // En webbserver på en egen port följer med porten.
        t.node_mut(web).unwrap().ns.services[0].port = 8080;
        assert_eq!(candidates(&t)[0].port, 8080);
        // Backenden läggs bara till en gång.
        let mut s = t.node(lb).unwrap().ns.services[0].clone();
        assert!(add_backend(&mut s, "10.0.0.2", 8080));
        assert!(!add_backend(&mut s, "10.0.0.2", 8080));
        assert!(add_backend(&mut s, "10.0.0.2", 0));
        assert_eq!(
            s.backends,
            vec![backend("10.0.0.2", 8080), backend("10.0.0.2", 0)]
        );
    }

    #[test]
    fn kontrollen_av_en_backend() {
        let a = check_argv(Some("lb1"), &backend("10.0.0.2", 0)).unwrap();
        assert_eq!(
            a,
            [
                "ip",
                "netns",
                "exec",
                "lb1",
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "--max-time",
                "2",
                "-w",
                "%{http_code}",
                "http://10.0.0.2:80/",
            ]
            .map(String::from)
        );
        // IPv6 skrivs med hakparenteser, och porten följer med.
        let a = check_argv(Some("lb1"), &backend("fd00::2", 8081)).unwrap();
        assert_eq!(a.last().unwrap(), "http://[fd00::2]:8081/");
        // Utan namnrymd (värden själv) körs curl direkt.
        let a = check_argv(None, &backend("10.0.0.2", 80)).unwrap();
        assert_eq!(a.first().unwrap(), "curl");
        // En adress som inte är välformad ger ingen kontroll.
        assert!(check_argv(Some("lb1"), &backend("inte-en-adress", 80)).is_none());
        assert!(check_argv(Some("lb1"), &backend("", 0)).is_none());
    }
}
