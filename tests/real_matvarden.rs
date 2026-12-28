//! Riktigt test av mätvärdena: mallen med två routrar (OSPF), Prometheus och
//! exportörerna. Exportörens värden stämmer med kärnans räknare, mållistan
//! följer en ändring utan att Prometheus startas om, en nedtagen länk ger
//! larm som går över igen och inget blir kvar efter nedrivningen. Grafana
//! provas för sig och säger SKIPPAR utan Docker eller Podman.
//! Körs bara med `NATLABB_REAL=1` som root (se `common::real`).

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::*;
use natlabb::matvarden::{self, api, grafana, view};
use natlabb::model::{Engine, NodeKind, Topology};
use natlabb::rstpd;
use natlabb::speedtest::run_local;

const BIN: &str = env!("CARGO_BIN_EXE_natlabb");

fn ready(test: &str) -> bool {
    if !real(test) {
        return false;
    }
    if !run(&["prometheus", "--version"]).ok {
        eprintln!("SKIPPAR {test}: prometheus saknas");
        return false;
    }
    if !Path::new("/usr/lib/frr/ospfd").exists() {
        eprintln!("SKIPPAR {test}: frr saknas");
        return false;
    }
    if !run(&["nginx", "-v"]).ok {
        eprintln!("SKIPPAR {test}: nginx saknas");
        return false;
    }
    rstpd::set_exe(Path::new(BIN));
    true
}

fn template() -> Topology {
    let t = natlabb::templates::all()
        .into_iter()
        .find(|t| t.id == "matvarden")
        .unwrap();
    (t.build)()
}

fn id(t: &Topology, name: &str) -> u32 {
    t.nodes.iter().find(|n| n.name == name).unwrap().id
}

fn exec(argv: Vec<String>) -> Result<String, String> {
    let never = std::sync::atomic::AtomicBool::new(false);
    let o = run_local(&argv, Duration::from_secs(20), &never);
    if o.code == Some(0) {
        Ok(o.stdout)
    } else {
        Err(o.stderr.trim().to_string())
    }
}

/// Värdena för en fråga, som (etikettens värde, tal).
fn values(t: &Topology, query: &str, label: &str) -> Vec<(String, f64)> {
    let Ok(a) = view::read(t, Some(query), None, &exec) else {
        return Vec::new();
    };
    a.series
        .iter()
        .filter_map(|s| {
            let name = s.labels.iter().find(|l| l.0 == label).map(|l| l.1.clone());
            Some((name.unwrap_or_default(), s.last()?))
        })
        .collect()
}

/// Namnen på larmen som gäller, med enhet.
fn firing(t: &Topology) -> Vec<String> {
    view::read(t, None, None, &exec)
        .map(|a| {
            a.alerts
                .iter()
                .filter(|x| x.state == "firing")
                .map(|x| format!("{} {}", x.name, x.device))
                .collect()
        })
        .unwrap_or_default()
}

fn wait(what: &str, secs: u64, mut done: impl FnMut() -> Result<(), String>) {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        match done() {
            Ok(()) => return,
            Err(e) if Instant::now() > end => panic!("{what}: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

/// Processer vars argument börjar med `first`, med pid och uid.
fn processes(first: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(cmd) = std::fs::read_to_string(e.path().join("cmdline")) else {
            continue;
        };
        if cmd.split('\0').nth(1) == Some(first) {
            let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
            let uid = status
                .lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .unwrap_or_default();
            v.push((e.file_name().to_string_lossy().into_owned(), uid.to_string()));
        }
    }
    v
}

/// Mottagna byte på `interface` enligt kärnan.
fn rx_bytes(node: &str, interface: &str) -> f64 {
    let out = ns(node, &["cat", "/proc/net/dev"]);
    let line = out
        .stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix(&format!("{interface}:")))
        .unwrap_or_else(|| panic!("{}", out.text()));
    line.split_whitespace().next().unwrap().parse().unwrap()
}

fn dump(t: &Topology) {
    for n in &t.nodes {
        let log = std::fs::read_to_string(format!("{}/error.log", matvarden::exporter_dir(&n.name)));
        if let Ok(log) = log {
            eprintln!("{}: {log}", n.name);
        }
    }
    let (node, index) = matvarden::servers(t)[0];
    let name = &t.node(node).unwrap().name;
    for (_, f) in natlabb::services::log_paths_for(name, &t.node(node).unwrap().ns.services[index], index) {
        eprintln!("{f}: {}", std::fs::read_to_string(&f).unwrap_or_default());
    }
}

#[test]
fn varden_mal_larm_och_nedrivning() {
    if !ready("varden_mal_larm_och_nedrivning") {
        return;
    }
    let mut t = template();
    let g = id(&t, "grafana");
    t.remove_node(g);
    let prometheus_before = pids("prometheus");
    let mut lab = Lab::new();
    lab.apply(&t);
    let (server, index) = matvarden::servers(&t)[0];

    // Alla sex enheterna svarar.
    let want = ["dator1", "dator2", "prometheus", "r1", "r2", "server"];
    let up = |t: &Topology| {
        let mut up: Vec<String> = values(t, "up == 1", "enhet").into_iter().map(|v| v.0).collect();
        up.sort();
        up
    };
    let end = Instant::now() + Duration::from_secs(120);
    while up(&t) != want {
        if Instant::now() > end {
            dump(&t);
            panic!("målen: {:?} {:?}", up(&t), values(&t, "up", "enhet"));
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    // Exportören och Prometheus är inte root.
    let exporters = processes("matvarden");
    assert_eq!(exporters.len(), want.len(), "{exporters:?}");
    assert!(exporters.iter().all(|p| p.1 == "65534"), "{exporters:?}");
    let new: Vec<String> = pids("prometheus")
        .difference(&prometheus_before)
        .cloned()
        .collect();
    assert_eq!(new.len(), 1, "{new:?}");
    let status = std::fs::read_to_string(format!("/proc/{}/status", new[0])).unwrap();
    let uid = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    assert_ne!(uid.split_whitespace().nth(2), Some("0"), "{uid}");

    // Exportörens räknare stämmer med kärnans: värdet ligger mellan två
    // avläsningar av kärnan runt en hämtning.
    let ping = ping_ok("dator1", "10.2.0.11");
    assert!(ping.ok, "{}", ping.text());
    let before = rx_bytes("dator1", "eth0");
    let query = "natlabb_interface_rx_bytes_total{enhet=\"dator1\",interface=\"eth0\"}";
    wait("räknaren", 60, || {
        let got = values(&t, query, "enhet")
            .first()
            .map(|v| v.1)
            .ok_or("inget värde")?;
        let after = rx_bytes("dator1", "eth0");
        if got >= before && got <= after {
            eprintln!("rx eth0 på dator1: {before} <= {got} <= {after}");
            Ok(())
        } else {
            Err(format!("{before} <= {got} <= {after}"))
        }
    });

    // Proberna, OSPF-grannen och webbtjänsten.
    for (query, label, count) in [
        ("natlabb_probe_up{enhet=\"dator1\"} == 1", "target", 2),
        ("natlabb_ospf_neighbour_up{enhet=~\"r1|r2\"} == 1", "enhet", 2),
        ("natlabb_service_up{enhet=\"server\"} == 1", "service", 1),
    ] {
        wait(query, 90, || {
            let got = values(&t, query, label);
            (got.len() == count).then_some(()).ok_or(format!("{got:?}"))
        });
    }
    wait("inga larm", 90, || {
        let f = firing(&t);
        f.is_empty().then_some(()).ok_or(format!("{f:?}"))
    });

    // Kommandoraden.
    let file = std::env::temp_dir().join(format!("natlabb-matt-{}.json", std::process::id()));
    t.save(&file).unwrap();
    let out = run(&[BIN, "matt", file.to_str().unwrap(), "--fraga", "up", "--json"]);
    let _ = std::fs::remove_file(&file);
    assert!(out.ok && out.stdout.contains("\"series\""), "{}", out.text());

    // Länken mellan routrarna tas ner: länklarm, grannlarm, och bakom den
    // svarar inget.
    assert!(ns("r2", &["ip", "link", "set", "eth1", "down"]).ok);
    wait("larm", 180, || {
        let f = firing(&t);
        ["LankNere r1", "GrannNere r1", "EnhetNere r2", "EnhetNere dator2"]
            .iter()
            .all(|w| f.iter().any(|x| x == w))
            .then_some(())
            .ok_or(format!("{f:?}"))
    });
    let problems = api::firing(&t, &view::read(&t, None, None, &exec).unwrap().alerts);
    assert!(problems.iter().any(|p| p.0 == Some(id(&t, "r1"))), "{problems:?}");
    assert!(ns("r2", &["ip", "link", "set", "eth1", "up"]).ok);
    // Adressen är kvar men OSPF behöver hitta grannen igen.
    wait("larmen går över", 180, || {
        let f = firing(&t);
        f.is_empty().then_some(()).ok_or(format!("{f:?}"))
    });

    // En enhet slutar mätas: listan följer med och Prometheus startas inte om.
    let mut new_t = t.clone();
    let gone = id(&new_t, "dator2");
    new_t.node_mut(gone).unwrap().metrics = None;
    new_t
        .node_mut(id(&t, "dator1"))
        .unwrap()
        .metrics
        .as_mut()
        .unwrap()
        .probes
        .clear();
    let server_pids = pids("prometheus");
    lab.apply_diff(&t, &new_t);
    assert_eq!(pids("prometheus"), server_pids, "Prometheus startades om");
    wait("listan", 60, || {
        let got: Vec<String> = values(&new_t, "up", "enhet").into_iter().map(|v| v.0).collect();
        (got.len() == want.len() - 1 && !got.iter().any(|n| n == "dator2"))
            .then_some(())
            .ok_or(format!("{got:?}"))
    });
    assert_eq!(processes("matvarden").len(), want.len() - 1);

    // Nedrivningen.
    let name = new_t.node(server).unwrap().name.clone();
    let data = natlabb::services::paths(&name, index).dir;
    lab.teardown();
    assert!(processes("matvarden").is_empty(), "{:?}", processes("matvarden"));
    assert_eq!(pids("prometheus"), prometheus_before);
    for n in t.nodes.iter().filter(|n| n.kind != NodeKind::Switch) {
        assert!(!netns_exists(&n.name), "{} finns kvar", n.name);
        assert!(
            !Path::new(&matvarden::exporter_dir(&n.name)).exists(),
            "{}",
            n.name
        );
    }
    assert!(!Path::new(&data).exists(), "{data} finns kvar");
}

/// En behållare för vidarekopplingen, så att den stoppas även vid panik.
struct Forward(Child);

impl Drop for Forward {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn get(port: u16, path: &str, auth: Option<&str>) -> Result<String, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let auth = auth.map_or(String::new(), |a| {
        format!("Authorization: Basic {}\r\n", natlabb::services::base64(a))
    });
    write!(s, "GET {path} HTTP/1.0\r\nHost: localhost\r\n{auth}\r\n").map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.read_to_string(&mut text).map_err(|e| e.to_string())?;
    if text.starts_with("HTTP/1.0 200") || text.starts_with("HTTP/1.1 200") {
        Ok(text)
    } else {
        Err(text.lines().next().unwrap_or_default().to_string())
    }
}

/// Den motor som har en demon som svarar och har (eller kan hämta) avbilden.
/// Mallens Grafana får den.
fn engine(t: &mut Topology) -> Option<String> {
    let n = t.nodes.iter_mut().find(|n| n.container.grafana)?;
    for e in [Engine::Podman, Engine::Docker] {
        let p = e.program();
        if !run(&[p, "info"]).ok {
            eprintln!("grafana: {p} finns inte eller har ingen demon som svarar");
            continue;
        }
        if !run(&[p, "image", "inspect", grafana::IMAGE]).ok {
            let o = run(&["timeout", "600", p, "pull", grafana::IMAGE]);
            if !o.ok {
                eprintln!(
                    "grafana: {p} kan inte hämta {}: {}",
                    grafana::IMAGE,
                    o.text().trim()
                );
                continue;
            }
        }
        n.container.engine = e;
        return Some(p.to_string());
    }
    eprintln!("SKIPPAR grafana: ingen containermotor");
    None
}

#[test]
fn grafana_i_containern() {
    if !ready("grafana_i_containern") {
        return;
    }
    let mut t = template();
    let Some(program) = engine(&mut t) else {
        return;
    };
    let mut lab = Lab::new();
    lab.apply(&t);
    let (node, addr) = grafana::endpoint(&t).unwrap();
    let argv = grafana::forward_argv(&node, addr);
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let forward = Forward(child);
    let mut line = String::new();
    BufReader::new(out).read_line(&mut line).unwrap();
    let port: u16 = line.trim().strip_prefix("port ").unwrap().parse().unwrap();

    // Grafana tar en stund på sig första gången.
    let name = t
        .nodes
        .iter()
        .find(|n| n.container.grafana)
        .map(|n| n.container_name().to_string())
        .unwrap();
    let end = Instant::now() + Duration::from_secs(600);
    while let Err(e) = get(port, "/api/health", None) {
        if Instant::now() > end {
            let logs = run(&[&program, "logs", "--tail", "30", &name]);
            panic!("Grafana svarar inte: {e}\n{}", logs.text());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    // Lyssnar bara på den egna datorn, och är inte root.
    let listening = run(&["ss", "-ltnp"]).stdout;
    let ours: Vec<&str> = listening
        .lines()
        .filter(|l| l.contains(&format!(":{port} ")))
        .collect();
    assert!(
        !ours.is_empty() && ours.iter().all(|l| l.contains(&format!("127.0.0.1:{port} "))),
        "{ours:?}"
    );
    let status = std::fs::read_to_string(format!("/proc/{}/status", forward.0.id())).unwrap();
    let uid = status.lines().find(|l| l.starts_with("Uid:")).unwrap();
    assert_ne!(uid.split_whitespace().nth(2), Some("0"), "{uid}");

    // Utan inloggning: båda panelerna och värden ur labbets Prometheus.
    // Panelerna läses in en stund efter att Grafana svarar.
    wait("panelerna", 180, || {
        let search = get(port, "/api/search?type=dash-db", None)?;
        (search.contains("natlabb-oversikt") && search.contains("natlabb-enhet"))
            .then_some(())
            .ok_or(search)
    });
    wait("data genom Grafana", 180, || {
        let a = get(
            port,
            "/api/datasources/proxy/uid/natlabb/api/v1/query?query=up",
            None,
        )?;
        a.contains("\"r2\"").then_some(()).ok_or(a)
    });
    // Titta får alla, ändra bara den som har lösenordet.
    assert!(get(port, "/api/admin/settings", None).is_err());
    let password = std::fs::read_to_string(grafana::password_file(&node)).unwrap();
    let auth = format!("admin:{}", password.trim());
    let settings = get(port, "/api/admin/settings", Some(&auth)).unwrap();
    assert!(settings.contains("\"allow_sign_up\":\"false\""), "{settings}");

    drop(forward);
    lab.teardown();
    let containers = run(&[&program, "ps", "-a", "--format", "{{.Names}}"]).stdout;
    assert!(!containers.lines().any(|l| l.contains("grafana")), "{containers}");
    assert!(!netns_exists(&node));
    assert!(!Path::new(&grafana::dir(&node)).exists());
}
