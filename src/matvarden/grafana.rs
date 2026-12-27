//! Grafana i en container: avbilden `grafana/grafana` i Docker eller Podman,
//! inkopplad i labbets nät som andra containrar, med datakällan och två
//! paneler gjorda av Nätlabb. Vem som helst i labbet får titta, ingen kan
//! skapa konto och inget skickas ut (uppdateringskoll och statistik är av).
//!
//! Adminlösenordet slumpas vid bygget, står i en fil som bara Grafana (uid 472)
//! och root får läsa och syns varken i kommandon, loggar eller labbfilen.
//!
//! Datorn når Grafana genom [`forward`]: ett uttag på 127.0.0.1 vars trafik
//! skickas in i containerns namnrymd. Det lever bara så länge programmet kör.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use serde_json::{Value, json};

use crate::model::{Engine, Node, Topology};

/// Avbilden, låst till en version.
pub const IMAGE: &str = "docker.io/grafana/grafana:12.1.1";
/// Grafanas port i containern.
pub const PORT: u16 = 3000;
/// Användaren i avbilden.
const UID: u32 = 472;
/// Underkommandot som skriver filerna.
pub const PREPARE_COMMAND: &str = "grafana-forbered";
/// Underkommandot som kopplar 127.0.0.1 till Grafana.
pub const FORWARD_COMMAND: &str = "grafana-vidare";

/// Nodens katalog för Grafana.
pub fn dir(node: &str) -> String {
    format!("{}/grafana", crate::services::node_dir(node))
}

pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::services::RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/grafana"))
        .is_some_and(super::name_ok)
}

/// Filen med adminlösenordet.
pub fn password_file(node: &str) -> String {
    format!("{}/admin/password", dir(node))
}

/// Går motorn att använda på den här datorn?
pub fn engine_ok(engine: Engine) -> bool {
    crate::deps::find_in_path(engine.program()).is_some()
}

/// Miljön i containern.
pub(super) fn environment() -> [&'static str; 10] {
    [
        "GF_SECURITY_ADMIN_PASSWORD__FILE=/run/natlabb-admin/password",
        "GF_USERS_ALLOW_SIGN_UP=false",
        "GF_AUTH_ANONYMOUS_ENABLED=true",
        "GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer",
        "GF_ANALYTICS_REPORTING_ENABLED=false",
        "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
        "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false",
        "GF_PLUGINS_PREINSTALL_DISABLED=true",
        "GF_NEWS_NEWS_FEED_ENABLED=false",
        "GF_SNAPSHOTS_EXTERNAL_ENABLED=false",
    ]
}

/// `docker|podman run` för Grafana. `allow` kräver exakt den här formen.
pub fn run_argv(engine: Engine, name: &str, hostname: &str, label: &str, node: &str) -> Vec<String> {
    let d = dir(node);
    let mut a: Vec<String> = [
        engine.program(),
        "run",
        "-d",
        "--name",
        name,
        "--hostname",
        hostname,
        "--network",
        "none",
        "--label",
        &format!("{}={label}", crate::container::LABEL),
        "-v",
        &format!("{d}/provisioning:/etc/grafana/provisioning:ro"),
        "-v",
        &format!("{d}/dashboards:/var/lib/natlabb-dashboards:ro"),
        "-v",
        &format!("{d}/admin:/run/natlabb-admin:ro"),
    ]
    .map(String::from)
    .to_vec();
    for e in environment() {
        a.push("-e".into());
        a.push(e.into());
    }
    a.push(IMAGE.into());
    a
}

/// `run_argv` för noden.
pub fn run_for(n: &Node, mark: Option<&str>) -> Vec<String> {
    run_argv(
        n.container.engine,
        n.container_name(),
        &crate::container::hostname(&n.name),
        &crate::container::label_value(mark),
        &n.name,
    )
}

/// Är `argv` exakt ett Grafanakommando?
pub fn run_ok(argv: &[String]) -> bool {
    let get = |i: usize| argv.get(i).map(String::as_str);
    let Some(engine) = get(0).and_then(Engine::from_program) else {
        return false;
    };
    let (Some(name), Some(host), Some(label)) = (get(4), get(6), get(10)) else {
        return false;
    };
    let Some(label) = label.strip_prefix("natlabb=") else {
        return false;
    };
    let Some(node) = get(12)
        .and_then(|v| v.strip_suffix("/provisioning:/etc/grafana/provisioning:ro"))
        .and_then(|d| d.strip_prefix(crate::services::RUN_DIR))
        .and_then(|d| d.strip_prefix('/'))
        .and_then(|d| d.strip_suffix("/grafana"))
    else {
        return false;
    };
    let plain = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':'))
    };
    crate::container::valid_name(name)
        && crate::container::valid_name(host)
        && plain(label)
        && super::name_ok(node)
        && run_argv(engine, name, host, label, node) == argv
}

/// argv som skriver Grafanas filer. `url` är Prometheus adress.
pub fn prepare_argv(node: &str, url: &str) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        PREPARE_COMMAND.into(),
        dir(node),
        url.to_string(),
    ]
}

/// Adressen till den Prometheus Grafana ska läsa: den första i ritningen.
pub fn data_source(t: &Topology, n: &Node) -> Option<String> {
    let (id, index) = *super::servers(t).first()?;
    let p = t.node(id)?;
    let address = super::address_for(t, n.id, id)?;
    let port = crate::services::port(&p.ns.services[index]);
    Some(format!("http://{}", SocketAddr::new(address, port)))
}

/// `http://ADRESS:PORT` med en IP-adress.
pub fn url_ok(url: &str) -> bool {
    url.strip_prefix("http://")
        .and_then(|a| a.parse::<SocketAddr>().ok())
        .is_some_and(|a| a.port() > 0)
}

pub fn prepare_args_ok(args: &[String]) -> bool {
    matches!(args, [d, url] if dir_ok(d) && url_ok(url))
}

fn timeseries(id: u32, title: &str, expr: &str, legend: &str, unit: &str, x: u32, y: u32) -> Value {
    json!({
        "id": id,
        "type": "timeseries",
        "title": title,
        "gridPos": {"h": 8, "w": 12, "x": x, "y": y},
        "datasource": {"type": "prometheus", "uid": "natlabb"},
        "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
        "targets": [{"refId": "A", "expr": expr, "legendFormat": legend}],
    })
}

fn stat(id: u32, title: &str, expr: &str, legend: &str, x: u32) -> Value {
    json!({
        "id": id,
        "type": "stat",
        "title": title,
        "gridPos": {"h": 4, "w": 6, "x": x, "y": 0},
        "datasource": {"type": "prometheus", "uid": "natlabb"},
        "fieldConfig": {"defaults": {}, "overrides": []},
        "targets": [{"refId": "A", "expr": expr, "legendFormat": legend, "instant": true}],
    })
}

fn dashboard(uid: &str, title: &str, variables: Vec<Value>, panels: Vec<Value>) -> Value {
    json!({
        "uid": uid,
        "title": title,
        "refresh": "5s",
        "schemaVersion": 39,
        "time": {"from": "now-15m", "to": "now"},
        "templating": {"list": variables},
        "panels": panels,
    })
}

/// Panelerna: (filnamn, innehåll).
pub fn dashboards() -> [(&'static str, Value); 2] {
    let overview = dashboard(
        "natlabb-oversikt",
        "Nätöversikt",
        Vec::new(),
        vec![
            stat(1, "Enheter som svarar", "sum(up{job=\"natlabb\"})", "uppe", 0),
            stat(
                2,
                "Enheter som inte svarar",
                "count(up{job=\"natlabb\"} == 0) or vector(0)",
                "nere",
                6,
            ),
            stat(
                3,
                "Länkar nere",
                "count(natlabb_interface_up{cabled=\"1\"} == 0) or vector(0)",
                "nere",
                12,
            ),
            stat(
                4,
                "Larm",
                "count(ALERTS{alertstate=\"firing\"}) or vector(0)",
                "larm",
                18,
            ),
            timeseries(
                5,
                "Trafik in per enhet",
                "sum by (enhet) (rate(natlabb_interface_rx_bytes_total{interface!=\"lo\"}[30s])) * 8",
                "{{enhet}}",
                "bps",
                0,
                4,
            ),
            timeseries(
                6,
                "Trafik ut per enhet",
                "sum by (enhet) (rate(natlabb_interface_tx_bytes_total{interface!=\"lo\"}[30s])) * 8",
                "{{enhet}}",
                "bps",
                12,
                4,
            ),
            timeseries(
                7,
                "Svarstid",
                "natlabb_probe_rtt_seconds",
                "{{enhet}} till {{target}}",
                "s",
                0,
                12,
            ),
            timeseries(
                8,
                "Länkar (1 = uppe)",
                "natlabb_interface_up{cabled=\"1\"}",
                "{{enhet}} {{interface}}",
                "none",
                12,
                12,
            ),
        ],
    );
    let device = dashboard(
        "natlabb-enhet",
        "En enhet",
        vec![json!({
            "name": "enhet",
            "label": "Enhet",
            "type": "query",
            "datasource": {"type": "prometheus", "uid": "natlabb"},
            "query": "label_values(up{job=\"natlabb\"}, enhet)",
            "refresh": 2,
        })],
        vec![
            timeseries(
                1,
                "Trafik in",
                "rate(natlabb_interface_rx_bytes_total{enhet=\"$enhet\",interface!=\"lo\"}[30s]) * 8",
                "{{interface}}",
                "bps",
                0,
                0,
            ),
            timeseries(
                2,
                "Trafik ut",
                "rate(natlabb_interface_tx_bytes_total{enhet=\"$enhet\",interface!=\"lo\"}[30s]) * 8",
                "{{interface}}",
                "bps",
                12,
                0,
            ),
            timeseries(
                3,
                "Tappade paket",
                "rate(natlabb_interface_rx_drops_total{enhet=\"$enhet\"}[30s]) + rate(natlabb_interface_tx_drops_total{enhet=\"$enhet\"}[30s])",
                "{{interface}}",
                "pps",
                0,
                8,
            ),
            timeseries(
                4,
                "Länkar (1 = uppe)",
                "natlabb_interface_up{enhet=\"$enhet\"}",
                "{{interface}}",
                "none",
                12,
                8,
            ),
            timeseries(
                5,
                "Rutter och grannar",
                "natlabb_routes{enhet=\"$enhet\"} or natlabb_neighbours{enhet=\"$enhet\"}",
                "{{__name__}} {{family}}",
                "none",
                0,
                16,
            ),
            timeseries(
                6,
                "TCP-uttag",
                "natlabb_tcp_sockets{enhet=\"$enhet\"}",
                "{{state}}",
                "none",
                12,
                16,
            ),
        ],
    );
    [("oversikt.json", overview), ("enhet.json", device)]
}

/// Filerna i katalogen: (sökväg, innehåll). Lösenordet är inte med.
pub fn files(url: &str) -> Vec<(&'static str, String)> {
    // JSON är giltig YAML.
    let source = json!({"apiVersion": 1, "datasources": [{
        "name": "Prometheus", "type": "prometheus", "uid": "natlabb", "access": "proxy",
        "url": url, "isDefault": true, "editable": false,
    }]});
    let provider = json!({"apiVersion": 1, "providers": [{
        "name": "natlabb", "type": "file", "allowUiUpdates": false,
        "options": {"path": "/var/lib/natlabb-dashboards"},
    }]});
    let [a, b] = dashboards();
    vec![
        ("provisioning/datasources/natlabb.yaml", source.to_string()),
        ("provisioning/dashboards/natlabb.yaml", provider.to_string()),
        ("dashboards/oversikt.json", a.1.to_string()),
        ("dashboards/enhet.json", b.1.to_string()),
    ]
}

fn mode(path: &Path, bits: u32) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits))
}

/// 24 slumpade tecken.
pub(super) fn random_password() -> anyhow::Result<String> {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut b = [0u8; 24];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
    Ok(b.iter().map(|x| A[usize::from(*x) % 64] as char).collect())
}

/// `natlabb grafana-forbered KATALOG ADRESS`.
pub fn prepare_main(args: &[String]) -> anyhow::Result<()> {
    if !prepare_args_ok(args) {
        bail!("användning: grafana-forbered KATALOG ADRESS");
    }
    let (root, url) = (Path::new(&args[0]), &args[1]);
    for d in [
        "provisioning/datasources",
        "provisioning/dashboards",
        "provisioning/plugins",
        "provisioning/alerting",
        "dashboards",
        "admin",
    ] {
        std::fs::create_dir_all(root.join(d)).context("kunde inte skapa katalogen")?;
    }
    // Containern kör som en annan användare och ska få läsa allt utom lösenordet.
    for d in [
        "",
        "provisioning",
        "provisioning/datasources",
        "provisioning/dashboards",
        "provisioning/plugins",
        "provisioning/alerting",
        "dashboards",
        "admin",
    ] {
        mode(&root.join(d), 0o755)?;
    }
    for (name, text) in files(url) {
        let p = root.join(name);
        std::fs::write(&p, text)?;
        mode(&p, 0o644)?;
    }
    let secret = root.join("admin/password");
    if !secret.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&secret)?;
        f.write_all(random_password()?.as_bytes())?;
        std::os::unix::fs::chown(&secret, Some(UID), Some(0)).context("kunde inte ge Grafana lösenordet")?;
    }
    Ok(())
}

pub fn forward_args_ok(args: &[String]) -> bool {
    matches!(args, [ns, addr]
        if super::name_ok(ns) && addr.parse::<Ipv4Addr>().is_ok_and(|a| !a.is_unspecified()))
}

/// argv som startar vidarekopplingen (i datorns namnrymd, som root).
pub fn forward_argv(node: &str, addr: Ipv4Addr) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        FORWARD_COMMAND.into(),
        node.to_string(),
        addr.to_string(),
    ]
}

/// Nodens första IPv4-adress.
pub fn address(t: &Topology, n: &Node) -> Option<Ipv4Addr> {
    crate::flode::addresses(t, n.id).iter().find_map(|a| match a.0 {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    })
}

/// Grafanas vidarekoppling i ritningen: (nodens namn, adress).
pub fn endpoint(t: &Topology) -> Option<(String, Ipv4Addr)> {
    t.nodes
        .iter()
        .filter(|n| n.container.grafana && t.is_here(n.id))
        .find_map(|n| Some((n.name.clone(), address(t, n)?)))
}

fn copy(a: TcpStream, b: TcpStream) -> std::io::Result<()> {
    let (mut a2, mut b2) = (a.try_clone()?, b.try_clone()?);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(std::net::Shutdown::Write);
    });
    let (mut a, mut b) = (a, b);
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
    Ok(())
}

/// Öppnar uttaget på 127.0.0.1, går in i namnrymden, lämnar root och skickar
/// vidare. Uttaget ligger kvar i datorns namnrymd, där det skapades. Skriver
/// `port N` när det går att ansluta och återvänder aldrig.
pub fn forward_main(args: &[String]) -> anyhow::Result<()> {
    if !forward_args_ok(args) {
        bail!("användning: grafana-vidare NAMNRYMD ADRESS");
    }
    let to = SocketAddr::from((args[1].parse::<Ipv4Addr>()?, PORT));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("kunde inte öppna en port")?;
    let port = listener.local_addr()?.port();
    crate::flode::daemon::enter(&args[0])?;
    // Stänger programmet som startade oss så slutar vi också.
    // SAFETY: anropet rör inget minne.
    if unsafe { libc::geteuid() } == 0 {
        crate::trafik::agent::drop_privileges()?;
    } else {
        // SAFETY: anropet rör inget minne.
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    }
    println!("port {port}");
    std::io::stdout().flush()?;
    for a in listener.incoming() {
        let Ok(a) = a else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        std::thread::spawn(move || {
            if let Ok(b) = TcpStream::connect_timeout(&to, Duration::from_secs(5)) {
                let _ = copy(a, b);
            }
        });
    }
    Ok(())
}

/// Varningar för en Grafana-enhet.
pub fn problems(t: &Topology, n: &Node, warn: &mut dyn FnMut(String)) {
    if n.machine.is_some_and(|m| m != crate::machines::LOCAL) {
        warn(format!(
            "Grafana på {} körs på en annan dator. Knappen Öppna Grafana når bara den här datorn.",
            n.name
        ));
    }
    if !engine_ok(n.container.engine) {
        warn(format!(
            "{}: {} finns inte på datorn, så Grafana startas inte. Allt annat fungerar.",
            n.name,
            n.container.engine.label()
        ));
    }
    if super::servers(t).is_empty() {
        warn(format!(
            "Grafana på {} har ingen Prometheus att läsa. Lägg till en.",
            n.name
        ));
    } else if data_source(t, n).is_none() {
        warn(format!(
            "Grafana på {} når inte Prometheus: kontrollera adresserna.",
            n.name
        ));
    }
    if address(t, n).is_none() {
        warn(format!("Grafana på {} behöver en IPv4-adress.", n.name));
    }
}
