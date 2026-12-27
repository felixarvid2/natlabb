//! Mätvärden: Prometheus i labbet, en egen exportör i varje mätt enhet och
//! Grafana i en container.
//!
//! - En enhet med **Mätvärden** påslaget ([`Metrics`]) kör `natlabb matvarden`
//!   ([`exporter`]) i sin namnrymd på port 9100. Programmet `node_exporter`
//!   används **inte**: det läser `/proc` och `/sys` för hela datorn, så i en
//!   namnrymd skulle det visa datorns egna värden (processor, minne, diskar
//!   och filsystem) under enhetens namn. Vår exportör läser bara det som
//!   hör till namnrymden.
//! - Prometheus är en tjänst (`ServiceKind::Prometheus`) med värdens eget
//!   program, körd som användaren `prometheus` i nodens namnrymd. Varken
//!   `/etc/prometheus` eller datorns egen tjänst används.
//! - Målen läses ur ritningen och skrivs till `targets.json` (`file_sd`), så
//!   att en ändring av ritningen inte kräver omstart. Larmreglerna skrivs till
//!   `rules.json`. Ingen Alertmanager: larmen läses ur API:t och visas i
//!   programmet. Inget lämnar labbet.
//! - Grafana ([`grafana`]) är en container med `grafana/grafana`, inkopplad i
//!   labbets nät. Datorn når den genom en vidarekoppling på 127.0.0.1.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/  Prometheus: prometheus.yml, targets.json,
//!                                    rules.json, data/, service.pid, error.log
//! /run/natlabb/svc/<nod>/matvarden/  exportören: config.json, service.pid, error.log
//! /run/natlabb/svc/<nod>/grafana/    Grafanas inställningar och lösenord
//! ```

pub mod api;
pub mod exporter;
pub mod grafana;
pub mod view;

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::model::{Node, NodeId, Service, ServiceKind, Topology};
use crate::validate::Severity;

/// Exportörens port.
pub const EXPORTER_PORT: u16 = 9100;
/// Prometheus standardport.
pub const PROMETHEUS_PORT: u16 = 9090;
/// Underkommandot för exportören.
pub const EXPORTER_COMMAND: &str = "matvarden";
/// `$0` i skriptet som skriver Prometheus grundinställning.
pub const SETUP_NAME: &str = "natlabb-prometheus";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-prometheus-start";
/// `$0` i skriptet som skriver målen och reglerna.
pub const FILES_NAME: &str = "natlabb-matvarden-filer";
/// `$0` i skriptet som skriver exportörens inställningar.
pub const EXPORTER_SETUP_NAME: &str = "natlabb-matvarden";
/// Flest prober per enhet.
pub const PROBES_MAX: usize = 16;

/// Mätvärdena i en enhet (påslaget när fältet finns).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Metrics {
    /// Mål som enheten pingar eller hämtar sidor från.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probes: Vec<Probe>,
}

/// Hur ett mål provas.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProbeKind {
    #[default]
    Ping,
    Http,
}

impl ProbeKind {
    pub const ALL: [ProbeKind; 2] = [ProbeKind::Ping, ProbeKind::Http];

    pub fn name(self) -> &'static str {
        match self {
            ProbeKind::Ping => "ping",
            ProbeKind::Http => "http",
        }
    }
}

/// Ett mål som en enhet provar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Probe {
    #[serde(default)]
    pub kind: ProbeKind,
    /// Enhetens namn eller en IPv4-adress. För HTTP får `:port` stå efter.
    pub target: String,
}

/// Larmreglerna. Larm visas i programmet, inget skickas någonstans.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Alerts {
    /// En mätt enhet svarar inte.
    #[serde(default = "yes")]
    pub device_down: bool,
    /// En länk med kabel är nere.
    #[serde(default = "yes")]
    pub link_down: bool,
    /// En OSPF- eller BGP-granne är borta.
    #[serde(default = "yes")]
    pub neighbour_down: bool,
    /// Paketförlusten i en prob är över så här många procent (0 = av).
    #[serde(default = "loss_default")]
    pub loss_percent: u8,
    /// Svarstiden i en prob är över så här många millisekunder (0 = av).
    #[serde(default = "latency_default")]
    pub latency_ms: u16,
    /// Så länge ska felet hålla i sig innan det larmar (sekunder).
    #[serde(default = "for_default")]
    pub for_secs: u16,
}

fn yes() -> bool {
    true
}
fn loss_default() -> u8 {
    20
}
fn latency_default() -> u16 {
    100
}
fn for_default() -> u16 {
    15
}

impl Default for Alerts {
    fn default() -> Self {
        Alerts {
            device_down: true,
            link_down: true,
            neighbour_down: true,
            loss_percent: loss_default(),
            latency_ms: latency_default(),
            for_secs: for_default(),
        }
    }
}

/// Inställningarna för en Prometheus-tjänst. 0 = standardvärdet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PromSettings {
    /// Så ofta hämtas värdena (sekunder, standard 5).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub scrape_secs: u16,
    /// Så länge sparas värdena (timmar, standard 24).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub retention_hours: u16,
    /// Störst databas (MB, standard 256).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub max_mb: u16,
    #[serde(default, skip_serializing_if = "is_default_alerts")]
    pub alerts: Alerts,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

fn is_default_alerts(a: &Alerts) -> bool {
    *a == Alerts::default()
}

impl PromSettings {
    pub fn is_default(&self) -> bool {
        *self == PromSettings::default()
    }

    pub fn scrape(&self) -> u16 {
        match self.scrape_secs {
            0 => 5,
            n => n.clamp(1, 60),
        }
    }

    pub fn retention(&self) -> u16 {
        match self.retention_hours {
            0 => 24,
            n => n.min(720),
        }
    }

    pub fn size_mb(&self) -> u16 {
        match self.max_mb {
            0 => 256,
            n => n.clamp(16, 4096),
        }
    }
}

pub fn is_prometheus(s: &Service) -> bool {
    s.kind == ServiceKind::Prometheus
}

/// Har noden en namnrymd på den här datorn som exportören kan köra i?
pub fn can_measure(n: &Node) -> bool {
    n.netns().is_some()
}

/// Enheterna med Mätvärden påslaget.
pub fn measured(t: &Topology) -> impl Iterator<Item = &Node> {
    t.nodes.iter().filter(|n| n.metrics.is_some() && can_measure(n))
}

/// Prometheus-servrarna: (nod, tjänstens nummer).
pub fn servers(t: &Topology) -> Vec<(NodeId, usize)> {
    t.nodes
        .iter()
        .filter(|n| n.netns().is_some())
        .filter_map(|n| Some((n.id, n.ns.services.iter().position(is_prometheus)?)))
        .collect()
}

/// Adressen `from` når `to` på: en på samma nät, annars den första.
pub fn address_for(t: &Topology, from: NodeId, to: NodeId) -> Option<IpAddr> {
    if from == to {
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let f = crate::model::FlowExport::new(to);
    crate::flode::collector_address(t, from, &f)
}

/// Målen för Prometheus på `server`: (enhetens namn, adress).
pub fn targets(t: &Topology, server: NodeId) -> Vec<(String, IpAddr)> {
    measured(t)
        .filter_map(|n| Some((n.name.clone(), address_for(t, server, n.id)?)))
        .collect()
}

fn host_port(a: IpAddr, port: u16) -> String {
    std::net::SocketAddr::new(a, port).to_string()
}

/// `targets.json` (`file_sd`).
pub fn targets_json(t: &Topology, server: NodeId) -> String {
    let list: Vec<Value> = targets(t, server)
        .into_iter()
        .map(|(name, a)| json!({"targets": [host_port(a, EXPORTER_PORT)], "labels": {"enhet": name}}))
        .collect();
    Value::Array(list).to_string()
}

fn rule(name: &str, expr: String, for_secs: u16, text: &str) -> Value {
    json!({
        "alert": name,
        "expr": expr,
        "for": format!("{for_secs}s"),
        "annotations": {"summary": text},
    })
}

/// Reglerna. JSON är giltig YAML, så Prometheus läser filen direkt och inget
/// behöver citeras för hand. Texterna är Prometheus-mallar.
pub fn rules_json(a: &Alerts) -> String {
    let f = a.for_secs;
    let mut r = Vec::new();
    if a.device_down {
        r.push(rule(
            "EnhetNere",
            "up{job=\"natlabb\"} == 0".into(),
            f,
            "{{ $labels.enhet }} svarar inte",
        ));
    }
    if a.link_down {
        r.push(rule(
            "LankNere",
            "natlabb_interface_up{cabled=\"1\"} == 0".into(),
            f,
            "länken {{ $labels.interface }} på {{ $labels.enhet }} är nere",
        ));
    }
    if a.neighbour_down {
        r.push(rule(
            "GrannNere",
            "natlabb_ospf_neighbour_up == 0 or natlabb_bgp_neighbour_up == 0".into(),
            f,
            "{{ $labels.enhet }} har tappat grannen {{ $labels.neighbour }}",
        ));
    }
    if a.loss_percent > 0 {
        r.push(rule(
            "Paketforlust",
            format!(
                "100 * rate(natlabb_probe_lost_total[30s]) / clamp_min(rate(natlabb_probe_sent_total[30s]), 0.001) > {}",
                a.loss_percent
            ),
            f,
            "{{ $labels.enhet }} tappar {{ $value | printf \"%.0f\" }} % mot {{ $labels.target }}",
        ));
    }
    if a.latency_ms > 0 {
        r.push(rule(
            "HogFordrojning",
            format!(
                "natlabb_probe_rtt_seconds * 1000 > {} and natlabb_probe_up == 1",
                a.latency_ms
            ),
            f,
            "{{ $labels.enhet }} har {{ $value | printf \"%.0f\" }} ms till {{ $labels.target }}",
        ));
    }
    json!({"groups": [{"name": "natlabb", "interval": "5s", "rules": r}]}).to_string()
}

/// `prometheus.yml` (JSON).
pub fn config(n: &Node, index: usize) -> String {
    let s = &n.ns.services[index];
    let dir = crate::services::paths(&n.name, index).dir;
    let scrape = s.prometheus.scrape();
    json!({
        "global": {
            "scrape_interval": format!("{scrape}s"),
            "scrape_timeout": format!("{}s", scrape.min(5)),
            "evaluation_interval": "5s",
        },
        "rule_files": [format!("{dir}/rules.json")],
        "scrape_configs": [{
            "job_name": "natlabb",
            "file_sd_configs": [{"files": [format!("{dir}/targets.json")]}],
        }],
    })
    .to_string()
}

fn sh(body: &str, name: &str, args: Vec<String>) -> Vec<String> {
    let mut v: Vec<String> = vec!["sh".into(), "-c".into(), body.into(), name.into()];
    v.extend(args);
    v
}

/// Skriptet som skriver `prometheus.yml`. Argument: katalog, innehåll (base64).
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver Prometheus inställningar och skapar datakatalogen.
set -e
d="$1"
mkdir -p "$d/data"
printf '%s' "$2" | base64 -d > "$d/prometheus.yml"
[ -f "$d/targets.json" ] || echo '[]' > "$d/targets.json"
[ -f "$d/rules.json" ] || echo '{"groups": []}' > "$d/rules.json"
chmod 755 "$d"
chmod 644 "$d/prometheus.yml" "$d/targets.json" "$d/rules.json"
chown -R prometheus:prometheus "$d/data"
: > "$d/error.log"
"#
}

/// Skriptet som skriver målen och reglerna och säger till en Prometheus som
/// redan kör. Argument: katalog, mål (base64), regler (base64).
pub fn files_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver målen och larmreglerna och läser om dem.
set -e
d="$1"
mkdir -p "$d"
printf '%s' "$2" | base64 -d > "$d/targets.tmp"
printf '%s' "$3" | base64 -d > "$d/rules.tmp"
chmod 644 "$d/targets.tmp" "$d/rules.tmp"
mv "$d/targets.tmp" "$d/targets.json"
mv "$d/rules.tmp" "$d/rules.json"
# Bara om det verkligen är vår Prometheus som har pid:en.
p=$(cat "$d/service.pid" 2>/dev/null || true)
if [ -n "$p" ] && grep -q -F -- "$d/prometheus.yml" "/proc/$p/cmdline" 2>/dev/null; then
    kill -HUP "$p"
fi
"#
}

/// Skriptet som startar Prometheus som användaren `prometheus` och väntar
/// tills den svarar. Argument: katalog, port, timmar, MB.
pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar Prometheus i bakgrunden, inte som root.
d="$1"
PATH="$PATH:/usr/sbin:/sbin:/usr/bin:/bin"
rm -f "$d/service.pid"
setpriv --reuid=prometheus --regid=prometheus --init-groups -- prometheus \
    --config.file="$d/prometheus.yml" --storage.tsdb.path="$d/data" \
    --storage.tsdb.retention.time="$3h" --storage.tsdb.retention.size="$4MB" \
    --web.listen-address="0.0.0.0:$2" </dev/null >>"$d/error.log" 2>&1 &
p=$!
echo "$p" > "$d/service.pid"
i=0
while ! grep -q 'Server is ready to receive web requests' "$d/error.log" 2>/dev/null; do
    if ! kill -0 "$p" 2>/dev/null || [ "$i" -ge 600 ]; then
        tail -n 5 "$d/error.log" >&2
        echo "Nätlabb: Prometheus startade inte" >&2
        exit 1
    fi
    sleep 0.1
    i=$((i + 1))
done
"#
}

/// argv som skriver tjänstens grundinställning.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let dir = crate::services::paths(&n.name, index).dir;
    let conf = crate::services::base64(&config(n, index));
    sh(setup_script(), SETUP_NAME, vec![dir, conf])
}

/// argv (utan `ip netns exec`) som startar Prometheus.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let dir = crate::services::paths(&n.name, index).dir;
    sh(
        start_script(),
        START_NAME,
        vec![
            dir,
            crate::services::port(s).to_string(),
            s.prometheus.retention().to_string(),
            s.prometheus.size_mb().to_string(),
        ],
    )
}

/// argv som skriver målen och reglerna för Prometheus på `n`.
pub fn files_argv(t: &Topology, n: &Node, index: usize) -> Vec<String> {
    let dir = crate::services::paths(&n.name, index).dir;
    sh(
        files_script(),
        FILES_NAME,
        vec![
            dir,
            crate::services::base64(&targets_json(t, n.id)),
            crate::services::base64(&rules_json(&n.ns.services[index].prometheus.alerts)),
        ],
    )
}

// ---------------------------------------------------------------- exportören

/// Katalogen för nodens exportör.
pub fn exporter_dir(node: &str) -> String {
    format!("{}/matvarden", crate::services::node_dir(node))
}

/// Ett nodnamn som får stå i en sökväg.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(['-', '.'])
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Är `d` en exportörs katalog?
pub fn exporter_dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::services::RUN_DIR)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.strip_suffix("/matvarden"))
        .is_some_and(name_ok)
}

/// Adressen och porten för en prob. `None` om målet inte går att tolka.
pub fn probe_address(t: &Topology, from: NodeId, p: &Probe) -> Option<(Ipv4Addr, u16)> {
    let text = p.target.trim();
    let (host, port) = match text.rsplit_once(':') {
        Some((h, port)) if p.kind == ProbeKind::Http => (h, port.parse::<u16>().ok().filter(|p| *p > 0)?),
        Some(_) => return None,
        None => (text, 80),
    };
    let ip = match host.parse::<Ipv4Addr>() {
        Ok(a) if !a.is_unspecified() && !a.is_multicast() && !a.is_broadcast() => a,
        Ok(_) => return None,
        Err(_) => {
            let n = t.nodes.iter().find(|n| n.name == host)?;
            match address_for(t, from, n.id)? {
                IpAddr::V4(a) => a,
                IpAddr::V6(_) => return None,
            }
        }
    };
    Some((ip, port))
}

/// En tjänst som exportören ser efter: porten lyssnar eller inte.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ServiceCheck {
    pub name: String,
    pub port: u16,
    pub udp: bool,
}

/// En prob med adressen uträknad.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ProbeConfig {
    pub kind: ProbeKind,
    /// Namnet i ritningen, eller adressen.
    pub target: String,
    pub addr: Ipv4Addr,
    pub port: u16,
}

/// Exportörens inställningar (`config.json`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ExporterConfig {
    /// Gränssnitten med kabel.
    pub cabled: Vec<String>,
    pub probes: Vec<ProbeConfig>,
    pub services: Vec<ServiceCheck>,
    /// Nodens FRR-katalog när den kör routing, annars tom.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub frr: String,
}

/// Tjänsterna med en port att se efter.
fn service_checks(n: &Node) -> Vec<ServiceCheck> {
    use ServiceKind as K;
    n.ns.services
        .iter()
        .filter(|s| !matches!(s.kind, K::Monitor | K::Ids | K::Vpn))
        .filter_map(|s| {
            let port = crate::services::port(s);
            let udp = matches!(s.kind, K::Ntp | K::Snmp | K::Radius | K::FlowCollector);
            (port > 0).then(|| ServiceCheck {
                name: s.kind.label().to_string(),
                port,
                udp,
            })
        })
        .collect()
}

pub fn exporter_config(t: &Topology, n: &Node) -> Option<ExporterConfig> {
    let m = n.metrics.as_ref()?;
    let probes = m
        .probes
        .iter()
        .take(PROBES_MAX)
        .filter_map(|p| {
            let (addr, port) = probe_address(t, n.id, p)?;
            Some(ProbeConfig {
                kind: p.kind,
                target: p.target.trim().to_string(),
                addr,
                port,
            })
        })
        .collect();
    let routing = &n.ns.routing;
    Some(ExporterConfig {
        cabled: crate::flode::link_interfaces(t, n.id),
        probes,
        services: service_checks(n),
        frr: if routing.ospf.is_some() || routing.bgp.is_some() {
            crate::frr::node_dir(&n.name)
        } else {
            String::new()
        },
    })
}

/// Skriptet som skriver exportörens inställningar. Argument: katalog, innehåll.
pub fn exporter_setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver exportörens inställningar.
set -e
d="$1"
mkdir -p "$d"
printf '%s' "$2" | base64 -d > "$d/config.json"
"#
}

/// Vad planen gör för en mätt enhet. Två lika betyder att inget behöver startas om.
#[derive(Clone, Debug, PartialEq)]
pub struct Setup {
    pub node: NodeId,
    pub name: String,
    pub setup: Vec<String>,
    /// argv i nodens namnrymd.
    pub start: Vec<String>,
}

pub fn exporter_setup(t: &Topology, n: &Node) -> Option<Setup> {
    if !can_measure(n) || !name_ok(&n.name) {
        return None;
    }
    let c = exporter_config(t, n)?;
    let dir = exporter_dir(&n.name);
    let json = serde_json::to_string(&c).ok()?;
    Some(Setup {
        node: n.id,
        name: n.name.clone(),
        setup: sh(
            exporter_setup_script(),
            EXPORTER_SETUP_NAME,
            vec![dir.clone(), crate::services::base64(&json)],
        ),
        start: vec![crate::rstpd::exe(), EXPORTER_COMMAND.into(), dir],
    })
}

pub fn setups(t: &Topology) -> Vec<Setup> {
    t.nodes
        .iter()
        .filter(|n| t.is_here(n.id))
        .filter_map(|n| exporter_setup(t, n))
        .collect()
}

/// argv som stoppar exportören.
pub fn exporter_stop_argv(node: &str) -> Vec<String> {
    sh(
        crate::services::stop_script(),
        crate::services::STOP_NAME,
        vec![format!("{}/service.pid", exporter_dir(node))],
    )
}

// ---------------------------------------------------------------- kontroller

/// Fel och varningar till `validate`.
pub fn problems(t: &Topology) -> Vec<(NodeId, Severity, String)> {
    let mut out = Vec::new();
    let servers = servers(t);
    for n in &t.nodes {
        let mut warn = |message: String| out.push((n.id, Severity::Warning, message));
        if let Some(m) = &n.metrics {
            if !can_measure(n) {
                warn(format!(
                    "{} kan inte mätas: enheten har ingen egen namnrymd.",
                    n.name
                ));
                continue;
            }
            if servers.is_empty() {
                warn(format!(
                    "{} har Mätvärden påslaget, men det finns ingen Prometheus i ritningen.",
                    n.name
                ));
            }
            if m.probes.len() > PROBES_MAX {
                warn(format!(
                    "{}: bara de {PROBES_MAX} första proberna används.",
                    n.name
                ));
            }
            for p in &m.probes {
                if probe_address(t, n.id, p).is_none() {
                    warn(format!(
                        "{}: målet \"{}\" för {} går inte att tolka. Ange en enhet med adress eller en IPv4-adress.",
                        n.name,
                        p.target,
                        p.kind.name()
                    ));
                }
            }
        }
        if n.container.grafana {
            grafana::problems(t, n, &mut warn);
        }
    }
    for &(id, _) in &servers {
        let Some(n) = t.node(id) else { continue };
        let mut warn = |message: String| out.push((id, Severity::Warning, message));
        if n.ns.services.iter().filter(|s| is_prometheus(s)).count() > 1 {
            warn(format!(
                "{} har två Prometheus-tjänster. Bara den första används.",
                n.name
            ));
        }
        if measured(t).next().is_none() {
            warn(format!(
                "Prometheus på {} har inget att mäta. Slå på Mätvärden på enheterna.",
                n.name
            ));
        }
        // Vägprovningen kräver en tjänst som lyssnar; exportören står för den.
        let mut open = t.clone();
        for m in open.nodes.iter_mut().filter(|m| m.metrics.is_some()) {
            m.ns.services.push(crate::model::Service {
                kind: crate::model::ServiceKind::Web,
                port: EXPORTER_PORT,
                ..Default::default()
            });
        }
        for m in measured(t) {
            match address_for(t, id, m.id) {
                None => warn(format!(
                    "Prometheus på {} når inte {}: enheten har ingen adress.",
                    n.name, m.name
                )),
                Some(a)
                    if m.id != id
                        && !crate::scenario::reaches_port(
                            &open,
                            id,
                            &a.to_string(),
                            false,
                            EXPORTER_PORT,
                        ) =>
                {
                    warn(format!(
                        "Prometheus på {} når inte {} på {a}. Kontrollera routningen och brandväggen (TCP {EXPORTER_PORT}).",
                        n.name, m.name
                    ));
                }
                Some(_) => {}
            }
        }
    }
    out
}

// ---------------------------------------------------------------- frågor

/// En färdig fråga i fönstret Mätvärden.
pub struct Question {
    pub title: &'static str,
    pub help: &'static str,
    /// PromQL. `$enhet` byts mot den valda enheten (`.*` = alla).
    pub query: &'static str,
}

pub const QUESTIONS: &[Question] = &[
    Question {
        title: "Trafik in (bit/s)",
        help: "Byte in per sekund på varje gränssnitt, gånger åtta.",
        query: "rate(natlabb_interface_rx_bytes_total{enhet=~\"$enhet\",interface!=\"lo\"}[30s]) * 8",
    },
    Question {
        title: "Trafik ut (bit/s)",
        help: "Byte ut per sekund på varje gränssnitt, gånger åtta.",
        query: "rate(natlabb_interface_tx_bytes_total{enhet=~\"$enhet\",interface!=\"lo\"}[30s]) * 8",
    },
    Question {
        title: "Tappade och felaktiga paket",
        help: "Paket per sekund som kärnan har tappat eller fått fel på.",
        query: "rate(natlabb_interface_rx_drops_total{enhet=~\"$enhet\"}[30s]) + rate(natlabb_interface_tx_drops_total{enhet=~\"$enhet\"}[30s]) + rate(natlabb_interface_rx_errors_total{enhet=~\"$enhet\"}[30s]) + rate(natlabb_interface_tx_errors_total{enhet=~\"$enhet\"}[30s])",
    },
    Question {
        title: "Länkar uppe",
        help: "1 = gränssnittet är uppe och har länk, 0 = nere.",
        query: "natlabb_interface_up{enhet=~\"$enhet\",cabled=\"1\"}",
    },
    Question {
        title: "Antal rutter",
        help: "Rutterna i huvudtabellen, för IPv4 och IPv6.",
        query: "natlabb_routes{enhet=~\"$enhet\"}",
    },
    Question {
        title: "Grannar (ARP)",
        help: "Hur många IPv4-grannar enheten har i sin ARP-tabell.",
        query: "natlabb_neighbours{enhet=~\"$enhet\"}",
    },
    Question {
        title: "Anslutningar (conntrack)",
        help: "Anslutningar som kärnan följer. Visas bara där conntrack används.",
        query: "natlabb_conntrack_entries{enhet=~\"$enhet\"}",
    },
    Question {
        title: "TCP-uttag per tillstånd",
        help: "Antalet TCP-uttag i varje tillstånd.",
        query: "natlabb_tcp_sockets{enhet=~\"$enhet\"}",
    },
    Question {
        title: "Routinggrannar",
        help: "1 = OSPF- eller BGP-grannen är uppe.",
        query: "natlabb_ospf_neighbour_up{enhet=~\"$enhet\"} or natlabb_bgp_neighbour_up{enhet=~\"$enhet\"}",
    },
    Question {
        title: "Tjänster som svarar",
        help: "1 = tjänstens port lyssnar.",
        query: "natlabb_service_up{enhet=~\"$enhet\"}",
    },
    Question {
        title: "Svarstid (ms)",
        help: "Tiden för enhetens ping och HTTP-hämtningar.",
        query: "natlabb_probe_rtt_seconds{enhet=~\"$enhet\"} * 1000",
    },
    Question {
        title: "Förlust (%)",
        help: "Andelen ping och hämtningar utan svar de senaste 30 sekunderna.",
        query: "100 * rate(natlabb_probe_lost_total{enhet=~\"$enhet\"}[30s]) / clamp_min(rate(natlabb_probe_sent_total{enhet=~\"$enhet\"}[30s]), 0.001)",
    },
];

/// Sätter in enheten i en färdig fråga (tomt = alla).
pub fn fill(query: &str, device: &str) -> String {
    let device = if device.is_empty() || !name_ok(device) {
        ".*"
    } else {
        device
    };
    query.replace("$enhet", device)
}

#[cfg(test)]
mod tests;
