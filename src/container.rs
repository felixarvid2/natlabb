//! Docker- och Podman-containrar som noder i labbet.
//!
//! En container startas med `--network none` (eller är en som redan finns),
//! och dess nätverksnamnrymd kopplas in med `ip netns attach <nod> <pid>`.
//! Därefter byggs den precis som en `Pc`: veth-par, adresser, gateway, rutter,
//! DHCP-klient och nftables, eftersom alla de kommandona körs med
//! `ip netns exec <nod>` med värdens egna program.
//!
//! Containrar som Nätlabb skapar får etiketten `natlabb=<märkning>` och tas
//! bort vid nedrivning. En befintlig container (`ContainerConfig::existing`)
//! kopplas bara in och ut.
//!
//! Alla containerkommandon körs som root genom hjälpprocessen, så att labbet
//! och listan i gränssnittet ser samma containrar (Podman har en egen samling
//! per användare).

use serde_json::Value;

use crate::model::{Engine, Node};

/// Etiketten som markerar containrar som Nätlabb skapat.
pub const LABEL: &str = "natlabb";

/// Avbilder att välja bland i gränssnittet: (avbild, beskrivning).
pub const CATALOG: &[(&str, &str)] = &[
    ("alpine:latest", "Liten Linux med sh, ping och ip (busybox)"),
    ("busybox:latest", "Minsta möjliga: sh, ping, wget, nc"),
    ("debian:stable-slim", "Debian med apt, för att installera egna verktyg"),
    ("nginx:alpine", "Webbserver som svarar på port 80"),
    ("nicolaka/netshoot:latest", "Felsökning: tcpdump, curl, dig, iperf3, nmap"),
];

/// En container som Docker eller Podman känner till.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct ContainerInfo {
    pub engine: Engine,
    pub id: String,
    pub name: String,
    pub image: String,
    /// `running`, `exited`, `created` ...
    pub state: String,
    /// Värdet på etiketten `natlabb`, om containern har den.
    pub natlabb: Option<String>,
}

impl ContainerInfo {
    pub fn running(&self) -> bool {
        self.state == "running"
    }
}

/// `docker|podman ps -a --format json`: alla containrar, också stoppade.
pub fn ps_argv(engine: Engine) -> Vec<String> {
    [engine.program(), "ps", "-a", "--format", "json"].map(String::from).to_vec()
}

/// Tolkar utdata från `ps_argv`. Docker skriver ett JSON-objekt per rad,
/// Podman en JSON-lista; fälten heter också olika.
pub fn parse_ps(engine: Engine, stdout: &str) -> Vec<ContainerInfo> {
    let t = stdout.trim();
    let items: Vec<Value> = if t.starts_with('[') {
        serde_json::from_str::<Vec<Value>>(t).unwrap_or_default()
    } else {
        t.lines().filter_map(|l| serde_json::from_str(l.trim()).ok()).collect()
    };
    items.iter().filter_map(|v| info(engine, v)).collect()
}

fn info(engine: Engine, v: &Value) -> Option<ContainerInfo> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let id = if v.get("Id").is_some() { s("Id") } else { s("ID") };
    let name = match v.get("Names") {
        Some(Value::Array(a)) => a.first().and_then(Value::as_str).unwrap_or_default().to_string(),
        Some(Value::String(n)) => n.split(',').next().unwrap_or_default().to_string(),
        _ => String::new(),
    };
    let natlabb = match v.get("Labels") {
        Some(Value::Object(m)) => m.get(LABEL).and_then(Value::as_str).map(String::from),
        Some(Value::String(l)) => l
            .split(',')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == LABEL)
            .map(|(_, v)| v.to_string()),
        _ => None,
    };
    if id.is_empty() && name.is_empty() {
        return None;
    }
    Some(ContainerInfo {
        engine,
        id: id.chars().take(12).collect(),
        name,
        image: s("Image"),
        state: s("State").to_lowercase(),
        natlabb,
    })
}

/// Ett interaktivt skal i containern (kräver root, som övriga terminaler).
pub fn console_argv(n: &Node) -> Vec<String> {
    let e = n.container.engine.program();
    vec![e.into(), "exec".into(), "-it".into(), n.container_name().into(), "sh".into()]
}

/// De senaste raderna ur containerns logg.
pub fn logs_argv(n: &Node) -> Vec<String> {
    let e = n.container.engine.program();
    [e, "logs", "--tail", "200", n.container_name()].map(String::from).to_vec()
}

pub fn start_argv(n: &Node) -> Vec<String> {
    [n.container.engine.program(), "start", n.container_name()].map(String::from).to_vec()
}

pub fn stop_argv(n: &Node) -> Vec<String> {
    [n.container.engine.program(), "stop", "-t", "2", n.container_name()].map(String::from).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_lines_and_podman_array() {
        let d = r#"{"ID":"4ccd5ac80de7","Image":"alpine","Labels":"a=b,natlabb=lab1","Names":"dj","State":"running"}
{"ID":"99","Image":"nginx","Labels":"","Names":"web","State":"exited"}"#;
        let v = parse_ps(Engine::Docker, d);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].name, "dj");
        assert_eq!(v[0].natlabb.as_deref(), Some("lab1"));
        assert!(v[0].running());
        assert_eq!(v[1].natlabb, None);

        let p = r#"[{"Id":"1068b832429b5eff3561","Names":["pj"],"Image":"docker.io/library/alpine:latest","State":"running","Labels":{"natlabb":"x"}}]"#;
        let v = parse_ps(Engine::Podman, p);
        assert_eq!(v[0].name, "pj");
        assert_eq!(v[0].id, "1068b832429b");
        assert_eq!(v[0].natlabb.as_deref(), Some("x"));
        assert!(parse_ps(Engine::Podman, "").is_empty());
    }
}
