//! Sensorer och styrdon: en dator som kör `natlabb iot-agent device`.
//!
//! ```text
//! /run/natlabb/svc/<nod>/iot/
//!     config.json   mäklaren, användaren och lösenordet (bara root läser)
//!     service.pid, device.log
//! ```

use crate::iot::agent::DeviceConfig;
use crate::iot::{self, broker};
use crate::model::{Node, Topology};

/// `$0` i skriptet som skriver inställningarna.
pub const SETUP_NAME: &str = "natlabb-iot-enhet";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-iot-start";

pub fn dir(node: &str) -> String {
    format!("{}/iot", crate::services::node_dir(node))
}

/// Är `d` en enhets katalog (`RUN_DIR/<nod>/iot`)?
pub fn dir_ok(d: &str) -> bool {
    crate::services::path_ok(d)
        && d.strip_prefix(crate::services::RUN_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .and_then(|r| r.strip_suffix("/iot"))
            .is_some_and(|node| !node.is_empty() && !node.contains('/'))
}

/// Enhetens inställningar, `None` utan mäklare.
pub fn config(t: &Topology, n: &Node) -> Option<DeviceConfig> {
    let c = iot::config_of(n)?;
    let (b, ip) = iot::broker_of(t, n)?;
    let (_, s) = iot::broker_service(b)?;
    let interval = match c.interval {
        0 => iot::INTERVAL_DEFAULT,
        i => i.min(iot::INTERVAL_MAX),
    };
    Some(DeviceConfig {
        connect: ip.to_string(),
        name: ip.to_string(),
        port: broker::port(s),
        tls: s.https,
        user: c.user.clone(),
        password: if c.user.is_empty() {
            String::new()
        } else {
            iot::password_or_default(&c.password).to_string()
        },
        // Hela namnet: mosquitto tar längre än 23 tecken, och två enheter får
        // aldrig samma klientnamn.
        client_id: n.name.clone(),
        kind: c.kind,
        data_topic: iot::data_topic(n),
        status_topic: iot::status_topic(n),
        command_topic: iot::command_topic(n),
        interval,
    })
}

pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en IoT-enhets inställningar.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "$d"
(umask 077; printf '%s' "$2" | base64 -d > "$d/config.json")
(umask 022; : > "$d/device.log")
"#
}

pub fn setup_argv(t: &Topology, n: &Node) -> Vec<String> {
    let mut json = config(t, n)
        .and_then(|c| serde_json::to_string(&c).ok())
        .unwrap_or_else(|| "{}".into());
    json.push('\n');
    [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        dir(&n.name),
        crate::services::base64(&json),
    ]
    .to_vec()
}

pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en sensor eller ett styrdon.
set -e
d="$1"
"$2" iot-agent device <"$d/config.json" >>"$d/device.log" 2>&1 &
echo $! > "$d/service.pid"
"#
}

/// argv (utan `ip netns exec`) som startar enheten.
pub fn start_argv(n: &Node) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        start_script().to_string(),
        START_NAME.to_string(),
        dir(&n.name),
        crate::rstpd::exe(),
    ]
    .to_vec()
}

pub fn stop_argv(node: &str) -> Vec<String> {
    [
        "sh".to_string(),
        "-c".to_string(),
        crate::services::stop_script().to_string(),
        crate::services::STOP_NAME.to_string(),
        pid_path(node),
    ]
    .to_vec()
}

pub fn pid_path(node: &str) -> String {
    format!("{}/service.pid", dir(node))
}

pub fn log_path(node: &str) -> String {
    format!("{}/device.log", dir(node))
}
