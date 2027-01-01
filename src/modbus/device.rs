//! Kommandona som startar styrenheten, panelen och filtret.
//!
//! ```text
//! /run/natlabb/svc/<nod>/modbus-plc/    (eller modbus-hmi, modbus-filter)
//!     config.json   inställningarna (Modbus har inga hemligheter)
//!     service.pid
//!     modbus.log    styrenhetens anrop, panelens värden eller filtrets nekade
//!     error.log
//! ```

use crate::modbus::agent::{FilterRun, HmiRun, PlcRun, Route};
use crate::model::{Node, Topology};

/// `$0` i skriptet som skriver inställningarna.
pub const SETUP_NAME: &str = "natlabb-modbus";
/// `$0` i startskriptet.
pub const START_NAME: &str = "natlabb-modbus-start";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Plc,
    Hmi,
    Filter,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Plc, Role::Hmi, Role::Filter];

    pub fn word(self) -> &'static str {
        match self {
            Role::Plc => "plc",
            Role::Hmi => "hmi",
            Role::Filter => "filter",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Role::Plc => "Styrenhet",
            Role::Hmi => "Operatörspanel",
            Role::Filter => "Modbusfilter",
        }
    }
}

/// Rollerna som är påslagna på enheten.
pub fn roles(n: &Node) -> Vec<Role> {
    Role::ALL
        .into_iter()
        .filter(|r| match r {
            Role::Plc => n.ns.plc.is_some(),
            Role::Hmi => n.ns.hmi.is_some(),
            Role::Filter => n.ns.modbus_filter.is_some(),
        })
        .collect()
}

pub fn dir(node: &str, role: Role) -> String {
    format!("{}/modbus-{}", crate::services::node_dir(node), role.word())
}

pub fn pid_path(node: &str, role: Role) -> String {
    format!("{}/service.pid", dir(node, role))
}

pub fn log_path(node: &str, role: Role) -> String {
    format!("{}/modbus.log", dir(node, role))
}

/// Är `d` en rolls katalog (`RUN_DIR/<nod>/modbus-<roll>`)?
pub fn dir_ok(d: &str) -> bool {
    crate::services::path_ok(d)
        && d.strip_prefix(crate::services::RUN_DIR)
            .and_then(|r| r.strip_prefix('/'))
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(node, last)| {
                !node.is_empty()
                    && Role::ALL
                        .iter()
                        .any(|r| last.strip_prefix("modbus-") == Some(r.word()))
            })
}

/// Inställningarna som JSON, `None` om rollen inte går att starta.
pub fn config(t: &Topology, n: &Node, role: Role) -> Option<String> {
    let mut json = match role {
        Role::Plc => {
            let c = n.ns.plc.as_ref()?;
            serde_json::to_string(&PlcRun {
                port: c.port(),
                unit: c.unit(),
                process: c.process,
            })
        }
        Role::Hmi => {
            let targets = crate::modbus::hmi_targets(t, n);
            if targets.is_empty() {
                return None;
            }
            serde_json::to_string(&HmiRun {
                interval: n.ns.hmi.as_ref()?.interval(),
                targets,
            })
        }
        Role::Filter => {
            let routes: Vec<Route> = crate::modbus::filter_routes(t, n)
                .into_iter()
                .map(|(listen, name, ip, port)| Route {
                    listen,
                    name,
                    ip,
                    port,
                })
                .collect();
            if routes.is_empty() {
                return None;
            }
            serde_json::to_string(&FilterRun {
                routes,
                rules: n.ns.modbus_filter.as_ref()?.rules.clone(),
            })
        }
    }
    .ok()?;
    json.push('\n');
    Some(json)
}

pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver inställningarna för Modbus.
set -e
d="$1"
mkdir -p "$d"
chmod 755 "$d"
printf '%s' "$2" | base64 -d > "$d/config.json"
: > "$d/modbus.log"
: > "$d/error.log"
"#
}

/// argv som skriver rollens inställningar (tom om den inte går att starta).
pub fn setup_argv(t: &Topology, n: &Node, role: Role) -> Vec<String> {
    let Some(json) = config(t, n, role) else {
        return Vec::new();
    };
    vec![
        "sh".into(),
        "-c".into(),
        setup_script().into(),
        SETUP_NAME.into(),
        dir(&n.name, role),
        crate::services::base64(&json),
    ]
}

pub fn start_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: startar en styrenhet, en operatörspanel eller ett Modbusfilter.
set -e
d="$1"
"$2" modbus-agent "$3" <"$d/config.json" >>"$d/modbus.log" 2>>"$d/error.log" &
echo $! > "$d/service.pid"
"#
}

/// argv (utan `ip netns exec`) som startar rollen.
pub fn start_argv(n: &Node, role: Role) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        start_script().into(),
        START_NAME.into(),
        dir(&n.name, role),
        crate::rstpd::exe(),
        role.word().into(),
    ]
}

pub fn stop_argv(node: &str, role: Role) -> Vec<String> {
    vec![
        "sh".into(),
        "-c".into(),
        crate::services::stop_script().into(),
        crate::services::STOP_NAME.into(),
        pid_path(node, role),
    ]
}
