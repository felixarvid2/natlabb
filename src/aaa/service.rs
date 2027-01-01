//! Tjänsten TACACS+ i ritningen: filerna, startkommandot och kontrollen.
//!
//! ```text
//! /run/natlabb/svc/<nod>/s<nummer>/
//!     tacacs.json      användare, grupper och nyckel (0600, läses före bytet till nobody)
//!     server.log       inloggningar och behörighetsfrågor
//!     accounting.log   vem som körde vad
//!     service.pid, error.log
//! ```

use crate::model::{Node, Service, ServiceKind};

/// Underkommandot för servern.
pub const COMMAND: &str = "tacacs-server";
/// `$0` i skriptet som skriver filen, så att `allow` känner igen det.
pub const SETUP_NAME: &str = "natlabb-tacacs";
pub const CONFIG_FILE: &str = "tacacs.json";
/// Längsta inställningsfil.
pub const CONFIG_MAX: u64 = 64 * 1024;

pub fn is_tacacs(s: &Service) -> bool {
    s.kind == ServiceKind::Tacacs
}

/// Det fasta skriptet: skriver inställningarna (base64), bara läsbara av root.
pub fn setup_script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: skriver en TACACS+-servers inställningar.
set -e
d="$1"
mkdir -p "$d"
umask 077
printf '%s' "$2" | base64 -d > "$d/tacacs.json"
chmod 600 "$d/tacacs.json"
"#
}

/// argv (utan `ip netns exec`) som skriver inställningarna.
pub fn setup_argv(n: &Node, index: usize) -> Vec<String> {
    let s = &n.ns.services[index];
    let json = serde_json::to_string(&s.tacacs).unwrap_or_default();
    [
        "sh".to_string(),
        "-c".to_string(),
        setup_script().to_string(),
        SETUP_NAME.to_string(),
        crate::services::paths(&n.name, index).dir,
        crate::services::base64(&json),
    ]
    .to_vec()
}

/// argv (utan `ip netns exec`) som startar servern.
pub fn start_argv(n: &Node, index: usize) -> Vec<String> {
    vec![
        crate::rstpd::exe(),
        COMMAND.into(),
        crate::services::paths(&n.name, index).dir,
    ]
}

/// Loggfilerna som liveinfon visar.
pub fn log_paths(dir: &str) -> Vec<(&'static str, String)> {
    vec![
        ("accounting.log", format!("{dir}/accounting.log")),
        ("server.log", format!("{dir}/server.log")),
        ("error.log", format!("{dir}/error.log")),
    ]
}
