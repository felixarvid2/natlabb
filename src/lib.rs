//! Nätlabb: bygg riktiga virtuella nät i Linux från en ritad topologi.

// MCP-schemats `json!` är djupt nästlat (alla fält i `set_device`).
#![recursion_limit = "256"]

pub mod academy;
pub mod addressing;
pub mod allow;
pub mod annotate;
pub mod azure;
pub mod backend;
pub mod balance;
pub mod capture;
pub mod company;
pub mod container;
pub mod control;
pub mod deps;
pub mod dhcp;
pub mod discover;
pub mod dns;
pub mod exam;
pub mod exec;
pub mod export;
pub mod firewall;
pub mod helper;
pub mod ids;
pub mod inspect;
pub mod ipsec;
pub mod journal;
pub mod layout;
pub mod mcp;
pub mod model;
pub mod monitor;
pub mod nat;
pub mod netem;
pub mod ntp;
pub mod overview;
pub mod packetflow;
pub mod pathtrace;
pub mod plan;
pub mod portsecurity;
pub mod postgres;
pub mod preview;
pub mod proxy;
pub mod report;
pub mod scenario;
pub mod services;
pub mod stats;
pub mod status;
pub mod syslog;
pub mod templates;
pub mod update;
pub mod validate;
pub mod vm;
pub mod vpn;

#[cfg(feature = "gui")]
pub mod gui;
