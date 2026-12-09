//! Nätlabb: bygg riktiga virtuella nät i Linux från en ritad topologi.

pub mod academy;
pub mod addressing;
pub mod allow;
pub mod annotate;
pub mod azure;
pub mod backend;
pub mod capture;
pub mod container;
pub mod control;
pub mod deps;
pub mod dhcp;
pub mod discover;
pub mod exec;
pub mod export;
pub mod helper;
pub mod inspect;
pub mod journal;
pub mod layout;
pub mod mcp;
pub mod model;
pub mod overview;
pub mod packetflow;
pub mod pathtrace;
pub mod plan;
pub mod preview;
pub mod scenario;
pub mod services;
pub mod stats;
pub mod status;
pub mod templates;
pub mod update;
pub mod validate;
pub mod vm;

#[cfg(feature = "gui")]
pub mod gui;
