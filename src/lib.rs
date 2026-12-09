//! Nätlabb: bygg riktiga virtuella nät i Linux från en ritad topologi.

pub mod addressing;
pub mod allow;
pub mod azure;
pub mod capture;
pub mod control;
pub mod deps;
pub mod dhcp;
pub mod discover;
pub mod exec;
pub mod helper;
pub mod inspect;
pub mod mcp;
pub mod model;
pub mod pathtrace;
pub mod plan;
pub mod status;
pub mod templates;
pub mod update;
pub mod validate;
pub mod vm;

#[cfg(feature = "gui")]
pub mod gui;
