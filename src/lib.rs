//! Nätlabb: bygg riktiga virtuella nät i Linux från en ritad topologi.

pub mod discover;
pub mod exec;
pub mod helper;
pub mod model;
pub mod plan;
pub mod status;
pub mod templates;
pub mod update;
pub mod validate;

#[cfg(feature = "gui")]
pub mod gui;
