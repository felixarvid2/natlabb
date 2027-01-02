//! Det grafiska programmet.

mod academy_win;
mod adressplan_win;
mod app;
mod assistant_panel;
mod aws_win;
mod azure_win;
mod bottom;
mod canvas;
mod check_form;
mod cloud_table;
mod design;
mod faulttest_win;
mod flode_win;
mod graphs;
mod inspector;
mod inspector_switch;
mod inspector_vmsys;
pub mod iot_win;
mod kommandorad_win;
mod labbtest_win;
mod machines_win;
mod matvarden_win;
pub mod modbus_win;
mod netbox_win;
mod overview_win;
pub mod packetflow_win;
mod siem_win;
mod snapshot_win;
pub mod speedtest_win;
mod tables;
pub mod trafik_win;
mod troubleshoot_win;
mod tutorial;
mod vadhanderom_win;
pub mod voip_win;
mod welcome;
mod zt_win;

use crate::i18n::{tr, trl};
use crate::model::Topology;
use std::path::PathBuf;

pub(crate) use app::labbtest_feat::watch_rename;

pub fn run(file: Option<PathBuf>) -> anyhow::Result<()> {
    let opts = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(tr("Nätlabb"))
            .with_app_id("natlabb")
            .with_min_inner_size([800.0, 540.0])
            .with_inner_size([1400.0, 900.0]),
        ..Default::default()
    };
    eframe::run_native(
        tr("Nätlabb"),
        opts,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, file)))),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

/// En mall eller ett uppdrag som läggs i ritningen: namnet och anteckningarna
/// skrivs på det valda språket, och är sedan användarens egna.
pub(crate) fn localized(mut t: Topology) -> Topology {
    if crate::i18n::english() {
        t.name = trl(&t.name).into_owned();
        t.notes = trl(&t.notes).into_owned();
    }
    t
}
