//! Inspektorns delar för switchens säkerhets- och mätfunktioner: portspegling.

use eframe::egui::{self, RichText};

use super::inspector::{InspectorAction, InspectorInfo};
use crate::model::{Mirror, MirrorDirection, MirrorSource, NodeId, NodeKind};
use crate::span;

/// En rullista med switchens portar. `value` behålls även när porten saknas.
fn port_combo(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    ports: &[String],
) {
    egui::ComboBox::from_id_salt(salt)
        .width(105.0)
        .selected_text(if value.is_empty() {
            "välj port".to_string()
        } else {
            value.clone()
        })
        .show_ui(ui, |ui| {
            for p in ports {
                ui.selectable_value(&mut *value, p.clone(), p);
            }
        });
}

/// Portspeglingens sessioner på en switch, och hur många kopior som skickats.
#[allow(clippy::too_many_arguments)]
pub(super) fn mirror_fields(
    ui: &mut egui::Ui,
    id: NodeId,
    kind: NodeKind,
    mirrors: &mut Vec<Mirror>,
    ports: &[String],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.add_space(6.0);
    ui.label(RichText::new("Portspegling (SPAN)").strong());
    let mut remove = None;
    for (i, m) in mirrors.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label(format!("Session {}", i + 1));
            if ui.small_button("×").on_hover_text("Ta bort sessionen").clicked() {
                remove = Some(i);
            }
        });
        egui::Grid::new(("span_grid", id, i))
            .num_columns(2)
            .spacing([4.0, 4.0])
            .show(ui, |ui| {
                ui.label("Målport");
                port_combo(ui, ("span_target", id, i), &mut m.target, ports);
                ui.end_row();
            });
        ui.weak("Källportar");
        let mut gone = None;
        for (j, s) in m.sources.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                port_combo(ui, ("span_source", id, i, j), &mut s.port, ports);
                egui::ComboBox::from_id_salt(("span_dir", id, i, j))
                    .width(55.0)
                    .selected_text(s.direction.label())
                    .show_ui(ui, |ui| {
                        for d in MirrorDirection::ALL {
                            ui.selectable_value(&mut s.direction, d, d.label());
                        }
                    });
                if ui.small_button("×").on_hover_text("Ta bort källporten").clicked() {
                    gone = Some(j);
                }
            });
        }
        if let Some(j) = gone {
            m.sources.remove(j);
        }
        if ui.button("+ Källport").clicked() {
            m.sources.push(MirrorSource::default());
        }
        if kind == NodeKind::Switch {
            ui.checkbox(&mut m.keep_traffic, "Vanlig trafik också")
                .on_hover_text("Annars bär målporten bara kopiorna.");
        }
        if info.applied && !m.target.is_empty() {
            let [packets, bytes] = span::counter_paths(&m.target);
            let mut read = |path: String| {
                let key = format!("span:{path}");
                actions.push(InspectorAction::Read {
                    key: key.clone(),
                    argv: vec!["cat".into(), path],
                    every_ms: 3_000,
                });
                info.reads
                    .get(&key)
                    .filter(|o| o.error.is_none())
                    .map(|o| o.text.trim().to_string())
            };
            match (read(packets), read(bytes)) {
                (Some(p), Some(b)) => ui.weak(format!("Skickat till målporten: {p} ramar, {b} byte")),
                _ => ui.weak("Räknarna kan inte läsas än."),
            };
        }
    }
    if let Some(i) = remove {
        mirrors.remove(i);
    }
    if ui.button("+ Spegling").clicked() {
        mirrors.push(Mirror::default());
    }
}
