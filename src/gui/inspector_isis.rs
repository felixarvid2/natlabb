//! IS-IS i egenskapspanelen: inställningarna och det byggda nätets grannar.

use super::*;
use crate::i18n::tr;
use crate::isis::{self, IsisIface};
use crate::model::Node;

fn level_combo(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    width: f32,
    both: &'static str,
) {
    let both = tr(both);
    let shown = if value.is_empty() { both } else { value.as_str() };
    egui::ComboBox::from_id_salt(salt)
        .selected_text(shown.to_string())
        .width(width)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), both);
            ui.selectable_value(value, "1".into(), "1");
            ui.selectable_value(value, "2".into(), "2");
        });
}

fn text(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    )
}

/// Sektionen för en router med IS-IS påslaget.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let auto_id =
        n.ns.routing
            .isis
            .as_ref()
            .and_then(|i| {
                let blank = isis::Isis {
                    system_id: String::new(),
                    ..i.clone()
                };
                isis::system_id(n, &blank)
            })
            .unwrap_or_default();
    let Some(i) = &mut n.ns.routing.isis else { return };
    ui.label(RichText::new(tr("IS-IS")).strong());
    egui::Grid::new(("isis_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Area"));
            text(ui, &mut i.area, isis::DEFAULT_AREA);
            ui.end_row();
            ui.label(tr("System-id"));
            text(ui, &mut i.system_id, &auto_id);
            ui.end_row();
            ui.label(tr("Nivå"));
            level_combo(ui, ("isis_level", id), &mut i.level, 90.0, "1 och 2");
            ui.end_row();
            ui.label(tr("Hello-tid (s)"));
            ui.add(super::routing::auto(&mut i.hello, 600, "3"));
            ui.end_row();
            ui.label(tr("Lösenord"));
            ui.add(
                egui::TextEdit::singleline(&mut i.password)
                    .desired_width(145.0)
                    .password(true)
                    .hint_text(tr("(inget)")),
            )
            .on_hover_text(tr("MD5 för hello och LSP:er. Alla routrar ska ha samma."));
            ui.end_row();
        });
    ui.checkbox(&mut i.redistribute_connected, tr("Annonsera anslutna nät"))
        .on_hover_text(tr("Även nät på gränssnitt utanför IS-IS."));
    ui.checkbox(&mut i.redistribute_static, tr("Annonsera statiska rutter"));
    ui.checkbox(&mut i.default_originate, tr("Annonsera standardrutten"))
        .on_hover_text(tr("Grannarna får en standardrutt hit om noden själv har en."));
    let mut names: Vec<String> = ifaces.to_vec();
    for x in &i.ifaces {
        if !names.contains(&x.iface) {
            names.push(x.iface.clone());
        }
    }
    egui::Grid::new(("isis_ifaces", id))
        .num_columns(5)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            ui.weak(tr("Gränssnitt"));
            ui.weak(tr("Nivå"));
            ui.weak(tr("Metrik"));
            ui.weak(tr("Passivt"));
            ui.weak(tr("BFD"));
            ui.end_row();
            for name in &names {
                let at = i.ifaces.iter().position(|x| &x.iface == name);
                let mut takes_part = at.is_some();
                if ui.checkbox(&mut takes_part, name).changed() {
                    match at {
                        Some(k) => {
                            i.ifaces.remove(k);
                        }
                        None => i.ifaces.push(IsisIface {
                            iface: name.clone(),
                            ..IsisIface::default()
                        }),
                    }
                    ui.end_row();
                    continue;
                }
                if let Some(x) = at.map(|k| &mut i.ifaces[k]) {
                    level_combo(ui, ("isis_if_level", id, name), &mut x.level, 40.0, "alla");
                    ui.add(super::routing::auto(&mut x.metric, isis::MAX_METRIC, "10"));
                    ui.checkbox(&mut x.passive, "")
                        .on_hover_text(tr("Nätet annonseras, men inga grannar söks här."));
                    ui.checkbox(&mut x.bfd, "")
                        .on_hover_text(tr("Upptäck avbrott på under en sekund. Båda ändar måste ha BFD."));
                }
                ui.end_row();
            }
        });
}

/// Grannarna enligt `show isis neighbor json`.
pub(super) fn neighbors(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = isis::parse_neighbors(text);
    if list.is_empty() {
        ui.weak(tr("Inga grannar än. Det kan ta upp till en halv minut."));
        return;
    }
    egui::Grid::new(("isis_neighbors", id))
        .num_columns(4)
        .striped(true)
        .spacing([5.0, 4.0])
        .show(ui, |ui| {
            for h in [tr("Granne"), tr("Gränssnitt"), tr("Nivå"), tr("Tillstånd")] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for x in list {
                ui.label(x.system);
                ui.label(x.iface);
                ui.label(x.level.to_string());
                ui.label(x.state);
                ui.end_row();
            }
        });
}
