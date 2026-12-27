//! Egenskapspanelen för IP-telefonen och telefonväxeln (`crate::voip`).

use super::*;
use crate::i18n::{tr, trf};
use crate::model::Service;
use crate::voip;

/// Telefonens inställningar. `exchanges` är ritningens växlar.
pub(super) fn phone_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    exchanges: &[String],
    actions: &mut Vec<InspectorAction>,
) {
    let Some(p) = &mut n.ns.phone else { return };
    heading(ui, tr("IP-telefon"));
    egui::Grid::new(("phone_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Nummer"));
            ui.add(
                egui::TextEdit::singleline(&mut p.number)
                    .desired_width(145.0)
                    .char_limit(8)
                    .hint_text("101"),
            );
            ui.end_row();
            ui.label(tr("Namn"));
            ui.add(
                egui::TextEdit::singleline(&mut p.name)
                    .desired_width(145.0)
                    .char_limit(32),
            );
            ui.end_row();
            ui.label(tr("Lösenord"));
            ui.add(
                egui::TextEdit::singleline(&mut p.password)
                    .desired_width(145.0)
                    .password(true)
                    .hint_text(voip::DEFAULT_PASSWORD),
            );
            ui.end_row();
            ui.label(tr("Växel"));
            egui::ComboBox::from_id_salt(("phone_pbx", id))
                .width(145.0)
                .selected_text(if p.pbx.is_empty() {
                    tr("ritningens växel").to_string()
                } else {
                    p.pbx.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut p.pbx, String::new(), tr("ritningens växel"));
                    for x in exchanges {
                        ui.selectable_value(&mut p.pbx, x.clone(), x);
                    }
                });
            ui.end_row();
        });
    if !voip::number_ok(&p.number) {
        ui.colored_label(red(ui), tr("Numret ska vara 2 till 8 siffror."));
    }
    ui.weak(tr(
        "Med röst-VLAN på switchporten märker telefonen sin trafik själv, och en dator kan kopplas in bakom den.",
    ));
    if ui
        .button(tr("Ring..."))
        .on_hover_text(tr("Öppnar fönstret Telefoni med den här telefonen."))
        .clicked()
    {
        actions.push(InspectorAction::Telefoni(id));
    }
}

/// Telefonväxelns fält.
pub(super) fn pbx_fields(ui: &mut egui::Ui, s: &mut Service) {
    ui.horizontal(|ui| {
        ui.label(tr("Ringgrupp"));
        ui.add(
            egui::TextEdit::singleline(&mut s.ring_group)
                .desired_width(90.0)
                .char_limit(8)
                .hint_text(tr("ingen")),
        )
        .on_hover_text(tr("Ett nummer som ringer alla telefoner på en gång."));
    });
    ui.weak(trf(format!(
        "Anknytningarna kommer från ritningens telefoner. Ekotest {}, taltest {}. Ingen röstbrevlåda.",
        voip::ECHO_NUMBER,
        voip::TALK_NUMBER
    )));
}

/// Röst-VLAN på en accessport.
pub(super) fn voice_vlan_row(ui: &mut egui::Ui, voice: &mut Option<u16>) {
    ui.label(tr("Röst-VLAN"));
    ui.horizontal(|ui| {
        let mut on = voice.is_some();
        if ui
            .checkbox(&mut on, "")
            .on_hover_text(tr(
                "Telefonens trafik går taggad i VLAN:et, datorn bakom den otaggad i portens VLAN.",
            ))
            .changed()
        {
            *voice = on.then_some(20);
        }
        if let Some(v) = voice {
            ui.add(egui::DragValue::new(v).range(1..=4094));
        }
    });
}
