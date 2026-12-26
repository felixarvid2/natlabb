//! Segment Routing i egenskapspanelen: valet mellan LDP och SR, SRGB, nod-index,
//! SR-policyerna, och det byggda nätets policyer och nod-SID.

use super::*;
use crate::i18n::{tr, trl};
use crate::mpls::{self, Mpls};
use crate::sr::{Sr, SrPolicy};

fn field(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    )
}

/// En lista skriven som ord med kommatecken eller blanksteg emellan.
fn words(ui: &mut egui::Ui, value: &mut Vec<String>, hint: &str) {
    let mut text = value.join(" ");
    let edit = field(ui, &mut text, hint);
    if edit.changed() {
        *value = text.split([' ', ',']).map(String::from).collect();
    }
    if edit.lost_focus() {
        value.retain(|x| !x.is_empty());
    }
}

/// Valet av etikettutdelning och SR:s inställningar.
pub(super) fn settings(ui: &mut egui::Ui, m: &mut Mpls, id: NodeId) {
    ui.horizontal(|ui| {
        ui.label(tr("Etiketter"));
        if ui.radio(m.sr.is_none(), tr("LDP")).clicked() {
            m.sr = None;
        }
        if ui
            .radio(m.sr.is_some(), tr("Segment Routing"))
            .on_hover_text(tr("OSPF eller IS-IS delar ut etiketterna, utan LDP."))
            .clicked()
        {
            m.sr.get_or_insert_with(Sr::default);
        }
    });
    let Some(sr) = &mut m.sr else {
        return;
    };
    egui::Grid::new(("sr_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Nod-index"))
                .on_hover_text(tr("Routerns etikett är SRGB:s början plus indexet."));
            ui.add(super::routing::auto(&mut sr.index, 7999, "auto"));
            ui.end_row();
            ui.label(tr("SRGB från"));
            ui.add(super::routing::auto(&mut sr.srgb_start, 99_999, "16000"));
            ui.end_row();
            ui.label(tr("SRGB till"));
            ui.add(super::routing::auto(&mut sr.srgb_end, 99_999, "23999"));
            ui.end_row();
        });
    ui.label(RichText::new(tr("SR-policyer")).strong());
    let mut remove = None;
    for (k, p) in sr.policies.iter_mut().enumerate() {
        egui::Grid::new(("sr_policy", id, k))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Namn"));
                field(ui, &mut p.name, "bakvagen");
                ui.end_row();
                ui.label(tr("Mål"));
                field(ui, &mut p.endpoint, "pe2");
                ui.end_row();
                ui.label(tr("Färg"));
                ui.add(super::routing::auto(&mut p.color, u32::MAX, "1"));
                ui.end_row();
                ui.label(tr("Segment"));
                words(ui, &mut p.segments, "p3 pe2");
                ui.end_row();
                ui.label(tr("Preferens"));
                ui.add(super::routing::auto(&mut p.preference, u32::MAX, "100"));
                ui.end_row();
                ui.label(tr("VRF:er"));
                words(ui, &mut p.vrfs, "kund");
                ui.end_row();
                ui.label(tr("Nät"));
                words(ui, &mut p.prefixes, "10.9.0.0/24");
                ui.end_row();
                ui.label(tr("Binding-SID"));
                ui.add(super::routing::auto(&mut p.bsid, 99_999, "(inget)"));
                ui.end_row();
            });
        if ui.button(tr("Ta bort policyn")).clicked() {
            remove = Some(k);
        }
    }
    if let Some(k) = remove {
        sr.policies.remove(k);
    }
    if ui.button(tr("Lägg till policy")).clicked() {
        sr.policies.push(SrPolicy {
            name: format!("policy{}", sr.policies.len() + 1),
            color: 1,
            ..SrPolicy::default()
        });
    }
}

/// Policyerna och nod-SID:en i det byggda nätet.
pub(super) fn live(ui: &mut egui::Ui, id: NodeId, state: &mpls::Live) {
    if !state.policies.is_empty() {
        ui.label(tr("SR-policyer"));
        let rows = state
            .policies
            .iter()
            .map(|p| {
                let status = if p.active {
                    tr("aktiv").to_string()
                } else {
                    trl(&p.why).into_owned()
                };
                vec![p.name.clone(), p.endpoint.clone(), p.color.to_string(), status]
            })
            .collect();
        super::routing::table(
            ui,
            ("sr_policy_live", id),
            &[tr("Namn"), tr("Mål"), tr("Färg"), tr("Tillstånd")],
            rows,
        );
    }
    if !state.sids.is_empty() {
        ui.label(tr("Nod-SID"));
        let rows = state
            .sids
            .iter()
            .map(|s| {
                let next = match s.next.as_str() {
                    "egen" => tr("här").to_string(),
                    "" => tr("saknas").to_string(),
                    x => x.to_string(),
                };
                vec![s.router.clone(), s.label.to_string(), next]
            })
            .collect();
        super::routing::table(
            ui,
            ("sr_sid", id),
            &[tr("Router"), tr("Etikett"), tr("Nästa")],
            rows,
        );
    }
}
