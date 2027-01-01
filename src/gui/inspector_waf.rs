//! Webbrandväggens fält i egenskapspanelen (se `crate::waf`).

use eframe::egui::{self, RichText};

use super::InspectorAction;
use crate::balance::Candidate;
use crate::i18n::tr;
use crate::model::{Backend, NodeId, Service};
use crate::waf::{self, WafConfig, WafMode};

/// En lista med en textruta per rad.
fn list(ui: &mut egui::Ui, items: &mut Vec<String>, hint: &str, add: &str) {
    let mut del = None;
    for (i, x) in items.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(x).desired_width(110.0).hint_text(hint));
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        items.remove(i);
    }
    if ui.small_button(add).clicked() {
        items.push(String::new());
    }
}

pub(super) fn fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    id: NodeId,
    i: usize,
    candidates: &[Candidate],
    actions: &mut Vec<InspectorAction>,
) {
    let mut c = waf::config_of(s);
    let old = c.clone();
    ui.add_space(4.0);
    egui::Grid::new(("waf_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| settings(ui, &mut c, id, i));

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Servrar bakom")).strong());
    let mut del = None;
    for (bi, b) in s.backends.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut b.address)
                    .desired_width(90.0)
                    .hint_text("10.0.0.2"),
            );
            ui.add(egui::DragValue::new(&mut b.port).range(0..=65535))
                .on_hover_text(tr("0 = port 80"));
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                del = Some(bi);
            }
        });
    }
    if let Some(bi) = del {
        s.backends.remove(bi);
    }
    ui.menu_button(tr("+ Server"), |ui| {
        for cand in candidates {
            if ui
                .button(format!("{} ({} port {})", cand.name, cand.address, cand.port))
                .clicked()
            {
                crate::balance::add_backend(s, &cand.address, cand.port);
                ui.close();
            }
        }
        if ui.button(tr("Annan adress")).clicked() {
            s.backends.push(Backend {
                address: String::new(),
                port: 0,
            });
            ui.close();
        }
    });
    ui.checkbox(&mut c.protect, tr("Skydda servrarna"))
        .on_hover_text(tr(
            "Servrarna tar bara emot webbporten från webbrandväggen (nftables).",
        ));

    ui.add_space(4.0);
    ui.collapsing(tr("Egna regler"), |ui| {
        ui.label(tr("Tillåtna metoder"));
        ui.weak(tr("Inget valt: GET, HEAD, POST och OPTIONS."));
        ui.horizontal_wrapped(|ui| {
            ui.set_max_width(145.0);
            for m in waf::METHODS {
                let mut on = c.methods.iter().any(|x| x == m);
                if ui.checkbox(&mut on, m).changed() {
                    c.methods.retain(|x| x != m);
                    if on {
                        c.methods.push(m.to_string());
                    }
                }
            }
        });
        ui.label(tr("Spärrade sökvägar"));
        list(ui, &mut c.blocked_paths, "/backup", tr("+ Sökväg"));
        ui.label(tr("Nät som får öppna /admin"));
        ui.weak(tr("Inget nät: alla får."));
        list(ui, &mut c.admin_nets, "10.0.0.0/24", tr("+ Nät"));
        ui.label(tr("Avstängda regler"));
        let mut del = None;
        for (k, id) in c.disabled.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(id.to_string());
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Slå på regeln igen"))
                    .clicked()
                {
                    del = Some(k);
                }
            });
        }
        if let Some(k) = del {
            c.disabled.remove(k);
        }
        if c.disabled.is_empty() {
            ui.weak(tr("Inga."));
        }
    });
    if ui.button(tr("Öppna Webbrandvägg")).clicked() {
        actions.push(InspectorAction::OpenWaf);
    }
    if c != old {
        s.waf = Some(Box::new(c));
    }
}

fn settings(ui: &mut egui::Ui, c: &mut WafConfig, id: NodeId, i: usize) {
    ui.label(tr("Läge"));
    egui::ComboBox::from_id_salt(("waf_mode", id, i))
        .selected_text(tr(c.mode.label()))
        .width(100.0)
        .show_ui(ui, |ui| {
            for m in WafMode::ALL {
                ui.selectable_value(&mut c.mode, m, tr(m.label()));
            }
        })
        .response
        .on_hover_text(tr("Upptäck loggar bara. Blockera svarar 403."));
    ui.end_row();
    ui.label(tr("Paranoia"));
    let mut p = c.paranoia();
    if ui
        .add(egui::DragValue::new(&mut p).range(1..=4))
        .on_hover_text(tr("1-4. Högre nivå har fler regler och fler falsklarm."))
        .changed()
    {
        c.paranoia = p;
    }
    ui.end_row();
    ui.label(tr("Tröskel"));
    let mut th = c.threshold();
    if ui
        .add(egui::DragValue::new(&mut th).range(1..=1000))
        .on_hover_text(tr("Så många poäng stoppar. En allvarlig träff ger 5."))
        .changed()
    {
        c.threshold = th;
    }
    ui.end_row();
    ui.label(tr("Största KiB"));
    let mut kb = c.max_body_kb();
    if ui
        .add(egui::DragValue::new(&mut kb).range(1..=16384))
        .on_hover_text(tr("Största begäran i KiB"))
        .changed()
    {
        c.max_body_kb = kb;
    }
    ui.end_row();
    ui.label(tr("Takt per s"));
    ui.add(egui::DragValue::new(&mut c.rate).range(0..=1000))
        .on_hover_text(tr("Begäranden per sekund och klient. 0 = ingen gräns."));
    ui.end_row();
}
