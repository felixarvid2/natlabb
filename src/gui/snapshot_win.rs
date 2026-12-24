//! Fönstret "Ögonblicksbilder": spara, jämföra, återställa och ta bort.
//!
//! Fönstret gör ingenting själv. `show` returnerar [`SnapAction`]; appen
//! (`app/snapshots.rs`) utför det och lägger tillbaka listan och resultatet.

use eframe::egui::{self, RichText};

use crate::snapshot::Diff;

/// Det fönstret ber appen göra.
#[derive(Clone, Debug, PartialEq)]
pub enum SnapAction {
    Save(String),
    /// Jämför `a` med `b`, eller med läget nu.
    Compare(String, Option<String>),
    Restore(String),
    Delete(String),
    /// Bygg skillnaden efter en återställning.
    Build,
}

/// En rad i listan.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub name: String,
    pub time: String,
    pub live: bool,
}

#[derive(Default)]
pub struct SnapshotWindow {
    pub open: bool,
    pub rows: Vec<Row>,
    name: String,
    a: Option<String>,
    b: Option<String>,
    pub result: Option<Diff>,
    pub status: Option<String>,
    /// Väntar på avläsningen.
    pub busy: bool,
    confirm_delete: bool,
    /// Ritningen är återställd och skiljer sig från det byggda nätet.
    pub offer_build: bool,
}

impl SnapshotWindow {
    pub fn show(&mut self, ctx: &egui::Context) -> Vec<SnapAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        // Valda bilder som inte finns längre glöms.
        for pick in [&mut self.a, &mut self.b] {
            if pick
                .as_ref()
                .is_some_and(|p| !self.rows.iter().any(|r| &r.name == p))
            {
                *pick = None;
            }
        }
        if self.a.is_none() {
            self.a = self.rows.last().map(|r| r.name.clone());
        }
        let mut open = true;
        egui::Window::new("Ögonblicksbilder")
            .open(&mut open)
            .default_width(520.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| {
                ui.label(
                    "Ritningen sparas, och är nätet byggt även länkar, adresser, rutter, grannar, \
                     MAC-tabeller, regler och tjänster.",
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.name)
                            .hint_text("Namn, t.ex. före ändringen")
                            .desired_width(260.0),
                    );
                    let ok = !self.name.trim().is_empty() && !self.busy;
                    if ui.add_enabled(ok, egui::Button::new("Spara bild")).clicked() {
                        actions.push(SnapAction::Save(std::mem::take(&mut self.name)));
                    }
                });
                if let Some(s) = &self.status {
                    ui.label(s);
                }
                if self.busy {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Läser av nätet…");
                    });
                }
                if self.offer_build {
                    ui.horizontal(|ui| {
                        ui.label("Ritningen skiljer sig från det byggda nätet.");
                        if ui.button("Bygg skillnaden").clicked() {
                            actions.push(SnapAction::Build);
                            self.offer_build = false;
                        }
                    });
                }
                ui.separator();
                if self.rows.is_empty() {
                    ui.weak("Inga sparade bilder.");
                    return;
                }
                egui::ScrollArea::vertical()
                    .id_salt("snap_list")
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for r in &self.rows {
                            let what = if r.live { "med läge" } else { "bara ritningen" };
                            let text = format!("{}   ({}, {what})", r.name, r.time);
                            let sel = self.a.as_ref() == Some(&r.name);
                            if ui.selectable_label(sel, text).clicked() {
                                self.a = Some(r.name.clone());
                                self.confirm_delete = false;
                            }
                        }
                    });
                let Some(a) = self.a.clone() else { return };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&a).strong());
                    ui.label("jämfört med");
                    egui::ComboBox::from_id_salt("snap_b")
                        .selected_text(self.b.clone().unwrap_or_else(|| "nu".into()))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.b, None, "nu");
                            for r in &self.rows {
                                ui.selectable_value(&mut self.b, Some(r.name.clone()), &r.name);
                            }
                        });
                    if ui.add_enabled(!self.busy, egui::Button::new("Jämför")).clicked() {
                        actions.push(SnapAction::Compare(a.clone(), self.b.clone()));
                    }
                });
                ui.horizontal(|ui| {
                    if ui
                        .button("Återställ ritningen")
                        .on_hover_text("Ritningen blir som i bilden. Går att ångra med Ctrl+Z.")
                        .clicked()
                    {
                        actions.push(SnapAction::Restore(a.clone()));
                    }
                    let label = if self.confirm_delete {
                        "Ja, ta bort"
                    } else {
                        "Ta bort bild"
                    };
                    if ui.button(label).clicked() {
                        if self.confirm_delete {
                            actions.push(SnapAction::Delete(a.clone()));
                        }
                        self.confirm_delete = !self.confirm_delete;
                    }
                });
                if let Some(d) = &self.result {
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("snap_diff")
                        .max_height(260.0)
                        .show(ui, |ui| {
                            if d.is_empty() {
                                ui.label("Inga skillnader.");
                            }
                            for (device, lines) in &d.devices {
                                ui.label(RichText::new(device).strong());
                                for l in lines {
                                    ui.label(format!("  {l}"));
                                }
                            }
                            for n in &d.notes {
                                ui.weak(n);
                            }
                        });
                }
            });
        self.open = open;
        actions
    }
}
