//! Tabellen över molnmaskiner, gemensam för Azure- och AWS-fönstret: namn,
//! egna kolumner, läge med prick, och knapparna Lägg till, Starta och Stoppa.

use crate::i18n::{tr, trl};
use eframe::egui::{self, Color32, RichText, Sense, vec2};

/// En cell efter namnet.
pub(super) enum Cell {
    Text(String),
    /// Läget, med grön prick om maskinen är igång.
    State(String),
}

pub(super) struct Row {
    pub name: String,
    /// Visas när man håller över namnet.
    pub hover: String,
    pub cells: Vec<Cell>,
    pub running: bool,
    /// Går maskinen att lägga till (rätt operativsystem)?
    pub can_add: bool,
    pub problem: Option<String>,
    /// Startar eller stoppas just nu.
    pub busy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Clicked {
    Add(usize),
    Start(usize),
    Stop(usize),
}

/// Ritar tabellen. `headers` är utan den sista kolumnen (knapparna).
pub(super) fn show(
    ui: &mut egui::Ui,
    id: &str,
    headers: &[&str],
    rows: &[Row],
    add_hover: &str,
) -> Option<Clicked> {
    let mut clicked = None;
    egui::Grid::new(id)
        .striped(true)
        .num_columns(headers.len() + 1)
        .spacing([12.0, 6.0])
        .show(ui, |ui| {
            for h in headers.iter().copied().chain([""]) {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for (i, row) in rows.iter().enumerate() {
                // Plats och storlek visas när man håller över namnet, så att
                // tabellen och knapparna får plats i fönstret.
                ui.label(RichText::new(&row.name).strong())
                    .on_hover_text(&row.hover);
                for cell in &row.cells {
                    match cell {
                        Cell::Text(t) => {
                            ui.label(if t.is_empty() { "\u{2013}" } else { t });
                        }
                        Cell::State(t) => {
                            ui.horizontal(|ui| {
                                let (r, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                                let c = if row.running {
                                    Color32::from_rgb(80, 200, 110)
                                } else {
                                    Color32::from_gray(130)
                                };
                                ui.painter().circle_filled(r.center(), 4.5, c);
                                ui.label(t);
                            });
                        }
                    }
                }
                ui.horizontal(|ui| {
                    let add = ui.add_enabled(row.can_add, egui::Button::new(tr("Lägg till")));
                    let add = match &row.problem {
                        Some(p) => add.on_hover_text(trl(p)).on_disabled_hover_text(trl(p)),
                        None => add.on_hover_text(add_hover),
                    };
                    if add.clicked() {
                        clicked = Some(Clicked::Add(i));
                    }
                    if row.busy {
                        ui.spinner();
                    } else if row.running {
                        if ui.button(tr("Stoppa")).clicked() {
                            clicked = Some(Clicked::Stop(i));
                        }
                    } else if ui.button(tr("Starta")).clicked() {
                        clicked = Some(Clicked::Start(i));
                    }
                });
                ui.end_row();
            }
        });
    clicked
}
