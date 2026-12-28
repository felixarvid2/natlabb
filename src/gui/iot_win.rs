//! Fönstret IoT: enheterna (uppe eller nere, senaste värdet och en kurva),
//! knappar till styrdonen och meddelandeloggen. Fönstret kör ingenting självt;
//! det ber appen om det.

use eframe::egui::{self, Color32, RichText};

use crate::i18n::{tr, trl};
use crate::iot::IotKind;
use crate::iot::state::{Report, status_word};
use crate::model::Topology;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IotAction {
    Refresh,
    Send { device: String, command: String },
}

#[derive(Default)]
pub struct IotWindow {
    pub open: bool,
    filter: String,
    pub report: Report,
    pub error: Option<String>,
}

/// En liten kurva över de senaste värdena.
fn graph(ui: &mut egui::Ui, values: &[f64]) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(110.0, 22.0), egui::Sense::hover());
    let color = ui.visuals().text_color();
    let low = values.iter().copied().fold(f64::INFINITY, f64::min);
    let high = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if values.len() < 2 {
        return;
    }
    let span = if high > low { high - low } else { 1.0 };
    let points: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = rect.left() + rect.width() * i as f32 / (values.len() - 1) as f32;
            let y = rect.bottom() - 2.0 - (rect.height() - 4.0) * ((v - low) / span) as f32;
            egui::pos2(x, y)
        })
        .collect();
    ui.painter()
        .add(egui::Shape::line(points, egui::Stroke::new(1.2, color)));
}

fn status_color(ui: &egui::Ui, online: Option<bool>) -> Color32 {
    match online {
        Some(true) => Color32::from_rgb(46, 160, 67),
        Some(false) => ui.visuals().error_fg_color,
        None => ui.visuals().weak_text_color(),
    }
}

impl IotWindow {
    pub fn show(&mut self, ctx: &egui::Context, t: &Topology, built: bool) -> Vec<IotAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let mut open = true;
        egui::Window::new(tr("IoT"))
            .open(&mut open)
            .default_width(620.0)
            .default_height(480.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .vscroll(true)
            .show(ctx, |ui| self.contents(ui, t, built, &mut actions));
        self.open = open;
        actions
    }

    fn contents(&mut self, ui: &mut egui::Ui, t: &Topology, built: bool, actions: &mut Vec<IotAction>) {
        if !crate::iot::used(t) {
            ui.label(tr(
                "Ritningen har inga IoT-enheter. Lägg till en MQTT-mäklare, sensorer och styrdon från paletten, eller öppna mallen iot.",
            ));
            return;
        }
        if !built {
            ui.weak(tr("Bygg nätet först."));
            return;
        }
        if ui.button(tr("Uppdatera")).clicked() {
            actions.push(IotAction::Refresh);
        }
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, trl(e));
        }
        for p in &self.report.problems {
            ui.colored_label(ui.visuals().warn_fg_color, trl(p));
        }
        egui::Grid::new("iot_devices")
            .num_columns(6)
            .striped(true)
            .show(ui, |ui| {
                for d in &self.report.devices {
                    ui.label(&d.name);
                    ui.label(tr(d.kind.label()));
                    ui.colored_label(status_color(ui, d.online), tr(status_word(d.online)));
                    ui.label(
                        d.kind
                            .value_label(&d.value)
                            .map_or(d.value.clone(), |w| tr(w).to_string()),
                    );
                    graph(ui, &d.history);
                    ui.horizontal(|ui| {
                        if !d.kind.is_sensor() {
                            for command in d.kind.commands() {
                                if ui
                                    .button(tr(IotKind::command_label(command)))
                                    .on_hover_text(command)
                                    .clicked()
                                {
                                    actions.push(IotAction::Send {
                                        device: d.name.clone(),
                                        command: command.into(),
                                    });
                                }
                            }
                        }
                    });
                    ui.end_row();
                }
            });
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr("Meddelanden")).strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .desired_width(145.0)
                    .hint_text(tr("filtrera på ämne")),
            );
        });
        let filter = self.filter.trim();
        egui::Grid::new("iot_log")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                for m in self
                    .report
                    .messages
                    .iter()
                    .rev()
                    .filter(|m| filter.is_empty() || m.topic.contains(filter))
                    .take(50)
                {
                    ui.weak(format!(
                        "{:02}:{:02}:{:02}",
                        m.t / 3600 % 24,
                        m.t / 60 % 60,
                        m.t % 60
                    ));
                    ui.label(&m.topic);
                    ui.label(&m.payload);
                    ui.end_row();
                }
            });
        ui.weak(tr("Klockan är i UTC."));
    }
}
