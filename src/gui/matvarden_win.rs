//! Fönstret Mätvärden: tidsserier direkt ur Prometheus, färdiga frågor och
//! larmen. Fönstret läser inget själv; det får svaren.

use eframe::egui::{self, Color32, RichText, Sense, Shape, Stroke, pos2, vec2};

use crate::gui::graphs::nice_max;
use crate::i18n::{tr, trf, trl};
use crate::matvarden::api::{Alert, Series};
use crate::matvarden::view::number;
use crate::matvarden::{QUESTIONS, fill};
use crate::model::Topology;

const COLORS: [Color32; 6] = [
    Color32::from_rgb(52, 120, 198),
    Color32::from_rgb(216, 118, 42),
    Color32::from_rgb(46, 148, 90),
    Color32::from_rgb(150, 90, 180),
    Color32::from_rgb(196, 64, 90),
    Color32::from_rgb(32, 150, 160),
];
/// Flest serier som ritas.
const SHOWN: usize = 12;

/// Vad användaren vill i fönstret.
#[derive(Debug, PartialEq)]
pub enum Ask {
    OpenGrafana,
}

pub struct MetricsWindow {
    pub open: bool,
    pub minutes: u32,
    /// Vald enhet, tom = alla.
    pub device: String,
    /// Vald färdig fråga.
    question: usize,
    /// PromQL i fältet.
    text: String,
    /// Frågan som körs (med enheten insatt).
    pub running: String,
    pub series: Vec<Series>,
    pub error: Option<String>,
    pub alerts: Vec<Alert>,
}

impl Default for MetricsWindow {
    fn default() -> Self {
        let mut w = MetricsWindow {
            open: false,
            minutes: 5,
            device: String::new(),
            question: 0,
            text: String::new(),
            running: String::new(),
            series: Vec::new(),
            error: None,
            alerts: Vec::new(),
        };
        w.choose(0);
        w
    }
}

fn graph(ui: &mut egui::Ui, series: &[Series]) {
    let size = vec2(ui.available_width().max(300.0), 170.0);
    let (resp, painter) = ui.allocate_painter(size, Sense::hover());
    let rect = resp.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 4.0, visuals.extreme_bg_color);
    let plot = rect.shrink2(vec2(6.0, 16.0));
    let points = || series.iter().take(SHOWN).flat_map(|s| &s.points);
    if points().next().is_none() {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            tr("Inga värden än"),
            egui::FontId::proportional(12.0),
            visuals.weak_text_color(),
        );
        return;
    }
    let t0 = points().map(|p| p.0).fold(f64::MAX, f64::min);
    let t1 = points().map(|p| p.0).fold(f64::MIN, f64::max);
    let max = f64::from(nice_max(points().map(|p| p.1 as f32).fold(0.0, f32::max)));
    let at = |p: &(f64, f64)| {
        let x = if t1 > t0 { (p.0 - t0) / (t1 - t0) } else { 1.0 };
        pos2(
            plot.left() + x as f32 * plot.width(),
            plot.bottom() - (p.1.max(0.0) / max) as f32 * plot.height(),
        )
    };
    painter.text(
        rect.left_top() + vec2(6.0, 2.0),
        egui::Align2::LEFT_TOP,
        number(max),
        egui::FontId::proportional(10.0),
        visuals.weak_text_color(),
    );
    painter.line_segment(
        [plot.left_bottom(), plot.right_bottom()],
        Stroke::new(1.0, visuals.weak_text_color()),
    );
    for (i, s) in series.iter().take(SHOWN).enumerate() {
        let color = COLORS[i % COLORS.len()];
        let line: Vec<_> = s.points.iter().map(at).collect();
        if let [p] = line.as_slice() {
            painter.circle_filled(*p, 2.0, color);
        } else {
            painter.add(Shape::line(line, Stroke::new(1.5, color)));
        }
    }
    if let Some(mouse) = resp.hover_pos() {
        let when = t0 + f64::from(((mouse.x - plot.left()) / plot.width()).clamp(0.0, 1.0)) * (t1 - t0);
        resp.on_hover_ui_at_pointer(|ui| {
            ui.label(trf(format!("{:.0} sekunder sedan", t1 - when)));
            for (i, s) in series.iter().take(SHOWN).enumerate() {
                let near = s
                    .points
                    .iter()
                    .min_by(|a, b| (a.0 - when).abs().total_cmp(&(b.0 - when).abs()));
                if let Some(p) = near {
                    ui.colored_label(COLORS[i % COLORS.len()], format!("{}: {}", s.name(), number(p.1)));
                }
            }
        });
    }
}

impl MetricsWindow {
    /// Väljer en färdig fråga och kör den.
    fn choose(&mut self, i: usize) {
        self.question = i.min(QUESTIONS.len() - 1);
        self.text = fill(QUESTIONS[self.question].query, &self.device);
        self.run();
    }

    fn run(&mut self) {
        let text = self.text.trim().to_string();
        if text != self.running {
            self.running = text;
            self.series.clear();
            self.error = None;
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, topo: &Topology, built: bool) -> Option<Ask> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut ask = None;
        egui::Window::new(tr("Mätvärden"))
            .open(&mut open)
            .default_width(640.0)
            .default_height(560.0)
            .default_pos(egui::pos2(230.0, 90.0))
            .vscroll(true)
            .show(ctx, |ui| ask = self.contents(ui, topo, built));
        self.open = open;
        ask
    }

    fn contents(&mut self, ui: &mut egui::Ui, topo: &Topology, built: bool) -> Option<Ask> {
        if crate::matvarden::servers(topo).is_empty() {
            ui.label(tr(
                "Lägg till Prometheus från paletten, koppla den till nätet och slå på Mätvärden på enheterna.",
            ));
            return None;
        }
        if !built {
            ui.label(tr("Bygg nätet först."));
            return None;
        }
        let mut ask = None;
        ui.horizontal_wrapped(|ui| {
            for m in [5, 15, 60] {
                ui.selectable_value(&mut self.minutes, m, trf(format!("{m} min")));
            }
            ui.separator();
            ui.label(tr("Enhet:"));
            let before = self.device.clone();
            egui::ComboBox::from_id_salt("mat_device")
                .width(110.0)
                .selected_text(if self.device.is_empty() {
                    tr("alla")
                } else {
                    &self.device
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.device, String::new(), tr("alla"));
                    for n in crate::matvarden::measured(topo) {
                        ui.selectable_value(&mut self.device, n.name.clone(), &n.name);
                    }
                });
            if before != self.device {
                self.choose(self.question);
            }
            if topo.nodes.iter().any(|n| n.container.grafana) && ui.button(tr("Öppna Grafana")).clicked() {
                ask = Some(Ask::OpenGrafana);
            }
        });
        let mut picked = None;
        egui::ComboBox::from_id_salt("mat_question")
            .width(220.0)
            .selected_text(trl(QUESTIONS[self.question].title))
            .show_ui(ui, |ui| {
                for (i, q) in QUESTIONS.iter().enumerate() {
                    if ui.selectable_label(i == self.question, trl(q.title)).clicked() {
                        picked = Some(i);
                    }
                }
            });
        if let Some(i) = picked {
            self.choose(i);
        }
        ui.weak(trl(QUESTIONS[self.question].help));
        ui.horizontal(|ui| {
            ui.label("PromQL");
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.text)
                    .font(egui::TextStyle::Monospace)
                    .desired_width((ui.available_width() - 70.0).max(200.0)),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if ui.button(tr("Fråga")).clicked() || enter {
                self.run();
            }
        });
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().warn_fg_color, trl(e));
        }
        graph(ui, &self.series);
        egui::Grid::new("mat_legend")
            .num_columns(3)
            .striped(true)
            .show(ui, |ui| {
                for (i, s) in self.series.iter().take(SHOWN).enumerate() {
                    let (r, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                    ui.painter().rect_filled(r, 2.0, COLORS[i % COLORS.len()]);
                    ui.label(s.name());
                    ui.label(s.last().map(number).unwrap_or_default());
                    ui.end_row();
                }
            });
        if self.series.len() > SHOWN {
            ui.weak(trf(format!("Och {} serier till.", self.series.len() - SHOWN)));
        }
        ui.separator();
        ui.label(RichText::new(tr("Larm")).strong());
        if self.alerts.is_empty() {
            ui.label(tr("Inga larm."));
        }
        for a in &self.alerts {
            let text = trl(&a.summary).to_string();
            if a.state == "firing" {
                ui.colored_label(ui.visuals().warn_fg_color, text);
            } else {
                ui.weak(trf(format!("{text} (väntar)")));
            }
        }
        ask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ritas_med_och_utan_data() {
        let t = crate::templates::all()
            .into_iter()
            .find(|t| t.id == "matvarden")
            .map(|t| (t.build)())
            .unwrap();
        let mut w = MetricsWindow {
            open: true,
            ..MetricsWindow::default()
        };
        let ctx = egui::Context::default();
        for built in [false, true] {
            if built {
                w.series = vec![Series {
                    labels: vec![("enhet".into(), "r1".into())],
                    points: vec![(1.0, 2.0), (3.0, 4.0)],
                }];
                w.alerts = vec![Alert {
                    name: "LankNere".into(),
                    state: "firing".into(),
                    device: "r1".into(),
                    summary: "länken eth0 på r1 är nere".into(),
                }];
            }
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                assert_eq!(w.show(ui.ctx(), &t, built), None);
            });
            out.textures_delta.clear();
        }
        w.device = "r1".into();
        w.choose(0);
        assert!(w.running.contains("enhet=~\"r1\""), "{}", w.running);
    }
}
