//! Fönstret SIEM: tidsdiagram per källa, filter, larmlistan med utredningens
//! läge och händelserna bakom ett larm. Fönstret läser inget själv. Allt som
//! visas ur händelserna är text från andra enheter.

use eframe::egui::{self, Color32, Pos2, RichText, Sense, Shape, vec2};

use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, Topology};
use crate::siem::event::{Severity, Source};
use crate::siem::view::{self, Chart, Filter};
use crate::siem::{self, Alarm, State, Status};

/// Färg per källa, i samma ordning som [`Source::ALL`].
const COLORS: [Color32; 7] = [
    Color32::from_rgb(196, 64, 90),
    Color32::from_rgb(150, 90, 180),
    Color32::from_rgb(216, 118, 42),
    Color32::from_rgb(52, 120, 198),
    Color32::from_rgb(32, 150, 160),
    Color32::from_rgb(46, 148, 90),
    Color32::from_rgb(128, 128, 128),
];
/// Händelser som listas.
const ROWS: usize = 200;

fn color(s: Source) -> Color32 {
    COLORS[Source::ALL.iter().position(|&x| x == s).unwrap_or(0)]
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::High => Color32::from_rgb(222, 82, 72),
        Severity::Medium => Color32::from_rgb(230, 150, 40),
        Severity::Low => Color32::from_rgb(200, 180, 60),
        Severity::Info => Color32::from_rgb(128, 128, 128),
    }
}

#[derive(Default)]
pub struct SiemWindow {
    pub open: bool,
    filter: Filter,
    selected: Option<String>,
    pub state: Option<State>,
    pub error: Option<String>,
}

/// Enheterna i ritningen som larmets händelser nämner, med namn eller adress.
pub fn devices_of(t: &Topology, a: &Alarm) -> Vec<NodeId> {
    let names = crate::flode::names(t);
    let (devices, addrs) = a.involved();
    let mut ids: Vec<NodeId> = t
        .nodes
        .iter()
        .filter(|n| devices.contains(&n.name.as_str()) || addrs.iter().any(|a| names.get(a) == Some(&n.name)))
        .map(|n| n.id)
        .collect();
    ids.sort_unstable();
    ids
}

/// Staplade antal händelser per källa, nyast till höger.
fn graph(ui: &mut egui::Ui, c: &Chart) {
    let size = vec2(ui.available_width().max(300.0), 90.0);
    let (resp, painter) = ui.allocate_painter(size, Sense::hover());
    let rect = resp.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 4.0, visuals.extreme_bg_color);
    let plot = rect.shrink2(vec2(6.0, 12.0));
    let total = |i: usize| c.series.iter().map(|s| s.1[i]).sum::<u32>();
    let max = (0..view::BINS)
        .map(total)
        .max()
        .filter(|_| !c.series.is_empty())
        .unwrap_or(0);
    if max == 0 {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            tr("Inga händelser än"),
            egui::FontId::proportional(12.0),
            visuals.weak_text_color(),
        );
        return;
    }
    painter.text(
        rect.left_top() + vec2(6.0, 1.0),
        egui::Align2::LEFT_TOP,
        max.to_string(),
        egui::FontId::proportional(10.0),
        visuals.weak_text_color(),
    );
    let width = plot.width() / view::BINS as f32;
    for i in 0..view::BINS {
        let mut base = 0;
        for (source, counts) in &c.series {
            if counts[i] == 0 {
                continue;
            }
            let x = plot.left() + i as f32 * width;
            let y = |v: u32| plot.bottom() - v as f32 / max as f32 * plot.height();
            painter.add(Shape::rect_filled(
                egui::Rect::from_min_max(
                    Pos2::new(x, y(base + counts[i])),
                    Pos2::new(x + width.max(1.0) - 0.5, y(base)),
                ),
                0.0,
                color(*source),
            ));
            base += counts[i];
        }
    }
    if let Some(p) = resp.hover_pos() {
        let i = (((p.x - plot.left()) / width).max(0.0) as usize).min(view::BINS - 1);
        let ago = (view::BINS - i) as u64 * c.seconds;
        resp.on_hover_ui_at_pointer(|ui| {
            ui.label(trf(format!("{ago} sekunder sedan: {} händelser", total(i))));
            for (source, counts) in &c.series {
                if counts[i] > 0 {
                    ui.colored_label(color(*source), format!("{}: {}", tr(source.label()), counts[i]));
                }
            }
        });
    }
}

impl SiemWindow {
    /// Larmet som är valt.
    pub fn selected_alarm(&self) -> Option<&Alarm> {
        let id = self.selected.as_ref()?;
        self.state.as_ref()?.alarms.iter().find(|a| &a.id == id)
    }

    /// Enheterna som ska markeras på ritytan.
    pub fn marked(&self, t: &Topology) -> Vec<NodeId> {
        if !self.open {
            return Vec::new();
        }
        self.selected_alarm().map_or_else(Vec::new, |a| devices_of(t, a))
    }

    pub fn show(&mut self, ctx: &egui::Context, topo: &mut Topology, built: bool) {
        if !self.open {
            return;
        }
        let mut open = true;
        egui::Window::new("SIEM")
            .open(&mut open)
            .default_width(780.0)
            .default_height(600.0)
            .default_pos(egui::pos2(230.0, 90.0))
            .vscroll(true)
            .show(ctx, |ui| self.content(ui, topo, built));
        self.open = open;
    }

    fn filters(&mut self, ui: &mut egui::Ui, devices: &[String]) {
        let f = &mut self.filter;
        ui.horizontal_wrapped(|ui| {
            for (m, label) in [(5, "5 min"), (30, "30 min")] {
                ui.selectable_value(&mut f.minutes, m, label);
            }
            ui.selectable_value(&mut f.minutes, 0, tr("allt"));
            ui.separator();
            egui::ComboBox::from_id_salt("siem_device")
                .width(100.0)
                .selected_text(if f.device.is_empty() {
                    tr("alla enheter").to_string()
                } else {
                    f.device.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.device, String::new(), tr("alla enheter"));
                    for d in devices {
                        ui.selectable_value(&mut f.device, d.clone(), d);
                    }
                });
            egui::ComboBox::from_id_salt("siem_source")
                .width(100.0)
                .selected_text(f.source.map_or(tr("alla källor"), |s| tr(s.label())))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut f.source, None, tr("alla källor"));
                    for s in Source::ALL {
                        ui.selectable_value(&mut f.source, Some(s), tr(s.label()));
                    }
                });
            egui::ComboBox::from_id_salt("siem_severity")
                .width(70.0)
                .selected_text(tr(f.severity.label()))
                .show_ui(ui, |ui| {
                    for s in Severity::ALL {
                        ui.selectable_value(&mut f.severity, s, tr(s.label()));
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut f.address)
                    .desired_width(100.0)
                    .hint_text(tr("adress")),
            );
            ui.add(
                egui::TextEdit::singleline(&mut f.text)
                    .desired_width(130.0)
                    .hint_text(tr("sök text")),
            );
        });
    }

    fn content(&mut self, ui: &mut egui::Ui, topo: &mut Topology, built: bool) {
        if siem::servers(topo).is_empty() {
            ui.label(tr(
                "Lägg till tjänsten SIEM på en dator och tryck Samla från alla.",
            ));
            return;
        }
        if !built {
            ui.label(tr("Bygg nätet först."));
            return;
        }
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().warn_fg_color, trl(e));
        }
        let mut devices: Vec<String> = self
            .state
            .iter()
            .flat_map(|s| s.events.iter().map(|e| e.device.clone()))
            .collect();
        devices.sort_unstable();
        devices.dedup();
        self.filters(ui, &devices);
        let Some(state) = &self.state else {
            ui.weak(tr("Läser av..."));
            return;
        };
        let events = self.filter.events(state);
        let chart = view::chart(&events, state.time_ms);
        graph(ui, &chart);
        ui.horizontal_wrapped(|ui| {
            for (source, _) in &chart.series {
                ui.colored_label(color(*source), tr(source.label()));
            }
        });
        ui.separator();
        ui.label(RichText::new(tr("Larm")).strong());
        if state.alarms.is_empty() {
            ui.weak(tr("Inga larm."));
        }
        egui::ScrollArea::vertical()
            .id_salt("siem_alarms")
            .max_height(150.0)
            .show(ui, |ui| {
                egui::Grid::new("siem_alarm_grid")
                    .num_columns(5)
                    .striped(true)
                    .show(ui, |ui| {
                        for a in state.alarms.iter().rev() {
                            ui.colored_label(severity_color(a.severity), tr(a.severity.label()));
                            let chosen = self.selected.as_deref() == Some(a.id.as_str());
                            if ui.selectable_label(chosen, trl(&a.rule)).clicked() {
                                self.selected = (!chosen).then(|| a.id.clone());
                            }
                            ui.label(&a.who);
                            ui.label(view::clock(a.first_ms));
                            ui.label(tr(siem::status(topo, &a.id).label()));
                            ui.end_row();
                        }
                    });
            });
        if let Some(a) = self
            .selected
            .as_ref()
            .and_then(|id| state.alarms.iter().find(|a| &a.id == id))
        {
            ui.separator();
            ui.label(RichText::new(trl(&a.rule)).strong());
            ui.add(egui::Label::new(trl(&view::explain(a))).wrap());
            ui.add(egui::Label::new(trf(format!("Vad gör jag nu? {}", view::advice(a)))).wrap());
            let case = siem::case(topo, &a.id).cloned().unwrap_or_default();
            let (mut status, mut note) = (case.status, case.note.clone());
            ui.horizontal(|ui| {
                ui.label(tr("Läge:"));
                for s in Status::ALL {
                    ui.selectable_value(&mut status, s, tr(s.label()));
                }
            });
            ui.add(
                egui::TextEdit::multiline(&mut note)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text(tr("anteckning")),
            );
            if status != case.status || note != case.note {
                siem::set_case(topo, &a.id, status, &note);
            }
            let ids = devices_of(topo, a);
            let names: Vec<&str> = ids
                .iter()
                .filter_map(|&id| topo.node(id).map(|n| n.name.as_str()))
                .collect();
            if !names.is_empty() {
                ui.weak(trf(format!("Markerade på ritytan: {}", names.join(", "))));
            }
            ui.label(RichText::new(trf(format!("Händelserna ({} sammanlagt)", a.count))).italics());
            for e in &a.events {
                ui.monospace(view::line(e));
            }
        }
        ui.separator();
        ui.label(RichText::new(trf(format!("Händelser ({})", events.len()))).strong());
        egui::ScrollArea::vertical()
            .id_salt("siem_events")
            .max_height(220.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for e in events.iter().skip(events.len().saturating_sub(ROWS)) {
                    ui.colored_label(severity_color(e.severity), view::line(e));
                }
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::siem::{Event, Kind, RuleType};

    #[test]
    fn ritas_med_och_utan_data() {
        let mut t = crate::templates::all()
            .into_iter()
            .find(|t| t.id == "siem")
            .map(|t| (t.build)())
            .unwrap();
        let event = Event {
            ms: 1000,
            device: "brandvagg".into(),
            source: Source::Firewall,
            kind: Kind::Denied,
            severity: Severity::Low,
            src: "10.10.1.10".into(),
            text: "nekad".into(),
            ..Event::default()
        };
        let alarm = Alarm {
            id: "Portskanning|10.10.1.10|1000".into(),
            rule: "Portskanning".into(),
            kind: RuleType::Threshold,
            on: Kind::Denied,
            then: Kind::Allowed,
            severity: Severity::Medium,
            first_ms: 1000,
            last_ms: 1000,
            who: "10.10.1.10".into(),
            count: 1,
            events: vec![event.clone()],
        };
        let mut w = SiemWindow {
            open: true,
            ..SiemWindow::default()
        };
        let ctx = egui::Context::default();
        for state in [
            None,
            Some(State {
                time_ms: 2000,
                events: vec![event],
                alarms: vec![alarm.clone()],
                ..State::default()
            }),
        ] {
            w.state = state;
            w.selected = Some(alarm.id.clone());
            for built in [false, true] {
                ctx.run_ui(Default::default(), |ui| w.content(ui, &mut t, built))
                    .textures_delta
                    .clear();
            }
        }
        // Brandväggen och datorn med adressen markeras.
        assert_eq!(w.marked(&t).len(), 2);
        assert!(t.siem_cases.is_empty());
    }
}
