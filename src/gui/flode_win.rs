//! Fönstret Flöden: tidslinje över vem som pratar med vem, topplistor och
//! flöden ur insamlaren. Fönstret läser inget själv; det får tidsserien.

use eframe::egui::{self, Color32, Pos2, RichText, Sense, Shape, Stroke, vec2};

use crate::flode::view::{self, Filter, Summary, Top};
use crate::flode::{self, Snapshot, export::Status};
use crate::gui::graphs::nice_max;
use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, Topology};
use crate::trafik::run::rate;

/// Serierna i grafen, "övrigt" sist.
const COLORS: [Color32; view::SERIES + 1] = [
    Color32::from_rgb(52, 120, 198),
    Color32::from_rgb(216, 118, 42),
    Color32::from_rgb(46, 148, 90),
    Color32::from_rgb(150, 90, 180),
    Color32::from_rgb(196, 64, 90),
    Color32::from_rgb(32, 150, 160),
    Color32::from_rgb(128, 128, 128),
];

/// Ett klick på ett flöde: visa vägen mellan paret.
pub struct FlowPath {
    pub from: NodeId,
    pub to: String,
}

pub struct FlodeWindow {
    pub open: bool,
    minutes: u32,
    node: Option<NodeId>,
    exporter: Option<NodeId>,
    pub snapshot: Option<Snapshot>,
    /// Exportörernas status.
    pub status: std::collections::BTreeMap<NodeId, Status>,
    pub error: Option<String>,
}

impl Default for FlodeWindow {
    fn default() -> Self {
        FlodeWindow {
            open: false,
            minutes: 5,
            node: None,
            exporter: None,
            snapshot: None,
            status: Default::default(),
            error: None,
        }
    }
}

fn pick(ui: &mut egui::Ui, salt: &str, all: &str, value: &mut Option<NodeId>, list: &[(NodeId, String)]) {
    let text = value
        .and_then(|id| list.iter().find(|n| n.0 == id))
        .map_or_else(|| all.to_string(), |n| n.1.clone());
    egui::ComboBox::from_id_salt(salt)
        .width(110.0)
        .selected_text(text)
        .show_ui(ui, |ui| {
            ui.selectable_value(value, None, all);
            for (id, name) in list {
                ui.selectable_value(value, Some(*id), name);
            }
        });
}

/// Staplade ytor per serie, nyast till höger.
fn graph(ui: &mut egui::Ui, s: &Summary) {
    let size = vec2(ui.available_width().max(300.0), 150.0);
    let (resp, painter) = ui.allocate_painter(size, Sense::hover());
    let rect = resp.rect;
    let visuals = ui.visuals();
    painter.rect_filled(rect, 4.0, visuals.extreme_bg_color);
    let plot = rect.shrink2(vec2(6.0, 14.0));
    let n = s.series.first().map_or(0, |x| x.kbit.len());
    if n == 0 {
        painter.text(
            plot.center(),
            egui::Align2::CENTER_CENTER,
            tr("Ingen trafik än"),
            egui::FontId::proportional(12.0),
            visuals.weak_text_color(),
        );
        return;
    }
    let total: Vec<f64> = (0..n).map(|i| s.series.iter().map(|x| x.kbit[i]).sum()).collect();
    let max = nice_max(total.iter().copied().fold(0.0, f64::max) as f32);
    painter.text(
        rect.left_top() + vec2(6.0, 2.0),
        egui::Align2::LEFT_TOP,
        rate(f64::from(max)),
        egui::FontId::proportional(10.0),
        visuals.weak_text_color(),
    );
    let width = plot.width() / n as f32;
    let mut base = vec![0.0f64; n];
    for (series, color) in s.series.iter().zip(COLORS) {
        for (i, v) in series.kbit.iter().enumerate() {
            if *v <= 0.0 {
                continue;
            }
            let x = plot.left() + i as f32 * width;
            let y = |v: f64| plot.bottom() - (v as f32 / max) * plot.height();
            painter.add(Shape::rect_filled(
                egui::Rect::from_min_max(
                    Pos2::new(x, y(base[i] + v)),
                    Pos2::new(x + width.max(1.0) - 0.5, y(base[i])),
                ),
                0.0,
                color,
            ));
            base[i] += v;
        }
    }
    painter.line_segment(
        [plot.left_bottom(), plot.right_bottom()],
        Stroke::new(1.0, visuals.weak_text_color()),
    );
    if let Some(p) = resp.hover_pos() {
        let i = (((p.x - plot.left()) / width).max(0.0) as usize).min(n - 1);
        let ago = (n - i) as u64 * flode::BUCKET_SECS;
        resp.on_hover_ui_at_pointer(|ui| {
            ui.label(trf(format!("{ago} sekunder sedan: {}", rate(total[i]))));
            for (series, color) in s.series.iter().zip(COLORS) {
                if series.kbit[i] > 0.0 {
                    ui.colored_label(color, format!("{}: {}", trl(&series.name), rate(series.kbit[i])));
                }
            }
        });
    }
}

fn top_list(ui: &mut egui::Ui, title: &str, list: &[Top]) {
    ui.vertical(|ui| {
        ui.label(RichText::new(title).strong());
        egui::Grid::new(("fl_top", title)).num_columns(2).show(ui, |ui| {
            for t in list.iter().take(8) {
                ui.label(trl(&t.name));
                ui.label(format!("{} ({:.0} %)", view::size(t.bytes), t.percent));
                ui.end_row();
            }
        });
    });
}

impl FlodeWindow {
    pub fn show(&mut self, ctx: &egui::Context, topo: &Topology, built: bool) -> Option<FlowPath> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut clicked = None;
        egui::Window::new(tr("Flöden"))
            .open(&mut open)
            .default_width(760.0)
            .default_height(560.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .vscroll(true)
            .show(ctx, |ui| clicked = self.content(ui, topo, built));
        self.open = open;
        clicked
    }

    fn content(&mut self, ui: &mut egui::Ui, topo: &Topology, built: bool) -> Option<FlowPath> {
        let nodes: Vec<(NodeId, String)> = topo
            .nodes
            .iter()
            .filter(|n| n.netns().is_some())
            .map(|n| (n.id, n.name.clone()))
            .collect();
        let exporters: Vec<(NodeId, String)> = topo
            .nodes
            .iter()
            .filter(|n| n.flow_export.is_some())
            .map(|n| (n.id, n.name.clone()))
            .collect();
        ui.horizontal(|ui| {
            for m in [1, 5, 30] {
                ui.selectable_value(&mut self.minutes, m, trf(format!("{m} min")));
            }
            ui.separator();
            ui.label(tr("Enhet:"));
            pick(ui, "fl_node", tr("alla"), &mut self.node, &nodes);
            ui.label(tr("Sett av:"));
            pick(ui, "fl_exporter", tr("alla"), &mut self.exporter, &exporters);
        });
        if flode::collectors(topo).is_empty() {
            ui.label(tr(
                "Lägg till en flödesinsamlare på en dator och välj flödesexport på en router.",
            ));
            return None;
        }
        if !built {
            ui.label(tr("Bygg nätet först."));
            return None;
        }
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().warn_fg_color, trl(e));
        }
        let snapshot = self.snapshot.as_ref()?;
        let filter = Filter {
            minutes: self.minutes,
            node: self.node,
            exporter: self.exporter,
        };
        let s = view::summarize(topo, snapshot, filter);
        egui::CollapsingHeader::new(tr("Exportörer"))
            .default_open(true)
            .show(ui, |ui| {
                for (id, name) in &exporters {
                    let state = view::exporter_state(topo, *id, self.status.get(id), snapshot.time_ms);
                    let row = s.exporters.iter().find(|e| &e.name == name);
                    let seen = row.map_or_else(
                        || tr("inte hörd av insamlaren").to_string(),
                        |e| trf(format!("senast hörd för {} sekunder sedan", e.seen_secs)),
                    );
                    ui.label(format!("{name}: {seen}. {}", trl(&state)));
                }
                if exporters.is_empty() {
                    ui.label(tr(
                        "Ingen enhet exporterar. Välj flödesexport i en routers egenskaper.",
                    ));
                }
            });
        ui.label(trf(format!(
            "Totalt {} ({}) de senaste {} sekunderna",
            view::size(s.bytes),
            rate(s.kbit),
            s.seconds
        )));
        graph(ui, &s);
        ui.horizontal_wrapped(|ui| {
            for (series, color) in s.series.iter().zip(COLORS) {
                ui.colored_label(color, trl(&series.name));
            }
        });
        ui.separator();
        ui.horizontal_top(|ui| {
            top_list(ui, tr("Källor"), &s.sources);
            ui.separator();
            top_list(ui, tr("Mål"), &s.destinations);
        });
        ui.horizontal_top(|ui| {
            top_list(ui, tr("Portar"), &s.ports);
            ui.separator();
            top_list(ui, "DSCP", &s.dscp);
        });
        ui.separator();
        ui.label(RichText::new(tr("Flöden")).strong());
        let mut clicked = None;
        egui::Grid::new("fl_flows")
            .num_columns(7)
            .striped(true)
            .show(ui, |ui| {
                for h in [
                    tr("Från"),
                    tr("Till"),
                    tr("Protokoll"),
                    tr("Portar"),
                    "DSCP",
                    tr("Paket"),
                    tr("Mängd"),
                ] {
                    ui.label(RichText::new(h).italics());
                }
                ui.end_row();
                for f in &s.flows {
                    let from = topo.nodes.iter().find(|n| n.name == f.src).map(|n| n.id);
                    let link = ui
                        .add_enabled(from.is_some(), egui::Link::new(&f.src))
                        .on_hover_text(tr("Visa vägen mellan paret"));
                    if link.clicked()
                        && let Some(from) = from
                    {
                        clicked = Some(FlowPath {
                            from,
                            to: f.dst_addr.to_string(),
                        });
                    }
                    ui.label(&f.dst);
                    ui.label(&f.protocol);
                    ui.label(format!("{} - {}", f.sport, f.dport));
                    ui.label(f.dscp.to_string());
                    ui.label(f.packets.to_string());
                    ui.label(view::size(f.bytes));
                    ui.end_row();
                }
            });
        clicked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ritas_med_och_utan_data() {
        let t = crate::templates::all()
            .into_iter()
            .find(|t| t.id == "flode")
            .map(|t| (t.build)())
            .unwrap();
        let exporter = t.nodes.iter().find(|n| n.flow_export.is_some()).unwrap().id;
        let mut w = FlodeWindow {
            open: true,
            ..FlodeWindow::default()
        };
        w.status.insert(exporter, Status::default());
        let ctx = egui::Context::default();
        for snapshot in [
            None,
            Some(Snapshot {
                time_ms: 100_000,
                started_ms: 1,
                exporters: vec![flode::Exporter::default()],
                keys: vec![(
                    "10.2.0.11".parse().unwrap(),
                    "10.1.0.10".parse().unwrap(),
                    6,
                    40000,
                    80,
                    0,
                )],
                buckets: vec![(90, vec![(0, 0, 1000, 2)])],
                ..Snapshot::default()
            }),
        ] {
            w.snapshot = snapshot;
            for built in [false, true] {
                ctx.run_ui(Default::default(), |ui| {
                    let _ = w.content(ui, &t, built);
                })
                .textures_delta
                .clear();
            }
        }
    }
}
