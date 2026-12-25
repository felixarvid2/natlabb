//! Fönstret tr("Mät hastighet"): val av enheter och inställningar, graf över
//! bandbredden per sekund och sammanfattningen. Fönstret kör ingenting själv;
//! `show` returnerar en [`SpeedtestAction`].

use eframe::egui::{self, RichText};

use crate::gui::graphs::TrafficGraph;
use crate::i18n::{tr, trl};
use crate::model::{NodeId, Topology};
use crate::speedtest::{self, Direction, Options, Report};

#[derive(Clone, Debug, PartialEq)]
pub enum SpeedtestAction {
    Start {
        from: String,
        to: String,
        options: Options,
    },
    Cancel,
}

#[derive(Default)]
pub struct SpeedtestWindow {
    pub open: bool,
    from: Option<NodeId>,
    to: Option<NodeId>,
    options: Options,
    udp_mbit: Option<f32>,
    /// Vad testet gör just nu; `Some` medan det kör.
    pub progress: Option<String>,
    pub result: Option<Result<Report, String>>,
}

/// Enheter med en egen namnrymd, dit testet kan gå.
fn endpoints(t: &Topology) -> Vec<(NodeId, String)> {
    t.nodes
        .iter()
        .filter(|n| n.netns().is_some())
        .map(|n| (n.id, n.name.clone()))
        .collect()
}

fn mbit(v: f32) -> String {
    let v = f64::from(v);
    if v >= 1000.0 {
        format!("{} Gbit/s", speedtest::num(v / 1000.0))
    } else {
        format!("{} Mbit/s", speedtest::num(v))
    }
}

impl SpeedtestWindow {
    pub fn open_from(&mut self, from: Option<NodeId>) {
        self.open = true;
        if from.is_some() {
            self.from = from;
            if self.to == from {
                self.to = None;
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, topo: &Topology, built: bool) -> Vec<SpeedtestAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let nodes = endpoints(topo);
        let known = |id: Option<NodeId>| id.filter(|i| nodes.iter().any(|(n, _)| n == i));
        self.from = known(self.from).or_else(|| nodes.first().map(|n| n.0));
        self.to = known(self.to)
            .filter(|t| Some(*t) != self.from)
            .or_else(|| nodes.iter().map(|n| n.0).find(|n| Some(*n) != self.from));
        let name = |id: Option<NodeId>| {
            id.and_then(|i| nodes.iter().find(|(n, _)| *n == i))
                .map(|(_, n)| n.clone())
        };
        let running = self.progress.is_some();
        let mut open = true;
        egui::Window::new(tr("Mät hastighet"))
            .open(&mut open)
            .default_width(420.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| {
                ui.add_enabled_ui(!running, |ui| {
                    egui::Grid::new("sp_pick")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            for (label, salt, pick) in [
                                (tr("Från:"), "sp_from", &mut self.from),
                                (tr("Till:"), "sp_to", &mut self.to),
                            ] {
                                ui.label(label);
                                egui::ComboBox::from_id_salt(salt)
                                    .selected_text(name(*pick).unwrap_or_else(|| tr("(inga enheter)").into()))
                                    .show_ui(ui, |ui| {
                                        for (id, n) in &nodes {
                                            ui.selectable_value(pick, Some(*id), n);
                                        }
                                    });
                                ui.end_row();
                            }
                            ui.label(tr("Protokoll:"));
                            ui.horizontal(|ui| {
                                ui.selectable_value(&mut self.options.udp, false, "TCP");
                                ui.selectable_value(&mut self.options.udp, true, "UDP");
                            });
                            ui.end_row();
                            if self.options.udp {
                                ui.label(tr("Målhastighet:"));
                                let v = self.udp_mbit.get_or_insert(10.0);
                                ui.add(egui::DragValue::new(v).range(0.1..=10_000.0).suffix(" Mbit/s"));
                                self.options.udp_kbit = (*v * 1000.0) as u32;
                                ui.end_row();
                            }
                            ui.label(tr("Riktning:"));
                            ui.horizontal(|ui| {
                                for d in [Direction::Forward, Direction::Reverse, Direction::Both] {
                                    ui.selectable_value(&mut self.options.direction, d, tr(d.label()));
                                }
                            });
                            ui.end_row();
                            ui.label(tr("Strömmar:"));
                            ui.add(
                                egui::DragValue::new(&mut self.options.streams)
                                    .range(1..=speedtest::STREAMS_MAX),
                            );
                            ui.end_row();
                            ui.label(tr("Tid:"));
                            ui.add(
                                egui::DragValue::new(&mut self.options.seconds)
                                    .range(speedtest::SECONDS_MIN..=speedtest::SECONDS_MAX)
                                    .suffix(" s"),
                            );
                            ui.end_row();
                        });
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if running {
                        ui.spinner();
                        ui.label(trl(self.progress.as_deref().unwrap_or("")));
                        if ui.button(tr("Avbryt")).clicked() {
                            actions.push(SpeedtestAction::Cancel);
                        }
                    } else {
                        let ok = built && self.from.is_some() && self.to.is_some();
                        let start = ui.add_enabled(ok, egui::Button::new(tr("Starta")));
                        if start.on_disabled_hover_text(tr("Bygg nätet först")).clicked()
                            && let (Some(from), Some(to)) = (name(self.from), name(self.to))
                        {
                            actions.push(SpeedtestAction::Start {
                                from,
                                to,
                                options: self.options,
                            });
                        }
                    }
                });
                match &self.result {
                    Some(Err(e)) => {
                        ui.separator();
                        ui.colored_label(ui.visuals().error_fg_color, trl(e));
                    }
                    Some(Ok(r)) => {
                        ui.separator();
                        report_ui(ui, r);
                    }
                    None => {}
                }
            });
        self.open = open;
        if !open && running {
            actions.push(SpeedtestAction::Cancel);
        }
        actions
    }
}

fn report_ui(ui: &mut egui::Ui, r: &Report) {
    let series = |reverse: bool| -> Vec<f32> {
        r.runs
            .iter()
            .filter(|x| x.reverse == reverse)
            .flat_map(|x| x.intervals.iter().map(|v| *v as f32))
            .collect()
    };
    let (fwd, back) = (series(false), series(true));
    TrafficGraph::new(&fwd, &back)
        .title(tr("Bandbredd per sekund"))
        .series([tr("Framåt"), tr("Bakåt")], mbit)
        .window(fwd.len().max(back.len()))
        .size(egui::vec2(ui.available_width().max(320.0), 140.0))
        .show(ui);
    ui.add_space(4.0);
    for (i, line) in r.lines().into_iter().enumerate() {
        let text = RichText::new(trl(&line));
        ui.label(if i == 0 { text.strong() } else { text });
    }
    if ui.button(tr("Kopiera")).clicked() {
        ui.ctx()
            .copy_text(r.lines().iter().map(|l| trl(l)).collect::<Vec<_>>().join("\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::speedtest::{Ping, Run};

    #[test]
    fn ritas_utan_panik() {
        let mut t = Topology::default();
        t.add_node(crate::model::NodeKind::Pc, [0.0, 0.0]);
        t.add_node(crate::model::NodeKind::Pc, [100.0, 0.0]);
        let mut w = SpeedtestWindow::default();
        w.open_from(Some(t.nodes[1].id));
        w.result = Some(Ok(Report {
            from: "a".into(),
            to: "b".into(),
            address: "10.0.0.2".into(),
            options: Options::default(),
            idle: Some(Ping::default()),
            runs: vec![Run {
                intervals: vec![1.0, 2.0],
                mbit: 1.5,
                ..Run::default()
            }],
            limit_kbit: Some(2000),
            limit_cable: Some("a - b".into()),
        }));
        let ctx = egui::Context::default();
        ctx.run_ui(Default::default(), |ui| {
            w.show(ui.ctx(), &t, true);
        })
        .textures_delta
        .clear();
        assert_ne!(w.to, w.from);
    }
}
