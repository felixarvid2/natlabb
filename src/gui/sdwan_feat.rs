//! SD-WAN i programmet: fönstret med mätvärden, tidslinje, vald väg och byten,
//! och klassernas krav. Agenterna läses genom hjälpprocessen på en egen tråd
//! var tredje sekund medan fönstret är öppet.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::sdwan::{self, show::Live};

const EVERY: Duration = Duration::from_secs(3);

type Reply = Vec<(String, Option<Live>)>;

#[derive(Default)]
pub(super) struct SdwanState {
    pub open: bool,
    live: Reply,
    rx: Option<Receiver<Reply>>,
    asked: Option<Instant>,
}

fn read(exec: &Executor, t: &Topology) -> Reply {
    let Some(net) = sdwan::build(t) else {
        return Vec::new();
    };
    net.offices
        .iter()
        .map(|o| {
            let mut argv = ["ip", "netns", "exec", &o.name].map(String::from).to_vec();
            argv.extend(sdwan::show_argv(&o.name));
            let out = exec.run_blocking(argv, Duration::from_secs(20));
            let live = out.ok().then(|| sdwan::show::parse(&out.stdout)).flatten();
            (o.name.clone(), live)
        })
        .collect()
}

/// Förlusten (röd) och fördröjningen (blå) de senaste minuterna.
fn timeline(ui: &mut egui::Ui, history: &[(f32, f32)]) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(150.0, 28.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);
    let top = history.iter().map(|x| x.1).fold(20.0f32, f32::max);
    let line = |pick: &dyn Fn(&(f32, f32)) -> f32, color: egui::Color32| {
        let points: Vec<egui::Pos2> = history
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let fx = (i + crate::sdwan::agent::HISTORY - history.len()) as f32
                    / (crate::sdwan::agent::HISTORY - 1) as f32;
                egui::pos2(
                    rect.left() + fx * rect.width(),
                    rect.bottom() - 1.0 - pick(x).clamp(0.0, 1.0) * (rect.height() - 2.0),
                )
            })
            .collect();
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.2, color)));
    };
    line(&|x| x.1 / top, egui::Color32::from_rgb(80, 140, 230));
    line(&|x| x.0 / 20.0, egui::Color32::from_rgb(220, 70, 70));
    response.on_hover_text(trf(format!(
        "Blått: fördröjning (topp {top:.0} ms). Rött: förlust (topp 20 %)."
    )));
}

fn office_view(ui: &mut egui::Ui, name: &str, live: Option<&Live>) {
    ui.strong(name);
    let Some(l) = live else {
        ui.label(tr("Ingen mätning ännu."));
        return;
    };
    egui::Grid::new(("sdwan_tunnels", name))
        .striped(true)
        .num_columns(7)
        .show(ui, |ui| {
            for h in [
                "Motpart",
                "Underlag",
                "Fördr.",
                "Jitter",
                "Förlust",
                "MOS",
                "Tidslinje",
            ] {
                ui.label(egui::RichText::new(trl(h)).weak());
            }
            ui.end_row();
            for p in &l.state.peers {
                for t in &p.tunnels {
                    let m = t.metrics;
                    ui.label(&p.name);
                    ui.label(&t.colour);
                    ui.label(if m.dead {
                        "-".into()
                    } else {
                        format!("{:.1} ms", m.latency)
                    });
                    ui.label(if m.dead {
                        "-".into()
                    } else {
                        format!("{:.1} ms", m.jitter)
                    });
                    ui.label(format!("{:.0} %", m.loss));
                    ui.label(format!("{:.1}", t.mos));
                    timeline(ui, &t.history);
                    ui.end_row();
                }
            }
        });
    egui::Grid::new(("sdwan_paths", name))
        .num_columns(3)
        .show(ui, |ui| {
            for p in &l.state.paths {
                ui.label(trl(&p.class));
                ui.label(trf(format!("mot {}", p.peer)));
                ui.label(p.colours.join(" + "));
                ui.end_row();
            }
        });
    if !l.log.is_empty() {
        ui.collapsing(tr("Byten"), |ui| {
            for line in l.log.iter().rev().take(20) {
                ui.label(sdwan::show::log_line(line));
            }
        });
    }
}

/// Klassernas krav och föredragna underlag.
fn classes_view(ui: &mut egui::Ui, t: &mut Topology) {
    let colours: Vec<String> = sdwan::build(t).map(|b| b.colours).unwrap_or_default();
    let Some(s) = t.sdwan.as_mut() else { return };
    let mut classes = s.classes();
    let before = classes.clone();
    egui::Grid::new("sdwan_classes")
        .num_columns(6)
        .striped(true)
        .show(ui, |ui| {
            for h in ["Klass", "Förlust", "Fördr.", "Jitter", "Föredrar", "Lastdelning"] {
                ui.label(egui::RichText::new(trl(h)).weak());
            }
            ui.end_row();
            for (i, c) in classes.iter_mut().enumerate() {
                ui.label(trl(&c.name));
                ui.add(egui::DragValue::new(&mut c.loss).range(0..=100).suffix(" %"));
                ui.add(egui::DragValue::new(&mut c.latency).range(1..=2000).suffix(" ms"));
                ui.add(egui::DragValue::new(&mut c.jitter).range(1..=1000).suffix(" ms"));
                let shown = if c.prefer.is_empty() {
                    tr("första").to_string()
                } else {
                    c.prefer.clone()
                };
                egui::ComboBox::from_id_salt(("sdwan_prefer", i))
                    .width(90.0)
                    .selected_text(shown)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut c.prefer, String::new(), tr("första"));
                        for colour in &colours {
                            ui.selectable_value(&mut c.prefer, colour.clone(), colour);
                        }
                    });
                ui.checkbox(&mut c.share, "");
                ui.end_row();
            }
        });
    if classes != before {
        s.classes = classes;
    }
}

impl App {
    pub(super) fn sdwan_window(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.sdwan.rx
            && let Ok(r) = rx.try_recv()
        {
            self.sdwan.live = r;
            self.sdwan.rx = None;
        }
        if !self.sdwan.open {
            return;
        }
        let built = self
            .applied
            .as_ref()
            .filter(|t| sdwan::build(t).is_some() && self.backend != Backend::DryRun);
        if let Some(t) = built {
            ctx.request_repaint_after(Duration::from_millis(500));
            if self.sdwan.rx.is_none()
                && self.sdwan.asked.is_none_or(|t| t.elapsed() >= EVERY)
                && let Some(exec) = self.live_exec()
            {
                let t = t.clone();
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let _ = tx.send(read(&exec, &t));
                });
                self.sdwan.rx = Some(rx);
                self.sdwan.asked = Some(Instant::now());
            }
        } else {
            self.sdwan.live.clear();
        }
        let mut open = true;
        egui::Window::new("SD-WAN")
            .open(&mut open)
            .default_width(620.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(460.0).show(ui, |ui| {
                    if self.topo.sdwan.is_none() {
                        ui.label(tr(
                            "Ritningen har inget SD-WAN. Markera en router och kryssa i \"Med i SD-WAN\".",
                        ));
                        return;
                    }
                    ui.collapsing(tr("Krav per klass"), |ui| classes_view(ui, &mut self.topo));
                    if self.sdwan.live.is_empty() {
                        ui.label(tr("Bygg nätet för att se mätningarna."));
                    }
                    for (name, live) in &self.sdwan.live {
                        ui.separator();
                        office_view(ui, name, live.as_ref());
                    }
                });
            });
        self.sdwan.open = open;
    }

    /// AI-förfrågan `Sdwan`: mätningarna och valen i det byggda nätet.
    pub(super) fn sdwan_ai_status(&mut self, p: crate::control::Pending) {
        let reply = |ok: bool, message: String, data: serde_json::Value| crate::control::Response {
            ok,
            message,
            data,
        };
        let (Some(exec), Some(t)) = (self.live_exec(), self.applied.clone()) else {
            p.reply(reply(
                false,
                tr("SD-WAN kan bara läsas i ett byggt nät med hjälpprocessen ansluten.").into(),
                serde_json::Value::Null,
            ));
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let all: Vec<Live> = read(&exec, &t).into_iter().filter_map(|x| x.1).collect();
            let text = all.iter().map(sdwan::show::text).collect::<Vec<_>>().join("\n");
            let r = if all.is_empty() {
                reply(
                    false,
                    "Ingen SD-WAN-agent svarade.".into(),
                    serde_json::Value::Null,
                )
            } else {
                reply(true, text, serde_json::to_value(&all).unwrap_or_default())
            };
            let _ = tx.send(r);
        });
        self.feat.diag.push((rx, p));
    }
}
