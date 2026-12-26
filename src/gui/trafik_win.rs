//! Fönstret Trafik: profil och intensitet, strömmarna, start och stopp, och
//! mätvärdena per ström med en sparad mätning att jämföra mot. Fönstret kör
//! ingenting själv; det ändrar bara ritningens `traffic` och ber om start och
//! stopp.

use eframe::egui::{self, Color32, RichText, vec2};

use crate::gui::graphs::sparkline_with;
use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, Topology};
use crate::speedtest::num;
use crate::trafik::metrics::mos_word;
use crate::trafik::profile::generate;
use crate::trafik::run::{Report, StreamResult, rate};
use crate::trafik::{
    self, Intensity, Kind, PORT_MAX, PORT_MIN, Profile, Proto, SECONDS_MAX, SECONDS_MIN, SIZE_MAX, SIZE_MIN,
    STREAM_KBIT_MAX, STREAMS_MAX, Stream,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrafikAction {
    Start { seconds: u32 },
    Stop,
}

#[derive(Default)]
pub struct TrafikWindow {
    pub open: bool,
    seconds: Option<u32>,
    pub running: bool,
    /// Senaste mätningen, levande medan den pågår.
    pub report: Option<Report>,
    /// Sparad med Jämför.
    pub reference: Option<Report>,
    pub error: Option<String>,
}

/// Enheterna som går att välja: (id, namn, kan skicka).
fn nodes(t: &Topology) -> Vec<(NodeId, String, bool)> {
    t.nodes
        .iter()
        .filter(|n| n.netns().is_some() || n.kind == crate::model::NodeKind::Vm)
        .map(|n| (n.id, n.name.clone(), trafik::source_ok(n)))
        .collect()
}

fn pick(ui: &mut egui::Ui, salt: (&str, usize), value: &mut NodeId, list: &[(NodeId, String, bool)]) {
    let name = list
        .iter()
        .find(|n| n.0 == *value)
        .map_or_else(|| tr("(saknas)").to_string(), |n| n.1.clone());
    egui::ComboBox::from_id_salt(salt)
        .width(90.0)
        .selected_text(name)
        .show_ui(ui, |ui| {
            for (id, n, _) in list {
                ui.selectable_value(value, *id, n);
            }
        });
}

/// Det andra värdet, ur jämförelsen.
fn cell(ui: &mut egui::Ui, now: Option<String>, before: Option<Option<String>>) {
    let dash = || "-".to_string();
    ui.vertical(|ui| {
        ui.label(now.unwrap_or_else(dash));
        if let Some(b) = before {
            ui.label(RichText::new(trf(format!("före: {}", b.unwrap_or_else(dash)))).weak());
        }
    });
}

fn mos_color(ui: &egui::Ui, mos: f64) -> Color32 {
    match mos {
        m if m >= 3.6 => Color32::from_rgb(46, 160, 67),
        m if m >= 3.1 => ui.visuals().warn_fg_color,
        _ => ui.visuals().error_fg_color,
    }
}

impl TrafikWindow {
    pub fn show(&mut self, ctx: &egui::Context, topo: &mut Topology, built: bool) -> Vec<TrafikAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let mut open = true;
        egui::Window::new(tr("Trafik"))
            .open(&mut open)
            .default_width(680.0)
            .default_height(520.0)
            .default_pos(egui::pos2(220.0, 90.0))
            .vscroll(true)
            .show(ctx, |ui| {
                self.controls(ui, topo, built, &mut actions);
                ui.separator();
                ui.add_enabled_ui(!self.running, |ui| self.streams(ui, topo));
                if let Some(e) = &self.error {
                    ui.separator();
                    ui.colored_label(ui.visuals().error_fg_color, trl(e));
                }
                if self.report.is_some() {
                    ui.separator();
                    self.results(ui);
                }
            });
        self.open = open;
        actions
    }

    fn controls(
        &mut self,
        ui: &mut egui::Ui,
        topo: &mut Topology,
        built: bool,
        actions: &mut Vec<TrafikAction>,
    ) {
        ui.add_enabled_ui(!self.running, |ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Profil:"));
                let t = &mut topo.traffic;
                let before = (t.profile, t.intensity);
                egui::ComboBox::from_id_salt("tf_profile")
                    .selected_text(tr(t.profile.label()))
                    .show_ui(ui, |ui| {
                        for p in Profile::ALL {
                            ui.selectable_value(&mut t.profile, p, tr(p.label()));
                        }
                    });
                ui.label(tr("Intensitet:"));
                for i in Intensity::ALL {
                    ui.selectable_value(&mut t.intensity, i, tr(i.label()));
                }
                let changed = before != (t.profile, t.intensity) && t.profile != Profile::Eget;
                let again = ui
                    .add_enabled(t.profile != Profile::Eget, egui::Button::new(tr("Välj enheter")))
                    .on_hover_text(tr("Låt profilen välja källor och mål i ritningen på nytt"))
                    .clicked();
                if changed || again {
                    let (p, i) = (topo.traffic.profile, topo.traffic.intensity);
                    match generate(topo, p, i) {
                        Ok(s) => {
                            topo.traffic.streams = s;
                            self.error = None;
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
            });
        });
        ui.horizontal(|ui| {
            let seconds = self.seconds.get_or_insert(120);
            ui.label(tr("Tid:"));
            ui.add_enabled(
                !self.running,
                egui::DragValue::new(seconds)
                    .range(SECONDS_MIN..=SECONDS_MAX)
                    .suffix(" s"),
            );
            let seconds = *seconds;
            if self.running {
                ui.spinner();
                if ui.button(tr("Stoppa alla")).clicked() {
                    actions.push(TrafikAction::Stop);
                }
            } else {
                let ready = built && topo.traffic.streams.iter().any(|s| s.enabled);
                let start = ui.add_enabled(ready, egui::Button::new(tr("Starta alla")));
                if start
                    .on_disabled_hover_text(tr("Bygg nätet och välj minst en ström"))
                    .clicked()
                {
                    actions.push(TrafikAction::Start { seconds });
                }
                if !built {
                    ui.label(RichText::new(tr("Bygg nätet först.")).weak());
                }
            }
            if ui
                .add_enabled(self.report.is_some(), egui::Button::new(tr("Jämför")))
                .on_hover_text(tr(
                    "Spara mätningen. Nästa mätning visar värdena bredvid, så att du ser vad en ändring gör",
                ))
                .clicked()
            {
                self.reference = self.report.clone();
            }
            if self.reference.is_some() && ui.button(tr("Sluta jämföra")).clicked() {
                self.reference = None;
            }
        });
    }

    fn streams(&mut self, ui: &mut egui::Ui, topo: &mut Topology) {
        let list = nodes(topo);
        let mut remove = None;
        let problems: Vec<Option<String>> = topo
            .traffic
            .streams
            .iter()
            .map(|s| trafik::stream_problem(topo, s))
            .collect();
        egui::Grid::new("tf_streams")
            .num_columns(6)
            .spacing([6.0, 4.0])
            .show(ui, |ui| {
                if !topo.traffic.streams.is_empty() {
                    for head in ["Namn", "Sort", "Från", "Till"] {
                        ui.label(RichText::new(tr(head)).weak().small());
                    }
                    ui.end_row();
                }
                for (i, s) in topo.traffic.streams.iter_mut().enumerate() {
                    ui.checkbox(&mut s.enabled, &s.name);
                    egui::ComboBox::from_id_salt(("tf_kind", i))
                        .width(100.0)
                        .selected_text(tr(s.kind.label()))
                        .show_ui(ui, |ui| {
                            for k in Kind::ALL {
                                ui.selectable_value(&mut s.kind, k, tr(k.label()));
                            }
                        });
                    pick(ui, ("tf_from", i), &mut s.from, &list);
                    pick(ui, ("tf_to", i), &mut s.to, &list);
                    stream_settings(ui, i, s);
                    if ui.button(tr("Ta bort")).clicked() {
                        remove = Some(i);
                    }
                    ui.end_row();
                    if let Some(p) = &problems[i]
                        && s.enabled
                    {
                        ui.label("");
                        ui.colored_label(ui.visuals().warn_fg_color, trl(p));
                        ui.end_row();
                    }
                }
            });
        if let Some(i) = remove {
            topo.traffic.streams.remove(i);
        }
        let sources: Vec<NodeId> = list.iter().filter(|n| n.2).map(|n| n.0).collect();
        let can = sources.len() > 1 && topo.traffic.streams.len() < STREAMS_MAX;
        if ui
            .add_enabled(can, egui::Button::new(tr("+ Lägg till ström")))
            .clicked()
        {
            let names: Vec<&str> = topo.traffic.streams.iter().map(|s| s.name.as_str()).collect();
            let number = (1..)
                .find(|n| !names.contains(&format!("ström {n}").as_str()))
                .unwrap_or(1);
            let s = Stream::new(format!("ström {number}"), Kind::Webb, sources[0], sources[1]);
            topo.traffic.streams.push(s);
        }
    }

    fn results(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        ui.label(RichText::new(trf(format!("Mätt i {} s", r.seconds))).strong());
        let compare = self.reference.as_ref();
        egui::Grid::new("tf_results")
            .num_columns(7)
            .striped(true)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                for h in [
                    "Ström",
                    "Takt",
                    "Svarstid",
                    "Förlust",
                    "Jitter",
                    "MOS",
                    "Takt över tid",
                ] {
                    ui.label(RichText::new(tr(h)).strong());
                }
                ui.end_row();
                for s in &r.streams {
                    let old = compare.map(|c| c.stream(&s.name));
                    let value =
                        |f: &dyn Fn(&StreamResult) -> Option<String>| (f(s), old.map(|o| o.and_then(f)));
                    ui.vertical(|ui| {
                        ui.label(&s.name);
                        ui.label(RichText::new(trf(format!("{} till {}", s.from, s.to))).weak());
                    });
                    let (now, before) = value(&|s| Some(rate(s.kbit)));
                    cell(ui, now, before);
                    let (now, before) = value(&|s| s.rtt_ms.map(|v| format!("{} ms", num(v))));
                    cell(ui, now, before);
                    let (now, before) = value(&|s| s.loss_percent.map(|v| format!("{} %", num(v))));
                    cell(ui, now, before);
                    let (now, before) = value(&|s| s.jitter_ms.map(|v| format!("{} ms", num(v))));
                    cell(ui, now, before);
                    ui.vertical(|ui| {
                        match s.mos {
                            Some(m) => {
                                ui.colored_label(mos_color(ui, m), format!("{} {}", num(m), tr(mos_word(m))));
                            }
                            None => {
                                ui.label("-");
                            }
                        }
                        if let Some(o) = old {
                            let b = o.and_then(|o| o.mos).map_or_else(|| "-".into(), num);
                            ui.label(RichText::new(trf(format!("före: {b}"))).weak());
                        }
                    });
                    match &s.error {
                        Some(e) if s.answered == 0 && s.kbit == 0.0 => {
                            ui.colored_label(ui.visuals().error_fg_color, trl(e));
                        }
                        _ => {
                            sparkline_with(
                                ui,
                                &s.history_kbit,
                                vec2(130.0, 34.0),
                                ui.visuals().hyperlink_color,
                                "",
                                &|v| rate(f64::from(v)),
                            );
                        }
                    }
                    ui.end_row();
                }
            });
        if r.streams.iter().any(|s| s.mos.is_some()) {
            ui.label(RichText::new(tr("MOS och R är en uppskattning med en förenklad E-modell.")).weak());
        }
        if ui.button(tr("Kopiera")).clicked() {
            ui.ctx()
                .copy_text(r.lines().iter().map(|l| trl(l)).collect::<Vec<_>>().join("\n"));
        }
    }
}

/// Takten och, för video och egna strömmar, resten.
fn stream_settings(ui: &mut egui::Ui, i: usize, s: &mut Stream) {
    ui.horizontal(|ui| {
        if matches!(
            s.kind,
            Kind::Video | Kind::Nedladdning | Kind::Sakerhetskopia | Kind::Eget
        ) {
            let mut mbit = f64::from(s.wanted_kbit()) / 1000.0;
            let r = ui.add(
                egui::DragValue::new(&mut mbit)
                    .range(0.01..=f64::from(STREAM_KBIT_MAX) / 1000.0)
                    .speed(0.1)
                    .suffix(" Mbit/s"),
            );
            if r.changed() {
                s.kbit = (mbit * 1000.0).round() as u32;
            }
        }
        if matches!(s.kind, Kind::Video | Kind::Eget) {
            let now = s.protocol();
            let mut p = now;
            egui::ComboBox::from_id_salt(("tf_proto", i))
                .width(56.0)
                .selected_text(p.label())
                .show_ui(ui, |ui| {
                    for x in [Proto::Udp, Proto::Tcp] {
                        ui.selectable_value(&mut p, x, x.label());
                    }
                });
            if p != now {
                s.proto = Some(p);
            }
        }
        if s.kind == Kind::Eget {
            let mut port = s.listen_port();
            if ui
                .add(
                    egui::DragValue::new(&mut port)
                        .range(PORT_MIN..=PORT_MAX)
                        .prefix("port "),
                )
                .changed()
            {
                s.port = port;
            }
            let mut dscp = s.marking();
            if ui
                .add(egui::DragValue::new(&mut dscp).range(0..=63).prefix("DSCP "))
                .changed()
            {
                s.dscp = Some(dscp);
            }
            if s.protocol() == Proto::Udp {
                let mut size = if s.size == 0 { 512 } else { s.size };
                if ui
                    .add(
                        egui::DragValue::new(&mut size)
                            .range(SIZE_MIN..=SIZE_MAX)
                            .suffix(" B"),
                    )
                    .changed()
                {
                    s.size = size;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ritas_utan_panik() {
        let tpl = crate::templates::all()
            .into_iter()
            .find(|t| t.id == "trafik")
            .unwrap();
        let mut t = (tpl.build)();
        let mut extra = Stream::new("e", Kind::Eget, t.nodes[0].id, t.nodes[1].id);
        extra.kbit = 100;
        t.traffic.streams.push(extra);
        let before = t.clone();
        let result = StreamResult {
            name: "samtal 1".into(),
            kind: Kind::Samtal,
            kbit: 69.0,
            mos: Some(4.2),
            r: Some(85.0),
            history_kbit: vec![1.0, 2.0],
            ..StreamResult::default()
        };
        let failed = StreamResult {
            name: "webb 1".into(),
            error: Some("inget svar".into()),
            ..StreamResult::default()
        };
        let report = Report {
            streams: vec![result, failed],
            ..Report::default()
        };
        let mut w = TrafikWindow {
            open: true,
            report: Some(report.clone()),
            reference: Some(report),
            ..TrafikWindow::default()
        };
        let ctx = egui::Context::default();
        for running in [false, true] {
            w.running = running;
            ctx.run_ui(Default::default(), |ui| {
                w.show(ui.ctx(), &mut t, true);
            })
            .textures_delta
            .clear();
        }
        // Att bara visa fönstret ändrar ingenting.
        assert_eq!(t, before);
    }
}
