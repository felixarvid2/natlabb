//! Fönstret **Feltest**: välj fel och enheter, kör testet och visa tidslinjen (se
//! [`crate::faulttest`]). Testet körs på en egen tråd; stängs fönstret eller programmet avbryts det
//! och felet återställs.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui::{self, Color32, Pos2, Rect, RichText, Stroke, Vec2};

use crate::control::{Pending, Response};
use crate::faulttest::{self, Exec, Fault, Request, Run, Saved, probe};
use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, Topology};
use crate::plan::PlanOptions;

const OK: Color32 = Color32::from_rgb(60, 160, 90);
const LOST: Color32 = Color32::from_rgb(215, 70, 60);

enum Msg {
    Progress(String),
    Done(Result<Run, String>),
}

struct Job {
    rx: Receiver<Msg>,
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// AI:ns förfrågan som väntar på resultatet.
    pending: Option<Pending>,
}

#[derive(Default)]
pub struct FaulttestWindow {
    pub open: bool,
    faults: Vec<Fault>,
    picked: Option<Fault>,
    pairs: Vec<(String, String)>,
    /// Tjänster att också prova: (nod, index).
    services: Vec<(NodeId, usize)>,
    from: String,
    to: String,
    seconds: u32,
    job: Option<Job>,
    status: String,
    error: Option<String>,
    result: Option<Run>,
    name: String,
    in_report: bool,
    saved: Vec<Saved>,
    compare: Option<usize>,
}

/// Vad fönstret ber appen göra.
pub enum FaulttestAction {
    Start(Request),
}

impl Drop for FaulttestWindow {
    /// Programmet stängs: återställ innan processen försvinner.
    fn drop(&mut self) {
        if let Some(mut job) = self.job.take() {
            job.cancel.store(true, Ordering::SeqCst);
            if let Some(t) = job.thread.take() {
                let _ = t.join();
            }
        }
    }
}

impl FaulttestWindow {
    pub fn running(&self) -> bool {
        self.job.is_some()
    }

    /// Öppnar fönstret med ett fel valt (högerklick).
    pub fn open_with(&mut self, fault: Option<Fault>) {
        self.open = true;
        if let Some(f) = fault
            && !self.running()
        {
            self.faults = vec![f];
        }
    }

    pub fn cancel(&mut self) {
        if let Some(job) = &self.job {
            job.cancel.store(true, Ordering::SeqCst);
            self.status = tr("Avbryter och återställer felet.").into();
        }
    }

    /// Startar testet på en egen tråd.
    pub fn start(
        &mut self,
        t: Topology,
        opts: PlanOptions,
        req: Request,
        exec: Exec,
        pending: Option<Pending>,
    ) {
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let thread = std::thread::spawn(move || {
            let progress = tx.clone();
            let r = faulttest::run(&t, &opts, &req, exec, &c, &mut |line| {
                let _ = progress.send(Msg::Progress(line.to_string()));
            });
            let _ = tx.send(Msg::Done(r.map_err(|e| format!("{e:#}"))));
        });
        (self.error, self.result, self.compare) = (None, None, None);
        self.status = tr("Startar.").into();
        self.open = true;
        self.job = Some(Job {
            rx,
            cancel,
            thread: Some(thread),
            pending,
        });
    }

    fn poll(&mut self) {
        let Some(job) = &mut self.job else { return };
        let mut done = None;
        while let Ok(m) = job.rx.try_recv() {
            match m {
                Msg::Progress(s) => self.status = s,
                Msg::Done(r) => done = Some(r),
            }
        }
        if done.is_none() && job.thread.as_ref().is_some_and(JoinHandle::is_finished) {
            done = job.rx.try_iter().find_map(|m| match m {
                Msg::Done(r) => Some(r),
                Msg::Progress(_) => None,
            });
            done.get_or_insert_with(|| Err("Feltestet kraschade.".into()));
        }
        let Some(done) = done else { return };
        let pending = self.job.take().and_then(|j| j.pending);
        if let Some(p) = pending {
            p.reply(match &done {
                Ok(run) => Response {
                    ok: true,
                    message: run.text(),
                    data: serde_json::to_value(run).unwrap_or_default(),
                },
                Err(e) => Response {
                    ok: false,
                    message: e.clone(),
                    data: serde_json::Value::Null,
                },
            });
        }
        match done {
            Ok(run) => {
                self.status = tr("Klart. Felet är återställt.").into();
                self.result = Some(run);
            }
            Err(e) => {
                self.status.clear();
                self.error = Some(e);
            }
        }
    }

    /// `t` är det byggda nätet om det finns (`built`), annars ritningen; `lab` labbfilen.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        t: &Topology,
        built: bool,
        lab: Option<&Path>,
    ) -> Option<FaulttestAction> {
        self.poll();
        if self.running() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if !self.open {
            return None;
        }
        if self.seconds == 0 {
            self.seconds = faulttest::DEFAULT_SECS;
        }
        let mut open = true;
        let mut action = None;
        egui::Window::new(tr("Feltest"))
            .open(&mut open)
            .default_width(620.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .default_height(560.0)
            .vscroll(true)
            .show(ctx, |ui| action = self.body(ui, t, built, lab));
        if !open {
            self.open = false;
            self.cancel();
        }
        action
    }

    fn body(
        &mut self,
        ui: &mut egui::Ui,
        t: &Topology,
        built: bool,
        lab: Option<&Path>,
    ) -> Option<FaulttestAction> {
        let mut action = None;
        ui.label(tr(
            "Inför ett fel i det byggda nätet, mät avbrottet med ping och återställ. Felet återställs \
             alltid, även om programmet avbryts.",
        ));
        if !built {
            ui.colored_label(LOST, tr("Bygg nätet först."));
        }
        let running = self.running();
        ui.add_enabled_ui(!running, |ui| self.setup(ui, t));
        ui.separator();
        // Det som är valt men inte tillagt räknas om listan är tom.
        let mut faults = self.faults.clone();
        if faults.is_empty() {
            faults.extend(self.picked.clone().filter(|f| faulttest::choices(t).contains(f)));
        }
        let mut pairs = self.pairs.clone();
        if pairs.is_empty() && !self.from.is_empty() && !self.to.is_empty() && self.from != self.to {
            pairs.push((self.from.clone(), self.to.clone()));
        }
        ui.horizontal(|ui| {
            if running {
                if ui.button(tr("Avbryt och återställ")).clicked() {
                    self.cancel();
                }
                ui.spinner();
            } else if ui
                .add_enabled(
                    built && !faults.is_empty() && !pairs.is_empty(),
                    egui::Button::new(tr("Starta feltestet")),
                )
                .clicked()
            {
                action = Some(FaulttestAction::Start(Request {
                    faults,
                    pairs,
                    seconds: self.seconds,
                    services: self.services.clone(),
                }));
            }
            ui.label(trl(&self.status));
        });
        if let Some(e) = &self.error {
            ui.colored_label(LOST, trl(e));
        }
        if let Some(run) = self.result.clone() {
            ui.separator();
            show_run(ui, tr("Resultat"), &run);
            self.save_row(ui, lab, &run);
        }
        if !running {
            self.saved_runs(ui, lab);
        }
        action
    }

    fn setup(&mut self, ui: &mut egui::Ui, t: &Topology) {
        let all = faulttest::choices(t);
        self.faults.retain(|f| all.contains(f));
        ui.label(RichText::new(tr("Fel att prova")).strong());
        let mut remove = None;
        for (i, f) in self.faults.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(trl(&faulttest::label(t, f)));
                if ui.small_button(tr("Ta bort")).clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            self.faults.remove(i);
        }
        ui.horizontal(|ui| {
            let text = self
                .picked
                .as_ref()
                .filter(|f| all.contains(f))
                .map_or(tr("Välj fel").into(), |f| {
                    trl(&faulttest::label(t, f)).into_owned()
                });
            egui::ComboBox::from_id_salt("ft_fault")
                .width(360.0)
                .selected_text(text)
                .show_ui(ui, |ui| {
                    for f in &all {
                        ui.selectable_value(&mut self.picked, Some(f.clone()), trl(&faulttest::label(t, f)));
                    }
                });
            if ui.button(tr("Lägg till fel")).clicked()
                && let Some(f) = self.picked.clone().filter(|f| all.contains(f))
                && !self.faults.contains(&f)
            {
                self.faults.push(f);
            }
        });
        ui.add_space(4.0);
        ui.label(RichText::new(tr("Ska nå varandra")).strong());
        let mut remove = None;
        for (i, (a, b)) in self.pairs.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(trf(format!("{a} och {b}")));
                if ui.small_button(tr("Ta bort")).clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            self.pairs.remove(i);
        }
        let nodes: Vec<String> = t
            .nodes
            .iter()
            .filter(|n| n.netns().is_some())
            .map(|n| n.name.clone())
            .collect();
        self.pairs.retain(|(a, b)| nodes.contains(a) && nodes.contains(b));
        ui.horizontal(|ui| {
            for (id, value) in [("ft_from", &mut self.from), ("ft_to", &mut self.to)] {
                egui::ComboBox::from_id_salt(id)
                    .width(130.0)
                    .selected_text(if value.is_empty() {
                        tr("Välj enhet")
                    } else {
                        value.as_str()
                    })
                    .show_ui(ui, |ui| {
                        for n in &nodes {
                            ui.selectable_value(value, n.clone(), n);
                        }
                    });
            }
            let pair = (self.from.clone(), self.to.clone());
            if ui.button(tr("Lägg till par")).clicked()
                && pair.0 != pair.1
                && nodes.contains(&pair.0)
                && nodes.contains(&pair.1)
                && !self.pairs.contains(&pair)
            {
                self.pairs.push(pair);
            }
        });
        let services: Vec<((NodeId, usize), String)> = t
            .nodes
            .iter()
            .filter(|n| n.netns().is_some())
            .flat_map(|n| {
                n.ns.services.iter().enumerate().filter_map(move |(i, s)| {
                    probe::method(s)?;
                    Some(((n.id, i), format!("{}: {}", n.name, trl(&probe::row_name(s)))))
                })
            })
            .collect();
        self.services.retain(|s| services.iter().any(|x| x.0 == *s));
        if !services.is_empty() {
            ui.label(tr("Prova också tjänsten (stoppade tjänster provas alltid)"));
            for (id, name) in &services {
                let mut on = self.services.contains(id);
                if ui.checkbox(&mut on, name).changed() {
                    if on {
                        self.services.push(*id);
                    } else {
                        self.services.retain(|x| x != id);
                    }
                }
            }
        }
        ui.horizontal(|ui| {
            ui.label(tr("Felet är kvar i"));
            ui.add(
                egui::DragValue::new(&mut self.seconds)
                    .range(1..=faulttest::MAX_SECS)
                    .suffix(" s"),
            );
        });
    }

    fn save_row(&mut self, ui: &mut egui::Ui, lab: Option<&Path>, run: &Run) {
        let Some(lab) = lab else {
            ui.label(tr("Spara labbet för att kunna spara resultat och jämföra."));
            return;
        };
        ui.horizontal(|ui| {
            ui.label(tr("Namn"));
            ui.add(
                egui::TextEdit::singleline(&mut self.name)
                    .desired_width(140.0)
                    .hint_text(tr("före")),
            );
            ui.checkbox(&mut self.in_report, tr("Med i labbrapporten"));
            let name = self.name.trim().to_string();
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new(tr("Spara")))
                .clicked()
            {
                match faulttest::save(lab, &name, run, self.in_report) {
                    Ok(()) => self.status = trf(format!("Sparade {name}.")),
                    Err(e) => self.error = Some(format!("{e:#}")),
                }
            }
        });
    }

    fn saved_runs(&mut self, ui: &mut egui::Ui, lab: Option<&Path>) {
        let Some(lab) = lab else { return };
        match faulttest::load_saved(lab) {
            Ok(list) => self.saved = list,
            Err(e) => {
                ui.colored_label(LOST, trl(&format!("{e:#}")));
                return;
            }
        }
        if self.saved.is_empty() {
            return;
        }
        ui.separator();
        ui.label(RichText::new(tr("Sparade körningar")).strong());
        let mut changed = None;
        let mut delete = None;
        for (i, s) in self.saved.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(format!("{}: {}", s.name, faults(&s.run)));
                if ui
                    .selectable_label(self.compare == Some(i), tr("Jämför"))
                    .clicked()
                {
                    self.compare = (self.compare != Some(i)).then_some(i);
                }
                let mut report = s.in_report;
                if ui.checkbox(&mut report, tr("I rapporten")).changed() {
                    changed = Some((i, report));
                }
                if ui.small_button(tr("Ta bort")).clicked() {
                    delete = Some(i);
                }
            });
        }
        if let Some(s) = self.compare.and_then(|i| self.saved.get(i)).cloned() {
            show_run(ui, &trf(format!("Sparad: {}", s.name)), &s.run);
            if let Some(now) = &self.result {
                for line in faulttest::compare(&s.run, now) {
                    ui.label(trl(&line));
                }
            }
        }
        if changed.is_some() || delete.is_some() {
            if let Some((i, v)) = changed {
                self.saved[i].in_report = v;
            }
            if let Some(i) = delete {
                self.saved.remove(i);
                self.compare = None;
            }
            if let Err(e) = faulttest::write_saved(lab, &self.saved) {
                self.error = Some(format!("{e:#}"));
            }
        }
    }
}

/// Tidslinjen och förklaringen.
fn show_run(ui: &mut egui::Ui, title: &str, run: &Run) {
    ui.label(RichText::new(title).strong());
    ui.label(trf(format!("{} i {} s", faults(run), run.seconds)));
    let begin = run.directions.iter().map(|d| d.begin).fold(0.0, f64::min);
    let end = run
        .directions
        .iter()
        .map(|d| d.end)
        .fold(run.restore_at, f64::max)
        .max(begin + 1.0);
    let width = (ui.available_width() - 8.0).clamp(200.0, 560.0);
    for d in &run.directions {
        ui.label(trf(format!(
            "{}: {} av {} {}, avbrott {}",
            trl(&d.title()),
            d.lost,
            d.sent,
            if d.service.is_empty() {
                tr("paket borta")
            } else {
                tr("försök misslyckades")
            },
            seconds(d.outage)
        )));
        let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 18.0), egui::Sense::hover());
        let x = |t: f64| rect.left() + ((t - begin) / (end - begin)).clamp(0.0, 1.0) as f32 * width;
        let painter = ui.painter();
        let bar = |a: f64, b: f64| {
            Rect::from_min_max(
                Pos2::new(x(a), rect.top() + 3.0),
                Pos2::new(x(b).max(x(a) + 1.0), rect.bottom() - 3.0),
            )
        };
        painter.rect_filled(bar(d.begin, d.end), 2.0, OK);
        for g in &d.gaps {
            painter.rect_filled(bar(g.start, g.end), 0.0, LOST);
        }
        let mark = Stroke::new(1.5, ui.visuals().text_color());
        for t in [0.0, run.restore_at] {
            painter.vline(x(t), rect.y_range(), mark);
        }
        if let Some(p) = response.hover_pos() {
            let at = begin + f64::from((p.x - rect.left()) / width) * (end - begin);
            response.on_hover_text(trf(format!("{} efter felet", seconds(at))));
        }
    }
    // Texterna under strecken.
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 14.0), egui::Sense::hover());
    for (t, text, align) in [
        (0.0, tr("fel"), egui::Align2::CENTER_TOP),
        (run.restore_at, tr("återställt"), egui::Align2::CENTER_TOP),
    ] {
        let x = rect.left() + ((t - begin) / (end - begin)).clamp(0.0, 1.0) as f32 * width;
        ui.painter().text(
            Pos2::new(x, rect.top()),
            align,
            text,
            egui::TextStyle::Small.resolve(ui.style()),
            ui.visuals().text_color(),
        );
    }
    for line in run.verdict.iter().chain(&run.notes) {
        ui.label(trl(line));
    }
    for w in &run.warnings {
        ui.colored_label(LOST, trl(w));
    }
}

/// Felen i en körning, på en rad.
fn faults(run: &Run) -> String {
    let v: Vec<_> = run.faults.iter().map(|f| trl(f)).collect();
    v.join(tr(" och "))
}

fn seconds(s: f64) -> String {
    let t = format!("{s:.1} s");
    if crate::i18n::english() {
        t
    } else {
        t.replace('.', ",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::faulttest::{Direction, Gap};

    #[test]
    fn fonstret_ritas_med_och_utan_resultat() {
        let t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "vrrp")
            .unwrap()
            .build)();
        let ctx = egui::Context::default();
        let mut w = FaulttestWindow::default();
        w.open_with(faulttest::choices(&t).first().cloned());
        let frame = |w: &mut FaulttestWindow| {
            ctx.begin_pass(egui::RawInput::default());
            assert!(w.show(&ctx, &t, true, None).is_none());
            ctx.end_pass().textures_delta.clear();
        };
        frame(&mut w);
        w.result = Some(Run {
            faults: vec!["x".into()],
            restore_at: 10.0,
            directions: vec![Direction {
                begin: -3.0,
                end: 15.0,
                gaps: vec![Gap {
                    start: 0.1,
                    end: 3.0,
                    open: false,
                }],
                ..Direction::default()
            }],
            verdict: vec!["klart".into()],
            ..Run::default()
        });
        frame(&mut w);
        assert!(w.open && !w.running());
    }
}
