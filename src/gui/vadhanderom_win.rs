//! Fönstret **Vad händer om?**: välj det som ska försvinna och se vad som slutar
//! fungera, utan att bygga (se [`crate::vadhanderom`]). "Hitta svaga punkter"
//! går på en egen tråd.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};

use crate::i18n::{tr, trf, trl};
use crate::model::{LinkId, NodeId, Topology};
use crate::vadhanderom::{self as wi, Impact, Item, WeakPoints};

const LOST: Color32 = Color32::from_rgb(215, 70, 60);

struct Job {
    rx: Receiver<Option<WeakPoints>>,
    cancel: Arc<AtomicBool>,
    done: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
    topo: Topology,
}

#[derive(Default)]
pub struct VadhanderomWindow {
    pub open: bool,
    picked: Vec<Item>,
    /// Resultatet och ritningen det gäller.
    result: Option<(Topology, Impact)>,
    weak: Option<(Topology, WeakPoints)>,
    error: Option<String>,
    job: Option<Job>,
}

impl Drop for VadhanderomWindow {
    fn drop(&mut self) {
        self.stop();
    }
}

impl VadhanderomWindow {
    fn stop(&mut self) {
        if let Some(mut job) = self.job.take() {
            job.cancel.store(true, Ordering::SeqCst);
            if let Some(t) = job.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// Öppnar fönstret med en del vald (högerklick) och räknar direkt.
    pub fn open_with(&mut self, t: &Topology, item: Item) {
        self.open = true;
        self.picked = vec![item];
        self.run(t);
    }

    pub fn run(&mut self, t: &Topology) {
        match wi::analyze(t, &self.picked) {
            Ok(r) => {
                self.error = None;
                self.result = Some((t.clone(), r));
            }
            Err(e) => {
                self.error = Some(e);
                self.result = None;
            }
        }
    }

    pub fn search(&mut self, t: &Topology) {
        self.stop();
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));
        let topo = t.clone();
        let (c, d, n, t2) = (cancel.clone(), done.clone(), total.clone(), t.clone());
        let thread = std::thread::spawn(move || {
            let progress = |i: usize, of: usize| {
                d.fetch_max(i, Ordering::SeqCst);
                n.store(of, Ordering::SeqCst);
            };
            let _ = tx.send(wi::weak_points(&t2, &progress, &c));
        });
        self.weak = None;
        self.job = Some(Job {
            rx,
            cancel,
            done,
            total,
            thread: Some(thread),
            topo,
        });
    }

    fn poll(&mut self) {
        let Some(job) = &mut self.job else { return };
        let got = job.rx.try_recv();
        let finished = job.thread.as_ref().is_some_and(JoinHandle::is_finished);
        match got {
            Ok(w) => {
                self.weak = w.map(|w| (job.topo.clone(), w));
                self.job = None;
            }
            Err(_) if finished => {
                if let Ok(w) = job.rx.try_recv() {
                    self.weak = w.map(|w| (job.topo.clone(), w));
                }
                self.job = None;
            }
            Err(_) => {}
        }
    }

    /// Enheterna och kablarna som ritytan ska märka ut.
    pub fn highlight(&self, t: &Topology) -> (Vec<NodeId>, Vec<(LinkId, String)>) {
        let (true, Some((old, r))) = (self.open, &self.result) else {
            return Default::default();
        };
        if old != t {
            return Default::default();
        }
        let mut nodes = r.hurt.clone();
        let mut links = Vec::new();
        for i in &self.picked {
            match *i {
                Item::Node(n) => nodes.push(n),
                Item::Cable(l) => links.push((l, tr("tas bort").to_string())),
                Item::Sub(n, ..) => nodes.push(n),
            }
        }
        (nodes, links)
    }

    pub fn show(&mut self, ctx: &egui::Context, t: &Topology) {
        self.poll();
        if self.job.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if !self.open {
            return;
        }
        let choices = wi::choices(t);
        self.picked.retain(|i| choices.contains(i));
        if self.result.as_ref().is_some_and(|(old, _)| old != t) {
            self.result = None;
        }
        if self.weak.as_ref().is_some_and(|(old, _)| old != t) {
            self.weak = None;
        }
        let mut open = true;
        egui::Window::new(tr("Vad händer om?"))
            .open(&mut open)
            .default_width(520.0)
            .default_height(520.0)
            .default_pos(egui::pos2(560.0, 90.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.body(ui, t, &choices));
            });
        if !open {
            self.open = false;
            self.stop();
        }
    }

    fn body(&mut self, ui: &mut egui::Ui, t: &Topology, choices: &[Item]) {
        ui.label(tr(
            "Se vad som slutar fungera om något försvinner. Inget byggs eller ändras.",
        ));
        let mut add = None;
        egui::ComboBox::from_id_salt("vadhanderom_val")
            .selected_text(tr("Lägg till det som försvinner"))
            .width(260.0)
            .height(320.0)
            .show_ui(ui, |ui| {
                for i in choices {
                    if !self.picked.contains(i)
                        && ui.selectable_label(false, trl(&wi::label(t, *i))).clicked()
                    {
                        add = Some(*i);
                    }
                }
            });
        if let Some(i) = add {
            self.picked.push(i);
            self.result = None;
        }
        let mut drop_at = None;
        for (n, i) in self.picked.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button(tr("Ta bort")).clicked() {
                    drop_at = Some(n);
                }
                ui.label(trl(&wi::label(t, *i)));
            });
        }
        if let Some(n) = drop_at {
            self.picked.remove(n);
            self.result = None;
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.picked.is_empty(), egui::Button::new(tr("Räkna")))
                .clicked()
            {
                self.run(t);
            }
            match &self.job {
                None => {
                    if ui.button(tr("Hitta svaga punkter")).clicked() {
                        self.search(t);
                    }
                }
                Some(job) => {
                    if ui.button(tr("Avbryt")).clicked() {
                        job.cancel.store(true, Ordering::SeqCst);
                    }
                    let (d, n) = (job.done.load(Ordering::SeqCst), job.total.load(Ordering::SeqCst));
                    ui.add(
                        egui::ProgressBar::new(d as f32 / n.max(1) as f32)
                            .desired_width(140.0)
                            .text(format!("{d} / {n}")),
                    );
                }
            }
        });
        if let Some(e) = &self.error {
            ui.colored_label(LOST, trl(e));
        }
        if let Some((_, r)) = &self.result {
            ui.separator();
            show_impact(ui, r);
        }
        let mut pick = None;
        if let Some((_, w)) = &self.weak {
            ui.separator();
            ui.label(RichText::new(tr("Enda felpunkter")).strong());
            if w.points.is_empty() {
                ui.label(tr("Inga enda felpunkter: allt har en reservväg."));
            } else {
                ui.label(trf(format!(
                    "{} prov i hela ritningen. Klicka för att se mer.",
                    w.tested
                )));
                egui::Grid::new("vadhanderom_svaga").striped(true).show(ui, |ui| {
                    ui.label(RichText::new(tr("Del")).strong());
                    ui.label(RichText::new(tr("Par")).strong());
                    ui.label(RichText::new(tr("Tjänster")).strong());
                    ui.end_row();
                    for p in &w.points {
                        if ui.link(trl(&p.part)).clicked() {
                            pick = Some(p.item);
                        }
                        ui.label(p.pairs.to_string());
                        ui.label(p.services.to_string());
                        ui.end_row();
                    }
                });
            }
            notes(ui, &w.notes);
        }
        if let Some(i) = pick {
            self.picked = vec![i];
            self.run(t);
        }
    }
}

fn notes(ui: &mut egui::Ui, notes: &[String]) {
    ui.add_space(4.0);
    for n in notes {
        ui.add(egui::Label::new(RichText::new(trl(n)).weak().small()).wrap());
    }
}

fn show_impact(ui: &mut egui::Ui, r: &Impact) {
    ui.label(
        RichText::new(trf(format!(
            "{} slutar fungera, {} byter väg, {} påverkas inte.",
            r.lost.len(),
            r.changed.len(),
            r.unaffected
        )))
        .strong(),
    );
    if r.unreachable_before > 0 {
        ui.label(trf(format!(
            "{} prov gick inte fram ens med allt på plats och räknas inte.",
            r.unreachable_before
        )));
    }
    if !r.lost.is_empty() {
        egui::CollapsingHeader::new(trf(format!("Slutar fungera ({})", r.lost.len())))
            .id_salt("vadhanderom_tappas")
            .default_open(true)
            .show(ui, |ui| {
                for p in &r.lost {
                    ui.colored_label(LOST, p.text());
                }
            });
    }
    if !r.changed.is_empty() {
        egui::CollapsingHeader::new(trf(format!("Byter väg ({})", r.changed.len())))
            .id_salt("vadhanderom_byter")
            .default_open(r.lost.is_empty())
            .show(ui, |ui| {
                for c in &r.changed {
                    ui.label(c.pair.text());
                    ui.add(
                        egui::Label::new(RichText::new(trf(format!("före: {}", c.before.join(", ")))).weak())
                            .wrap(),
                    );
                    ui.add(
                        egui::Label::new(RichText::new(trf(format!("efter: {}", c.after.join(", ")))).weak())
                            .wrap(),
                    );
                }
            });
    }
    if !r.tests.is_empty() {
        ui.label(RichText::new(tr("Labbtester som går sönder:")).strong());
        for x in &r.tests {
            ui.colored_label(LOST, trl(x));
        }
    }
    notes(ui, &r.notes);
}
