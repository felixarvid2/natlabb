//! Provets del av Academy-fönstret: val, pågående prov och historik. All logik ligger i
//! `crate::exam`; här visas bara tillståndet.

use crate::gui::localized;
use crate::i18n::{tr, trf, trl};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};

use super::{AcademyAction, GREEN};
use crate::academy::Progress;
use crate::exam::{self, Config, Exam, Outcome};
use crate::model::Topology;
use crate::scenario::FaultKind;

#[derive(Default)]
enum State {
    #[default]
    Off,
    /// Val av ämnen, antal och tid, och historiken.
    Setup,
    Running(Box<Exam>),
}

#[derive(Default)]
pub(super) struct ExamUi {
    state: State,
    config: Config,
    error: Option<String>,
    /// Ritningen före provet.
    before: Option<Topology>,
    loaded: bool,
    confirm_abort: bool,
}

impl ExamUi {
    /// Ska fönstret visa provet i stället för lektionerna?
    pub(super) fn visible(&self) -> bool {
        !matches!(self.state, State::Off)
    }

    pub(super) fn active(&self) -> bool {
        matches!(&self.state, State::Running(e) if e.started() && !e.finished())
    }

    /// Lämnar provets val (inte ett pågående prov).
    pub(super) fn leave(&mut self) {
        if !self.active() {
            self.state = State::Off;
        }
    }

    pub(super) fn open_setup(&mut self) {
        self.state = State::Setup;
        self.error = None;
    }

    pub(super) fn take_loaded(&mut self) -> bool {
        std::mem::take(&mut self.loaded)
    }

    /// Ritningen ersattes inte. Ett prov som inte har börjat slängs; ett pågående väntar på
    /// "Ladda uppdraget" igen.
    pub(super) fn cancel(&mut self) {
        if matches!(&self.state, State::Running(e) if !e.started()) {
            self.state = State::Setup;
            self.before = None;
        }
    }

    /// Körs varje bild, även när fönstret är stängt: ser när uppdraget kommit in i ritningen,
    /// rättar det och avslutar provet när tiden är ute.
    pub(super) fn tick(&mut self, ctx: &egui::Context, topo: &Topology, progress: &mut Progress, now: u64) {
        let State::Running(e) = &mut self.state else {
            return;
        };
        if e.finished() {
            return;
        }
        let mut changed = e.tick(now);
        if !e.is_shown() && e.current().is_some_and(|q| q.scenario.broken == *topo) {
            e.shown(now);
            self.loaded = true;
            changed = true;
        }
        changed |= e.check(now, topo);
        if changed && e.started() {
            exam::record(&mut progress.exams, e.result(now));
        }
        if e.started() && !e.finished() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    pub(super) fn ui(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        progress: &mut Progress,
        now: u64,
    ) -> Option<AcademyAction> {
        match &self.state {
            State::Off => None,
            State::Setup => self.setup(ui, topo, progress, now),
            State::Running(_) => self.running(ui, progress, now),
        }
    }

    fn setup(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        progress: &Progress,
        now: u64,
    ) -> Option<AcademyAction> {
        let mut action = None;
        ui.heading(tr("Prov"));
        ui.label(tr(
            "Flera felsökningsuppdrag i följd på tid. Inga ledtrådar och inga lösningar, och \
             Felsök och paketvägen är avstängda så länge provet pågår. Varje löst uppdrag ger \
             10, 20 eller 30 poäng efter svårighet, och hälften till om det går inom halva sin \
             andel av tiden. Överhoppade uppdrag och de som inte hinns med ger 0.",
        ));
        ui.label(tr(
            "Du kan stänga fönstret under provet; tiden går vidare. Stänger du programmet \
             avbryts provet och det som är löst sparas.",
        ));
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Ämnen")).strong());
        ui.horizontal_wrapped(|ui| {
            for k in FaultKind::ALL {
                let mut on = self.config.topics.contains(&k);
                if ui.checkbox(&mut on, tr(k.label())).changed() {
                    if on {
                        self.config.topics.push(k);
                    } else {
                        self.config.topics.retain(|x| *x != k);
                    }
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(tr("Antal uppdrag"));
            ui.add(egui::DragValue::new(&mut self.config.tasks).range(1..=exam::MAX_TASKS));
            ui.label(tr("Tid (minuter)"));
            ui.add(
                egui::DragValue::new(&mut self.config.minutes).range(exam::MIN_MINUTES..=exam::MAX_MINUTES),
            );
        });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !self.config.topics.is_empty(),
                    egui::Button::new(tr("Starta provet")),
                )
                .clicked()
            {
                let seed = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(now);
                match Exam::generate(self.config.clone(), seed) {
                    Ok(mut e) => {
                        for q in &mut e.questions {
                            q.scenario.base = localized(std::mem::take(&mut q.scenario.base));
                            q.scenario.broken = localized(std::mem::take(&mut q.scenario.broken));
                        }
                        self.error = None;
                        self.before = Some(topo.clone());
                        action = e
                            .current()
                            .map(|q| AcademyAction::StartExam(q.scenario.broken.clone()));
                        self.state = State::Running(Box::new(e));
                    }
                    Err(e) => self.error = Some(e.to_string()),
                }
            }
            if ui.button(tr("Tillbaka till övningarna")).clicked() {
                self.state = State::Off;
            }
        });
        if let Some(e) = &self.error {
            ui.label(RichText::new(trl(e)).color(Color32::LIGHT_RED));
        }
        history(ui, progress);
        action
    }

    fn running(&mut self, ui: &mut egui::Ui, progress: &mut Progress, now: u64) -> Option<AcademyAction> {
        let State::Running(e) = &mut self.state else {
            return None;
        };
        let mut action = None;
        if e.finished() {
            let r = e.result(now);
            ui.heading(tr("Provet är slut"));
            ui.label(
                RichText::new(trf(format!(
                    "{} av {} poäng ({} %), {} av {} uppdrag lösta på {}.",
                    r.score(),
                    r.max(),
                    r.percent(),
                    r.solved(),
                    r.tasks.len(),
                    exam::clock(r.secs)
                )))
                .strong(),
            );
            for (i, (t, q)) in r.tasks.iter().zip(&e.questions).enumerate() {
                let color = if t.outcome == Outcome::Solved {
                    GREEN
                } else {
                    Color32::GRAY
                };
                ui.label(
                    RichText::new(trf(format!(
                        "Uppdrag {}: {}, {}, {} av {} poäng",
                        i + 1,
                        t.kind,
                        t.outcome.label(),
                        t.points,
                        t.max
                    )))
                    .color(color),
                );
                ui.weak(trl(&q.scenario.solution));
            }
            let mut leave = false;
            ui.horizontal(|ui| {
                if let Some(b) = &self.before
                    && ui
                        .button(tr("Återställ din ritning"))
                        .on_hover_text(tr("Lägger tillbaka ritningen som fanns före provet."))
                        .clicked()
                {
                    action = Some(AcademyAction::RestoreDrawing(b.clone()));
                }
                leave = ui.button(tr("Klar")).clicked();
            });
            if leave {
                self.state = State::Setup;
                self.before = None;
            }
            history(ui, progress);
            return action;
        }
        if !e.started() {
            ui.label(tr("Väntar på att första uppdraget ska läggas i ritningen."));
            if ui.button(tr("Avbryt")).clicked() {
                self.state = State::Setup;
            }
            return None;
        }
        let left = e.remaining(now);
        ui.heading(trf(format!(
            "Uppdrag {} av {}",
            (e.index() + usize::from(e.is_shown() || e.index() == 0)).min(e.questions.len()),
            e.questions.len()
        )));
        let color = if left < 60 {
            Color32::LIGHT_RED
        } else {
            ui.visuals().text_color()
        };
        ui.label(
            RichText::new(trf(format!("Tid kvar: {}", exam::clock(left))))
                .size(18.0)
                .color(color),
        );
        let mut changed = false;
        if e.is_shown() {
            if let Some(q) = e.current() {
                ui.label(RichText::new(trl(&q.scenario.mission())).strong().size(15.0));
                ui.label(trf(format!("Svårighet: {}/3.", q.scenario.fault.difficulty())));
                ui.label(tr("Rätta felet i ritningen. Uppdraget rättas av sig självt."));
            }
            if ui.button(tr("Hoppa över (0 poäng)")).clicked() {
                e.skip(now);
                changed = true;
                action = e
                    .current()
                    .map(|q| AcademyAction::ExamTask(q.scenario.broken.clone()));
            }
        } else {
            if let Some(last) = e.results().last() {
                ui.label(
                    RichText::new(trf(format!(
                        "Förra uppdraget: {}, {} poäng.",
                        last.outcome.label(),
                        last.points
                    )))
                    .color(GREEN),
                );
            }
            if ui.button(tr("Ladda nästa uppdrag")).clicked() {
                action = e
                    .current()
                    .map(|q| AcademyAction::ExamTask(q.scenario.broken.clone()));
            }
        }
        ui.add_space(12.0);
        if self.confirm_abort {
            ui.horizontal(|ui| {
                ui.label(tr("Avbryta provet? Resten ger 0 poäng."));
                if ui.button(tr("Ja, avbryt")).clicked() {
                    e.abort(now);
                    changed = true;
                    self.confirm_abort = false;
                }
                if ui.button(tr("Nej, fortsätt")).clicked() {
                    self.confirm_abort = false;
                }
            });
        } else if ui.button(tr("Avbryt provet")).clicked() {
            self.confirm_abort = true;
        }
        if changed {
            exam::record(&mut progress.exams, e.result(now));
        }
        action
    }
}

fn history(ui: &mut egui::Ui, progress: &Progress) {
    if progress.exams.is_empty() {
        return;
    }
    ui.add_space(10.0);
    ui.separator();
    ui.label(RichText::new(tr("Tidigare försök (nyast först)")).strong());
    let best = progress.exams.iter().map(|r| r.percent()).max().unwrap_or(0);
    ui.label(trf(format!("Bästa resultat: {best} %")));
    egui::Grid::new("exam_history").striped(true).show(ui, |ui| {
        for h in [tr("Datum"), tr("Poäng"), tr("Andel"), tr("Lösta"), tr("Tid"), ""] {
            ui.label(RichText::new(h).strong());
        }
        ui.end_row();
        for r in progress.exams.iter().rev() {
            ui.label(exam::local_time(r.started))
                .on_hover_text(trl(&r.topics.join(", ")));
            ui.label(trf(format!("{} av {}", r.score(), r.max())));
            ui.label(format!("{} %", r.percent()));
            ui.label(trf(format!("{} av {}", r.solved(), r.tasks.len())));
            ui.label(trf(format!("{} av {} min", exam::clock(r.secs), r.minutes)));
            ui.label(if r.aborted() { tr("avbrutet") } else { "" });
            ui.end_row();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exam(tasks: usize) -> Exam {
        let config = Config {
            tasks,
            minutes: 10,
            ..Config::default()
        };
        Exam::generate(config, 2).unwrap()
    }

    #[test]
    fn starts_only_when_the_drawing_is_replaced() {
        let ctx = egui::Context::default();
        let mut p = Progress::default();
        let mut x = ExamUi {
            state: State::Running(Box::new(exam(2))),
            ..ExamUi::default()
        };
        x.tick(&ctx, &Topology::default(), &mut p, 100);
        assert!(!x.active() && p.exams.is_empty());
        // Nekad ersättning: provet slängs.
        x.cancel();
        assert!(matches!(x.state, State::Setup));

        let e = exam(2);
        let broken = e.questions[0].scenario.broken.clone();
        let base = e.questions[0].scenario.base.clone();
        x.state = State::Running(Box::new(e));
        x.tick(&ctx, &broken, &mut p, 200);
        assert!(x.active() && x.take_loaded() && !x.take_loaded());
        assert_eq!(p.exams.len(), 1);
        x.tick(&ctx, &base, &mut p, 210);
        assert_eq!((p.exams.len(), p.exams[0].solved()), (1, 1));
        // Samma nät räknas inte för nästa uppdrag.
        x.tick(&ctx, &base, &mut p, 220);
        assert_eq!(p.exams[0].solved(), 1);
        x.tick(&ctx, &base, &mut p, 900);
        assert!(!x.active() && p.exams[0].tasks[1].outcome == Outcome::TimedOut);
    }
}
