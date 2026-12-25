//! Academy-fönstrets sida för egna uppdrag, prov och slumpade fel: öppna en fil (med en
//! förteckning över vad den kör innan något händer), slumpa ett uppdrag och genomföra det.
//! Rättningen ligger i `crate::uppdrag`, slumpen i `crate::slump`.

use crate::gui::localized;
use crate::i18n::{tr, trf, trl};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};

use super::editor::Editor;
use super::{AcademyAction, GREEN};
use crate::academy::Progress;
use crate::exam::{self, ExamResult, TaskResult};
use crate::model::Topology;
use crate::slump::{self, Generated, Level};
use crate::uppdrag::{self, Exercise, Graded, Task};

/// Vilket nät slumpen bygger på.
#[derive(Clone, Copy, Default, PartialEq)]
enum Base {
    #[default]
    BySeed,
    Own,
    Template(&'static str),
}

struct Run {
    exercise: Exercise,
    index: usize,
    /// Nätet som den aktuella uppgiften lägger i ritningen.
    expected: Topology,
    shown: bool,
    started: Option<u64>,
    finished: Option<u64>,
    results: Vec<TaskResult>,
    hints: usize,
    graded: Vec<Graded>,
    /// Ritningen som `graded` gäller.
    graded_for: Option<Topology>,
    live: BTreeMap<usize, bool>,
    note: String,
    before: Topology,
    /// Facit för ett slumpat uppdrag.
    facit: Option<Generated>,
    gave_up: bool,
    confirm_abort: bool,
}

impl Run {
    fn new(exercise: Exercise, facit: Option<Generated>, before: Topology) -> Run {
        let mut expected = exercise
            .tasks
            .first()
            .map(Task::start_topology)
            .unwrap_or_default();
        // Bara slumpade uppdrag är programmets text; en fils ritning är författarens.
        if facit.is_some() {
            expected = localized(expected);
        }
        Run {
            exercise,
            index: 0,
            expected,
            shown: false,
            started: None,
            finished: None,
            results: Vec::new(),
            hints: 0,
            graded: Vec::new(),
            graded_for: None,
            live: BTreeMap::new(),
            note: String::new(),
            before,
            facit,
            gave_up: false,
            confirm_abort: false,
        }
    }

    fn task(&self) -> Option<&Task> {
        self.exercise.tasks.get(self.index)
    }

    fn remaining(&self, now: u64) -> Option<u64> {
        let total = u64::from(self.exercise.minutes?) * 60;
        Some(match self.started {
            Some(s) => total.saturating_sub(now.saturating_sub(s)),
            None => total,
        })
    }

    /// Lämnar in den aktuella uppgiften som den ser ut i ritningen.
    fn submit(&mut self, topo: &Topology, now: u64) {
        let Some(task) = self.task() else { return };
        let ok = self.shown && uppdrag::passed(&uppdrag::grade(task, topo, &self.live));
        self.results.push(TaskResult {
            kind: task.title.clone(),
            template: self.exercise.title.clone(),
            outcome: if ok {
                exam::Outcome::Solved
            } else {
                exam::Outcome::Skipped
            },
            points: if ok { task.points } else { 0 },
            max: task.points,
            secs: 0,
        });
        self.index += 1;
        self.shown = false;
        self.hints = 0;
        self.graded.clear();
        self.graded_for = None;
        self.live.clear();
        self.note.clear();
        match self.task() {
            Some(t) if self.facit.is_some() => self.expected = localized(t.start_topology()),
            Some(t) => self.expected = t.start_topology(),
            None => self.finished = Some(now),
        }
    }

    /// Tiden är ute eller användaren avbryter: resten räknas som olöst.
    fn end(&mut self, topo: &Topology, now: u64) {
        while self.finished.is_none() {
            self.submit(topo, now);
        }
    }

    fn result(&self, now: u64) -> ExamResult {
        let started = self.started.unwrap_or(now);
        ExamResult {
            id: started,
            started,
            topics: vec![self.exercise.title.clone()],
            minutes: self.exercise.minutes.unwrap_or(0),
            secs: self.finished.unwrap_or(now).saturating_sub(started),
            tasks: self.results.clone(),
        }
    }
}

#[derive(Default)]
enum State {
    #[default]
    Menu,
    /// En öppnad fil, innan den börjar.
    Preview(Box<Exercise>),
    Running(Box<Run>),
}

#[derive(Default)]
pub(super) struct OwnUi {
    state: State,
    path: String,
    level: usize,
    seed: String,
    base: Base,
    error: Option<String>,
    exam_loaded: bool,
}

impl OwnUi {
    pub(super) fn exam_active(&self) -> bool {
        matches!(&self.state, State::Running(r) if r.exercise.exam && r.started.is_some() && r.finished.is_none())
    }

    pub(super) fn take_exam_loaded(&mut self) -> bool {
        std::mem::take(&mut self.exam_loaded)
    }

    /// Uppgiften som ligger i ritningen, för handledaren.
    pub(super) fn task(&self) -> Option<&Task> {
        match &self.state {
            State::Running(r) if r.shown && r.finished.is_none() => r.task(),
            _ => None,
        }
    }

    /// Något annat tar över ritningen (inte möjligt under ett prov).
    pub(super) fn leave(&mut self) {
        if !self.exam_active() {
            self.state = State::Menu;
        }
    }

    /// Ritningen ersattes inte.
    pub(super) fn cancel(&mut self) {
        if matches!(&self.state, State::Running(r) if r.started.is_none()) {
            self.state = State::Menu;
        }
    }

    /// Körs varje bild: ser när uppgiften kommit in i ritningen, rättar och håller tiden.
    pub(super) fn tick(&mut self, ctx: &egui::Context, topo: &Topology, progress: &mut Progress, now: u64) {
        let State::Running(r) = &mut self.state else {
            return;
        };
        if r.finished.is_some() {
            return;
        }
        if !r.shown && r.expected == *topo {
            r.shown = true;
            r.started.get_or_insert(now);
            self.exam_loaded = r.exercise.exam;
        }
        if r.shown && r.graded_for.as_ref() != Some(topo) {
            r.live.clear();
            r.note.clear();
            r.graded = r
                .task()
                .map_or_else(Vec::new, |t| uppdrag::grade(t, topo, &r.live));
            r.graded_for = Some(topo.clone());
        }
        if r.started.is_some() && r.remaining(now) == Some(0) {
            r.end(topo, now);
            r.note = tr("Tiden är ute.").into();
            if r.exercise.exam {
                exam::record(&mut progress.exams, r.result(now));
            }
        } else if r.started.is_some() && r.exercise.minutes.is_some() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    pub(super) fn probed(&mut self, results: Option<BTreeMap<usize, bool>>, stale: bool) {
        let State::Running(r) = &mut self.state else {
            return;
        };
        match results {
            None => r.note = tr("Nätet är inte byggt: bara ritningen rättas.").into(),
            Some(_) if stale => {
                r.note = tr("Det byggda nätet stämmer inte med ritningen. Bygg om och pröva igen.").into();
            }
            Some(x) => {
                r.note = if x.values().all(|v| *v) {
                    tr("Det byggda nätet håller med.").into()
                } else {
                    tr("Något stämmer inte i det byggda nätet.").into()
                };
                r.live = x;
                if let (Some(t), Some(topo)) = (r.exercise.tasks.get(r.index), &r.graded_for) {
                    r.graded = uppdrag::grade(t, topo, &r.live);
                }
            }
        }
    }

    fn open(&mut self, path: &str) {
        match Exercise::load(&PathBuf::from(path.trim())) {
            Ok(e) => {
                self.error = None;
                self.state = State::Preview(Box::new(e));
            }
            Err(e) => self.error = Some(format!("{e:#}")),
        }
    }

    fn generate(&mut self, topo: &Topology) -> Option<AcademyAction> {
        let level = Level::ALL[self.level.min(2)];
        let seed = match self.seed.trim() {
            "" => slump::random_seed(),
            s => match s.parse() {
                Ok(n) => n,
                Err(_) => {
                    self.error = Some(tr("Fröet ska vara ett tal.").into());
                    return None;
                }
            },
        };
        let g = match self.base {
            Base::BySeed => slump::generate(level, seed),
            Base::Own => slump::generate_on(level, seed, "", Some(topo)),
            Base::Template(id) => slump::generate_on(level, seed, id, None),
        };
        match g {
            Ok(g) => {
                self.error = None;
                let run = Run::new(g.exercise.clone(), Some(g), topo.clone());
                let t = run.expected.clone();
                self.state = State::Running(Box::new(run));
                Some(AcademyAction::StartExam(t))
            }
            Err(e) => {
                self.error = Some(format!("{e:#}"));
                None
            }
        }
    }

    pub(super) fn ui(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        progress: &mut Progress,
        editor: &mut Editor,
        now: u64,
    ) -> Option<AcademyAction> {
        let action = match &self.state {
            State::Menu => self.menu(ui, topo, editor),
            State::Preview(_) => self.preview(ui, topo),
            State::Running(_) => self.running(ui, topo, progress, now),
        };
        if let Some(e) = &self.error {
            ui.label(RichText::new(trl(e)).color(Color32::LIGHT_RED));
        }
        action
    }

    fn menu(&mut self, ui: &mut egui::Ui, topo: &Topology, editor: &mut Editor) -> Option<AcademyAction> {
        ui.heading(tr("Egna uppdrag och prov"));
        ui.label(tr(
            "Öppna en uppdragsfil (.natuppdrag), eller gör en egen i redigeraren.",
        ));
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.path)
                    .desired_width(340.0)
                    .hint_text(tr("Sökväg till filen")),
            );
            if ui.button(tr("Öppna")).clicked() {
                let p = self.path.clone();
                self.open(&p);
            }
        });
        if ui.button(tr("Uppdragsredigeraren…")).clicked() {
            editor.open = true;
        }
        ui.add_space(12.0);
        ui.separator();
        ui.heading(tr("Slumpa ett fel"));
        ui.label(tr(
            "Ett fungerande nät får ett eller flera fel. Målen rättas mot nätet, så alla sätt att \
             rätta räknas. Samma frö och svårighet ger samma uppdrag.",
        ));
        ui.horizontal(|ui| {
            for (i, l) in Level::ALL.iter().enumerate() {
                ui.radio_value(&mut self.level, i, tr(l.label()));
            }
        });
        ui.horizontal(|ui| {
            ui.label(tr("Nät"));
            let name = |b: Base| match b {
                Base::BySeed => tr("Mall som fröet väljer").to_string(),
                Base::Own => tr("Min ritning").to_string(),
                Base::Template(id) => trf(format!("Mallen {id}")),
            };
            egui::ComboBox::from_id_salt("slump_base")
                .width(200.0)
                .selected_text(name(self.base))
                .show_ui(ui, |ui| {
                    let all = [Base::BySeed, Base::Own]
                        .into_iter()
                        .chain(slump::BASES.iter().map(|id| Base::Template(id)));
                    for b in all {
                        ui.selectable_value(&mut self.base, b, name(b));
                    }
                });
        });
        ui.horizontal(|ui| {
            ui.label(tr("Frö"));
            ui.add(
                egui::TextEdit::singleline(&mut self.seed)
                    .desired_width(110.0)
                    .hint_text(tr("slumpas")),
            );
        });
        if ui.button(tr("Slumpa ett fel")).clicked() {
            return self.generate(topo);
        }
        None
    }

    fn preview(&mut self, ui: &mut egui::Ui, topo: &Topology) -> Option<AcademyAction> {
        let State::Preview(e) = &self.state else {
            return None;
        };
        ui.heading(trl(&e.title));
        ui.label(trl(&e.description));
        let mut facts = vec![trf(format!(
            "{} {}, {} poäng",
            e.tasks.len(),
            if e.tasks.len() == 1 {
                tr("uppgift")
            } else {
                tr("uppgifter")
            },
            e.max_points()
        ))];
        if let Some(m) = e.minutes {
            facts.push(trf(format!("{m} minuter")));
        }
        if e.exam {
            facts.push(tr("prov: inga ledtrådar, ingen AI och ingen felsökningshjälp").into());
        }
        ui.label(facts.join(", "));
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Det här körs om du bygger nätet")).strong());
        for c in uppdrag::contents(e) {
            ui.label(trl(&c));
        }
        ui.label(tr(
            "Filen kommer från någon annan. Bygg bara nätet om du litar på det.",
        ));
        let (mut start, mut back) = (false, false);
        ui.horizontal(|ui| {
            start = ui.button(tr("Börja")).clicked();
            back = ui.button(tr("Tillbaka")).clicked();
        });
        if back {
            self.state = State::Menu;
            return None;
        }
        if !start {
            return None;
        }
        let run = Run::new((**e).clone(), None, topo.clone());
        let t = run.expected.clone();
        self.state = State::Running(Box::new(run));
        Some(AcademyAction::StartExam(t))
    }

    fn running(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        progress: &mut Progress,
        now: u64,
    ) -> Option<AcademyAction> {
        let State::Running(r) = &mut self.state else {
            return None;
        };
        let mut action = None;
        let mut close = false;
        ui.heading(trl(&r.exercise.title));
        if r.finished.is_some() {
            let res = r.result(now);
            ui.label(trl(&r.note));
            ui.label(
                RichText::new(trf(format!(
                    "Klart: {} av {} poäng, {} av {} uppgifter lösta.",
                    res.score(),
                    res.max(),
                    res.solved(),
                    res.tasks.len()
                )))
                .strong(),
            );
            for t in &res.tasks {
                ui.label(trf(format!(
                    "{}: {}, {} av {} p",
                    t.kind,
                    t.outcome.label(),
                    t.points,
                    t.max
                )));
            }
            ui.horizontal(|ui| {
                if ui.button(tr("Återställ din ritning")).clicked() {
                    action = Some(AcademyAction::RestoreDrawing(r.before.clone()));
                }
                close = ui.button(tr("Klar")).clicked();
            });
        } else if !r.shown {
            ui.label(tr("Uppgiftens nät ligger inte i ritningen."));
            ui.horizontal(|ui| {
                if ui.button(tr("Ladda uppgiftens nät")).clicked() {
                    action = Some(AcademyAction::ExamTask(r.expected.clone()));
                }
                close = r.started.is_none() && ui.button(tr("Avbryt")).clicked();
            });
        }
        if r.finished.is_none() && r.started.is_some() {
            if let Some(left) = r.remaining(now) {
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
            }
            let many = r.exercise.tasks.len() > 1;
            let exam_mode = r.exercise.exam;
            if let Some(task) = r.exercise.tasks.get(r.index).filter(|_| r.shown) {
                if !r.exercise.description.is_empty() && r.index == 0 {
                    ui.label(trl(&r.exercise.description));
                }
                ui.add_space(4.0);
                let head = if many {
                    trf(format!(
                        "Uppgift {} av {}: {}",
                        r.index + 1,
                        r.exercise.tasks.len(),
                        task.title
                    ))
                } else {
                    trl(&task.title).into_owned()
                };
                ui.label(RichText::new(head).strong().size(15.0));
                ui.label(trl(&task.instructions));
                ui.label(RichText::new(trf(format!("Mål ({} p)", task.points))).strong());
                let solved = !exam_mode && uppdrag::passed(&r.graded);
                for (i, g) in task.goals.iter().enumerate() {
                    match r.graded.get(i).filter(|_| !exam_mode) {
                        Some(x) if x.ok => {
                            ui.label(RichText::new(trf(format!("Klart: {}", x.text))).color(GREEN))
                        }
                        Some(x) => ui
                            .label(trf(format!("Kvar: {}", x.text)))
                            .on_hover_text(trl(&x.why)),
                        None => ui.label(trl(&g.text())),
                    };
                }
                if solved {
                    ui.label(RichText::new(tr("Löst!")).color(GREEN).strong());
                }
                if !r.note.is_empty() {
                    ui.label(trl(&r.note));
                }
                if !exam_mode {
                    for (i, h) in task.hints.iter().take(r.hints).enumerate() {
                        ui.label(RichText::new(trf(format!("Ledtråd {}: {h}", i + 1))).italics());
                    }
                }
                let mut submit = false;
                ui.horizontal(|ui| {
                    if !exam_mode {
                        if r.hints < task.hints.len() && ui.button(tr("Ledtråd")).clicked() {
                            r.hints += 1;
                        }
                        if ui.button(tr("Pröva i det byggda nätet")).clicked() {
                            action = Some(AcademyAction::Probe(task.clone()));
                        }
                    }
                    if many || exam_mode {
                        submit = ui.button(tr("Lämna in uppgiften")).clicked();
                    }
                });
                if let Some(g) = r.facit.as_ref().filter(|_| !solved) {
                    if r.gave_up {
                        for (f, answer) in &g.faults {
                            ui.label(
                                RichText::new(format!("{}: {}", tr(f.label()), trl(answer)))
                                    .color(Color32::LIGHT_BLUE),
                            );
                        }
                        if ui.button(tr("Lägg in det fungerande nätet")).clicked() {
                            action = Some(AcademyAction::ExamTask(localized(g.base.clone())));
                        }
                    } else if ui.button(tr("Ge upp och visa lösningen")).clicked() {
                        r.gave_up = true;
                    }
                }
                if submit {
                    r.submit(topo, now);
                    if r.finished.is_some() {
                        if exam_mode {
                            exam::record(&mut progress.exams, r.result(now));
                        }
                    } else {
                        action = Some(AcademyAction::ExamTask(r.expected.clone()));
                    }
                }
            }
            ui.add_space(12.0);
            if r.confirm_abort {
                ui.horizontal(|ui| {
                    ui.label(tr("Avsluta nu? Det som inte är inlämnat rättas som det ser ut."));
                    if ui.button(tr("Ja, avsluta")).clicked() {
                        r.end(topo, now);
                        r.confirm_abort = false;
                        if exam_mode {
                            exam::record(&mut progress.exams, r.result(now));
                        }
                    }
                    if ui.button(tr("Nej, fortsätt")).clicked() {
                        r.confirm_abort = false;
                    }
                });
            } else if ui.button(tr("Avsluta")).clicked() {
                r.confirm_abort = true;
            }
        }
        if close {
            self.state = State::Menu;
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(o: &mut OwnUi, t: &Topology, p: &mut Progress, now: u64) {
        let ctx = egui::Context::default();
        let mut editor = Editor::default();
        ctx.begin_pass(egui::RawInput::default());
        o.tick(&ctx, t, p, now);
        egui::Window::new("t").show(&ctx, |ui| {
            o.ui(ui, t, p, &mut editor, now);
        });
        ctx.end_pass().textures_delta.clear();
    }

    fn exam_file() -> Exercise {
        let mut e = slump::generate(Level::Latt, 4).unwrap().exercise;
        e.exam = true;
        e.minutes = Some(1);
        e.tasks.push(e.tasks[0].clone());
        e
    }

    #[test]
    fn prov_lases_nar_natet_laggs_in_och_tiden_avslutar() {
        let mut o = OwnUi::default();
        let mut p = Progress::default();
        frame(&mut o, &Topology::default(), &mut p, 100);
        let run = Run::new(exam_file(), None, Topology::default());
        let start = run.expected.clone();
        o.state = State::Running(Box::new(run));
        // Ritningen är inte ersatt än: inget lås, och ett nej stänger provet.
        frame(&mut o, &Topology::default(), &mut p, 100);
        assert!(!o.exam_active() && o.task().is_none());
        frame(&mut o, &start, &mut p, 100);
        assert!(o.exam_active() && o.take_exam_loaded() && o.task().is_some());
        o.cancel();
        o.leave();
        assert!(o.exam_active(), "går inte att lämna");
        frame(&mut o, &start, &mut p, 161);
        assert!(!o.exam_active());
        assert_eq!(p.exams.len(), 1);
        assert_eq!((p.exams[0].score(), p.exams[0].max()), (0, 20));
    }

    #[test]
    fn inlamning_ger_poang_for_lost_uppgift() {
        let g = slump::generate(Level::Latt, 4).unwrap();
        let mut run = Run::new(exam_file(), None, Topology::default());
        run.shown = true;
        run.submit(&g.base, 1);
        assert_eq!(run.results[0].points, 10);
        run.shown = true;
        let broken = run.expected.clone();
        run.submit(&broken, 2);
        assert_eq!((run.results[1].points, run.finished), (0, Some(2)));
    }
}
