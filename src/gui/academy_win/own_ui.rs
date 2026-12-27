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
use crate::klassrum::{self, Evidence, Submission, TaskAnswer};
use crate::model::Topology;
use crate::slump::{self, Generated, Level};
use crate::uppdrag::{self, Aids, Exercise, Graded, Task};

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
    /// Svaren på den aktuella uppgiftens frågor.
    answers: Vec<String>,
    /// Det som lämnas in till läraren.
    handed: Vec<TaskAnswer>,
    /// Resultat från det byggda nätet och ritningen de gäller.
    evidence: Option<(Topology, Evidence)>,
    collecting: bool,
    attempt: u32,
    student: String,
    save_path: String,
    saved: String,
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
            answers: Vec::new(),
            handed: Vec::new(),
            evidence: None,
            collecting: false,
            attempt: 1,
            student: String::new(),
            save_path: dirs::home_dir()
                .unwrap_or_default()
                .join(format!("inlamning.{}", klassrum::EXTENSION))
                .display()
                .to_string(),
            saved: String::new(),
        }
    }

    /// Visas resultatet medan uppgiften pågår?
    fn blind(&self) -> bool {
        self.exercise.exam || self.exercise.hide_result || self.exercise.closed
    }

    /// Kan uppdraget lämnas in till en lärare? Inte slumpade fel.
    fn can_hand_in(&self) -> bool {
        self.facit.is_none()
    }

    fn submission(&self, now: u64) -> Submission {
        Submission {
            version: klassrum::VERSION,
            assignment: klassrum::Assignment {
                id: self.exercise.id.clone(),
                sha256: klassrum::assignment_hash(&self.exercise),
                title: self.exercise.title.clone(),
            },
            student: self.student.trim().to_string(),
            started: self.started.unwrap_or(now),
            finished: self.finished.unwrap_or(now),
            attempt: self.attempt,
            tasks: self.handed.clone(),
            sha256: String::new(),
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
        // Kopia: fälten ändras medan uppgiften läses.
        let Some(task) = self.task().cloned() else { return };
        let drawing = if self.shown {
            topo.clone()
        } else {
            task.start_topology()
        };
        let graded = uppdrag::grade_all(&task, &drawing, &self.live, &self.answers);
        let ok = self.shown && !self.exercise.closed && uppdrag::passed(&graded);
        let points = if self.shown && !self.exercise.closed {
            task.score(&graded, self.hints)
        } else {
            0
        };
        let max = task.max_points();
        let mut answers = std::mem::take(&mut self.answers);
        answers.resize(task.questions.len(), String::new());
        self.handed.push(TaskAnswer {
            hints: u32::try_from(self.hints).unwrap_or(0),
            answers,
            evidence: self
                .evidence
                .take()
                .filter(|(t, _)| *t == drawing)
                .map(|(_, e)| e)
                .unwrap_or_default(),
            results: if self.exercise.closed {
                Vec::new()
            } else {
                graded.iter().map(|g| g.ok).collect()
            },
            drawing,
        });
        self.collecting = false;
        self.results.push(TaskResult {
            kind: task.title.clone(),
            template: self.exercise.title.clone(),
            outcome: if ok {
                exam::Outcome::Solved
            } else {
                exam::Outcome::Skipped
            },
            points,
            max,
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

    /// Hjälpmedlen för det uppdrag som pågår.
    pub(super) fn aids(&self) -> Option<Aids> {
        match &self.state {
            State::Running(r) if r.started.is_some() && r.finished.is_none() => Some(r.exercise.allowed()),
            _ => None,
        }
    }

    /// Svaret på `AcademyAction::Collect` (`None` = nätet är inte byggt).
    pub(super) fn collected(&mut self, drawing: Topology, evidence: Option<Evidence>, stale: bool) {
        let State::Running(r) = &mut self.state else {
            return;
        };
        r.collecting = false;
        match evidence {
            None => r.note = tr("Nätet är inte byggt: inga resultat att ta med.").into(),
            Some(_) if stale => {
                r.note = tr("Det byggda nätet stämmer inte med ritningen. Bygg om och pröva igen.").into();
            }
            Some(e) => {
                r.note = trf(format!(
                    "{} resultat från det byggda nätet tas med i inlämningen.",
                    e.len()
                ));
                if !r.blind()
                    && let Some(t) = r.exercise.tasks.get(r.index)
                {
                    r.live = klassrum::live_results(t, &drawing, &e).0;
                    r.graded = uppdrag::grade_all(t, &drawing, &r.live, &r.answers);
                }
                r.evidence = Some((drawing, e));
            }
        }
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
            if r.started.is_none() && r.can_hand_in() {
                let used = progress
                    .klass_attempts
                    .entry(klassrum::assignment_hash(&r.exercise))
                    .or_default();
                *used += 1;
                r.attempt = *used;
            }
            r.started.get_or_insert(now);
            self.exam_loaded = r.exercise.exam;
        }
        if r.shown && r.graded_for.as_ref() != Some(topo) {
            r.live.clear();
            r.note.clear();
            r.graded = r
                .task()
                .map_or_else(Vec::new, |t| uppdrag::grade_all(t, topo, &r.live, &r.answers));
            r.graded_for = Some(topo.clone());
        }
        if r.started.is_some() && r.remaining(now) == Some(0) {
            r.end(topo, now);
            r.note = tr("Tiden är ute.").into();
            if r.exercise.exam && !r.exercise.closed {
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
                    r.graded = uppdrag::grade_all(t, topo, &r.live, &r.answers);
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
            State::Preview(_) => self.preview(ui, topo, progress),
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

    fn preview(&mut self, ui: &mut egui::Ui, topo: &Topology, progress: &Progress) -> Option<AcademyAction> {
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
            facts.push(tr("prov: inga ledtrådar och ingen AI").into());
        }
        let aids = e.allowed();
        for (on, what) in [
            (aids.troubleshoot, tr("felsökning")),
            (aids.packetflow, tr("paketvägen")),
            (aids.ai, tr("AI-assistenten")),
        ] {
            if on && e.exam {
                facts.push(trf(format!("tillåtet: {what}")));
            } else if !on && !e.exam {
                facts.push(trf(format!("inte tillåtet: {what}")));
            }
        }
        let used = progress
            .klass_attempts
            .get(&klassrum::assignment_hash(e))
            .copied()
            .unwrap_or(0);
        if let Some(a) = e.attempts {
            facts.push(trf(format!("försök {} av {a}", used + 1)));
        }
        ui.label(facts.join(", "));
        if e.closed {
            ui.label(tr(
                "Provet rättas av läraren. Spara inlämningen och lämna filen till läraren när du är klar.",
            ));
        }
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Det här körs om du bygger nätet")).strong());
        for c in uppdrag::contents(e) {
            ui.label(trl(&c));
        }
        ui.label(tr(
            "Filen kommer från någon annan. Bygg bara nätet om du litar på det.",
        ));
        let left = e.attempts.is_none_or(|a| used < a);
        if !left {
            ui.label(
                RichText::new(tr("Alla försök är använda på den här datorn.")).color(Color32::LIGHT_RED),
            );
        }
        let (mut start, mut back) = (false, false);
        ui.horizontal(|ui| {
            start = ui.add_enabled(left, egui::Button::new(tr("Börja"))).clicked();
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
            if r.exercise.closed {
                ui.label(RichText::new(tr("Klart. Läraren rättar provet.")).strong());
            } else {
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
            }
            if r.exercise.hide_result && !r.exercise.closed {
                for (task, answer) in r.exercise.tasks.iter().zip(&r.handed) {
                    let texts = task.goals.iter().map(uppdrag::Check::text);
                    let texts = texts.chain(task.questions.iter().map(|q| q.text.clone()));
                    for (text, ok) in texts.zip(&answer.results) {
                        if *ok {
                            ui.label(RichText::new(trf(format!("Klart: {text}"))).color(GREEN));
                        } else {
                            ui.label(trf(format!("Kvar: {text}")));
                        }
                    }
                }
            }
            if r.can_hand_in() {
                hand_in(ui, r, now);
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
            let blind = r.blind();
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
                ui.label(RichText::new(trf(format!("Mål ({} p)", task.max_points()))).strong());
                let solved = !blind && uppdrag::passed(&r.graded);
                for (i, g) in task.goals.iter().enumerate() {
                    match r.graded.get(i).filter(|_| !blind) {
                        Some(x) if x.ok => {
                            ui.label(RichText::new(trf(format!("Klart: {}", x.text))).color(GREEN))
                        }
                        Some(x) => ui
                            .label(trf(format!("Kvar: {}", x.text)))
                            .on_hover_text(trl(&x.why)),
                        None => ui.label(trl(&g.text())),
                    };
                }
                let changed = questions(ui, task, &mut r.answers);
                if changed {
                    r.graded_for = None;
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
                ui.horizontal_wrapped(|ui| {
                    if !exam_mode && r.hints < task.hints.len() {
                        let cost = task.hint_costs.get(r.hints).copied().unwrap_or(0);
                        let label = if cost > 0 {
                            trf(format!("Ledtråd (kostar {cost} p)"))
                        } else {
                            tr("Ledtråd").to_string()
                        };
                        if ui.button(label).clicked() {
                            r.hints += 1;
                        }
                    }
                    if !blind && ui.button(tr("Pröva i det byggda nätet")).clicked() {
                        action = Some(AcademyAction::Probe(Box::new(task.clone())));
                    }
                    if r.facit.is_none()
                        && ui
                            .add_enabled(!r.collecting, egui::Button::new(tr("Ta med det byggda nätet")))
                            .on_hover_text(tr(
                                "Prövar det byggda nätet och lägger resultaten i inlämningen. \
                                 De kommer från din dator.",
                            ))
                            .clicked()
                    {
                        r.collecting = true;
                        r.note = tr("Prövar det byggda nätet…").into();
                        action = Some(AcademyAction::Collect(topo.clone()));
                    }
                    if many || r.facit.is_none() {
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
                        if exam_mode && !r.exercise.closed {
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
                        if exam_mode && !r.exercise.closed {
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

/// Frågorna att svara på. Sant om något svar ändrades.
fn questions(ui: &mut egui::Ui, task: &Task, answers: &mut Vec<String>) -> bool {
    answers.resize(task.questions.len(), String::new());
    let mut changed = false;
    for (i, q) in task.questions.iter().enumerate() {
        ui.label(trf(format!("Fråga {} ({} p): {}", i + 1, q.points, q.text)));
        if q.options.is_empty() {
            changed |= ui
                .add(
                    egui::TextEdit::singleline(&mut answers[i])
                        .desired_width(220.0)
                        .char_limit(uppdrag::MAX_ANSWER)
                        .hint_text(tr("Ditt svar")),
                )
                .changed();
        } else {
            for o in &q.options {
                changed |= ui
                    .radio_value(&mut answers[i], o.clone(), trl(o).into_owned())
                    .changed();
            }
        }
    }
    changed
}

/// Spara inlämningen till läraren.
fn hand_in(ui: &mut egui::Ui, r: &mut Run, now: u64) {
    ui.add_space(8.0);
    ui.label(RichText::new(tr("Inlämning till läraren")).strong());
    ui.horizontal(|ui| {
        ui.label(tr("Ditt namn (får utelämnas)"));
        ui.add(
            egui::TextEdit::singleline(&mut r.student)
                .desired_width(200.0)
                .char_limit(klassrum::MAX_NAME),
        );
    });
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut r.save_path).desired_width(300.0));
        if ui.button(tr("Spara inlämningen")).clicked() {
            let path = PathBuf::from(r.save_path.trim());
            r.saved = match r.submission(now).save(&path) {
                Ok(()) => trf(format!("Sparat: {}", path.display())),
                Err(e) => trf(format!("Kunde inte spara: {e:#}")),
            };
        }
    });
    if !r.saved.is_empty() {
        ui.label(trl(&r.saved));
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

    #[test]
    fn provfilen_lamnas_in_och_rattas_av_lararen() {
        let teacher = crate::klassrum::exempel::all().remove(1).1;
        let student = teacher.student_version();
        let mut o = OwnUi::default();
        let mut p = Progress::default();
        let run = Run::new(student.clone(), None, Topology::default());
        let start = run.expected.clone();
        o.state = State::Running(Box::new(run));
        frame(&mut o, &start, &mut p, 100);
        assert!(o.exam_active());
        assert!(!o.aids().unwrap().ai);
        let facit = teacher.tasks[0].facit.clone().unwrap();
        frame(&mut o, &facit, &mut p, 110);
        let State::Running(r) = &mut o.state else {
            panic!("pågår");
        };
        r.answers = vec!["En router".into()];
        r.submit(&facit, 130);
        assert!(r.finished.is_some() && p.exams.is_empty());
        r.student = "Kim".into();
        let s = r.submission(130);
        assert_eq!(s.assignment.sha256, klassrum::assignment_hash(&teacher));
        assert_eq!((s.attempt, s.tasks[0].results.len()), (1, 0));
        let grade = klassrum::grade(&teacher, &s);
        assert_eq!(grade[0].score, grade[0].max);
        frame(&mut o, &facit, &mut p, 140);
        assert_eq!(p.klass_attempts.values().copied().collect::<Vec<_>>(), [1]);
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
