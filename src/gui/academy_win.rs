//! Fönstret "Nätlabb Academy": kurser, lektioner, uppgifter och felsökningsuppdrag.
//!
//! Fönstret ändrar aldrig ritningen själv. `ui` returnerar en `AcademyAction` som appen utför:
//!
//! - `LoadLesson(topo, lesson_id)`: fråga "Ersätt nuvarande ritning?" och ersätt sedan ritningen med `topo`.
//!   Säger användaren nej: kalla `cancel_load()`.
//! - `StartScenario(s)`: samma sak men med `s.broken`. Fönstret håller själv reda på uppdraget.
//! - `CheckNow`: läs av det byggda nätet (om det är byggt) och skicka `Some(&live)` till nästa `ui`.
//!   Fönstret har redan kontrollerat ritningen med det den hade.
//! - `RunLivePing { from, to }`: kör ping från `from` till `to` (nodnamn) i det byggda nätet som root
//!   och svara med `set_ping_result(from, to, lyckades)`.
//! - `ShowSolution(lesson_id, task_id)`: fönstret visar lösningstexten själv. Appen kan dessutom
//!   (efter bekräftelse) göra lösningen på ritningen med `academy::apply_solution(&mut topo, task)`
//!   för uppgiften i `AcademyWindow::course_list()`. För `lesson_id == "~free"` (ett slumpuppdrag) är
//!   lösningen det fungerande nätet, `AcademyWindow::scenario().base`.
//!
//! Kontrollen sker automatiskt en kort stund efter varje ändring i ritningen, och med Kontrollera.

use crate::gui::localized;
use crate::i18n::{tr, trf, trl};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use eframe::egui::{self, Color32, RichText, Sense, Stroke, vec2};

use crate::academy::{self, Course, Goal, GoalStatus, Lesson, Progress, Task};
use crate::assistant::tutor::Exercise;
use crate::company;
use crate::inspect::LiveState;
use crate::model::Topology;
use crate::scenario::{self, FaultKind, Scenario, Solved};
use crate::templates;

/// Det fönstret ber appen göra.
#[derive(Clone, Debug, PartialEq)]
pub enum AcademyAction {
    LoadLesson(Topology, String),
    StartScenario(Box<Scenario>),
    CheckNow,
    /// Ett annat levande mål (`academy::live_check`); svaret ges till `set_check_result`.
    RunLiveCheck(academy::Goal),
    RunLivePing {
        from: String,
        to: String,
    },
    ShowSolution(String, String),
    /// Provets första uppdrag: ersätt ritningen efter den vanliga frågan.
    StartExam(Topology),
    /// Nästa uppdrag i provet: ritningen är redan provets, så ingen fråga.
    ExamTask(Topology),
    /// Lägg tillbaka ritningen som fanns före provet (efter den vanliga frågan).
    RestoreDrawing(Topology),
    /// Pröva uppgiftens mål i det byggda nätet och svara med `set_probe_results`.
    Probe(Box<crate::uppdrag::Task>),
    /// Pröva ett allmänt urval i det byggda nätet för inlämningen och svara med `set_evidence`.
    Collect(Topology),
    /// Visa ett nät (en elevs ritning eller facit) efter den vanliga frågan.
    ShowDrawing(Topology),
}

/// Id för ett uppdrag som användaren skapat själv (inte en lektion).
pub const FREE: &str = "~free";

mod editor;
mod exam_ui;
mod klassrum_ui;
mod own_ui;
use editor::Editor;
use exam_ui::ExamUi;
use klassrum_ui::Klassrum;
use own_ui::OwnUi;

/// Sidan för egna uppdrag, prov och slumpade fel (inte en lektion).
pub const OWN: &str = "~egna";

impl AcademyWindow {
    /// Pågår ett prov? Då ska felsökningshjälp, filer och mallar vara stängda.
    pub fn exam_active(&self) -> bool {
        self.exam.active() || self.own.exam_active()
    }

    /// Sant en gång när ett nytt provuppdrag har kommit in i ritningen (appen tömmer då
    /// ångra-listan, så att den inte går att backa till ett annat nät).
    pub fn take_exam_loaded(&mut self) -> bool {
        self.exam.take_loaded() | self.own.take_exam_loaded()
    }

    /// Svaret på `AcademyAction::Probe`: `None` = nätet är inte byggt. `stale` = det byggda
    /// nätet är inte det i ritningen.
    pub fn set_probe_results(&mut self, results: Option<BTreeMap<usize, bool>>, stale: bool) {
        self.own.probed(results, stale);
    }

    /// Hjälpmedlen som gäller just nu: allt, om inget uppdrag eller prov säger annat.
    pub fn aids(&self) -> crate::uppdrag::Aids {
        if self.exam.active() {
            return Default::default();
        }
        self.own.aids().unwrap_or(crate::uppdrag::Aids::ALL)
    }

    /// Svaret på `AcademyAction::Collect`.
    pub fn set_evidence(
        &mut self,
        drawing: Topology,
        evidence: Option<crate::klassrum::Evidence>,
        stale: bool,
    ) {
        self.own.collected(drawing, evidence, stale);
    }

    /// Öppnar fönstret för läraren.
    pub fn open_klassrum(&mut self) {
        self.klassrum.open = true;
    }

    /// Öppnar fönstret på egna uppdrag och slumpade fel.
    pub fn open_own(&mut self) {
        self.selected = Some(OWN.to_string());
        self.open = true;
        self.exam.leave();
    }
}

const GREEN: Color32 = Color32::from_rgb(60, 170, 90);

pub struct AcademyWindow {
    pub open: bool,
    courses: Vec<Course>,
    /// Vald lektion (`FREE` för ett eget uppdrag).
    selected: Option<String>,
    /// Lektionen vars ritning ligger i appen just nu.
    loaded: Option<String>,
    statuses: BTreeMap<String, GoalStatus>,
    pings: BTreeMap<String, bool>,
    pending_pings: Vec<(String, String)>,
    pending_checks: Vec<academy::Goal>,
    answers: BTreeMap<String, String>,
    quiz_feedback: BTreeMap<String, bool>,
    hints_open: BTreeSet<String>,
    solution_open: BTreeSet<String>,
    /// Pågående uppdrag och vilken lektion det hör till.
    scen: Option<(String, Scenario)>,
    scen_hints: usize,
    scen_gave_up: bool,
    scen_status: Option<Solved>,
    free_template: usize,
    free_kind: Option<FaultKind>,
    free_msg: Option<String>,
    last_topo: Option<Topology>,
    dirty_at: Option<f64>,
    exam: ExamUi,
    own: OwnUi,
    editor: Editor,
    klassrum: Klassrum,
}

impl Default for AcademyWindow {
    fn default() -> Self {
        AcademyWindow::new()
    }
}

fn status_dot(ui: &mut egui::Ui, done: bool) {
    let (r, _) = ui.allocate_exact_size(vec2(18.0, 18.0), Sense::hover());
    let c = r.center();
    let p = ui.painter();
    if done {
        p.circle_filled(c, 8.0, GREEN);
        let s = Stroke::new(2.0, Color32::WHITE);
        p.line_segment([c + vec2(-3.5, 0.5), c + vec2(-1.0, 3.0)], s);
        p.line_segment([c + vec2(-1.0, 3.0), c + vec2(4.0, -3.0)], s);
    } else {
        p.circle_stroke(c, 8.0, Stroke::new(1.5, Color32::GRAY));
    }
}

impl AcademyWindow {
    pub fn new() -> Self {
        AcademyWindow {
            open: false,
            courses: academy::courses(),
            selected: None,
            loaded: None,
            statuses: BTreeMap::new(),
            pings: BTreeMap::new(),
            pending_pings: Vec::new(),
            pending_checks: Vec::new(),
            answers: BTreeMap::new(),
            quiz_feedback: BTreeMap::new(),
            hints_open: BTreeSet::new(),
            solution_open: BTreeSet::new(),
            scen: None,
            scen_hints: 0,
            scen_gave_up: false,
            scen_status: None,
            free_template: 0,
            free_kind: None,
            free_msg: None,
            last_topo: None,
            dirty_at: None,
            exam: ExamUi::default(),
            own: OwnUi::default(),
            editor: Editor::default(),
            klassrum: Klassrum::default(),
        }
    }

    pub fn course_list(&self) -> &[Course] {
        &self.courses
    }

    /// Uppdraget som pågår, om något.
    pub fn scenario(&self) -> Option<&Scenario> {
        self.scen.as_ref().map(|(_, s)| s)
    }

    /// Det handledaren rättar: pågående uppdrag, annars den laddade lektionen.
    pub fn exercise(&self) -> Exercise {
        if let Some(task) = self.own.task() {
            return Exercise::Custom(Box::new(task.clone()));
        }
        if let Some((_, s)) = &self.scen {
            return Exercise::Scenario(Box::new(s.clone()));
        }
        let Some(loaded) = &self.loaded else {
            return Exercise::Free;
        };
        // I "Bygg företagsnätet" följer ritningen med till nästa steg.
        let id = self
            .selected
            .as_ref()
            .filter(|s| self.applies(s))
            .unwrap_or(loaded);
        Exercise::lesson(id).unwrap_or_default()
    }

    pub fn pings(&self) -> &BTreeMap<String, bool> {
        &self.pings
    }

    /// Svar från `RunLivePing`.
    pub fn set_ping_result(&mut self, from: &str, to: &str, ok: bool) {
        self.pings.insert(academy::ping_key(from, to), ok);
        self.dirty_at = Some(0.0);
    }

    /// Svar från `RunLiveCheck`.
    pub fn set_check_result(&mut self, key: String, ok: bool) {
        self.pings.insert(key, ok);
        self.dirty_at = Some(0.0);
    }

    /// Avläsningen av det byggda nätet (efter `CheckNow`) är klar: kontrollera om med den och
    /// köa de pingar som uppgifterna i vald lektion behöver.
    pub fn live_ready(&mut self, progress: &Progress) {
        if let Some(l) = self.selected.as_deref().and_then(|id| self.lesson(id)) {
            let mut need = Vec::new();
            let mut checks = Vec::new();
            for t in l.tasks.iter().filter(|t| !progress.is_done(&t.id)) {
                academy::pings_needed(&t.goal, &mut need);
                academy::live_needed(&t.goal, &mut checks);
            }
            need.dedup();
            self.pending_pings = need;
            self.pending_checks = checks;
        }
        self.dirty_at = Some(0.0);
    }

    /// Användaren ersatte inte ritningen: lektionen ligger inte i appen.
    pub fn cancel_load(&mut self) {
        self.loaded = None;
        self.scen = None;
        self.exam.cancel();
        self.own.cancel();
    }

    /// Öppnar fönstret på en viss lektion.
    pub fn select_lesson(&mut self, id: &str) {
        self.selected = Some(id.to_string());
        self.open = true;
        self.exam.leave();
    }

    fn lesson(&self, id: &str) -> Option<&Lesson> {
        self.courses.iter().flat_map(|c| &c.lessons).find(|l| l.id == id)
    }

    /// Gäller lektionens uppgifter ritningen i appen? I scenariot "Bygg företagsnätet" följer
    /// ritningen med mellan stegen.
    fn applies(&self, lesson_id: &str) -> bool {
        self.loaded
            .as_deref()
            .is_some_and(|l| l == lesson_id || (company::is_step(l) && company::is_step(lesson_id)))
    }

    /// Kontrollerar vald lektion (om dess ritning är den som ligger i appen) och uppdraget.
    fn recheck(&mut self, topo: &Topology, progress: &mut Progress, live: Option<&LiveState>) {
        if let Some(sel) = self.selected.clone() {
            let applies = self.applies(&sel);
            if let Some(l) = self.lesson(&sel) {
                let quiz_only = l.tasks.iter().all(|t| matches!(t.goal, Goal::SubnetQuiz { .. }));
                if applies || quiz_only {
                    let before = progress.lesson_counts(l).0;
                    let st = academy::check_lesson(l, topo, live, &self.pings, progress);
                    // Steg för steg: kom ihåg nätet när det går framåt.
                    if company::is_step(&sel)
                        && progress.lesson_counts(l).0 > before
                        && let Ok(json) = topo.to_json()
                    {
                        progress.network = json;
                    }
                    self.statuses.extend(st);
                }
            }
        }
        progress.refresh_unlocks(&self.courses);
        if let Some((_, s)) = &self.scen {
            self.scen_status = Some(scenario::check_solved(s, topo));
        }
    }

    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        topo: &Topology,
        progress: &mut Progress,
        live: Option<&LiveState>,
    ) -> Option<AcademyAction> {
        // Provet rättas och tiden går även när fönstret är stängt.
        self.exam.tick(ctx, topo, progress, unix_now());
        self.own.tick(ctx, topo, progress, unix_now());
        // Redigeraren visar ledtrådar och mål: den finns inte under ett prov.
        if !self.exam_active()
            && let Some(a) = self.editor.ui(ctx, topo)
        {
            return Some(a);
        }
        // Lärarens fönster har facit: inte heller det under ett prov.
        if !self.exam_active()
            && let Some(a) = self.klassrum.ui(ctx, &mut self.editor)
        {
            return Some(a);
        }
        if !self.open {
            return None;
        }
        // Automatisk kontroll en kort stund efter varje ändring i ritningen.
        let now = ctx.input(|i| i.time);
        if self.last_topo.as_ref() != Some(topo) {
            self.last_topo = Some(topo.clone());
            self.dirty_at = Some(now);
        }
        match self.dirty_at {
            Some(t0) if now - t0 >= 0.4 => {
                self.dirty_at = None;
                self.recheck(topo, progress, live);
            }
            Some(_) => ctx.request_repaint_after(Duration::from_millis(450)),
            None => {}
        }

        let courses = std::mem::take(&mut self.courses);
        let mut action: Option<AcademyAction> = None;
        let mut open = self.open;
        let max_h = (ctx.content_rect().height() - 140.0).max(200.0);
        egui::Window::new(tr("Nätlabb Academy"))
            .default_pos(egui::pos2(240.0, 100.0))
            .open(&mut open)
            .collapsible(false)
            .default_size([860.0, 560.0])
            .show(ctx, |ui| {
                // Under provet finns varken lektioner, ledtrådar eller lösningar att nå.
                if self.exam.visible() {
                    egui::ScrollArea::vertical()
                        .id_salt("acad_exam")
                        .auto_shrink([false, false])
                        .max_height(max_h)
                        .show(ui, |ui| {
                            action = self.exam.ui(ui, topo, progress, unix_now());
                        });
                    // Lektionens ritning ligger inte kvar när provet har tagit över.
                    if matches!(action, Some(AcademyAction::StartExam(_))) {
                        self.loaded = None;
                        self.scen = None;
                        self.own.leave();
                    }
                    return;
                }
                if self.own.exam_active() {
                    egui::ScrollArea::vertical()
                        .id_salt("acad_own_exam")
                        .auto_shrink([false, false])
                        .max_height(max_h)
                        .show(ui, |ui| {
                            action = self.own.ui(ui, topo, progress, &mut self.editor, unix_now());
                        });
                    return;
                }
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(240.0);
                        egui::ScrollArea::vertical()
                            .id_salt("acad_left")
                            .max_height(max_h)
                            .show(ui, |ui| {
                                if ui.button(tr("Gör ett prov…")).clicked() {
                                    self.exam.open_setup();
                                }
                                if ui.button(tr("Egna uppdrag och slumpade fel")).clicked() {
                                    self.selected = Some(OWN.to_string());
                                }
                                ui.add_space(6.0);
                                self.left(ui, &courses, progress);
                                if let Some(a) = self.free_panel(ui) {
                                    action = Some(a);
                                }
                            });
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("acad_right")
                            .auto_shrink([false, false])
                            .max_height(max_h)
                            .show(ui, |ui| {
                                if let Some(a) = self.right(ui, &courses, topo, progress, live) {
                                    action = Some(a);
                                }
                            });
                    });
                });
            });
        self.courses = courses;
        self.open = open;

        // Kommandon som en knapp skickade, och pingar som väntar.
        if action.is_none()
            && let Some((from, to)) = self.pending_pings.pop()
        {
            action = Some(AcademyAction::RunLivePing { from, to });
            ctx.request_repaint();
        }
        if action.is_none()
            && let Some(goal) = self.pending_checks.pop()
        {
            action = Some(AcademyAction::RunLiveCheck(goal));
            ctx.request_repaint();
        }
        action
    }

    // ------------------------------------------------------------ vänster

    fn left(&mut self, ui: &mut egui::Ui, courses: &[Course], progress: &Progress) {
        for c in courses {
            let title = if c.coming_soon {
                RichText::new(trl(&c.title)).strong().weak()
            } else {
                RichText::new(trl(&c.title)).strong()
            };
            ui.label(title);
            if c.coming_soon {
                ui.label(RichText::new(tr("kommer senare")).italics().weak());
            } else {
                ui.add(
                    egui::ProgressBar::new(progress.course_fraction(c))
                        .desired_width(210.0)
                        .text(format!(
                            "{} %",
                            (progress.course_fraction(c) * 100.0).round() as u32
                        )),
                );
            }
            for (i, l) in c.lessons.iter().enumerate() {
                if progress.lesson_unlocked(c, i) {
                    let (d, n) = progress.lesson_counts(l);
                    let label = format!("{}  ({d}/{n})", trl(&l.title));
                    let sel = self.selected.as_deref() == Some(l.id.as_str());
                    if ui.selectable_label(sel, label).clicked() {
                        self.selected = Some(l.id.clone());
                    }
                } else {
                    let why = if c.coming_soon {
                        tr("kommer senare")
                    } else {
                        tr("låst")
                    };
                    ui.label(RichText::new(format!("{}  ({why})", trl(&l.title))).weak());
                }
            }
            ui.add_space(8.0);
        }
    }

    /// Skapa ett eget felsökningsuppdrag av en mall.
    fn free_panel(&mut self, ui: &mut egui::Ui) -> Option<AcademyAction> {
        let mut action = None;
        ui.separator();
        ui.label(RichText::new(tr("Slumpat uppdrag")).strong());
        let tpls = templates::all();
        self.free_template = self.free_template.min(tpls.len().saturating_sub(1));
        egui::ComboBox::from_id_salt("acad_tpl")
            .width(210.0)
            .selected_text(tpls.get(self.free_template).map(|t| tr(t.title)).unwrap_or("-"))
            .show_ui(ui, |ui| {
                for (i, t) in tpls.iter().enumerate() {
                    ui.selectable_value(&mut self.free_template, i, tr(t.title));
                }
            });
        egui::ComboBox::from_id_salt("acad_kind")
            .width(210.0)
            .selected_text(
                self.free_kind
                    .map(|k| tr(k.label()))
                    .unwrap_or(tr("Valfritt fel")),
            )
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.free_kind, None, tr("Valfritt fel"));
                for k in FaultKind::ALL {
                    ui.selectable_value(&mut self.free_kind, Some(k), tr(k.label()));
                }
            });
        if ui.button(tr("Skapa uppdrag")).clicked()
            && let Some(tpl) = tpls.get(self.free_template)
        {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1);
            match scenario::generate(&(tpl.build)(), self.free_kind, seed) {
                Ok(s) => {
                    self.free_msg = None;
                    let s = localized_scenario(s);
                    self.begin_scenario(FREE, &s);
                    action = Some(AcademyAction::StartScenario(Box::new(s)));
                }
                Err(e) => self.free_msg = Some(e.to_string()),
            }
        }
        if let Some(m) = &self.free_msg {
            ui.label(RichText::new(trl(m)).color(Color32::LIGHT_RED));
        }
        action
    }

    fn begin_scenario(&mut self, lesson_id: &str, s: &Scenario) {
        self.own.leave();
        self.scen = Some((lesson_id.to_string(), s.clone()));
        self.scen_hints = 0;
        self.scen_gave_up = false;
        self.scen_status = None;
        self.loaded = Some(lesson_id.to_string());
        self.selected = Some(lesson_id.to_string());
        self.dirty_at = Some(0.0);
    }

    // ------------------------------------------------------------ höger

    fn right(
        &mut self,
        ui: &mut egui::Ui,
        courses: &[Course],
        topo: &Topology,
        progress: &mut Progress,
        live: Option<&LiveState>,
    ) -> Option<AcademyAction> {
        let mut action = None;
        let Some(sel) = self.selected.clone() else {
            ui.heading(tr("Välkommen till Nätlabb Academy"));
            ui.label(tr("Välj en lektion till vänster. Varje lektion börjar med en kort förklaring och några uppgifter. Programmet kontrollerar själv när en uppgift är löst."));
            return None;
        };
        if sel == OWN {
            let a = self.own.ui(ui, topo, progress, &mut self.editor, unix_now());
            // Uppdraget tar över ritningen: lektionen ligger inte kvar.
            if matches!(a, Some(AcademyAction::StartExam(_))) {
                self.loaded = None;
                self.scen = None;
            }
            return a;
        }
        if sel == FREE {
            ui.heading(tr("Slumpat felsökningsuppdrag"));
            if self.scen.as_ref().is_some_and(|(id, _)| id == FREE) {
                if let Some(a) = self.scenario_panel(ui, FREE, "scenario") {
                    action = Some(a);
                }
            } else {
                ui.label(tr("Skapa ett uppdrag till vänster."));
            }
            return action;
        }
        let Some(lesson) = courses.iter().flat_map(|c| &c.lessons).find(|l| l.id == sel) else {
            ui.label(tr("Lektionen finns inte."));
            return None;
        };
        ui.heading(trl(&lesson.title));
        ui.label(trl(&lesson.intro));
        ui.add_space(6.0);
        let scen = lesson.scenario();
        let is_loaded = self.applies(&lesson.id);
        let step = company::is_step(&lesson.id);
        let load_text = match (step, is_loaded) {
            (false, _) => tr("Ladda övningen i ritningen"),
            (true, false) => tr("Ladda steget i ritningen"),
            (true, true) => tr("Börja om från det här steget"),
        };
        ui.horizontal_wrapped(|ui| {
            if let Some(s) = &scen {
                if ui
                    .button(tr("Starta uppdraget"))
                    .on_hover_text(tr("Ritar nätet med felet."))
                    .clicked()
                {
                    let s = localized_scenario(s.clone());
                    self.begin_scenario(&lesson.id, &s);
                    action = Some(AcademyAction::StartScenario(Box::new(s)));
                }
            } else if !lesson
                .tasks
                .iter()
                .all(|t| matches!(t.goal, Goal::SubnetQuiz { .. }))
                && ui.button(load_text).clicked()
            {
                self.own.leave();
                self.loaded = Some(lesson.id.clone());
                self.scen = None;
                self.dirty_at = Some(0.0);
                action = Some(AcademyAction::LoadLesson(
                    localized(lesson.start_topology()),
                    lesson.id.clone(),
                ));
            }
            if step && !is_loaded {
                if !topo.nodes.is_empty()
                    && ui
                        .button(tr("Fortsätt med ritningen som finns"))
                        .on_hover_text(tr("Kontrollerar stegen mot ritningen, utan att ersätta den."))
                        .clicked()
                {
                    self.own.leave();
                    self.loaded = Some(lesson.id.clone());
                    self.scen = None;
                    self.dirty_at = Some(0.0);
                }
                if !progress.network.is_empty()
                    && ui
                        .button(tr("Hämta det sparade företagsnätet"))
                        .on_hover_text(tr("Nätet som det såg ut när du senast klarade en uppgift."))
                        .clicked()
                    && let Ok(t) = Topology::from_json(&progress.network)
                {
                    self.own.leave();
                    self.loaded = Some(lesson.id.clone());
                    self.scen = None;
                    self.dirty_at = Some(0.0);
                    action = Some(AcademyAction::LoadLesson(t, lesson.id.clone()));
                }
            }
            if ui.button(tr("Kontrollera")).clicked() {
                self.recheck(topo, progress, live);
                if live.is_some() {
                    let mut need = Vec::new();
                    let mut checks = Vec::new();
                    for t in lesson.tasks.iter().filter(|t| !progress.is_done(&t.id)) {
                        academy::pings_needed(&t.goal, &mut need);
                        academy::live_needed(&t.goal, &mut checks);
                    }
                    need.dedup();
                    self.pending_pings = need;
                    self.pending_checks = checks;
                }
                if action.is_none() {
                    action = Some(AcademyAction::CheckNow);
                }
            }
        });
        if !is_loaded
            && lesson
                .tasks
                .iter()
                .any(|t| !matches!(t.goal, Goal::SubnetQuiz { .. }))
        {
            ui.label(
                RichText::new(tr(
                    "Ladda övningen först så att uppgifterna kan kontrolleras mot ritningen.",
                ))
                .weak(),
            );
        }
        ui.add_space(6.0);
        if scen.is_some() && self.scen.as_ref().is_some_and(|(id, _)| *id == lesson.id) {
            let tid = lesson.tasks.first().map(|t| t.id.clone()).unwrap_or_default();
            if let Some(a) = self.scenario_panel(ui, &lesson.id, &tid) {
                action = Some(a);
            }
            ui.add_space(6.0);
        }
        ui.separator();
        for t in &lesson.tasks {
            if let Some(a) = self.task_row(ui, lesson, t, progress) {
                action = Some(a);
            }
            ui.add_space(4.0);
        }
        if step && progress.lesson_complete(lesson) {
            let next = courses
                .iter()
                .find(|c| c.id == company::ID)
                .and_then(|c| c.lessons.iter().skip_while(|l| l.id != lesson.id).nth(1));
            match next {
                Some(n) => {
                    ui.label(
                        RichText::new(tr("Steget är klart. Bygg vidare på samma ritning.")).color(GREEN),
                    );
                    if ui.button(tr("Gå till nästa steg")).clicked() {
                        self.selected = Some(n.id.clone());
                        self.dirty_at = Some(0.0);
                    }
                }
                None => {
                    ui.label(RichText::new(tr("Företagsnätet är klart.")).color(GREEN));
                }
            }
        }
        action
    }

    fn task_row(
        &mut self,
        ui: &mut egui::Ui,
        lesson: &Lesson,
        t: &Task,
        progress: &mut Progress,
    ) -> Option<AcademyAction> {
        let mut action = None;
        let done = progress.is_done(&t.id);
        ui.horizontal_top(|ui| {
            status_dot(ui, done);
            ui.vertical(|ui| {
                ui.label(RichText::new(trl(&t.text)).strong());
                if !done
                    && !matches!(t.goal, Goal::SubnetQuiz { .. })
                    && let Some(GoalStatus::NotYet(why)) = self.statuses.get(&t.id)
                    && self.applies(&lesson.id)
                {
                    ui.label(RichText::new(trl(why)).small().weak());
                }
                if !done && matches!(self.statuses.get(&t.id), Some(GoalStatus::NeedsLive)) {
                    ui.label(
                        RichText::new(tr("Kontrolleras i det byggda nätet: tryck på Kontrollera."))
                            .small()
                            .weak(),
                    );
                }
                if let Goal::SubnetQuiz { .. } = &t.goal
                    && !done
                {
                    ui.horizontal(|ui| {
                        let a = self.answers.entry(t.id.clone()).or_default();
                        let r = ui.add(
                            egui::TextEdit::singleline(a)
                                .desired_width(160.0)
                                .hint_text(tr("ditt svar")),
                        );
                        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if ui.button(tr("Svara")).clicked() || enter {
                            let ans = a.clone();
                            let ok = progress.answer_quiz(t, &ans);
                            self.quiz_feedback.insert(t.id.clone(), ok);
                            if ok {
                                progress.refresh_unlocks(&self.courses);
                            }
                        }
                    });
                    if self.quiz_feedback.get(&t.id) == Some(&false) {
                        ui.label(
                            RichText::new(tr("Inte riktigt. Försök igen eller ta en ledtråd."))
                                .color(Color32::LIGHT_RED),
                        );
                    }
                }
                ui.horizontal(|ui| {
                    if !done && ui.small_button(tr("Ledtråd")).clicked() {
                        self.hints_open.insert(t.id.clone());
                    }
                    if !done && ui.small_button(tr("Visa lösning")).clicked() {
                        self.solution_open.insert(t.id.clone());
                        if t.solution.is_some() || matches!(t.goal, Goal::ScenarioSolved { .. }) {
                            action = Some(AcademyAction::ShowSolution(lesson.id.clone(), t.id.clone()));
                        }
                    }
                });
                if self.hints_open.contains(&t.id) && !done {
                    ui.label(RichText::new(trf(format!("Ledtråd: {}", t.hint))).italics());
                }
                if self.solution_open.contains(&t.id) && !done {
                    ui.label(
                        RichText::new(trf(format!("Lösning: {}", t.solution_text)))
                            .color(Color32::LIGHT_BLUE),
                    );
                    if matches!(t.goal, Goal::AllOf(_)) && t.id.starts_with("fw-") && t.solution.is_some() {
                        ui.label(
                            RichText::new(tr("Reglerna skrivs i fältet nft på routern r."))
                                .small()
                                .weak(),
                        );
                    }
                }
            });
        });
        action
    }

    fn scenario_panel(&mut self, ui: &mut egui::Ui, lesson_id: &str, task_id: &str) -> Option<AcademyAction> {
        let (_, s) = self.scen.clone()?;
        let mut action = None;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(RichText::new(trl(&s.mission())).strong().size(15.0));
            ui.label(trf(format!(
                "Typ av fel: gissa själv. Svårighet: {}/3.",
                s.fault.difficulty()
            )));
            let solved = self.scen_status.as_ref().is_some_and(|x| x.solved);
            if let Some(st) = &self.scen_status {
                let c = if st.solved { GREEN } else { Color32::GRAY };
                ui.label(RichText::new(trl(&st.message)).color(c));
            }
            for (i, h) in s.hint_levels.iter().take(self.scen_hints).enumerate() {
                ui.label(RichText::new(trf(format!("Ledtråd {}: {h}", i + 1))).italics());
            }
            ui.horizontal(|ui| {
                if !solved && !self.scen_gave_up {
                    let more = self.scen_hints < s.hint_levels.len();
                    if ui.add_enabled(more, egui::Button::new(tr("Ledtråd"))).clicked() {
                        self.scen_hints += 1;
                    }
                    if ui.button(tr("Ge upp och visa lösningen")).clicked() {
                        self.scen_gave_up = true;
                        action = Some(AcademyAction::ShowSolution(
                            lesson_id.to_string(),
                            task_id.to_string(),
                        ));
                    }
                }
            });
            if self.scen_gave_up && !solved {
                ui.label(RichText::new(trf(format!("Lösning: {}", s.solution))).color(Color32::LIGHT_BLUE));
            }
        });
        action
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Scenariots nät på det valda språket (se `localized`).
fn localized_scenario(mut s: Scenario) -> Scenario {
    s.base = localized(s.base);
    s.broken = localized(s.broken);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::academy::courses;

    fn frame(
        w: &mut AcademyWindow,
        ctx: &egui::Context,
        t: &Topology,
        p: &mut Progress,
        time: f64,
    ) -> Option<AcademyAction> {
        let input = egui::RawInput {
            time: Some(time),
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                vec2(1200.0, 800.0),
            )),
            ..Default::default()
        };
        ctx.begin_pass(input);
        let a = w.ui(ctx, t, p, None);
        ctx.end_pass().textures_delta.clear();
        a
    }

    #[test]
    fn renders_every_lesson_without_panic() {
        let ctx = egui::Context::default();
        let mut w = AcademyWindow::new();
        let mut p = Progress::default();
        let t = Topology::default();
        assert!(frame(&mut w, &ctx, &t, &mut p, 0.0).is_none());
        w.open = true;
        frame(&mut w, &ctx, &t, &mut p, 0.1);
        let ids: Vec<String> = courses()
            .iter()
            .flat_map(|c| c.lessons.iter().map(|l| l.id.clone()))
            .collect();
        let mut time = 1.0;
        for id in ids {
            w.select_lesson(&id);
            for _ in 0..3 {
                time += 1.0;
                frame(&mut w, &ctx, &t, &mut p, time);
            }
        }
        w.select_lesson(FREE);
        frame(&mut w, &ctx, &t, &mut p, time + 1.0);
    }

    #[test]
    fn the_drawing_carries_over_between_steps() {
        let ctx = egui::Context::default();
        let mut w = AcademyWindow::new();
        w.open = true;
        let mut p = Progress::default();
        let cs = courses();
        let steps = &cs.iter().find(|c| c.id == company::ID).unwrap().lessons;
        let mut t = steps[0].start_topology();
        w.select_lesson("bygg-1");
        w.loaded = Some("bygg-1".into());
        let mut time = 0.0;
        for l in steps {
            // Ingen omladdning: nästa steg kontrolleras mot samma ritning.
            w.select_lesson(&l.id);
            assert!(w.applies(&l.id));
            assert!(academy::apply_solution(&mut t, &l.tasks[0]));
            for _ in 0..2 {
                time += 1.0;
                frame(&mut w, &ctx, &t, &mut p, time);
            }
            assert!(p.lesson_complete(l), "{}", l.id);
            assert_eq!(Topology::from_json(&p.network).unwrap(), t);
        }
    }

    #[test]
    fn auto_check_marks_task_done_and_scenario_flow() {
        let ctx = egui::Context::default();
        let mut w = AcademyWindow::new();
        w.open = true;
        let mut p = Progress::default();
        let cs = courses();
        let lesson = cs
            .iter()
            .flat_map(|c| &c.lessons)
            .find(|l| l.id == "ip-2")
            .unwrap();
        let mut t = lesson.start_topology();
        w.select_lesson("ip-2");
        w.loaded = Some("ip-2".into());
        frame(&mut w, &ctx, &t, &mut p, 0.0);
        frame(&mut w, &ctx, &t, &mut p, 1.0);
        assert!(!p.is_done("ip-2.t1"));
        (lesson.tasks[2].solution.unwrap())(&mut t);
        frame(&mut w, &ctx, &t, &mut p, 2.0); // ändringen upptäcks
        frame(&mut w, &ctx, &t, &mut p, 3.0); // och kontrolleras efter en stund
        assert!(p.is_done("ip-2.t1") && p.is_done("ip-2.t2") && p.is_done("ip-2.t3"));
        assert!(p.unlocked.is_empty() || p.lesson_unlocked(&cs[0], 1));

        // Ett uppdrag: starta, ta ledtrådar, lös.
        let l = cs
            .iter()
            .flat_map(|c| &c.lessons)
            .find(|l| l.id == "fel-1")
            .unwrap();
        let s = l.scenario().unwrap();
        w.begin_scenario("fel-1", &s);
        frame(&mut w, &ctx, &s.broken, &mut p, 10.0);
        frame(&mut w, &ctx, &s.broken, &mut p, 11.0);
        assert_eq!(w.scen_status.as_ref().map(|x| x.solved), Some(false));
        w.scen_hints = 2;
        frame(&mut w, &ctx, &s.broken, &mut p, 12.0);
        frame(&mut w, &ctx, &s.base, &mut p, 13.0);
        frame(&mut w, &ctx, &s.base, &mut p, 14.0);
        assert_eq!(w.scen_status.as_ref().map(|x| x.solved), Some(true));
        assert!(p.is_done("fel-1.t1"));
        assert!(w.scenario().is_some());
    }
}
