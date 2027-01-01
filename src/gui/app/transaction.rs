//! Transaktioner: förhandsgranska, kör via `backend` (med återställning), hantera fel och
//! nedrivning, samt bygglogg (journal).
//!
//! Flödet är ändra -> kontrollera -> `preview` (tråd) -> dialogen "Granska ändringarna" ->
//! `backend::spawn_apply` -> framsteg i Logg-fliken och verktygsfältet -> klart eller dialogen
//! "Bygget misslyckades" (`dialogs.rs`). Tillståndet ligger i `TxState`; ritandet av dialogerna
//! i `dialogs.rs`, bygglogg-fönstret här. `tx_tick` anropas varje bild från `handle_events`.

use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::backend::{
    self, ApplyMode, ApplyResult, BackgroundJob, NetworkBackend, Owners, Pos, Progress, Skipped,
    TeardownResult,
};
use crate::journal::{self, Journal, Run, Status};
use crate::preview::{self, Preview, RiskLevel};

/// Varifrån ett bygge kommer: knappen eller en ändring i direktläget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TxPurpose {
    Build,
    Direct,
}

pub(super) struct PreviewReady {
    pub purpose: TxPurpose,
    pub desired: Topology,
    pub current: Option<Topology>,
    pub preview: Preview,
}

/// Dialogen "Granska ändringarna".
pub(super) struct Review {
    pub ready: PreviewReady,
    pub only_risks: bool,
    pub dont_show_again: bool,
}

/// Det en körning behöver veta för att kunna försökas igen eller återställas.
#[derive(Clone)]
pub(super) struct RunCtx {
    pub purpose: TxPurpose,
    pub plan: Plan,
    pub desired: Topology,
    pub current: Option<Topology>,
    pub mode: ApplyMode,
}

struct ApplyRun {
    job: BackgroundJob<ApplyResult>,
    ctx: RunCtx,
    /// Ångrar (`rollback`) i stället för att bygga.
    undoing: bool,
}

struct TeardownRun {
    job: BackgroundJob<TeardownResult>,
    topo: Topology,
    force: bool,
}

/// Dialogen "Bygget misslyckades".
pub(super) struct FailedRun {
    pub ctx: RunCtx,
    pub result: ApplyResult,
}

/// Dialogen om det nedrivningen lämnade kvar.
pub(super) struct SkippedDlg {
    pub topo: Topology,
    pub skipped: Vec<Skipped>,
    /// Första klicket på "Riv ändå" är gjort; nästa bekräftar.
    pub armed: bool,
}

pub(super) struct JournalWin {
    pub runs: Vec<Run>,
    pub selected: Option<u64>,
}

#[derive(Default)]
pub(super) struct TxState {
    preview_rx: Option<Receiver<PreviewReady>>,
    pub review: Option<Review>,
    apply: Option<ApplyRun>,
    teardown: Option<TeardownRun>,
    pub failed: Option<FailedRun>,
    pub skipped: Option<SkippedDlg>,
    pub journal: Option<JournalWin>,
}

impl TxState {
    /// Pågår en förhandsgranskning, en granskningsdialog eller en körning?
    pub(super) fn busy(&self) -> bool {
        self.preview_rx.is_some()
            || self.review.is_some()
            || self.apply.is_some()
            || self.teardown.is_some()
            || self.failed.is_some()
            || self.skipped.is_some()
    }
}

fn merge_marks(
    a: &mut Option<std::collections::BTreeMap<String, bool>>,
    b: Option<std::collections::BTreeMap<String, bool>>,
) {
    if let (Some(a), Some(b)) = (a.as_mut(), b) {
        a.extend(b);
    }
}

impl App {
    /// Labbets namn för märken och journal: filnamnet utan ändelse, annars ritningens namn.
    fn lab_name(&self) -> String {
        if let Some(s) = self.path.as_ref().and_then(|p| p.file_stem()) {
            return s.to_string_lossy().into_owned();
        }
        let n = self.topo.name.trim();
        if n.is_empty() {
            "namnlos".into()
        } else {
            n.to_string()
        }
    }

    /// Alternativ för planer, med märket för det här labbet.
    pub(super) fn plan_opts(&self) -> PlanOptions {
        PlanOptions::detect(tap_owner())
            .with_lab(&self.lab_name())
            .with_data_lab(&self.journal_key())
    }

    pub(super) fn journal_key(&self) -> String {
        match &self.path {
            Some(p) => journal::lab_key(p),
            None => journal::lab_key(Path::new(&self.lab_name())),
        }
    }

    fn tx_backend(&self, exec: &Executor) -> Box<dyn NetworkBackend> {
        if exec.backend() == Backend::DryRun {
            // Torrkörningar ska inte registrera ägarskap i den riktiga byggloggen.
            Box::new(backend::DryRunBackend::new())
        } else {
            Box::new(exec.linux_backend(Some(Journal::open(&self.journal_key()))))
        }
    }

    // ------------------------------------------------------------------ förhandsgranskning

    /// Räknar ut förhandsgranskningen på en tråd (med avläsning och ägare när hjälpen är ansluten).
    pub(super) fn start_preview(&mut self, purpose: TxPurpose) {
        if self.state_is_locked() {
            return;
        }
        let Some(exec) = self.live_exec() else { return };
        self.route_machines();
        self.pending_since = None;
        let desired = self.topo.clone();
        let current = self.applied.clone();
        let opts = self.plan_opts();
        let backend = self.tx_backend(&exec);
        let (tx, rx) = channel();
        self.tx.preview_rx = Some(rx);
        std::thread::spawn(move || {
            // Först utan avläsning: ofta finns inget att göra.
            let mut p = preview::preview(current.as_ref(), &desired, &opts, None, None);
            if !p.is_empty() {
                let live = backend.inspect(&desired);
                let mut owners: Owners = backend.owners(&desired);
                if let Some(c) = &current {
                    let o2 = backend.owners(c);
                    merge_marks(&mut owners.namespaces, o2.namespaces);
                    merge_marks(&mut owners.host_links, o2.host_links);
                    merge_marks(&mut owners.ovs_bridges, o2.ovs_bridges);
                    merge_marks(&mut owners.ovs_ports, o2.ovs_ports);
                    owners.journal.extend(o2.journal);
                }
                p = preview::preview(current.as_ref(), &desired, &opts, Some(&live), Some(&owners));
            }
            let _ = tx.send(PreviewReady {
                purpose,
                desired,
                current,
                preview: p,
            });
        });
    }

    fn on_preview(&mut self, r: PreviewReady) {
        let approved = self.asst.approved_build.take().is_some_and(|t| t == r.desired);
        if r.preview.is_empty() {
            // Inget att köra: det byggda är ändå som ritningen.
            let changed = r
                .current
                .as_ref()
                .is_none_or(|c| !direct::same_net(c, &r.desired));
            if changed || self.applied.is_some() {
                self.applied = if r.desired.nodes.is_empty() {
                    None
                } else {
                    Some(r.desired.clone())
                };
                self.save_state();
            }
            self.feat.plan_finished = Some((true, None));
            if r.purpose == TxPurpose::Build {
                self.toast(tr("Inget att ändra: nätet är redan som ritningen."));
            }
            return;
        }
        let risky = r.preview.max_risk().is_some_and(|l| l >= RiskLevel::Warning);
        let show = match r.purpose {
            // Även efter att delningen slutat: gästers ändringar byggs aldrig osedda.
            TxPurpose::Direct => risky || !self.samtid_changed().is_empty(),
            TxPurpose::Build => {
                risky
                    || r.preview.needs_confirmation
                    // Gästers ändringar byggs aldrig utan att värden sett dem.
                    || !self.samtid_changed().is_empty()
                    || (!approved && (r.current.is_some() || !self.prefs.skip_plain_preview))
            }
        };
        if show {
            self.tx.review = Some(Review {
                ready: r,
                only_risks: false,
                dont_show_again: false,
            });
        } else {
            self.tx_execute(r);
        }
    }

    /// Användaren avbröt i granskningsdialogen.
    pub(super) fn tx_cancel_review(&mut self) {
        let Some(r) = self.tx.review.take() else { return };
        self.feat.plan_finished = Some((false, Some((tr("Avbröts av användaren").into(), String::new()))));
        if r.ready.purpose == TxPurpose::Direct {
            self.toast(tr(
                "Ändringen byggdes inte. Den byggs vid nästa ändring eller med F5.",
            ));
        }
    }

    pub(super) fn tx_approve_review(&mut self) {
        let Some(r) = self.tx.review.take() else { return };
        if r.dont_show_again {
            self.prefs.skip_plain_preview = true;
        }
        self.tx_execute(r.ready);
    }

    // ------------------------------------------------------------------ körning

    fn tx_execute(&mut self, r: PreviewReady) {
        let Some(exec) = self.live_exec() else { return };
        let mode = if self.prefs.keep_on_error {
            ApplyMode::StopAndKeep
        } else {
            ApplyMode::StopAndRollback
        };
        let plan = r.preview.plan.clone();
        let label = plan
            .steps
            .iter()
            .filter(|s| !s.cmds.is_empty())
            .map(|s| s.title.clone())
            .collect::<Vec<_>>()
            .join(", ");
        let update = r.current.is_some();
        self.kill_jobs();
        self.bottom.push_log(
            if update {
                trf(format!("== Ändring: {label} =="))
            } else {
                tr("== Bygger nätet ==").into()
            },
            LogStatus::Info,
        );
        if r.purpose == TxPurpose::Build {
            self.bottom.tab = Tab::Log;
        }
        let ctx = RunCtx {
            purpose: r.purpose,
            plan: plan.clone(),
            desired: r.desired.clone(),
            current: r.current,
            mode,
        };
        let job = backend::spawn_apply(self.tx_backend(&exec), plan.clone(), mode);
        self.running = Some(RunningPlan {
            build: true,
            label,
            done: 0,
            total: plan.cmds().count(),
            failed: None,
            keys: HashMap::new(),
            undo_keys: HashMap::new(),
        });
        self.tx.apply = Some(ApplyRun {
            job,
            ctx,
            undoing: false,
        });
    }

    /// Försöker igen från kommandot som föll (efter "Behåll det som byggts").
    pub(super) fn tx_retry(&mut self) {
        let (Some(f), Some(exec)) = (self.tx.failed.take(), self.live_exec()) else {
            return;
        };
        let Some((step, cmd, _)) = f.result.failed_at.clone() else {
            return;
        };
        let mut ctx = f.ctx;
        ctx.mode = ApplyMode::StopAndKeep;
        self.bottom
            .push_log(tr("== Försöker igen ==").into(), LogStatus::Info);
        self.bottom.tab = Tab::Log;
        let job = backend::spawn_resume(
            self.tx_backend(&exec),
            ctx.plan.clone(),
            Pos { step, cmd },
            ctx.mode,
        );
        self.running = Some(RunningPlan {
            build: true,
            label: tr("nytt försök").into(),
            done: 0,
            total: ctx.plan.cmds().count(),
            failed: None,
            keys: HashMap::new(),
            undo_keys: HashMap::new(),
        });
        self.tx.apply = Some(ApplyRun {
            job,
            ctx,
            undoing: false,
        });
    }

    /// Ångrar det som byggdes (efter ett fel med "Behåll det som byggts").
    pub(super) fn tx_rollback(&mut self) {
        let (Some(f), Some(exec)) = (self.tx.failed.take(), self.live_exec()) else {
            return;
        };
        let mut res = f.result;
        self.bottom
            .push_log(tr("== Återställer ==").into(), LogStatus::Info);
        self.bottom.tab = Tab::Log;
        let job = backend::spawn_job(self.tx_backend(&exec), move |b| {
            b.rollback(&mut res);
            res
        });
        self.running = Some(RunningPlan {
            build: false,
            label: tr("återställning").into(),
            done: 0,
            total: 0,
            failed: None,
            keys: HashMap::new(),
            undo_keys: HashMap::new(),
        });
        self.tx.apply = Some(ApplyRun {
            job,
            ctx: f.ctx,
            undoing: true,
        });
    }

    /// Framsteg från backend till Logg-fliken och verktygsfältet.
    fn tx_progress(&mut self, p: Progress) {
        match p {
            Progress::Start {
                pos,
                index,
                total,
                line,
            } => {
                let key = self.bottom.push_log(line, LogStatus::Running);
                if let Some(r) = &mut self.running {
                    r.keys.insert(pos, key);
                    r.done = index;
                    r.total = total;
                }
            }
            Progress::Done {
                pos,
                ok,
                ignored,
                output,
            } => {
                let Some(r) = &mut self.running else { return };
                r.done += 1;
                let key = r.keys.get(&pos).copied();
                let status = if ok {
                    LogStatus::Ok
                } else if ignored {
                    LogStatus::Ignored
                } else {
                    LogStatus::Failed
                };
                let mut line = String::new();
                if let Some(k) = key
                    && let Some(e) = self.bottom.log_mut(k)
                {
                    e.status = status;
                    e.output = output.clone();
                    line = e.line.clone();
                }
                if status == LogStatus::Failed
                    && let Some(r) = &mut self.running
                {
                    r.failed = Some((line, output));
                }
            }
            Progress::UndoStart { pos, line } => {
                let key = self
                    .bottom
                    .push_log(trf(format!("ångrar: {line}")), LogStatus::Running);
                if let Some(r) = &mut self.running {
                    r.undo_keys.insert(pos, key);
                }
            }
            Progress::UndoDone { pos, ok, output } => {
                let key = self.running.as_ref().and_then(|r| r.undo_keys.get(&pos).copied());
                if let Some(k) = key
                    && let Some(e) = self.bottom.log_mut(k)
                {
                    e.status = if ok { LogStatus::Ok } else { LogStatus::Failed };
                    e.output = output;
                }
            }
            Progress::Note(s) => {
                self.bottom.push_log(trl(&s).into_owned(), LogStatus::Info);
            }
        }
    }

    /// Anropas varje bild: tar emot förhandsgranskning, framsteg och resultat.
    pub(super) fn tx_tick(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.tx.preview_rx
            && let Ok(r) = rx.try_recv()
        {
            self.tx.preview_rx = None;
            self.on_preview(r);
        }
        if let Some(mut a) = self.tx.apply.take() {
            let prog = a.job.poll();
            for p in prog {
                self.tx_progress(p);
            }
            if a.job.finished()
                && let Some((_, res)) = a.job.take_result()
            {
                self.on_apply_done(a.ctx, res, a.undoing);
            } else {
                self.tx.apply = Some(a);
            }
        }
        if let Some(mut t) = self.tx.teardown.take() {
            for p in t.job.poll() {
                self.tx_progress(p);
            }
            if t.job.finished()
                && let Some((_, res)) = t.job.take_result()
            {
                self.on_teardown_done(t.topo, res, t.force);
            } else {
                self.tx.teardown = Some(t);
            }
        }
        if self.tx.apply.is_some() || self.tx.teardown.is_some() || self.tx.preview_rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(60));
        }
    }

    /// Vad som är byggt när en körning slutat: ritningen om allt gick bra, det gamla nätet om allt
    /// ångrades, annars det nya (något ligger kvar, så att Riv städar).
    fn set_applied_after(&mut self, ctx: &RunCtx, res: &ApplyResult, undoing: bool) {
        let rolled = res.rollback_failed.is_empty() && (undoing || ctx.mode != ApplyMode::StopAndKeep);
        self.applied = if res.ok {
            (!ctx.desired.nodes.is_empty()).then(|| ctx.desired.clone())
        } else if rolled {
            ctx.current.clone()
        } else {
            Some(ctx.desired.clone())
        };
        self.save_state();
        if res.ok && self.applied.is_some() && self.prefs.tests_after_build {
            self.lab.built();
        }
        self.status.clear();
        self.stp.clear();
        self.activity.clear();
        self.prev_counters.clear();
    }

    fn on_apply_done(&mut self, ctx: RunCtx, res: ApplyResult, undoing: bool) {
        let run = self.running.take();
        self.set_applied_after(&ctx, &res, undoing);
        let label = run.as_ref().map(|r| r.label.clone()).unwrap_or_default();
        if res.ok {
            self.feat.plan_finished = Some((true, None));
            self.last_change = Some(trf(format!("{label}: {} kommandon, klart", res.done.len())));
            if ctx.purpose == TxPurpose::Build || ctx.current.is_none() {
                self.toast(if self.backend == Backend::DryRun {
                    tr("Torrkörningen är klar. Datorns nätverk är oförändrat.")
                } else {
                    tr("Nätet är byggt.")
                });
            }
            return;
        }
        let f = res.failures.first();
        let line = f.map(|f| plan::cmd_line(&f.argv)).unwrap_or_default();
        let out = f.map(|f| f.stderr.clone()).unwrap_or_default();
        self.feat.plan_finished = Some((false, Some((line, out))));
        self.last_change = Some(trf(format!("{label}: misslyckades")));
        for l in res.report().lines() {
            self.bottom.push_log(trl(l).into_owned(), LogStatus::Info);
        }
        if undoing && res.rollback_failed.is_empty() {
            self.toast(tr("Det som byggdes är återställt."));
            return;
        }
        self.bottom.tab = Tab::Log;
        self.tx.failed = Some(FailedRun { ctx, result: res });
    }

    // ------------------------------------------------------------------ nedrivning

    pub(super) fn teardown_now(&mut self) {
        let (Some(exec), Some(applied)) = (self.live_exec(), self.applied.clone()) else {
            return;
        };
        self.start_teardown(&exec, applied, false);
    }

    pub(super) fn tx_force_teardown(&mut self) {
        let (Some(d), Some(exec)) = (self.tx.skipped.take(), self.live_exec()) else {
            return;
        };
        self.start_teardown(&exec, d.topo, true);
    }

    fn start_teardown(&mut self, exec: &Executor, topo: Topology, force: bool) {
        self.kill_jobs();
        self.bottom.push_log(
            if exec.backend() == Backend::DryRun {
                tr("== Tar bort det simulerade nätet ==").into()
            } else if force {
                tr("== River nätet (force) ==").into()
            } else {
                tr("== River nätet ==").into()
            },
            LogStatus::Info,
        );
        self.bottom.tab = Tab::Log;
        let job = if exec.backend() == Backend::DryRun {
            // Som i DryRunBackend::would_teardown simuleras alla steg utan ägarkontroll.
            backend::spawn_teardown(Box::new(backend::DryRunBackend::new()), topo.clone(), true)
        } else {
            backend::spawn_teardown(self.tx_backend(exec), topo.clone(), force)
        };
        self.running = Some(RunningPlan {
            build: false,
            label: String::new(),
            done: 0,
            total: 0,
            failed: None,
            keys: HashMap::new(),
            undo_keys: HashMap::new(),
        });
        self.tx.teardown = Some(TeardownRun { job, topo, force });
    }

    fn on_teardown_done(&mut self, topo: Topology, res: TeardownResult, force: bool) {
        self.running = None;
        // Ligger något kvar på en dator som inte går att nå är nätet fortfarande byggt där.
        self.applied = (!res.unreachable.is_empty()).then(|| topo.clone());
        self.save_state();
        self.status.clear();
        self.stp.clear();
        self.activity.clear();
        self.prev_counters.clear();
        for l in res.report().lines() {
            self.bottom.push_log(trl(l).into_owned(), LogStatus::Info);
        }
        let ok = res.failures.is_empty() && res.unreachable.is_empty();
        self.feat.plan_finished = Some((ok, None));
        if !res.unreachable.is_empty() && res.failures.is_empty() {
            self.message(
                tr("Allt kunde inte rivas"),
                trf(format!(
                    "{}\n\nDet som går att nå är rivet. Riv igen när datorn svarar.",
                    res.report()
                )),
            );
        } else if !ok {
            self.message(tr("Nedrivningen misslyckades"), res.report());
        } else if !force && !res.skipped.is_empty() {
            self.tx.skipped = Some(SkippedDlg {
                topo,
                skipped: res.skipped,
                armed: false,
            });
        } else {
            let kept = topo
                .nodes
                .iter()
                .any(|n| n.ns.services.iter().any(|s| crate::svcdata::kind(s).is_some()));
            self.toast(if self.backend == Backend::DryRun {
                tr("Det simulerade nätet är borttaget.")
            } else if kept {
                tr("Nätet är rivet. Filer och brev ligger kvar och kommer tillbaka när nätet byggs.")
            } else {
                tr("Nätet är rivet.")
            });
        }
    }

    // ------------------------------------------------------------------ bygglogg

    /// Öppnar Bygglogg-fönstret, med en körning vald om `select` är satt.
    pub(super) fn open_journal(&mut self, select: Option<u64>) {
        let runs = Journal::open(&self.journal_key()).last_runs(30);
        let selected = select.or_else(|| runs.first().map(|r| r.header.id));
        self.tx.journal = Some(JournalWin { runs, selected });
    }

    pub(super) fn journal_window(&mut self, ctx: &egui::Context) {
        let Some(mut w) = self.tx.journal.take() else {
            return;
        };
        let mut open = true;
        let mut refresh = false;
        let dark = self.prefs.dark;
        egui::Window::new(tr("Bygglogg"))
            .default_pos(egui::pos2(240.0, 100.0))
            .open(&mut open)
            .default_size([820.0, 480.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(trf(format!("Labb: {}", self.lab_name())));
                    if ui.button(tr("Läs om")).clicked() {
                        refresh = true;
                    }
                });
                if w.runs.is_empty() {
                    ui.label(tr(
                        "Ingen körning är loggad än. Det som byggs, uppdateras och rivs hamnar här.",
                    ));
                    return;
                }
                ui.horizontal_top(|ui| {
                    ui.vertical(|ui| {
                        ui.set_width(300.0);
                        egui::ScrollArea::vertical()
                            .id_salt("jr_list")
                            .max_height(400.0)
                            .show(ui, |ui| {
                                for r in &w.runs {
                                    let (mark, col) = run_verdict(r, dark);
                                    let text = format!(
                                        "{mark} {}  {}",
                                        journal::fmt_time(r.header.started),
                                        tr(r.header.kind.label())
                                    );
                                    let sel = w.selected == Some(r.header.id);
                                    if ui
                                        .selectable_label(sel, egui::RichText::new(text).color(col))
                                        .on_hover_text(trl(&r.summary()))
                                        .clicked()
                                    {
                                        w.selected = Some(r.header.id);
                                    }
                                }
                            });
                    });
                    ui.separator();
                    ui.vertical(|ui| {
                        let Some(r) = w.runs.iter().find(|r| Some(r.header.id) == w.selected) else {
                            return;
                        };
                        ui.label(egui::RichText::new(trl(&r.summary())).strong());
                        ui.label(trf(format!("Planen hade {} kommandon.", r.header.total)));
                        egui::ScrollArea::both()
                            .id_salt("jr_detail")
                            .max_height(380.0)
                            .show(ui, |ui| {
                                for e in &r.entries {
                                    let (st, col) = match &e.status {
                                        Status::Ok => (tr("Ok"), green(dark)),
                                        Status::Failed(_) => {
                                            (tr("Misslyckades"), Color32::from_rgb(220, 80, 80))
                                        }
                                        Status::Skipped(_) => (tr("Hoppade över"), amber(dark)),
                                        Status::Undone => (tr("Ångrat"), amber(dark)),
                                        Status::UndoFailed(_) => {
                                            (tr("Ångra misslyckades"), Color32::from_rgb(220, 80, 80))
                                        }
                                    };
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!("{st:<12}")).color(col).monospace(),
                                        );
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}.{} {}",
                                                e.step + 1,
                                                e.cmd + 1,
                                                plan::cmd_line(&e.argv)
                                            ))
                                            .monospace(),
                                        );
                                    });
                                    if let Status::Failed(m) | Status::Skipped(m) | Status::UndoFailed(m) =
                                        &e.status
                                        && !m.trim().is_empty()
                                    {
                                        ui.label(
                                            egui::RichText::new(format!("    {}", trl(m.trim())))
                                                .weak()
                                                .small(),
                                        );
                                    }
                                }
                            });
                    });
                });
            });
        if refresh {
            let sel = w.selected;
            self.open_journal(sel);
        } else if open {
            self.tx.journal = Some(w);
        }
    }
}

/// Tecken och färg för en körnings utfall.
fn run_verdict(r: &Run, dark: bool) -> (&'static str, Color32) {
    if r.failed().is_some() {
        (tr("FEL"), Color32::from_rgb(220, 80, 80))
    } else if r.ok() {
        (tr("OK "), green(dark))
    } else {
        ("?", amber(dark))
    }
}
