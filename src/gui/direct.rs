//! Läget "Bygg direkt": varje ändring i ritningen läggs ut på datorn efter en
//! kort paus, med bara de kommandon som skiljer det byggda från ritningen.

use super::*;
use crate::i18n::{tr, trf};

/// Hur länge ritningen ska vara orörd innan ändringen byggs.
const SETTLE: Duration = Duration::from_millis(600);

/// Samma nät, bortsett från positioner, namn och anteckningar?
pub(super) fn same_net(a: &Topology, b: &Topology) -> bool {
    if a == b {
        return true;
    }
    let strip = |t: &Topology| {
        let mut t = t.clone();
        t.name.clear();
        t.notes.clear();
        t.next_id = 0;
        // Trafikgeneratorns strömmar byggs inte.
        t.traffic = Default::default();
        // Utredningens anteckningar byggs inte heller.
        t.siem_cases.clear();
        // Labbtesterna beskriver nätet men byggs inte.
        t.tests.clear();
        for n in &mut t.nodes {
            n.pos = [0.0, 0.0];
        }
        t
    };
    strip(a) == strip(b)
}

impl App {
    pub(super) fn request_mode(&mut self, m: Mode) {
        if m == self.mode {
            return;
        }
        match m {
            Mode::Manual => {
                self.mode = Mode::Manual;
                self.pending_since = None;
            }
            Mode::Direct => {
                let old = self.applied.clone().unwrap_or_default();
                let n = plan::diff_plan(&old, &self.topo, &self.plan_opts())
                    .cmds()
                    .count();
                if n == 0 {
                    self.mode = Mode::Direct;
                } else {
                    self.confirm_mode = Some(n);
                }
            }
        }
    }

    /// Tar emot en ny topologi (ny, öppna, mall). I direktläget ersätts det
    /// byggda nätet, så då frågar vi först.
    pub(super) fn replace_confirm(&mut self, t: Topology, path: Option<PathBuf>) {
        let built = self
            .applied
            .as_ref()
            .is_some_and(|a| !a.nodes.is_empty() && !same_net(a, &t));
        if self.mode == Mode::Direct && built {
            self.pending_replace = Some((t, path));
        } else {
            self.do_replace(t, path);
        }
    }

    pub(super) fn do_replace(&mut self, t: Topology, path: Option<PathBuf>) {
        if let Some(old) = self.path.as_deref().filter(|old| Some(*old) != path.as_deref()) {
            crate::skydd::forget(old);
        }
        self.replace_topo(t);
        self.skydd.pw = path.as_deref().and_then(crate::skydd::key_for);
        if let Some(old) = self.keep_undo.take() {
            self.undo.push(old);
        }
        if let Some(p) = &path {
            self.prefs.last_file = Some(p.clone());
        }
        self.path = path;
    }

    /// Anropas varje bild: bygger ändringen när ritningen varit orörd en stund.
    pub(super) fn direct_tick(&mut self, ctx: &egui::Context) {
        if self.mode != Mode::Direct {
            self.pending_since = None;
            return;
        }
        let Some(since) = self.pending_since else { return };
        if self.running.is_some() || self.tx.busy() || self.ft.running() {
            return;
        }
        let left = SETTLE.saturating_sub(since.elapsed());
        if !left.is_zero() {
            ctx.request_repaint_after(left);
            return;
        }
        if validate::has_errors(&self.problems) || !self.exec_alive() {
            return;
        }
        self.start_diff();
    }

    /// Räknar ut ändringen (förhandsgranskning) och bygger den; frågar bara om den är riskabel.
    pub(super) fn start_diff(&mut self) {
        self.pending_since = None;
        if self.live_exec().is_none() || self.tx.busy() {
            return;
        }
        self.start_preview(TxPurpose::Direct);
    }

    /// Chipets text och färg i direktläget.
    pub(super) fn direct_chip(&self, dark: bool, changed: bool) -> (String, Color32) {
        if let Some(r) = &self.running {
            return (
                trf(format!("Bygger… {}/{}", r.done.min(r.total), r.total)),
                amber(dark),
            );
        }
        if self.tx.busy() {
            return (tr("Väntar på granskning…").into(), amber(dark));
        }
        if self.pending_since.is_some() && changed {
            if validate::has_errors(&self.problems) {
                return (tr("Väntar: rätta felen först").into(), amber(dark));
            }
            if !self.exec_alive() {
                return (tr("Väntar på anslutning").into(), amber(dark));
            }
            return (tr("Ändrar…").into(), amber(dark));
        }
        if !self.exec_alive() {
            return (tr("Inte ansluten").into(), amber(dark));
        }
        if self.backend == Backend::DryRun {
            return (tr("Torrkörning").into(), amber(dark));
        }
        if changed {
            return (tr("Ej synkroniserat").into(), amber(dark));
        }
        (tr("I takt med datorn").into(), green(dark))
    }

    pub(super) fn direct_dialogs(&mut self, ctx: &egui::Context) {
        let dry = self.backend == Backend::DryRun;
        if self.confirm_riv {
            let mut c = None;
            egui::Window::new(if dry { tr("Ta bort simuleringen?") } else { tr("Riv nätet?") }).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(if dry {
                    tr("Det simulerade nätet tas bort. Ritningen ligger kvar i läget Bygg med knappen.")
                } else {
                    tr("Allt som byggts på datorn tas bort. Programmet byter till läget Bygg med knappen, så att ritningen inte byggs upp igen direkt. Ritningen ligger kvar.")
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(if dry { tr("Ta bort") } else { tr("Riv") }).clicked() {
                        c = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        c = Some(false);
                    }
                });
            });
            match c {
                Some(true) => {
                    self.confirm_riv = false;
                    self.mode = Mode::Manual;
                    self.pending_since = None;
                    self.teardown_real();
                    self.toast(tr(
                        "Bytte till Bygg med knappen så att nätet inte byggs om direkt.",
                    ));
                }
                Some(false) => self.confirm_riv = false,
                None => {}
            }
        }
        if let Some(n) = self.confirm_mode {
            let mut c = None;
            egui::Window::new(tr("Bygg direkt")).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(if dry {
                    trf(format!("Ändringen simulerar {n} kommandon. Fortsätt?"))
                } else {
                    trf(format!("Ritningen skiljer sig från det som är byggt. Ändringen kör {n} kommandon på datorn. Fortsätt?"))
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Fortsätt")).clicked() {
                        c = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        c = Some(false);
                    }
                });
            });
            match c {
                Some(true) => {
                    self.confirm_mode = None;
                    self.mode = Mode::Direct;
                    self.pending_since = Some(Instant::now() - SETTLE);
                }
                Some(false) => self.confirm_mode = None,
                None => {}
            }
        }
        if self.pending_replace.is_some() {
            let mut c = None;
            egui::Window::new(if dry { tr("Ersätt simuleringen?") } else { tr("Det byggda nätet ersätts") }).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(if dry {
                    tr("Den nya ritningen ersätter det simulerade nätet. Fortsätt?")
                } else {
                    tr("Det byggda nätet ersätts. Det som inte finns i den nya ritningen rivs på datorn. Fortsätt?")
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Fortsätt")).clicked() {
                        c = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        c = Some(false);
                    }
                });
            });
            match c {
                Some(true) => {
                    if let Some((t, p)) = self.pending_replace.take() {
                        self.do_replace(t, p);
                    }
                }
                Some(false) => {
                    self.pending_replace = None;
                    self.academy_cancel_replace();
                }
                None => {}
            }
        }
    }
}
