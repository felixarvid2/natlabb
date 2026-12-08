//! Läget "Bygg direkt": varje ändring i ritningen läggs ut på datorn efter en
//! kort paus, med bara de kommandon som skiljer det byggda från ritningen.

use super::*;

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
                let n = plan::diff_plan(&old, &self.topo, &PlanOptions::detect(tap_owner()))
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
        self.replace_topo(t);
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
        if self.running.is_some() {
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

    pub(super) fn start_diff(&mut self) {
        self.pending_since = None;
        let Some(exec) = self.live_exec() else { return };
        let snapshot = self.topo.clone();
        let old = self.applied.clone().unwrap_or_default();
        let opts = PlanOptions::detect(tap_owner());
        let plan = plan::diff_plan(&old, &snapshot, &opts);
        let total = plan.cmds().count();
        if total == 0 {
            if !same_net(&old, &snapshot) || self.applied.is_some() {
                self.applied = if snapshot.nodes.is_empty() {
                    None
                } else {
                    Some(snapshot)
                };
                self.save_state();
            }
            return;
        }
        let label = plan
            .steps
            .iter()
            .filter(|s| !s.cmds.is_empty())
            .map(|s| s.title.clone())
            .collect::<Vec<_>>()
            .join(", ");
        self.bottom
            .push_log(format!("== Ändring: {label} =="), LogStatus::Info);
        let id = exec.run_plan(plan);
        self.running = Some(RunningPlan {
            id,
            build: true,
            diff: true,
            label,
            done: 0,
            total,
            snapshot: Some(snapshot),
            failed: None,
            keys: HashMap::new(),
        });
    }

    /// Efter en körd ändring: det byggda är nu ritningen som den var då.
    pub(super) fn diff_done(&mut self, run: RunningPlan, ok: bool) {
        let snapshot = run.snapshot.unwrap_or_default();
        self.applied = if snapshot.nodes.is_empty() && ok {
            None
        } else {
            Some(snapshot)
        };
        self.save_state();
        self.status.clear();
        self.prev_counters.clear();
        self.last_change = Some(format!(
            "{}: {} kommandon, {}",
            run.label,
            run.total,
            if ok { "klart" } else { "misslyckades" }
        ));
        if !ok {
            let (line, out) = run.failed.unwrap_or_default();
            self.bottom.tab = Tab::Log;
            self.message(
                "Ändringen misslyckades",
                format!("Kommandot som misslyckades:\n{line}\n\n{out}\n\nDet som hann byggas finns kvar. Rätta ritningen så byggs resten om."),
            );
        }
    }

    /// Chipets text och färg i direktläget.
    pub(super) fn direct_chip(&self, dark: bool) -> (String, Color32) {
        if let Some(r) = &self.running {
            return (
                format!("Bygger… {}/{}", r.done.min(r.total), r.total),
                amber(dark),
            );
        }
        if self.pending_since.is_some() {
            if validate::has_errors(&self.problems) {
                return ("Väntar: rätta felen först".into(), amber(dark));
            }
            if !self.exec_alive() {
                return ("Väntar på anslutning".into(), amber(dark));
            }
            return ("Ändrar…".into(), amber(dark));
        }
        ("Direkt · i takt med datorn".into(), green(dark))
    }

    pub(super) fn direct_dialogs(&mut self, ctx: &egui::Context) {
        if self.confirm_riv {
            let mut c = None;
            egui::Window::new("Riv nätet?").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label("Allt som byggts på datorn tas bort. Programmet byter till läget Bygg med knappen, så att ritningen inte byggs upp igen direkt. Ritningen ligger kvar.");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Riv").clicked() {
                        c = Some(true);
                    }
                    if ui.button("Avbryt").clicked() {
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
                    self.toast("Bytte till Bygg med knappen så att nätet inte byggs om direkt.");
                }
                Some(false) => self.confirm_riv = false,
                None => {}
            }
        }
        if let Some(n) = self.confirm_mode {
            let mut c = None;
            egui::Window::new("Bygg direkt").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(format!("Ritningen skiljer sig från det som är byggt. Ändringen kör {n} kommandon på datorn. Fortsätt?"));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Fortsätt").clicked() {
                        c = Some(true);
                    }
                    if ui.button("Avbryt").clicked() {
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
            egui::Window::new("Det byggda nätet ersätts").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, Vec2::ZERO).show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label("Det byggda nätet ersätts. Det som inte finns i den nya ritningen rivs på datorn. Fortsätt?");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Fortsätt").clicked() {
                        c = Some(true);
                    }
                    if ui.button("Avbryt").clicked() {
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
                Some(false) => self.pending_replace = None,
                None => {}
            }
        }
    }

    pub(super) fn connect_banner(&mut self, ctx: &egui::Context, canvas: egui::Rect) {
        if self.mode != Mode::Direct || self.exec_alive() || self.connect.is_some() {
            return;
        }
        let mut go = false;
        egui::Area::new(egui::Id::unique("connect_banner"))
            .fixed_pos(canvas.center_top() + Vec2::new(-190.0, 36.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_width(380.0);
                    ui.label(
                        RichText::new("Anslut för att bygga på riktigt")
                            .strong()
                            .size(16.0),
                    );
                    ui.label("Ändringarna väntar och byggs så fort du är ansluten.");
                    if ui.button("Anslut").clicked() {
                        go = true;
                    }
                });
            });
        if go {
            self.connect = Some((Then::Nothing, 0));
        }
    }
}
