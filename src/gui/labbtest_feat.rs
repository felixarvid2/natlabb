//! Labbtester i programmet: körningen på en egen tråd, utfallet per labbfil, körningen efter
//! ett bygge, AI:ns läsverktyg och namnbyten i inspektorn.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::control::Response;
use crate::exec::Executor;
use crate::gui::labbtest_win::{LabAction, LabView, LabWindow};
use crate::i18n::{tr, trl};
use crate::labbtest::state::{self, Changes, Saved};
use crate::labbtest::{self, Net, Outcome, output};

/// Väntan efter ett bygge, så att grannskap och tjänster hinner komma igång.
const AFTER_BUILD: Duration = Duration::from_secs(5);

/// Körningens svar: utfallen och om nätet provades.
type Answer = (Vec<Outcome>, bool);

#[derive(Default)]
pub(super) struct LabState {
    pub win: LabWindow,
    rx: Option<Receiver<Answer>>,
    /// Labbfilen som utfallet gäller.
    lab: Option<Option<PathBuf>>,
    saved: Saved,
    changes: Changes,
    /// När körningen efter ett bygge ska starta.
    due: Option<Instant>,
}

impl LabState {
    /// Ett bygge gick bra och testerna ska köras.
    pub fn built(&mut self) {
        self.due = Some(Instant::now() + AFTER_BUILD);
    }
}

const NOT_BUILT: &str = "Nätet är inte byggt: testerna provas bara mot ritningen.";
const SIMULATED: &str = "Nätet är simulerat: testerna provas bara mot ritningen.";
const NO_ROOT: &str = "Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.";

/// Vad en körning provar mot: texten till fönstret.
fn against(topo: &Topology, applied: Option<&Topology>, exec: Option<&Executor>) -> &'static str {
    match (applied, exec) {
        (None, _) => NOT_BUILT,
        (Some(_), Some(e)) if e.backend() == Backend::DryRun => SIMULATED,
        (Some(_), None) => NO_ROOT,
        (Some(a), Some(_)) if !direct::same_net(a, topo) => {
            "Provas mot ritningen och det byggda nätet. Ritningen har ändrats sedan bygget."
        }
        _ => "Provas mot ritningen och det byggda nätet.",
    }
}

/// Kör testerna (på den tråd som anropar). Ger utfallen och om nätet provades.
fn run(
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&Executor>,
    only: Option<&[u32]>,
    drawing_only: bool,
) -> Answer {
    let never = AtomicBool::new(false);
    let runner = |argv: &[String], timeout| match exec {
        Some(e) => e.run_cancellable(argv.to_vec(), timeout, &never),
        None => Default::default(),
    };
    let net = match (applied, exec) {
        _ if drawing_only => Net::Off,
        (None, _) => Net::Off,
        (Some(_), Some(e)) if e.backend() == Backend::DryRun => Net::Off,
        (Some(_), None) => Net::Unavailable(NO_ROOT.into()),
        (Some(a), Some(_)) => Net::Built {
            applied: a,
            run: &runner,
        },
    };
    let tried = !matches!(net, Net::Off);
    (labbtest::run(topo, only, &net, Default::default()), tried)
}

/// `natlabb_test`: läser och provar, sparar ingenting.
pub(super) fn ai_reply(
    topo: &Topology,
    applied: Option<&Topology>,
    exec: Option<&Executor>,
    drawing_only: bool,
    only: Option<&str>,
) -> Response {
    let ids = only.map(|w| labbtest::matching(topo, w));
    if labbtest::selected(topo, ids.as_deref()).is_empty() {
        return Response {
            ok: false,
            message: tr("Inga tester att köra. Lägg till dem med natlabb_edit set_test.").into(),
            data: Default::default(),
        };
    }
    let (results, _) = run(topo, applied, exec, ids.as_deref(), drawing_only);
    let changes = Changes::default();
    let mut message = output::lines(&results, &changes).join("\n");
    message.push('\n');
    message.push_str(&trl(against(topo, applied.filter(|_| !drawing_only), exec)));
    Response {
        ok: true,
        message,
        data: output::json(&results, &changes),
    }
}

impl App {
    /// Utfallet hör till labbfilen: byts den läses det sparade.
    fn labbtest_follow_file(&mut self) {
        if self.lab.lab.as_ref() != Some(&self.path) {
            self.lab.saved = self
                .path
                .as_deref()
                .map(|p| state::load(&state::path_of(p)))
                .unwrap_or_default();
            self.lab.changes = Changes::default();
            self.lab.rx = None;
            self.lab.lab = Some(self.path.clone());
        }
    }

    fn labbtest_start(&mut self, ctx: &egui::Context, only: Option<Vec<u32>>) {
        if self.lab.rx.is_some() || labbtest::selected(&self.topo, only.as_deref()).is_empty() {
            return;
        }
        let (topo, applied, exec) = (self.topo.clone(), self.applied.clone(), self.live_exec());
        let (tx, rx) = channel();
        self.lab.rx = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(run(
                &topo,
                applied.as_ref(),
                exec.as_ref(),
                only.as_deref(),
                false,
            ));
            ctx.request_repaint();
        });
    }

    fn labbtest_finish(&mut self, (results, net): Answer) {
        let ids: Vec<u32> = self.topo.tests.iter().map(|t| t.id).collect();
        self.lab.saved.keep(&ids);
        self.lab.changes = self.lab.saved.record(&results, net, crate::journal::now());
        if let Some(p) = &self.path {
            let _ = state::save(&state::path_of(p), &self.lab.saved);
        }
        if !self.lab.win.open {
            let mut text = format!("{} {}", tr("Labbtester:"), output::summary(&results));
            if !self.lab.changes.broke.is_empty() {
                let names: Vec<String> = self
                    .lab
                    .changes
                    .broke
                    .iter()
                    .map(|t| trl(t).into_owned())
                    .collect();
                text.push_str(&format!(" {}: {}", tr("Gick sönder sedan sist"), names.join(" ")));
            }
            self.toast(text);
        }
    }

    pub(super) fn labbtest_windows(&mut self, ctx: &egui::Context) {
        self.labbtest_follow_file();
        if let Some(rx) = &self.lab.rx
            && let Ok(answer) = rx.try_recv()
        {
            self.lab.rx = None;
            self.labbtest_finish(answer);
        }
        // Under ett prov utan felsökning rättar testerna inte åt eleven.
        if !self.acad.win.aids().troubleshoot {
            self.lab.win.open = false;
            self.lab.due = None;
            return;
        }
        if let Some(at) = self.lab.due {
            if self.running.is_some() || at > Instant::now() {
                ctx.request_repaint_after(Duration::from_millis(500));
            } else if self.lab.rx.is_none() {
                self.lab.due = None;
                self.labbtest_start(ctx, None);
            }
        }
        if self.lab.rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        let note = against(&self.topo, self.applied.as_ref(), self.live_exec().as_ref());
        let view = LabView {
            saved: &self.lab.saved,
            changes: &self.lab.changes,
            running: self.lab.rx.is_some(),
            against: note,
        };
        let actions = self
            .lab
            .win
            .show(ctx, &mut self.topo, &view, &mut self.prefs.tests_after_build);
        for a in actions {
            match a {
                LabAction::RunAll => self.labbtest_start(ctx, None),
                LabAction::Run(id) => self.labbtest_start(ctx, Some(vec![id])),
                LabAction::ShowPath { from, to } => {
                    let Some(id) = self.topo.nodes.iter().find(|n| n.name == from).map(|n| n.id) else {
                        continue;
                    };
                    self.tr.win.open_with(Some(id), &to);
                    let live = self.applied.is_some();
                    self.start_trace(Some((id, to)), live);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- namnbyten i inspektorn

#[derive(Clone)]
struct Renaming {
    field: egui::Id,
    node: NodeId,
    old: String,
}

fn renaming_id() -> egui::Id {
    egui::Id::unique("labbtest-namnbyte")
}

/// Namnfältet för `node` har fått fokus: kom ihåg vad enheten hette.
pub(crate) fn watch_rename(ctx: &egui::Context, field: &egui::Response, node: NodeId, old: &str) {
    if field.gained_focus() {
        let r = Renaming {
            field: field.id,
            node,
            old: old.to_string(),
        };
        ctx.data_mut(|d| d.insert_temp(renaming_id(), r));
    }
}

/// När namnfältet har lämnats följer testerna med till det nya namnet. Under tiden man skriver
/// rörs de inte, för halva namn kan vara andra enheters. Sant om testerna ändrades.
pub(crate) fn apply_rename(ctx: &egui::Context, topo: &mut Topology) -> bool {
    let Some(r) = ctx.data(|d| d.get_temp::<Renaming>(renaming_id())) else {
        return false;
    };
    if ctx.memory(|m| m.focused()) == Some(r.field) {
        return false;
    }
    ctx.data_mut(|d| d.remove::<Renaming>(renaming_id()));
    let Some(new) = topo.node(r.node).map(|n| n.name.clone()) else {
        return false;
    };
    // Heter någon annan det gamla namnet gäller testerna den.
    if topo.nodes.iter().any(|n| n.name == r.old) {
        return false;
    }
    let before = topo.tests.clone();
    labbtest::rename(topo, &r.old, &new);
    topo.tests != before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn testerna_foljer_med_forst_nar_namnfaltet_lamnas() {
        let ctx = egui::Context::default();
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "brandvagg")
            .unwrap()
            .build)();
        let id = t.nodes.iter().find(|n| n.name == "pc1").unwrap().id;
        let field = egui::Id::unique("faltet");
        let r = Renaming {
            field,
            node: id,
            old: "pc1".into(),
        };
        ctx.data_mut(|d| d.insert_temp(renaming_id(), r));
        ctx.memory_mut(|m| m.request_focus(field));
        t.node_mut(id).unwrap().name = "dator".into();
        assert!(!apply_rename(&ctx, &mut t));
        ctx.memory_mut(|m| m.surrender_focus(field));
        assert!(apply_rename(&ctx, &mut t));
        assert!(matches!(&t.tests[0].check, crate::uppdrag::Check::Nar { fran, .. } if fran == "dator"));
    }
}
