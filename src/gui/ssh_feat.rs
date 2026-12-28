//! Kopplar [SSH-servern](crate::ssh) till fönstret: vad som serveras,
//! ändringar från sessionerna (samma väg som kommandoraden), godkännanden och
//! loggen.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{Receiver, Sender};

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::ssh::approve::Approvals;
use crate::ssh::cli::By;
use crate::ssh::server::{Ask, Broker, Config, Served, Server};

/// Så länge väntar en session på att ändringen byggs.
const BUILD_WAIT: Duration = Duration::from_secs(60);
/// Ändringar som väntar på godkännande på en gång.
const PENDING_MAX: usize = 20;
/// Rader till loggservern per tio sekunder.
const SYSLOG_MAX: u32 = 20;

type Answer = Sender<Result<String, String>>;

pub(in crate::gui) struct SshState {
    running: Option<(Server, std::sync::Arc<Broker>, Receiver<Ask>)>,
    config: Config,
    pub(in crate::gui) served: Served,
    approvals: Approvals,
    /// Ritningen efter sessionens senaste ändring i ett block (ångra-steg).
    groups: HashMap<(u64, u32), Topology>,
    /// Ändringar som byggs.
    waiting: Vec<(Answer, Topology, String, Instant)>,
    pending: VecDeque<(By, Vec<crate::control::Edit>, String)>,
    syslog: (Instant, u32),
}

impl Default for SshState {
    fn default() -> SshState {
        let file = (!cfg!(test))
            .then(crate::ssh::keys::state_dir)
            .flatten()
            .map(|d| d.join("godkanda.json"));
        SshState {
            running: None,
            config: Config::default(),
            served: Served::default(),
            approvals: Approvals::load(file),
            groups: HashMap::new(),
            waiting: Vec::new(),
            pending: VecDeque::new(),
            syslog: (Instant::now(), 0),
        }
    }
}

impl App {
    /// Användaren byggde: det som ritningen har får serveras.
    pub(super) fn ssh_built_by_user(&mut self) {
        let lab = self.journal_key();
        self.ssh.approvals.all(&lab, &self.topo);
    }

    /// Användaren ändrade ritningen själv.
    pub(super) fn ssh_edited(&mut self, before: &Topology) {
        let lab = self.journal_key();
        self.ssh.approvals.changes(&lab, before, &self.topo);
    }

    /// Labbet sparades; `old` är nyckeln före.
    pub(super) fn ssh_saved(&mut self, old: &str) {
        let new = self.journal_key();
        self.ssh.approvals.renamed(old, &new, &self.topo);
    }

    pub(super) fn ssh_tick(&mut self, ctx: &egui::Context) {
        self.ssh_serve(ctx);
        self.ssh_asks(ctx);
        self.ssh_waiting(ctx);
        self.ssh_dialog(ctx);
    }

    /// Det som ska serveras: det byggda nätets enheter med godkänd SSH.
    fn ssh_wanted(&self) -> Config {
        let lab = self.journal_key();
        let devices = match &self.applied {
            Some(built) if self.backend != Backend::DryRun && !self.samtid_guest() => {
                crate::ssh::server::devices(built, |n| self.ssh.approvals.has(&lab, n))
            }
            _ => Vec::new(),
        };
        if devices.is_empty() {
            return Config::default();
        }
        Config {
            lab,
            uid: crate::ssh::relay_uid(tap_owner()),
            devices,
        }
    }

    fn ssh_serve(&mut self, ctx: &egui::Context) {
        let wanted = self.ssh_wanted();
        if wanted.devices.is_empty() {
            if self.ssh.running.take().is_some() {
                self.ssh.served = Served::default();
                self.ssh.config = Config::default();
                self.ssh.pending.clear();
                self.ssh.waiting.clear();
                self.ssh.groups.clear();
            }
            return;
        }
        if self.ssh.running.is_none() {
            let repaint = ctx.clone();
            let (broker, asks) = Broker::new(Box::new(move || repaint.request_repaint()));
            let Some(state) = crate::ssh::keys::state_dir() else {
                return;
            };
            match Server::start(broker.clone(), state) {
                Ok(server) => self.ssh.running = Some((server, broker, asks)),
                Err(e) => {
                    self.bottom
                        .push_log(trf(format!("SSH-servern startade inte: {e}")), LogStatus::Info);
                    return;
                }
            }
        }
        let exec = self.live_exec();
        let Some((server, broker, _)) = &self.ssh.running else {
            return;
        };
        broker.set_view(&self.topo, self.applied.as_ref(), exec.as_ref());
        if wanted != self.ssh.config {
            self.ssh.served = server.set(wanted.clone());
            self.ssh.config = wanted;
            for e in &self.ssh.served.errors {
                self.bottom.push_log(trl(e).into_owned(), LogStatus::Info);
            }
        }
    }

    fn ssh_asks(&mut self, ctx: &egui::Context) {
        loop {
            let Some((_, _, asks)) = &self.ssh.running else {
                return;
            };
            let Ok(ask) = asks.try_recv() else {
                return;
            };
            match ask {
                Ask::Apply {
                    by,
                    edits,
                    note,
                    reply,
                } => self.ssh_apply(ctx, by, edits, note, reply),
                Ask::Save { reply, .. } => {
                    let result = match self.path.clone() {
                        Some(p) => {
                            if self.save_to(p) {
                                Ok(tr("Sparade labbet.").to_string())
                            } else {
                                Err(tr("% Labbet kunde inte sparas.").to_string())
                            }
                        }
                        None => Err(tr("% Spara labbet i Nätlabbs fönster först.").to_string()),
                    };
                    let _ = reply.send(result);
                }
                Ask::Log(event) => self.ssh_log(&event),
            }
        }
    }

    fn ssh_log(&mut self, event: &crate::ssh::server::Event) {
        let name = self
            .topo
            .node(event.device)
            .map_or_else(|| "?".to_string(), |n| n.name.clone());
        self.bottom
            .push_log(trl(&event.text(&name)).into_owned(), LogStatus::Info);
        if self.ssh.syslog.0.elapsed() > Duration::from_secs(10) {
            self.ssh.syslog = (Instant::now(), 0);
        }
        if self.ssh.syslog.1 < SYSLOG_MAX
            && let Some(argv) = self.applied.as_ref().and_then(|b| event.syslog_argv(b))
            && let Some(exec) = self.live_exec()
        {
            self.ssh.syslog.1 += 1;
            std::thread::spawn(move || exec.run_blocking(argv, Duration::from_secs(5)));
        }
    }

    /// Ändringen som sessionen vill göra, prövad mot ritningen som den är nu.
    fn ssh_change(
        &self,
        by: &By,
        edits: &[crate::control::Edit],
        note: &str,
    ) -> Result<(Topology, String), String> {
        if self.samtid_guest() {
            return Err(tr("% En gäst i en delad ritning kan inte ändra den över SSH.").into());
        }
        let (new, out) = crate::ios::apply(&self.topo, edits, note)?;
        crate::ssh::scope::check(&self.topo, &new, by.device)
            .map_err(|e| trl(&format!("% {e}")).into_owned())?;
        if new != self.topo && validate::has_errors(&validate::validate(&new)) {
            return Err(tr("% Ändringen ger fel i ritningen och gjordes inte.").into());
        }
        Ok((new, out.trim_end().to_string()))
    }

    fn ssh_apply(
        &mut self,
        ctx: &egui::Context,
        by: By,
        edits: Vec<crate::control::Edit>,
        note: String,
        reply: Answer,
    ) {
        let (new, out) = match self.ssh_change(&by, &edits, &note) {
            Ok(x) => x,
            Err(e) => {
                let _ = reply.send(Err(e));
                return;
            }
        };
        if new == self.topo {
            let _ = reply.send(Ok(out));
            return;
        }
        if let Some(why) = crate::ssh::scope::needs_approval(
            &self.topo,
            &new,
            self.applied.as_ref(),
            by.device,
            &self.plan_opts(),
        ) {
            let answer = if self.ssh.pending.len() >= PENDING_MAX {
                "% För många ändringar väntar redan på godkännande.".to_string()
            } else {
                self.ssh.pending.push_back((by, edits, note));
                format!("% {why} Ändringen väntar på godkännande i Nätlabbs fönster.")
            };
            let _ = reply.send(Err(trl(&answer).into_owned()));
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
            return;
        }
        let builds = self.ssh_commit(&by, new.clone());
        if builds {
            self.ssh.waiting.push((reply, new, out, Instant::now()));
        } else {
            let note = tr("%Obs: ändringen finns i ritningen; bygg den i Nätlabb.");
            let out = if out.is_empty() {
                note.to_string()
            } else {
                format!("{out}\n{note}")
            };
            let _ = reply.send(Ok(out));
        }
    }

    /// In i ritningen (ett ångra-steg per konfigurationsblock) och bygg.
    /// Ger om den kommer att byggas.
    fn ssh_commit(&mut self, by: &By, new: Topology) -> bool {
        let before = std::mem::replace(&mut self.topo, new);
        let key = (by.session, by.block);
        if self.ssh.groups.get(&key) != Some(&before) {
            self.undo.push(before.clone());
            if self.undo.len() > MAX_UNDO {
                self.undo.remove(0);
            }
        }
        if self.ssh.groups.len() > 64 {
            self.ssh.groups.clear();
        }
        self.ssh.groups.insert(key, self.topo.clone());
        self.redo.clear();
        self.last_edit = None;
        self.dirty = true;
        self.problems = validate::validate(&self.topo);
        self.sanitize_selection();
        self.ssh_edited(&before);
        if direct::same_net(&before, &self.topo) {
            return false;
        }
        // Bygg bara om det byggda var i takt med ritningen före ändringen.
        let in_step = self
            .applied
            .as_ref()
            .is_some_and(|a| direct::same_net(a, &before));
        if self.mode == Mode::Direct {
            self.pending_since = Some(Instant::now());
            return self.exec_alive();
        }
        if in_step && self.exec_alive() && self.running.is_none() && !self.tx.busy() {
            self.start_preview(TxPurpose::Direct);
            return true;
        }
        false
    }

    /// Svara sessionerna när det de ändrat har byggts.
    fn ssh_waiting(&mut self, ctx: &egui::Context) {
        if self.ssh.waiting.is_empty() {
            return;
        }
        let idle = self.running.is_none() && !self.tx.busy();
        let failed = self.tx.failed.is_some();
        let built = |t: &Topology| self.applied.as_ref().is_some_and(|a| direct::same_net(a, t));
        let current = built(&self.topo);
        // Servern ska se det byggda innan klienten får svar.
        if let Some((_, broker, _)) = &self.ssh.running {
            broker.set_view(&self.topo, self.applied.as_ref(), self.exec.as_ref());
        }
        let mut i = 0;
        while i < self.ssh.waiting.len() {
            let (_, target, _, since) = &self.ssh.waiting[i];
            let done = idle && (current || built(target));
            let late = since.elapsed() > BUILD_WAIT;
            if !(done || failed || late) {
                i += 1;
                continue;
            }
            let (reply, _, out, _) = self.ssh.waiting.remove(i);
            let _ = reply.send(if failed {
                Err(tr("% Bygget misslyckades; se loggen i Nätlabb.").into())
            } else if done {
                Ok(out)
            } else {
                Ok(tr("%Obs: ändringen är inte byggd ännu.").into())
            });
        }
        ctx.request_repaint_after(Duration::from_millis(100));
    }

    fn ssh_dialog(&mut self, ctx: &egui::Context) {
        let Some((by, _, _)) = self.ssh.pending.front() else {
            return;
        };
        let device = self.topo.node(by.device).map_or("?", |n| n.name.as_str());
        let intro = trf(format!(
            "{} (från {}) vill ändra {device} över SSH:",
            by.user, by.peer
        ));
        let line = by.line.clone();
        let mut choice = None;
        egui::Window::new(tr("Ändring över SSH"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(intro);
                ui.monospace(line);
                ui.label(tr("Ändringen kan påverka datorns riktiga nät."));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Godkänn")).clicked() {
                        choice = Some(true);
                    }
                    if ui.button(tr("Neka")).clicked() {
                        choice = Some(false);
                    }
                });
            });
        let Some(yes) = choice else { return };
        let Some((by, edits, note)) = self.ssh.pending.pop_front() else {
            return;
        };
        if yes {
            match self.ssh_change(&by, &edits, &note) {
                Ok((new, _)) if new != self.topo => {
                    self.ssh_commit(&by, new);
                }
                Ok(_) => {}
                Err(e) => self.message(tr("Ändringen gjordes inte"), e),
            }
        }
    }
}
