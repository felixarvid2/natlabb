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

/// En ändring som väntar på användarens svar.
struct Pending {
    by: By,
    edits: Vec<crate::control::Edit>,
    note: String,
    /// Enhetens SSH-inställningar när ändringen begärdes.
    ssh: crate::model::Ssh,
}

pub(in crate::gui) struct SshState {
    running: Option<(Server, std::sync::Arc<Broker>, Receiver<Ask>)>,
    config: Config,
    pub(in crate::gui) served: Served,
    approvals: Approvals,
    /// Ritningen efter sessionens senaste ändring i ett block (ångra-steg).
    groups: HashMap<(u64, u32), Topology>,
    /// Ändringar som byggs.
    waiting: Vec<(Answer, Topology, String, Instant)>,
    pending: VecDeque<Pending>,
    /// Användaren byggde något vars SSH inte är godkänt: de här enheterna, så
    /// som de var då.
    confirm: Vec<crate::model::Node>,
    syslog: (Instant, u32),
    /// Katalogen för värdnycklarna.
    pub(super) keys: Option<std::path::PathBuf>,
    /// Loggen över vem som körde vad, och vilket labb den gäller.
    pub(in crate::gui) audit: std::sync::Arc<std::sync::Mutex<crate::ssh::audit::Log>>,
    audit_lab: Option<String>,
    /// Fönstret Kommandologg, och det man söker efter i det.
    pub(in crate::gui) audit_open: bool,
    audit_search: String,
}

impl Default for SshState {
    fn default() -> SshState {
        // Testerna rör inte användarens nycklar och godkännanden.
        let keys = (!cfg!(test)).then(crate::ssh::keys::state_dir).flatten();
        let file = keys.as_ref().map(|d| d.join("godkanda.json"));
        SshState {
            running: None,
            config: Config::default(),
            served: Served::default(),
            approvals: Approvals::load(file),
            groups: HashMap::new(),
            waiting: Vec::new(),
            pending: VecDeque::new(),
            confirm: Vec::new(),
            syslog: (Instant::now(), 0),
            keys,
            audit: Default::default(),
            audit_lab: None,
            audit_open: false,
            audit_search: String::new(),
        }
    }
}

impl App {
    /// Nätet ska byggas. SSH som användaren inte har ställt in själv (ur en
    /// öppnad fil, från en gäst eller AI:n) serveras först efter en fråga.
    pub(super) fn ssh_build_asked(&mut self) {
        let lab = self.journal_key();
        self.ssh.confirm = self
            .topo
            .nodes
            .iter()
            .filter(|n| crate::ssh::active(n) && !self.ssh.approvals.has(&lab, n))
            .cloned()
            .collect();
    }

    /// Svaret på frågan: precis det som visades godkänns.
    fn ssh_confirm(&mut self, yes: bool) {
        let shown = std::mem::take(&mut self.ssh.confirm);
        if yes {
            let lab = self.journal_key();
            self.ssh.approvals.nodes(&lab, &shown);
        }
    }

    fn ssh_confirm_dialog(&mut self, ctx: &egui::Context) {
        if self.ssh.confirm.is_empty() {
            return;
        }
        let mut choice = None;
        egui::Window::new(tr("Tillåta SSH?"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(tr(
                    "Du har inte ställt in de här inloggningarna själv. De kommer från filen, en gäst eller AI:n. Den som kan lösenordet får ändra enheten.",
                ));
                ui.add_space(4.0);
                egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    for n in &self.ssh.confirm {
                        for line in ssh_summary(n) {
                            ui.monospace(line);
                        }
                    }
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("Tillåt SSH")).clicked() {
                        choice = Some(true);
                    }
                    if ui.button(tr("Bygg utan SSH")).clicked() {
                        choice = Some(false);
                    }
                });
            });
        if let Some(yes) = choice {
            self.ssh_confirm(yes);
        }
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
        if let Some(dir) = &self.ssh.keys {
            crate::ssh::keys::renamed(dir, old, &new);
        }
    }

    /// Loggen för det labb som är öppet.
    pub(super) fn ssh_audit(&mut self) -> std::sync::Arc<std::sync::Mutex<crate::ssh::audit::Log>> {
        let lab = self.journal_key();
        if self.ssh.audit_lab.as_ref() != Some(&lab) {
            let file = self.ssh.keys.as_ref().map(|d| crate::ssh::audit::file(d, &lab));
            self.ssh.audit = std::sync::Arc::new(std::sync::Mutex::new(crate::ssh::audit::Log::open(file)));
            self.ssh.audit_lab = Some(lab);
            if let Some((_, broker, _)) = &self.ssh.running {
                broker.set_audit(self.ssh.audit.clone());
            }
        }
        self.ssh.audit.clone()
    }

    pub(super) fn ssh_tick(&mut self, ctx: &egui::Context) {
        self.ssh_serve(ctx);
        self.ssh_asks(ctx);
        self.ssh_waiting(ctx);
        self.ssh_confirm_dialog(ctx);
        self.ssh_dialog(ctx);
        self.ssh_audit_window(ctx);
    }

    /// Vem som körde vad över SSH, senaste först.
    fn ssh_audit_window(&mut self, ctx: &egui::Context) {
        if !self.ssh.audit_open {
            return;
        }
        let log = self.ssh_audit();
        let mut open = true;
        let mut search = std::mem::take(&mut self.ssh.audit_search);
        egui::Window::new(tr("Kommandologg"))
            .open(&mut open)
            .default_size([760.0, 360.0])
            .show(ctx, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut search)
                        .hint_text(tr("Sök på användare, enhet, adress eller kommando"))
                        .desired_width(420.0),
                );
                let log = log.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let found: Vec<&crate::ssh::audit::Record> = log
                    .entries()
                    .iter()
                    .rev()
                    .filter(|r| r.matches(&search))
                    .collect();
                if found.is_empty() {
                    ui.weak(tr("Inga poster."));
                    return;
                }
                let height = ui.text_style_height(&egui::TextStyle::Monospace);
                egui::ScrollArea::both().auto_shrink([false, false]).show_rows(
                    ui,
                    height,
                    found.len(),
                    |ui, rows| {
                        for r in &found[rows] {
                            ui.add(
                                egui::Label::new(RichText::new(r.line()).monospace())
                                    .wrap_mode(egui::TextWrapMode::Extend),
                            );
                        }
                    },
                );
            });
        self.ssh.audit_search = search;
        self.ssh.audit_open = open;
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
            let Some(state) = self.ssh.keys.clone() else {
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
        let audit = self.ssh_audit();
        if let Some((_, broker, _)) = &self.ssh.running {
            broker.set_audit(audit);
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
                Ask::Startup { by, reply } => {
                    let saved = self.path.as_ref().and_then(|p| Topology::load(p).ok());
                    let result = match saved {
                        Some(t) => Ok(crate::ios::running_config(&t, by.device)),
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
        // Kommandona står i kommandologgen.
        if event.what != crate::ssh::server::What::Command {
            self.bottom
                .push_log(trl(&event.text(&name)).into_owned(), LogStatus::Info);
        }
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
        if new != self.topo && crate::ssh::scope::new_errors(&self.topo, &new) {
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
        // Den kan ha kopplats ner medan ändringen låg i kön.
        if let Some((_, broker, _)) = &self.ssh.running
            && !broker.alive(by.session)
        {
            let _ = reply.send(Err(tr(crate::ssh::server::ENDED).into()));
            return;
        }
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
                let ssh = self
                    .topo
                    .node(by.device)
                    .map(|n| n.ssh.clone())
                    .unwrap_or_default();
                self.ssh.pending.push_back(Pending { by, edits, note, ssh });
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
        // Fönstret frågar innan en stor ändring byggs: låt inte klienten hänga.
        let asks = self.tx.review.is_some();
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
            if !(done || failed || late || asks) {
                i += 1;
                continue;
            }
            let (reply, _, out, _) = self.ssh.waiting.remove(i);
            let _ = reply.send(if failed {
                Err(tr("% Bygget misslyckades; se loggen i Nätlabb.").into())
            } else if done {
                Ok(out)
            } else if asks {
                let note = tr(
                    "%Obs: ändringen finns i ritningen och byggs när den har granskats i Nätlabbs fönster.",
                );
                Ok(format!("{out}\n{note}").trim_start().to_string())
            } else {
                Ok(tr("%Obs: ändringen är inte byggd ännu.").into())
            });
        }
        ctx.request_repaint_after(Duration::from_millis(100));
    }

    /// Användarens svar på den äldsta väntande ändringen.
    fn ssh_decide(&mut self, yes: bool) {
        let Some(Pending { by, edits, note, ssh }) = self.ssh.pending.pop_front() else {
            return;
        };
        if !yes {
            return;
        }
        // En ändring av användarna skickar hela listan: en som tagits bort
        // under tiden fick annars komma tillbaka.
        if self.topo.node(by.device).is_none_or(|n| n.ssh != ssh) {
            self.message(
                tr("Ändringen gjordes inte"),
                tr("Enhetens SSH-inställningar har ändrats sedan ändringen begärdes."),
            );
            return;
        }
        match self.ssh_change(&by, &edits, &note) {
            Ok((new, _)) if new != self.topo => {
                self.ssh_commit(&by, new);
            }
            Ok(_) => {}
            Err(e) => self.message(tr("Ändringen gjordes inte"), e),
        }
    }

    fn ssh_dialog(&mut self, ctx: &egui::Context) {
        let Some(Pending { by, .. }) = self.ssh.pending.front() else {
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
        if let Some(yes) = choice {
            self.ssh_decide(yes);
        }
    }
}

/// Vem som kan logga in på enheten: det användaren godkänner.
fn ssh_summary(n: &crate::model::Node) -> Vec<String> {
    let users: Vec<String> = n
        .ssh
        .users
        .iter()
        .map(|u| format!("{} ({})", crate::ssh::clean_name(&u.name), u.privilege))
        .collect();
    let mut out = vec![format!("{}: {}", n.name, users.join(", "))];
    for u in &n.ssh.users {
        for k in &u.keys {
            out.push(format!(
                "  {} {}",
                crate::ssh::clean_name(&u.name),
                crate::ssh::pubkey::fingerprint(k)
            ));
        }
    }
    let aaa = &n.ssh.aaa;
    for (list, kind) in [(&aaa.tacacs, "TACACS+"), (&aaa.radius, "RADIUS")] {
        for s in list.iter().filter(|_| aaa.remote_login()) {
            out.push(format!(
                "  {kind} {}",
                s.ip().map_or_else(|| "-".into(), |a| a.to_string())
            ));
        }
    }
    if n.ssh.scp {
        out.push("  scp".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Ssh, SshUser};

    fn app() -> (App, egui::Context, NodeId, NodeId) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut app = App::new(&cc, None);
        app.backend = Backend::DryRun;
        app.connect = None;
        app.applied = None;
        app.pending_since = None;
        app.mode = Mode::Manual;
        let mut t = Topology::default();
        let r1 = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.add_link(r1, pc);
        t.node_mut(r1).unwrap().ssh = Ssh {
            enabled: true,
            users: vec![SshUser {
                name: "admin".into(),
                password: "hemligt".into(),
                privilege: 15,
                ..SshUser::default()
            }],
            enable_secret: String::new(),
            ..Ssh::default()
        };
        app.topo = t;
        app.undo.clear();
        (app, ctx, r1, pc)
    }

    /// Kör raderna på en SSH-sessions kommandorad och skickar ändringarna till
    /// appen. Ger svaren.
    fn lines(
        app: &mut App,
        ctx: &egui::Context,
        device: NodeId,
        lines: &[&str],
    ) -> Vec<Result<String, String>> {
        let by = By {
            session: 1,
            block: 1,
            device,
            user: "admin".into(),
            peer: "10.0.0.2".into(),
            line: String::new(),
        };
        let mut s = crate::ios::Session::new(device);
        let mut out = Vec::new();
        for line in lines {
            let c = crate::ios::Context {
                topo: &app.topo,
                built: None,
            };
            if let crate::ios::Reply::Edits { edits, note } = s.execute(c, line).unwrap() {
                let (tx, rx) = std::sync::mpsc::channel();
                app.ssh_apply(ctx, by.clone(), edits, note, tx);
                out.push(rx.recv().unwrap());
            }
        }
        out
    }

    #[test]
    fn andringar_gar_in_i_ritningen_med_ett_angra_steg() {
        let (mut app, ctx, r1, pc) = app();
        let before = app.topo.clone();
        let got = lines(
            &mut app,
            &ctx,
            r1,
            &[
                "enable",
                "conf t",
                "hostname kant",
                "ip route 10.9.0.0 255.255.0.0 10.0.0.9",
            ],
        );
        assert!(got.iter().all(Result::is_ok), "{got:?}");
        assert_eq!(app.topo.node(r1).unwrap().name, "kant");
        assert_eq!(app.undo, vec![before]);

        // En session på datorn kan inte ändra routern.
        let topo = app.topo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let by = By {
            session: 2,
            block: 1,
            device: pc,
            user: "x".into(),
            peer: "10.0.0.2".into(),
            line: String::new(),
        };
        let edit =
            serde_json::from_value(serde_json::json!({"op": "set_device", "name": "kant", "lldp": true}))
                .unwrap();
        app.ssh_apply(&ctx, by, vec![edit], String::new(), tx);
        assert!(rx.recv().unwrap().is_err());
        assert_eq!(app.topo, topo);
    }

    #[test]
    fn mot_datorns_nat_vantar_andringen_pa_godkannande() {
        let (mut app, ctx, r1, _) = app();
        let host = app.topo.add_node(NodeKind::External, [0.0, 0.0]);
        app.topo.add_link(r1, host);
        let before = app.topo.clone();
        let got = lines(
            &mut app,
            &ctx,
            r1,
            &["enable", "conf t", "ip route 10.9.0.0 255.255.0.0 10.0.0.9"],
        );
        assert!(got[0].as_ref().unwrap_err().contains("godkännande"), "{got:?}");
        assert_eq!(app.topo, before);
        app.ssh_decide(false);
        assert_eq!(app.topo, before);
        lines(
            &mut app,
            &ctx,
            r1,
            &["enable", "conf t", "ip route 10.9.0.0 255.255.0.0 10.0.0.9"],
        );
        app.ssh_decide(true);
        assert_eq!(app.topo.node(r1).unwrap().ns.routes.len(), 1);

        // Tas en användare bort under tiden kommer den inte tillbaka.
        lines(
            &mut app,
            &ctx,
            r1,
            &["enable", "conf t", "username eva privilege 15 secret hemligt2"],
        );
        app.topo.node_mut(r1).unwrap().ssh.users.clear();
        app.ssh_decide(true);
        assert!(app.topo.node(r1).unwrap().ssh.users.is_empty());
    }

    #[test]
    fn en_oppnad_fil_serveras_forst_nar_anvandaren_byggt() {
        let (mut app, _, _, _) = app();
        app.backend = Backend::Direct;
        app.applied = Some(app.topo.clone());
        assert!(app.ssh_wanted().devices.is_empty());
        // Att bygga ställer bara frågan.
        app.build();
        assert_eq!(app.ssh.confirm.len(), 1);
        assert!(app.ssh_wanted().devices.is_empty());
        app.ssh_confirm(false);
        assert!(app.ssh.confirm.is_empty() && app.ssh_wanted().devices.is_empty());
        app.build();
        // En användare som kommer till efter frågan ingår inte i svaret.
        let mut more = app.topo.clone();
        more.nodes[0].ssh.users.push(SshUser {
            name: "gast".into(),
            password: "gast".into(),
            privilege: 15,
            ..SshUser::default()
        });
        let asked = std::mem::replace(&mut app.topo, more.clone());
        app.applied = Some(more);
        app.ssh_confirm(true);
        assert!(app.ssh_wanted().devices.is_empty());
        app.applied = Some(asked.clone());
        app.topo = asked;
        assert_eq!(app.ssh_wanted().devices.len(), 1);
        app.build();
        assert!(app.ssh.confirm.is_empty());
        app.backend = Backend::DryRun;
        assert!(app.ssh_wanted().devices.is_empty());
    }

    struct Accept;

    impl russh::client::Handler for Accept {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// Fönstrets server från början till slut: en klient på 127.0.0.1 ändrar,
    /// appen tar emot ändringen i sin egen tråd och klienten får svaret.
    #[test]
    fn fonstrets_server_tar_emot_en_andring() {
        let (mut app, ctx, r1, _) = app();
        let keys = std::env::temp_dir().join(format!("natlabb-sshgui-{}", std::process::id()));
        app.ssh.keys = Some(keys.clone());
        app.topo.node_mut(r1).unwrap().name = format!("gui{}", std::process::id());
        app.backend = Backend::Direct;
        app.exec = None;
        app.applied = Some(app.topo.clone());
        app.ssh_build_asked();
        app.ssh_confirm(true);
        app.ssh_serve(&ctx);
        let port = app.ssh.served.ports[&r1];

        let client = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let config = std::sync::Arc::new(russh::client::Config::default());
                let mut c = russh::client::connect(config, ("127.0.0.1", port), Accept)
                    .await
                    .unwrap();
                assert!(
                    c.authenticate_password("admin", "hemligt")
                        .await
                        .unwrap()
                        .success()
                );
                let mut channel = c.channel_open_session().await.unwrap();
                channel
                    .exec(true, "conf t\nip route 10.9.0.0 255.255.0.0 10.0.0.9")
                    .await
                    .unwrap();
                let mut status = None;
                while let Some(msg) = channel.wait().await {
                    match msg {
                        russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                        russh::ChannelMsg::Close => break,
                        _ => {}
                    }
                }
                status
            })
        });
        for _ in 0..2000 {
            if client.is_finished() {
                break;
            }
            app.ssh_serve(&ctx);
            app.ssh_asks(&ctx);
            app.ssh_waiting(&ctx);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(client.join().unwrap(), Some(0));
        assert_eq!(app.topo.node(r1).unwrap().ns.routes.len(), 1);
        assert_eq!(app.undo.len(), 1);
        // Inget byggt nät kvar: servern stängs.
        app.applied = None;
        app.ssh_serve(&ctx);
        assert!(app.ssh.running.is_none());
        let _ = std::fs::remove_dir_all(keys);
    }
}
