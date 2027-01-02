//! Azure i huvudfönstret: inloggningsstatus, VM-lista, Anslut/Koppla från,
//! tunnelns hälsa och hjälpfönstret. Själva Azure-fönstret ligger i azure_win.rs.

use crate::i18n::{tr, trf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::azure_win::{AzureAction, AzureWindow};
use super::inspector::{AzureUi, Tunnel};
use super::*;
use crate::azure::{self, Account, AzVm, Connected};
use crate::control::{Pending, Response};

enum AzMsg {
    Line(String),
    Connected(Result<Connected, String>),
    Finished(Result<(), String>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JobKind {
    Connect,
    Disconnect,
    Start,
    Stop,
}

/// Molnmaskinen ett jobb gäller.
#[derive(Clone)]
enum CloudCfg {
    Azure(crate::model::AzureConfig),
    Aws(crate::model::AwsConfig),
}

struct AzJob {
    node: NodeId,
    kind: JobKind,
    rx: Receiver<AzMsg>,
    log_key: u64,
}

struct Hs {
    since: Instant,
    last_poll: Option<Instant>,
    rx: Option<Receiver<Option<u64>>>,
}

#[derive(Default)]
pub(super) struct AzState {
    pub installed: bool,
    installed_at: Option<Instant>,
    /// `None` = ännu inte kontrollerat.
    pub account: Option<Option<Account>>,
    account_rx: Option<Receiver<Option<Account>>>,
    account_at: Option<Instant>,
    /// VM-listan hämtades för den här inloggningen.
    vms_loaded: bool,
    pub win: AzureWindow,
    /// Svar som väntar på att ett jobb ska bli klart (AI-förfrågningar).
    pub(super) replies: Vec<(NodeId, Pending)>,
    pub busy: HashMap<NodeId, String>,
    pub progress: HashMap<NodeId, Vec<String>>,
    jobs: Vec<AzJob>,
    pub tunnel: HashMap<NodeId, Tunnel>,
    hs: HashMap<NodeId, Hs>,
    pub badge: HashMap<NodeId, bool>,
    pub help: bool,
}

/// Namn för en Azure-nod: `az-` + VM-namnet, bara a-z, 0-9 och bindestreck, högst 15 tecken.
pub(super) fn node_name(vm: &str) -> String {
    let clean: String = vm
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let clean = clean.trim_matches('-');
    let mut n = format!("az-{clean}");
    n.truncate(15);
    n.trim_end_matches('-').to_string()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn az_ui(az: &AzState, missing_wg: bool, manual: bool) -> AzureUi<'_> {
    AzureUi {
        installed: az.installed,
        logged_in: az.account.as_ref().map(|a| a.is_some()),
        account: az.account.as_ref().and_then(|a| a.as_ref()),
        vms: az.win.vms(),
        vms_loading: false,
        busy: &az.busy,
        progress: &az.progress,
        tunnel: &az.tunnel,
        missing_wg,
        manual,
    }
}

impl App {
    pub(super) fn wg_missing(&self) -> bool {
        self.feat
            .missing
            .iter()
            .any(|t| t.cmd == "wg" || t.package.contains("wireguard"))
    }

    fn wg_packages(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for t in self
            .feat
            .missing
            .iter()
            .filter(|t| t.cmd == "wg" || t.cmd.contains("wireguard") || t.package.contains("wireguard"))
        {
            if !v.iter().any(|p| p == t.package) {
                v.push(t.package.to_string());
            }
        }
        if v.is_empty() {
            v.push("wireguard-tools".into());
        }
        v
    }

    pub(super) fn az_install_wg(&mut self) {
        let p = self.wg_packages();
        self.install_deps(p);
    }

    /// Frågar om inloggning och VM-lista på nytt.
    pub(super) fn az_refresh(&mut self) {
        self.az.account_at = None;
        self.az.installed_at = None;
        self.az.vms_loaded = false;
    }

    pub(super) fn az_refresh_vms(&mut self) {
        self.az.win.refresh();
    }

    /// Azure-fönstret och det det ber om.
    pub(super) fn az_window(&mut self, ctx: &egui::Context) {
        match self.az.win.show(ctx) {
            Some(AzureAction::AddToDrawing { vm, subscription }) => self.az_add_vm(&vm, &subscription),
            Some(AzureAction::InstallAz) => self.az_install(),
            None => {}
        }
    }

    /// Installerar az som root (Azure-fönstrets "Installera az").
    pub(super) fn az_install(&mut self) {
        if self.exec_alive() {
            self.az_install_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::InstallAz, 0));
        }
    }

    pub(super) fn az_install_now(&mut self) {
        let Some(exec) = self.live_exec() else { return };
        let argv = azure::install_argv();
        let key = self.bottom.push_log(plan::cmd_line(&argv), LogStatus::Running);
        self.bottom.tab = Tab::Log;
        let job = exec.spawn(argv);
        self.routes.insert(job, Route::Deps(key));
    }

    /// Lägger en Azure-VM i ritningen som en ny nod och markerar den.
    pub(super) fn az_add_vm(&mut self, vm: &AzVm, subscription: &str) {
        let (mut x, mut y) = (260.0f32, 220.0f32);
        if !self.topo.nodes.is_empty() {
            let n = self.topo.nodes.len() as f32;
            x = self.topo.nodes.iter().map(|n| n.pos[0]).fold(f32::MIN, f32::max) + 170.0;
            y = self.topo.nodes.iter().map(|n| n.pos[1]).sum::<f32>() / n;
        }
        let id = self.topo.add_node(NodeKind::Azure, [x, y]);
        let base = node_name(&vm.name);
        let mut name = base.clone();
        let mut i = 2;
        while self.topo.nodes.iter().any(|n| n.name == name && n.id != id) {
            let suffix = format!("-{i}");
            let mut b = base.clone();
            b.truncate(15 - suffix.len());
            name = format!("{}{suffix}", b.trim_end_matches('-'));
            i += 1;
        }
        if let Some(n) = self.topo.node_mut(id) {
            n.name = name.clone();
            n.azure.subscription = subscription.to_string();
            n.azure.resource_group = vm.resource_group.clone();
            n.azure.vm_name = vm.name.clone();
            n.azure.public_ip = vm.public_ip.clone();
        }
        self.canvas.selection = Selection::Node(id);
        self.last_edit = None;
        self.want_fit = true;
        self.event(trf(format!("Dra en kabel från {name} till en switch.")));
        self.toast(trf(format!(
            "La till {name}. Dra en kabel från {name} till en switch."
        )));
    }

    // -----------------------------------------------------------------------
    // Anslut, koppla från, starta, stoppa

    fn az_node_cfg(&self, id: NodeId) -> Option<crate::model::AzureConfig> {
        self.topo
            .node(id)
            .filter(|n| n.kind == NodeKind::Azure)
            .map(|n| n.azure.clone())
    }

    /// Startar ett jobb i bakgrunden för en Azure-VM eller EC2-instans.
    pub(super) fn az_job_start(&mut self, id: NodeId, kind: JobKind, label: &str) -> bool {
        if self.az.busy.contains_key(&id) {
            return false;
        }
        let Some(cfg) = self.topo.node(id).and_then(|n| match n.kind {
            NodeKind::Azure => Some(CloudCfg::Azure(n.azure.clone())),
            NodeKind::Aws => Some(CloudCfg::Aws(n.aws.clone())),
            _ => None,
        }) else {
            return false;
        };
        let name = self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
        let (tx, rx) = channel();
        let topo = self.topo.clone();
        let t2 = tx.clone();
        let progress = move |l: &str| {
            let _ = t2.send(AzMsg::Line(l.to_string()));
        };
        let title = match &cfg {
            CloudCfg::Azure(cfg) => match kind {
                JobKind::Connect => trf(format!("Azure: ansluter {name} ({})", cfg.vm_name)),
                JobKind::Disconnect => trf(format!("Azure: kopplar från {name}")),
                JobKind::Start => trf(format!("Azure: startar {}", cfg.vm_name)),
                JobKind::Stop => trf(format!("Azure: stoppar {}", cfg.vm_name)),
            },
            CloudCfg::Aws(cfg) => {
                let vm = crate::aws::clean(&cfg.instance_id);
                match kind {
                    JobKind::Connect => trf(format!("AWS: ansluter {name} ({vm})")),
                    JobKind::Disconnect => trf(format!("AWS: kopplar från {name}")),
                    JobKind::Start => trf(format!("AWS: startar {vm}")),
                    JobKind::Stop => trf(format!("AWS: stoppar {vm}")),
                }
            }
        };
        let log_key = self.bottom.push_log(title, LogStatus::Running);
        std::thread::spawn(move || {
            // az kan krascha eller saknas: fånga det som ett fel i stället för att dö tyst.
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let done = |r: anyhow::Result<()>| AzMsg::Finished(r.map_err(|e| format!("{e:#}")));
                let msg = match (kind, &cfg) {
                    (JobKind::Connect, cfg) => {
                        let r = match cfg {
                            CloudCfg::Azure(_) => azure::connect(&topo, id, &progress),
                            CloudCfg::Aws(_) => crate::aws::connect(&topo, id, &progress),
                        };
                        AzMsg::Connected(r.map_err(|e| format!("{e:#}")))
                    }
                    (JobKind::Disconnect, CloudCfg::Azure(c)) => done(azure::disconnect(c, &progress)),
                    (JobKind::Disconnect, CloudCfg::Aws(c)) => done(crate::aws::disconnect(c, &progress)),
                    (JobKind::Start, CloudCfg::Azure(c)) => done(azure::start_vm(c)),
                    (JobKind::Start, CloudCfg::Aws(c)) => done(crate::aws::start_instance(c)),
                    (JobKind::Stop, CloudCfg::Azure(c)) => done(azure::stop_vm(c)),
                    (JobKind::Stop, CloudCfg::Aws(c)) => done(crate::aws::stop_instance(c)),
                };
                let _ = tx.send(msg);
            }));
            if run.is_err() {
                let failed = if matches!(cfg, CloudCfg::Aws(_)) {
                    tr("aws gick inte att köra")
                } else {
                    tr("az gick inte att köra")
                };
                let _ = tx.send(AzMsg::Finished(Err(failed.into())));
            }
        });
        self.az.busy.insert(id, label.to_string());
        self.az.progress.insert(id, Vec::new());
        self.az.jobs.push(AzJob {
            node: id,
            kind,
            rx,
            log_key,
        });
        true
    }

    /// En AI-förfrågan om en Azure-enhet. Svaret skickas när jobbet är klart.
    pub(super) fn az_request(&mut self, device: &str, what: &str, p: Pending) {
        let reply = |p: Pending, ok: bool, m: String| {
            p.reply(Response {
                ok,
                message: m,
                data: serde_json::Value::Null,
            })
        };
        let id = self.topo.nodes.iter().find(|n| n.name == device).map(|n| n.id);
        let Some(id) = id else {
            return reply(p, false, trf(format!("Enheten {device} finns inte.")));
        };
        if self.topo.node(id).is_some_and(|n| n.kind != NodeKind::Azure) {
            return reply(p, false, trf(format!("{device} är ingen Azure-VM.")));
        }
        let cfg = self.az_node_cfg(id).unwrap_or_default();
        if !cfg.chosen() {
            return reply(
                p,
                false,
                trf(format!(
                    "{device} har ingen VM vald. Sätt azure_vm med natlabb_edit (set_device) först."
                )),
            );
        }
        if self.az.busy.contains_key(&id) {
            return reply(
                p,
                false,
                trf(format!(
                    "{device} håller redan på med något. Försök igen om en stund."
                )),
            );
        }
        if what == "connect" {
            if self.wg_missing() {
                return reply(p, false, tr("WireGuard saknas på datorn. Installera det under Azure-fönstret eller i panelen och försök igen.").into());
            }
            if self.topo.links_of(id).next().is_none() {
                return reply(
                    p,
                    false,
                    trf(format!("Dra en kabel från {device} till en switch först.")),
                );
            }
        }
        let (kind, label) = match what {
            "connect" => (JobKind::Connect, tr("Ansluter (AI)…")),
            "disconnect" => (JobKind::Disconnect, tr("Kopplar från (AI)…")),
            "start" => (JobKind::Start, tr("Startar VM:en i Azure (AI)…")),
            _ => (JobKind::Stop, tr("Stoppar VM:en i Azure (AI)…")),
        };
        if self.az_job_start(id, kind, label) {
            self.az.replies.push((id, p));
        } else {
            reply(p, false, tr("Kunde inte starta jobbet.").into());
        }
    }

    pub(super) fn az_connect(&mut self, id: NodeId) {
        if self.wg_missing() {
            self.message(
                tr("WireGuard saknas"),
                tr("Tunneln behöver WireGuard. Tryck på Installera WireGuard i panelen till höger och försök igen."),
            );
            return;
        }
        if self.topo.links_of(id).next().is_none() {
            let text = if self.topo.node(id).is_some_and(|n| n.kind == NodeKind::Aws) {
                tr(
                    "Dra en kabel från AWS-instansen till en switch (eller en dator) innan du ansluter. Då vet programmet var tunneln ska sitta.",
                )
            } else {
                tr(
                    "Dra en kabel från Azure-VM:en till en switch (eller en dator) innan du ansluter. Då vet programmet var tunneln ska sitta.",
                )
            };
            self.message(tr("Dra en kabel först"), text);
            return;
        }
        self.az_job_start(id, JobKind::Connect, tr("Ansluter… det tar någon minut"));
    }

    pub(super) fn az_disconnect(&mut self, id: NodeId) {
        self.az_job_start(id, JobKind::Disconnect, tr("Kopplar från…"));
    }

    pub(super) fn az_start_vm(&mut self, id: NodeId) {
        self.az_job_start(
            id,
            JobKind::Start,
            tr("Startar VM:en i Azure… det tar någon minut"),
        );
    }

    pub(super) fn az_stop_vm(&mut self, id: NodeId) {
        self.az_job_start(id, JobKind::Stop, tr("Stoppar VM:en i Azure…"));
    }

    fn az_job_done(&mut self, job: AzJob, msg: AzMsg) {
        let id = job.node;
        self.az.busy.remove(&id);
        let name = self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
        let aws = self.topo.node(id).is_some_and(|n| n.kind == NodeKind::Aws);
        let mut outcome: (bool, String) = (true, String::new());
        let set_status = |app: &mut App, ok: bool, out: Option<String>| {
            if let Some(e) = app.bottom.log_mut(job.log_key) {
                e.status = if ok { LogStatus::Ok } else { LogStatus::Failed };
                if let Some(o) = out {
                    e.output.push_str(&o);
                    e.output.push('\n');
                }
            }
        };
        match (job.kind, msg) {
            (JobKind::Connect, AzMsg::Connected(Ok(c))) => {
                set_status(self, true, None);
                if self.topo.node(id).is_some() {
                    self.last_edit = None;
                    if let Some(n) = self.topo.node_mut(id) {
                        if aws {
                            n.aws.remote_pubkey = c.remote_pubkey;
                            n.aws.public_ip = c.public_ip;
                        } else {
                            n.azure.remote_pubkey = c.remote_pubkey;
                            n.azure.public_ip = c.public_ip;
                        }
                    }
                    self.az.hs.remove(&id);
                    self.az.tunnel.remove(&id);
                    self.event(if aws {
                        trf(format!("{name} är förberedd i AWS. Tunneln byggs nu."))
                    } else {
                        trf(format!("{name} är förberedd i Azure. Tunneln byggs nu."))
                    });
                    self.toast(match (self.mode == Mode::Manual, aws) {
                        (true, false) => tr("Azure-sidan är klar. Tryck på Bygg (F5) för att bygga tunneln."),
                        (true, true) => tr("AWS-sidan är klar. Tryck på Bygg (F5) för att bygga tunneln."),
                        (false, false) => tr("Azure-sidan är klar. Tunneln byggs."),
                        (false, true) => tr("AWS-sidan är klar. Tunneln byggs."),
                    });
                }
            }
            (JobKind::Connect, AzMsg::Connected(Err(e))) => {
                outcome = (false, e.clone());
                set_status(self, false, Some(e.clone()));
                let text = if aws {
                    trf(format!(
                        "{e}\n\nKontrollera att du är inloggad (Nät, AWS), att instansen är igång, har en publik adress och svarar i SSM. Se fliken Logg för detaljer."
                    ))
                } else {
                    trf(format!(
                        "{e}\n\nKontrollera att du är inloggad (Nät, Azure), att VM:en är igång och att den har en publik adress. Se fliken Logg för detaljer."
                    ))
                };
                self.message(tr("Det gick inte att ansluta"), text);
            }
            (JobKind::Disconnect, AzMsg::Finished(r)) => {
                // Tunneln här tas bort även om Azure-sidan inte nåddes (t.ex. avstängd VM).
                if self.topo.node(id).is_some() {
                    self.last_edit = None;
                    if let Some(n) = self.topo.node_mut(id) {
                        if aws {
                            n.aws.remote_pubkey.clear();
                        } else {
                            n.azure.remote_pubkey.clear();
                        }
                    }
                }
                self.az.hs.remove(&id);
                self.az.tunnel.remove(&id);
                match r {
                    Ok(()) => {
                        set_status(self, true, None);
                        self.toast(tr("Frånkopplad."));
                    }
                    Err(e) if aws => {
                        outcome = (
                            true,
                            trf(format!("Frånkopplad här, men AWS-sidan städades inte: {e}")),
                        );
                        set_status(self, false, Some(e.clone()));
                        self.message(
                            tr("Frånkopplad här, men AWS-sidan städades inte"),
                            trf(format!("{e}\n\nTunneln på den här datorn är borta. Kontrollera säkerhetsgruppen i AWS-konsolen: UDP-porten kan fortfarande vara öppen.")),
                        );
                    }
                    Err(e) => {
                        outcome = (
                            true,
                            trf(format!("Frånkopplad här, men Azure-sidan städades inte: {e}")),
                        );
                        set_status(self, false, Some(e.clone()));
                        self.message(
                            tr("Frånkopplad här, men Azure-sidan städades inte"),
                            trf(format!("{e}\n\nTunneln på den här datorn är borta. Om VM:en var avstängd tas resten bort nästa gång du ansluter.")),
                        );
                    }
                }
            }
            (JobKind::Start | JobKind::Stop, AzMsg::Finished(r)) => {
                match r {
                    Ok(()) => {
                        set_status(self, true, None);
                        self.toast(match (job.kind == JobKind::Start, aws) {
                            (true, false) => tr("VM:en i Azure är startad."),
                            (false, false) => tr("VM:en i Azure är stoppad."),
                            (true, true) => tr("Instansen i AWS är startad."),
                            (false, true) => tr("Instansen i AWS är stoppad."),
                        });
                    }
                    Err(e) => {
                        outcome = (false, e.clone());
                        set_status(self, false, Some(e.clone()));
                        let title = if aws {
                            tr("AWS-kommandot misslyckades")
                        } else {
                            tr("Azure-kommandot misslyckades")
                        };
                        self.message(title, e);
                    }
                }
                if aws {
                    self.aw.win.refresh();
                } else {
                    self.az.vms_loaded = false;
                }
            }
            _ => {}
        }
        self.az.progress.remove(&id);
        // AI-förfrågningar som väntar på det här jobbet.
        let waiting: Vec<Pending> = {
            let mut keep = Vec::new();
            let mut take = Vec::new();
            for (n, p) in std::mem::take(&mut self.az.replies) {
                if n == id { take.push(p) } else { keep.push((n, p)) }
            }
            self.az.replies = keep;
            take
        };
        for p in waiting {
            let (ok, m) = outcome.clone();
            let done_msg = match job.kind {
                JobKind::Connect if aws => trf(format!("{name} är ansluten i AWS och tunneln byggs.")),
                JobKind::Connect => trf(format!("{name} är ansluten i Azure och tunneln byggs.")),
                JobKind::Disconnect => trf(format!("{name} är frånkopplad.")),
                JobKind::Start if aws => trf(format!("Instansen för {name} är startad i AWS.")),
                JobKind::Start => trf(format!("VM:en för {name} är startad i Azure.")),
                JobKind::Stop if aws => trf(format!("Instansen för {name} är stoppad i AWS.")),
                JobKind::Stop => trf(format!("VM:en för {name} är stoppad i Azure.")),
            };
            if ok && job.kind == JobKind::Connect {
                self.ai_wait_build(p, done_msg);
            } else {
                p.reply(Response {
                    ok,
                    message: if m.is_empty() { done_msg } else { m },
                    data: serde_json::Value::Null,
                });
            }
        }
    }

    // -----------------------------------------------------------------------
    // Varje bild

    pub(super) fn az_tick(&mut self, ctx: &egui::Context) {
        // az installerat?
        if self
            .az
            .installed_at
            .is_none_or(|t| t.elapsed() > Duration::from_secs(8))
        {
            self.az.installed = std::panic::catch_unwind(azure::installed).unwrap_or(false);
            self.az.installed_at = Some(Instant::now());
        }
        // Konto.
        if let Some(rx) = &self.az.account_rx {
            match rx.try_recv() {
                Ok(a) => {
                    self.az.account = Some(a);
                    self.az.account_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => {
                    self.az.account = Some(None);
                    self.az.account_rx = None;
                }
            }
        }
        let want_account = self.az.installed
            && self.az.account_rx.is_none()
            && (self
                .az
                .account_at
                .is_none_or(|t| t.elapsed() > Duration::from_secs(20)))
            && (self.az.win.open
                || self.az.account.is_none()
                || self.topo.nodes.iter().any(|n| n.kind == NodeKind::Azure));
        if want_account {
            self.az.account_at = Some(Instant::now());
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let a = std::panic::catch_unwind(|| azure::account().ok().flatten()).unwrap_or(None);
                let _ = tx.send(a);
            });
            self.az.account_rx = Some(rx);
        }
        if !self.az.installed && self.az.account.is_none() {
            self.az.account = Some(None);
        }
        // VM-listan hämtas av Azure-fönstret när en Azure-nod markeras första gången.
        let logged_in = self.az.account.as_ref().is_some_and(|a| a.is_some());
        let sel_azure = matches!(self.canvas.selection, Selection::Node(n) if self.topo.node(n).is_some_and(|x| x.kind == NodeKind::Azure));
        if !logged_in {
            self.az.vms_loaded = false;
        } else if sel_azure && !self.az.vms_loaded {
            self.az.vms_loaded = true;
            self.az.win.refresh();
        }
        // Pågående jobb.
        let jobs = std::mem::take(&mut self.az.jobs);
        for job in jobs {
            let mut done = None;
            loop {
                match job.rx.try_recv() {
                    Ok(AzMsg::Line(l)) => {
                        if let Some(e) = self.bottom.log_mut(job.log_key) {
                            e.output.push_str(&l);
                            e.output.push('\n');
                        }
                        self.az.progress.entry(job.node).or_default().push(l);
                    }
                    Ok(m) => {
                        done = Some(m);
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(_) => {
                        done = Some(AzMsg::Finished(Err(tr("az avslutades oväntat").into())));
                        break;
                    }
                }
            }
            match done {
                Some(m) => self.az_job_done(job, m),
                None => self.az.jobs.push(job),
            }
        }
        if !self.az.jobs.is_empty() || self.az.account_rx.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        self.az_poll_tunnels(ctx);
    }

    /// Frågar WireGuard om senaste kontakt för varje byggd, ansluten Azure-nod.
    fn az_poll_tunnels(&mut self, ctx: &egui::Context) {
        let mut live: Vec<(NodeId, String, bool)> = Vec::new();
        if let Some(a) = &self.applied {
            for n in a.nodes.iter().filter(|n| n.cloud().is_some_and(|c| c.connected)) {
                if let Some(ov) = crate::cloud::overlay(a, n.id) {
                    live.push((n.id, ov.local_wg, true));
                }
            }
        }
        let ids: Vec<NodeId> = live.iter().map(|l| l.0).collect();
        self.az.hs.retain(|k, _| ids.contains(k));
        self.az.tunnel.retain(|k, _| ids.contains(k));
        self.az.badge.retain(|k, _| ids.contains(k));
        if live.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_secs(1));
        let exec = self.live_exec();
        for (id, wg, _) in live {
            let hs = self.az.hs.entry(id).or_insert(Hs {
                since: Instant::now(),
                last_poll: None,
                rx: None,
            });
            if let Some(rx) = &hs.rx {
                match rx.try_recv() {
                    Ok(r) => {
                        hs.rx = None;
                        let t = match r {
                            Some(epoch) if epoch > 0 => Tunnel::Up(now_secs().saturating_sub(epoch)),
                            _ => Tunnel::NoContact(hs.since.elapsed().as_secs()),
                        };
                        self.az.badge.remove(&id);
                        match t {
                            Tunnel::Up(_) => {
                                self.az.badge.insert(id, true);
                            }
                            Tunnel::NoContact(s) if s >= 30 => {
                                self.az.badge.insert(id, false);
                            }
                            _ => {}
                        }
                        self.az.tunnel.insert(id, t);
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(_) => hs.rx = None,
                }
            }
            let due = hs.last_poll.is_none_or(|t| t.elapsed() > Duration::from_secs(5));
            if hs.rx.is_none() && due && self.running.is_none() {
                let Some(exec) = exec.clone() else { continue };
                hs.last_poll = Some(Instant::now());
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let o = exec.run_blocking(
                        ["wg", "show", wg.as_str(), "latest-handshakes"]
                            .map(String::from)
                            .to_vec(),
                        Duration::from_secs(5),
                    );
                    let epoch = if o.ok() {
                        Some(
                            o.stdout
                                .lines()
                                .filter_map(|l| {
                                    l.split_whitespace().nth(1).and_then(|x| x.parse::<u64>().ok())
                                })
                                .max()
                                .unwrap_or(0),
                        )
                    } else {
                        None
                    };
                    let _ = tx.send(epoch);
                });
                hs.rx = Some(rx);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Hjälp

    pub(super) fn az_help_window(&mut self, ctx: &egui::Context) {
        if !self.az.help {
            return;
        }
        let mut open = true;
        egui::Window::new(tr("Så kopplar du in Azure")).default_pos(egui::pos2(240.0, 100.0)).open(&mut open).default_width(500.0).show(ctx, |ui| {
            for (i, t) in [
                tr("Installera az (Azure CLI). Tryck på Azure i verktygsfältet så erbjuder fönstret att installera det åt dig."),
                tr("Logga in: fönstret visar en kod och en webbadress. Öppna adressen i en webbläsare, skriv koden och logga in med ditt Azure-konto."),
                tr("Lägg till VM:en: välj den i listan och tryck på Lägg till i ritningen. Den dyker upp som en blå moln-enhet."),
                tr("Dra en kabel från Azure-enheten till en switch och tryck på Föreslå för en adress i samma nät som resten av labben."),
                tr("Tryck på Anslut i panelen till höger. Programmet förbereder VM:en och bygger tunneln. Därefter kan du öppna en konsol på en dator och pinga Azure-VM:ens adress."),
            ]
            .iter()
            .enumerate()
            {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).strong());
                    ui.label(*t);
                });
            }
            ui.add_space(6.0);
            ui.label(RichText::new(tr("Bra att veta")).strong());
            ui.label(tr("VM:en måste vara en Linux-VM med publik IP-adress. Tunneln kostar inget extra i Azure."));
            ui.label(tr("Det fungerar även från en VM eller bakom NAT, eftersom den här datorn alltid är den som ringer upp."));
            ui.label(tr("Stäng av Azure-VM:en när du är klar (Stoppa i panelen), så att den inte kostar pengar."));
        });
        self.az.help = open;
    }
}

#[cfg(test)]
mod tests {
    use super::node_name;

    #[test]
    fn nodnamn_fran_vm_namn() {
        assert_eq!(node_name("labb-vm"), "az-labb-vm");
        assert_eq!(node_name("Min_Stora.VM-1234567"), "az-min-stora-vm");
        assert!(node_name("x".repeat(40).as_str()).len() <= 15);
    }
}
