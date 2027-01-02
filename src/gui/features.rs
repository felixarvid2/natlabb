//! Nybörjarstöd, VM:ar och AI-styrning (MCP): välkomstfönster, guide,
//! nedladdning och start av VM:ar, samt förfrågningar från `natlabb mcp`.

use crate::i18n::{tr, trf, trl};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::super::tutorial::{Highlight, Tutorial, TutorialAction, TutorialInput};
use super::super::welcome::{self, WelcomeAction};
use super::*;
use crate::addressing;
use crate::control::{self, ControlServer, Pending, Request, Response};
use crate::deps::{self, Tool as DepTool};
use crate::portsecurity;
use crate::services;
use crate::vm::{self, Prepared};

pub(super) struct Download {
    done: Arc<AtomicU64>,
    total: Arc<AtomicU64>,
    rx: Receiver<anyhow::Result<PathBuf>>,
}

/// En omstart av en tjänst som pågår i bakgrunden.
pub(super) struct SvcOp {
    what: String,
    rx: Receiver<Result<(), String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WaitKind {
    Build,
    Teardown,
}

pub(super) struct AiWait {
    pending: Pending,
    kind: WaitKind,
    started: bool,
    since: Instant,
    /// Eget svar när bygget lyckas.
    done: Option<String>,
}

#[derive(Default)]
pub(super) struct Feat {
    pub welcome: bool,
    pub tutorial: Option<Tutorial>,
    pub tut_console: bool,
    pub tut_ping_base: usize,
    pub missing: Vec<&'static DepTool>,
    pub kvm: bool,
    pub missing_at: Option<Instant>,
    pub downloads: HashMap<String, Download>,
    pub vm_jobs: HashMap<NodeId, JobId>,
    pub vm_prep: HashMap<NodeId, Receiver<anyhow::Result<Prepared>>>,
    pub vm_queue: HashSet<NodeId>,
    /// Senaste avläsningen av system-VM:ar.
    pub vm_live: HashMap<NodeId, crate::vmsys::agent::Info>,
    pub vm_reply: HashMap<NodeId, Pending>,
    pub confirm_reset: Option<NodeId>,
    /// Tjänsten vars sparade data användaren har bett att få ta bort.
    pub confirm_clear: Option<(NodeId, usize)>,
    pub help_vm: bool,
    pub ai_win: bool,
    pub control: Option<ControlServer>,
    waits: Vec<AiWait>,
    pub diag: Vec<(Receiver<Response>, Pending)>,
    pub plan_finished: Option<(bool, Option<(String, String)>)>,
    pub last_event: Option<(String, Instant)>,
    pub rects: Vec<(Highlight, egui::Rect)>,
    pub svc_ops: Vec<SvcOp>,
    /// Engångskommandon som väntar på svar: (vad, svaret eller felet).
    pub runs: Vec<(String, std::sync::mpsc::Receiver<Result<String, String>>)>,
    pub dl_view: HashMap<String, (u64, u64)>,
    pub run_set: HashSet<NodeId>,
    pub start_set: HashSet<NodeId>,
    pub qemu_missing: bool,
    /// Ändringen i den här bilden kom från en AI (inga automatiska adresser).
    pub from_ai: bool,
}

fn qemu_related(t: &DepTool) -> bool {
    t.cmd.contains("qemu")
        || t.cmd == "cloud-localds"
        || t.package.contains("qemu")
        || t.package.contains("cloud-image")
}

fn count_bytes_from(b: &BottomState) -> usize {
    b.consoles
        .iter()
        .flat_map(|c| c.lines.iter())
        .filter(|l| l.contains("bytes from"))
        .count()
}

fn resp(ok: bool, message: impl Into<String>) -> Response {
    Response {
        ok,
        message: message.into(),
        data: serde_json::Value::Null,
    }
}

const GUEST_AI_OFF: &str =
    "Du är gäst i någon annans ritning. AI-styrningen är avstängd tills du lämnar den.";

impl App {
    pub(super) fn init_features(&mut self) {
        self.refresh_missing();
        // Frågan om lösenord till en skyddad fil får inte hamna bakom välkomstrutan.
        self.feat.welcome = !self.prefs.welcome_seen && !self.skydd.is_asking();
        match ControlServer::start() {
            Ok(s) => self.feat.control = Some(s),
            Err(e) => eprintln!("{}", trf(format!("natlabb: AI-styrningen startade inte: {e:#}"))),
        }
    }

    pub(super) fn refresh_missing(&mut self) {
        self.feat.missing = deps::missing();
        self.feat.kvm = deps::has_kvm();
        self.feat.missing_at = Some(Instant::now());
    }

    pub(super) fn qemu_missing(&self) -> bool {
        self.feat.missing.iter().any(|t| qemu_related(t))
    }

    /// Startar om en tjänst: stoppar den (fel ignoreras), väntar tills pid-filen
    /// slutar svara och startar den sedan. Körs i bakgrunden så att gränssnittet
    /// inte stannar.
    pub(super) fn service_restart(&mut self, id: NodeId, index: usize) {
        if self.applied.is_none() {
            self.message(
                tr("Nätet är inte byggt"),
                tr("Bygg nätet först, så att tjänsten finns."),
            );
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let Some(t) = self.samtid_trusted(id) else { return };
        let Some(n) = t.node(id) else { return };
        let Some(s) = n.ns.services.get(index) else {
            return;
        };
        let what = trf(format!("Omstart av {}", services::describe(s)));
        let (stop, start) = services::restart_argv(n, index);
        let stop = services::in_ns(n, stop);
        let start = services::in_ns(n, start);
        let check = services::check_argv(n, index);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            // Stoppet får misslyckas: tjänsten kan redan vara stoppad.
            let _ = exec.run_blocking(stop, Duration::from_secs(10));
            for _ in 0..30 {
                if !exec.run_blocking(check.clone(), Duration::from_secs(2)).ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let o = exec.run_blocking(start, Duration::from_secs(20));
            let r = if o.ok() {
                Ok(())
            } else {
                let e = o.stderr.trim();
                Err(if e.is_empty() {
                    "kommandot misslyckades".to_string()
                } else {
                    e.to_string()
                })
            };
            let _ = tx.send(r);
        });
        self.feat.svc_ops.push(SvcOp { what, rx });
    }

    /// Återställer en switchport: tömmer de inlärda adresserna, nollställer
    /// överträdelserna och slår på porten igen. Körs i bakgrunden.
    pub(super) fn port_security_reset(&mut self, id: NodeId, ifname: String) {
        if self.applied.is_none() {
            self.message(
                tr("Nätet är inte byggt"),
                tr("Bygg nätet först, så att porten finns."),
            );
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let Some(t) = self.samtid_trusted(id) else { return };
        let Some(cmds) = portsecurity::reset_argv(&t, id, &ifname) else {
            return;
        };
        let what = trf(format!("Återställningen av {ifname}"));
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for argv in cmds {
                let o = exec.run_blocking(argv, Duration::from_secs(8));
                if !o.ok() {
                    let e = o.stderr.trim();
                    let e = if e.is_empty() {
                        "kommandot misslyckades".to_string()
                    } else {
                        e.to_string()
                    };
                    let _ = tx.send(Err(e));
                    return;
                }
            }
            let _ = tx.send(Ok(()));
        });
        self.feat.svc_ops.push(SvcOp { what, rx });
    }

    /// Kör `argv` en gång i bakgrunden (flytten till en annan accesspunkt).
    pub(super) fn run_once(&mut self, what: String, argv: Vec<String>) {
        // Kommandot är byggt ur ritningen, inte ur det byggda nätet.
        if self.samtid_unbuilt() {
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let o = exec.run_blocking(argv, Duration::from_secs(40));
            let lost = crate::wifi_roam::parse_ping(&o.stdout)
                .map(|(sent, got)| format!("Förlorade ping: {} av {sent}.", sent.saturating_sub(got)));
            let r = if o.ok() {
                Ok(lost.unwrap_or_default())
            } else {
                let e = o.stderr.trim();
                Err(if e.is_empty() {
                    "kommandot misslyckades".to_string()
                } else {
                    e.to_string()
                })
            };
            let _ = tx.send(r);
        });
        self.feat.runs.push((what, rx));
    }

    /// Svar från omstarter i bakgrunden.
    pub(super) fn service_tick(&mut self, ctx: &egui::Context) {
        let mut done: Vec<(String, Result<(), String>)> = Vec::new();
        self.feat.svc_ops.retain(|op| match op.rx.try_recv() {
            Ok(r) => {
                done.push((op.what.clone(), r));
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for (what, r) in done {
            match r {
                Ok(()) => self.toast(trf(format!("{what} klar."))),
                Err(e) => self.message(&trf(format!("{what} misslyckades")), e),
            }
        }
        let mut ran = Vec::new();
        self.feat.runs.retain(|(what, rx)| match rx.try_recv() {
            Ok(r) => {
                ran.push((what.clone(), r));
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for (what, r) in ran {
            match r {
                Ok(extra) => self.toast(format!("{} {}", trf(format!("{what} klar.")), trl(&extra))),
                Err(e) => self.message(&trf(format!("{what} misslyckades")), e),
            }
        }
        if !self.feat.svc_ops.is_empty() || !self.feat.runs.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
    }

    pub(super) fn event(&mut self, text: impl Into<String>) {
        self.feat.last_event = Some((text.into(), Instant::now()));
    }

    // -----------------------------------------------------------------------
    // Paket

    pub(super) fn install_deps(&mut self, pkgs: Vec<String>) {
        if pkgs.is_empty() {
            return;
        }
        let packages = deps::Packages::detect();
        if packages != deps::Packages::Apt {
            self.message(tr("Installera programmen själv"), packages.install_help(&pkgs));
            return;
        }
        if self.exec_alive() {
            self.install_deps_now(pkgs);
        } else {
            self.exec = None;
            self.connect = Some((Then::InstallDeps(pkgs), 0));
        }
    }

    pub(super) fn install_deps_now(&mut self, pkgs: Vec<String>) {
        let Some(exec) = self.live_exec() else { return };
        let refs: Vec<&str> = pkgs.iter().map(String::as_str).collect();
        let argv = deps::install_argv(&refs);
        let key = self.bottom.push_log(plan::cmd_line(&argv), LogStatus::Running);
        self.bottom.tab = Tab::Log;
        let job = exec.spawn(argv);
        self.routes.insert(job, Route::Deps(key));
    }

    pub(super) fn deps_exit(&mut self, key: u64, code: Option<i32>, error: Option<String>) {
        let ok = error.is_none() && code == Some(0);
        if let Some(e) = self.bottom.log_mut(key) {
            e.status = if ok { LogStatus::Ok } else { LogStatus::Failed };
        }
        self.refresh_missing();
        self.az_refresh();
        if ok {
            self.toast(tr("Paketen är installerade."));
        } else {
            self.message(
                tr("Installationen misslyckades"),
                tr("Se fliken Logg för felet. Kontrollera internetanslutningen och försök igen, eller installera paketen själv med apt."),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Nedladdning av avbilder

    pub(super) fn start_img_download(&mut self, img_id: &str) {
        let Some(img) = vm::find_image(img_id) else { return };
        if self.feat.downloads.contains_key(img_id) || vm::is_downloaded(img) {
            return;
        }
        let done = Arc::new(AtomicU64::new(0));
        let total = Arc::new(AtomicU64::new(0));
        let (tx, rx) = channel();
        let (d2, t2) = (done.clone(), total.clone());
        std::thread::spawn(move || {
            let r = vm::download_image(img, &|d, t| {
                d2.store(d, Ordering::Relaxed);
                t2.store(t, Ordering::Relaxed);
            });
            let _ = tx.send(r);
        });
        self.feat
            .downloads
            .insert(img_id.to_string(), Download { done, total, rx });
    }

    pub(super) fn download_progress(&self) -> HashMap<String, (u64, u64)> {
        self.feat
            .downloads
            .iter()
            .map(|(k, d)| {
                (
                    k.clone(),
                    (d.done.load(Ordering::Relaxed), d.total.load(Ordering::Relaxed)),
                )
            })
            .collect()
    }

    fn poll_downloads(&mut self, ctx: &egui::Context) {
        if self.feat.downloads.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(300));
        let mut finished = Vec::new();
        for (id, d) in &self.feat.downloads {
            match d.rx.try_recv() {
                Ok(r) => finished.push((id.clone(), Some(r))),
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => finished.push((id.clone(), None)),
            }
        }
        for (id, r) in finished {
            self.feat.downloads.remove(&id);
            match r {
                Some(Ok(_)) => self.toast(tr("Avbilden är nedladdad.")),
                Some(Err(e)) => self.message(
                    tr("Nedladdningen misslyckades"),
                    trf(format!(
                        "{e:#}\n\nKontrollera internetanslutningen och tryck på Ladda ner igen."
                    )),
                ),
                None => self.message(
                    tr("Nedladdningen avbröts"),
                    tr("Tryck på Ladda ner för att försöka igen."),
                ),
            }
        }
    }

    // -----------------------------------------------------------------------
    // VM:ar

    pub(super) fn vm_names_running(&self) -> Vec<String> {
        self.feat
            .vm_jobs
            .keys()
            .filter_map(|id| self.topo.node(*id).map(|n| n.name.clone()))
            .collect()
    }

    fn vm_finish(&mut self, id: NodeId, ok: bool, msg: String) {
        match self.feat.vm_reply.remove(&id) {
            Some(p) => p.reply(resp(ok, msg)),
            None if !ok => self.message(tr("Kan inte starta VM:en"), msg),
            None => self.toast(msg),
        }
    }

    pub(super) fn vm_start(&mut self, id: NodeId, reply: Option<Pending>) {
        if let Some(p) = reply {
            self.feat.vm_reply.insert(id, p);
        }
        let Some(node) = self.topo.node(id) else {
            return self.vm_finish(id, false, tr("Enheten finns inte.").into());
        };
        if node.kind != NodeKind::Vm {
            return self.vm_finish(id, false, trf(format!("{} är ingen virtuell maskin.", node.name)));
        }
        if self.feat.vm_jobs.contains_key(&id) {
            return self.vm_finish(id, true, trf(format!("{} kör redan.", node.name)));
        }
        if self.feat.vm_prep.contains_key(&id) || self.feat.vm_queue.contains(&id) {
            return;
        }
        let system = node.system();
        if system.is_none() && node.vm.image.is_empty() && node.vm.disk.trim().is_empty() && !node.vm.netboot
        {
            return self.vm_finish(
                id,
                false,
                tr("Välj en avbild först (steg 1 i panelen till höger), eller ange en egen diskavbild.")
                    .into(),
            );
        }
        if self.qemu_missing() {
            return self.vm_finish(
                id,
                false,
                tr("QEMU saknas. Tryck på Installera QEMU i panelen till höger.").into(),
            );
        }
        if system == Some(crate::model::NetSystem::Vyos) && node.vm.disk.trim().is_empty() {
            return self.vm_finish(
                id,
                false,
                tr("VyOS hämtas inte av Nätlabb. Ange en egen diskfil (qcow2 eller iso) i panelen till höger.")
                    .into(),
            );
        }
        let image = match system {
            Some(s) => s.image().filter(|_| node.vm.disk.trim().is_empty()),
            None => vm::find_image(&node.vm.image),
        };
        if let Some(img) = image
            && !vm::is_downloaded(img)
        {
            let iid = img.id;
            self.start_img_download(iid);
            return self.vm_finish(
                id,
                false,
                tr("Avbilden hämtas nu. Tryck på Starta VM igen när nedladdningen är klar.").into(),
            );
        }
        if self.topo.links_of(id).next().is_none() {
            return self.vm_finish(
                id,
                false,
                tr("Dra en kabel från VM:en till en switch eller dator först.").into(),
            );
        }
        let built = self
            .applied
            .as_ref()
            .is_some_and(|a| a.node(id).is_some() && a.links_of(id).next().is_some());
        if !built {
            if self.mode == Mode::Direct {
                self.feat.vm_queue.insert(id);
                self.pending_since = Some(Instant::now() - Duration::from_secs(1));
                self.toast(tr("Bygger nätet först, sedan startar VM:en."));
            } else {
                return self.vm_finish(
                    id,
                    false,
                    tr("Nätet är inte byggt än. Tryck på Bygg (F5) och starta sedan VM:en.").into(),
                );
            }
            return;
        }
        self.vm_prepare(id);
    }

    /// Skriver grundinställningen till en system-VM som kör.
    pub(super) fn vm_write(&mut self, id: NodeId) {
        let Some(t) = self.samtid_trusted(id) else { return };
        match crate::vmsys::write_line(&t, id) {
            Ok(line) => self.vm_send(id, &line),
            Err(e) => self.message(tr("Grundinställningen kan inte skrivas"), format!("{e:#}")),
        }
    }

    /// Ber övervakaren läsa av en system-VM.
    pub(super) fn vm_status(&mut self, id: NodeId) {
        let line = crate::vmsys::status_line(&self.topo, id);
        self.vm_send(id, &line);
    }

    fn vm_send(&mut self, id: NodeId, line: &str) {
        if let (Some(job), Some(exec)) = (self.feat.vm_jobs.get(&id), &self.exec) {
            exec.write_stdin(*job, line);
        }
    }

    /// En rad från övervakaren som inte är konsoltext.
    pub(super) fn vm_control_line(&mut self, job: JobId, line: &str) {
        use crate::vmsys::agent;
        let Some(id) = self
            .feat
            .vm_jobs
            .iter()
            .find(|(_, j)| **j == job)
            .map(|(n, _)| *n)
        else {
            return;
        };
        let (what, rest) = line.split_once(' ').unwrap_or((line, ""));
        if what == agent::INFO {
            if let Ok(info) = serde_json::from_str(rest) {
                self.feat.vm_live.insert(id, info);
            }
        } else if what == agent::DONE
            && let Some(n) = self.topo.node(id)
            && let Some(sys) = n.system()
        {
            // Nästa start skriver inte om disken.
            let marker = crate::vmsys::marker(&n.name, sys);
            let _ = std::fs::write(marker, "");
        }
    }

    fn vm_prepare(&mut self, id: NodeId) {
        // Varje labb får ett eget slumpat lösenord första gången.
        if !crate::vmsys::ensure_password(&mut self.topo, id) {
            return self.vm_finish(id, false, tr("Kunde inte slumpa ett lösenord.").into());
        }
        if let Some(a) = &mut self.applied
            && let (Some(n), Some(mine)) = (a.node_mut(id), self.topo.node(id))
        {
            n.vm.password = mine.vm.password.clone();
        }
        let Some(t) = self.samtid_trusted(id) else {
            return self.vm_finish(id, false, tr("Bygg nätet först.").into());
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(vm::prepare(&t, id));
        });
        self.feat.vm_prep.insert(id, rx);
    }

    fn vm_tick(&mut self, ctx: &egui::Context) {
        // Väntar på bygget.
        let queued: Vec<NodeId> = self.feat.vm_queue.iter().copied().collect();
        for id in queued {
            if self.topo.node(id).is_none() {
                self.feat.vm_queue.remove(&id);
                self.feat.vm_reply.remove(&id);
                continue;
            }
            if self
                .applied
                .as_ref()
                .is_some_and(|a| a.node(id).is_some() && a.links_of(id).next().is_some())
                && self.running.is_none()
            {
                self.feat.vm_queue.remove(&id);
                self.vm_prepare(id);
            } else if validate::has_errors(&self.problems) {
                self.feat.vm_queue.remove(&id);
                self.bottom.tab = Tab::Problems;
                self.vm_finish(
                    id,
                    false,
                    tr("Det finns fel i ritningen. Rätta dem (se fliken Problem) och försök igen.").into(),
                );
            }
        }
        if !self.feat.vm_prep.is_empty() || !self.feat.vm_queue.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        let ids: Vec<NodeId> = self.feat.vm_prep.keys().copied().collect();
        for id in ids {
            let Some(rx) = self.feat.vm_prep.get(&id) else {
                continue;
            };
            let r = match rx.try_recv() {
                Ok(r) => r,
                Err(std::sync::mpsc::TryRecvError::Empty) => continue,
                Err(_) => Err(anyhow::anyhow!("förberedelsen avbröts oväntat")),
            };
            self.feat.vm_prep.remove(&id);
            match r {
                Ok(p) => self.vm_launch(id, p),
                Err(e) => self.vm_finish(id, false, format!("{e:#}")),
            }
        }
    }

    fn vm_launch(&mut self, id: NodeId, p: Prepared) {
        if self.exec_alive() {
            self.vm_spawn(id, p);
        } else {
            self.exec = None;
            self.connect = Some((Then::StartVm(id, p), 0));
        }
    }

    pub(super) fn vm_spawn(&mut self, id: NodeId, p: Prepared) {
        let Some(exec) = self.live_exec() else {
            return self.vm_finish(
                id,
                false,
                tr("Inte ansluten. Tryck på Anslut i verktygsfältet.").into(),
            );
        };
        let name = self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
        let job = exec.spawn(p.argv.clone());
        for line in &p.input {
            exec.write_stdin(job, &format!("{line}\n"));
        }
        self.feat.vm_jobs.insert(id, job);
        if p.console {
            if let Some(cid) = self.bottom.open_console(&self.topo, id) {
                self.routes.insert(job, Route::Console(cid));
                if let Some(c) = self.bottom.console_mut(cid) {
                    c.attached = true;
                    c.job = Some(job);
                    c.lines.clear();
                    c.print(trf(format!("Startar {name}… Det kan ta en stund.")));
                    for l in p.login_hint.lines() {
                        c.print(l.to_string());
                    }
                    c.print(tr("Det du skriver här går till VM:ens serieport."));
                }
            }
        } else {
            let key = self.bottom.push_log(
                trf(format!("VM {name}: {}", plan::cmd_line(&p.argv))),
                LogStatus::Running,
            );
            self.routes.insert(job, Route::Log(key));
        }
        self.event(trf(format!("{name} startar. Det kan ta en stund.")));
        self.vm_finish(id, true, trf(format!("{name} är startad.")));
    }

    pub(super) fn vm_stop(&mut self, id: NodeId) {
        if let (Some(job), Some(exec)) = (self.feat.vm_jobs.get(&id).copied(), &self.exec) {
            exec.kill(job);
        }
    }

    pub(super) fn send_input(&mut self, console: u64, text: String) {
        let Some(job) = self.bottom.console_mut(console).and_then(|c| c.job) else {
            return;
        };
        if let Some(e) = &self.exec {
            e.write_stdin(job, &text);
        }
    }

    // -----------------------------------------------------------------------
    // Ändringar i ritningen

    /// Efter en ändring: berätta vad som hände och ge nya datorer adresser.
    pub(super) fn note_changes(&mut self, before: &Topology) {
        let new_nodes: Vec<String> = self
            .topo
            .nodes
            .iter()
            .filter(|n| before.node(n.id).is_none())
            .map(|n| n.name.clone())
            .collect();
        if let Some(n) = new_nodes.last() {
            self.event(trf(format!("Lade till {n}. Nästa steg: dra en kabel till den.")));
        }
        let new_links: Vec<_> = self
            .topo
            .links
            .iter()
            .filter(|l| before.link(l.id).is_none())
            .cloned()
            .collect();
        for l in new_links {
            let name = |id| self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
            self.event(trf(format!(
                "Kabel dragen mellan {} och {}.",
                name(l.a.node),
                name(l.b.node)
            )));
            if !self.prefs.auto_address {
                continue;
            }
            for (node, other) in [(l.a.node, l.b.node), (l.b.node, l.a.node)] {
                let (Some(n), Some(o)) = (self.topo.node(node), self.topo.node(other)) else {
                    continue;
                };
                if !o.kind.is_switch() {
                    continue;
                }
                // Ett nätverkssystem är en router och får inga adresser av sig självt.
                let kind = if n.system().is_some() {
                    NodeKind::Router
                } else {
                    n.kind
                };
                let nm = n.name.clone();
                let has = match kind {
                    NodeKind::Pc | NodeKind::Container => {
                        l.ends_for(node).is_some_and(|(e, _)| !e.iface.addrs.is_empty())
                    }
                    NodeKind::Vm => !n.vm.addrs.is_empty(),
                    NodeKind::Azure => !n.azure.addrs.is_empty(),
                    NodeKind::Aws => !n.aws.addrs.is_empty(),
                    _ => true,
                };
                if has {
                    continue;
                }
                let Some(a) = addressing::suggest(&self.topo, l.id, node) else {
                    continue;
                };
                match kind {
                    NodeKind::Pc | NodeKind::Container => {
                        if let Some(link) = self.topo.link_mut(l.id) {
                            let ep = if link.a.node == node {
                                &mut link.a
                            } else {
                                &mut link.b
                            };
                            ep.iface.addrs = vec![a.clone()];
                        }
                    }
                    NodeKind::Vm => {
                        if let Some(n) = self.topo.node_mut(node) {
                            n.vm.addrs = vec![a.clone()];
                        }
                    }
                    NodeKind::Azure | NodeKind::Aws => {
                        if let Some(addrs) = self.topo.node_mut(node).and_then(|n| n.cloud_addrs_mut()) {
                            *addrs = vec![a.clone()];
                        }
                    }
                    _ => {}
                }
                self.event(trf(format!("Kabel dragen. {nm} fick adressen {a}.")));
            }
        }
    }

    pub(super) fn auto_address_now(&mut self) {
        let descs = addressing::auto_address(&mut self.topo);
        if descs.is_empty() {
            self.toast(tr("Alla gränssnitt har redan adresser."));
            return;
        }
        for d in &descs {
            self.bottom.push_log(trf(format!("Adress: {d}")), LogStatus::Info);
        }
        self.toast(trf(format!(
            "{} adresser sattes: {}",
            descs.len(),
            descs.join(", ")
        )));
        self.event(trf(format!("Satte {} adresser automatiskt.", descs.len())));
    }

    // -----------------------------------------------------------------------
    // Varje bild

    pub(super) fn feat_tick(&mut self, ctx: &egui::Context) {
        if self
            .feat
            .missing_at
            .is_none_or(|t| t.elapsed() > Duration::from_secs(8))
        {
            self.refresh_missing();
        }
        self.poll_downloads(ctx);
        self.feat.dl_view = self.download_progress();
        self.feat.run_set = self.feat.vm_jobs.keys().copied().collect();
        self.feat.start_set = self
            .feat
            .vm_prep
            .keys()
            .chain(self.feat.vm_queue.iter())
            .copied()
            .collect();
        self.feat.qemu_missing = self.qemu_missing();
        if !self.samtid_guest() {
            self.service_tick(ctx);
            self.vm_tick(ctx);
        }
        self.control_tick(ctx);
        if self.feat.tutorial.is_some() {
            let input = TutorialInput {
                built: self
                    .applied
                    .as_ref()
                    .is_some_and(|a| direct::same_net(a, &self.topo)),
                console_opened: self.feat.tut_console,
                ping_ok: count_bytes_from(&self.bottom) > self.feat.tut_ping_base,
            };
            if let Some(t) = &mut self.feat.tutorial {
                t.update(&self.topo, &input);
            }
        }
    }

    pub(super) fn start_tutorial(&mut self) {
        self.tool_search.clear();
        self.feat.tutorial = Some(Tutorial::new());
        self.feat.tut_console = false;
        self.feat.tut_ping_base = count_bytes_from(&self.bottom);
    }

    pub(super) fn feat_windows(&mut self, ctx: &egui::Context) {
        // Välkomst.
        if self.feat.welcome
            && let Some(a) = welcome::show(ctx, &self.feat.missing, self.feat.kvm, self.theme())
        {
            match a {
                WelcomeAction::Close => {}
                WelcomeAction::StartTutorial => {
                    if self.topo.nodes.is_empty() {
                        self.start_tutorial();
                    } else {
                        self.request(After::Tutorial);
                    }
                }
                WelcomeAction::OpenTemplate(id) => {
                    if let Some(i) = templates::all().iter().position(|t| t.id == id.as_str()) {
                        self.request(After::Template(i));
                    }
                }
                WelcomeAction::Empty => self.request(After::New),
                WelcomeAction::OpenAcademy => self.acad.win.open = true,
                WelcomeAction::AskAi => self.ask_ai(""),
                WelcomeAction::InstallPackages(p) => self.install_deps(p),
            }
            self.feat.welcome = false;
            self.prefs.welcome_seen = true;
        }
        // Guiden.
        let mut do_step = false;
        let mut close = false;
        let rects = self.feat.rects.clone();
        if let Some(t) = &mut self.feat.tutorial {
            match t.show(ctx, self.canvas_rect) {
                TutorialAction::Close => close = true,
                TutorialAction::DoStep => do_step = true,
                TutorialAction::None => {}
            }
            let hl = t.highlight();
            let target = match hl {
                Highlight::None => None,
                Highlight::Canvas => Some(self.canvas_rect),
                h => rects.iter().find(|(k, _)| *k == h).map(|(_, r)| *r),
            };
            if let Some(r) = target {
                let time = ctx.input(|i| i.time) as f32;
                let pulse = (time * 4.0).sin() * 0.5 + 0.5;
                let p = ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Foreground,
                    egui::Id::unique("tut_ring"),
                ));
                p.rect_stroke(
                    r.expand(3.0 + pulse * 3.0),
                    6.0,
                    egui::Stroke::new(2.0 + pulse * 2.0, Color32::from_rgb(255, 190, 60)),
                    egui::StrokeKind::Outside,
                );
            }
            ctx.request_repaint();
        }
        if do_step {
            let msg = self
                .feat
                .tutorial
                .as_mut()
                .and_then(|t| t.do_step(&mut self.topo));
            match msg {
                Some(m) => {
                    self.toast(m.clone());
                    self.event(m);
                    self.want_fit = true;
                }
                None => self.toast(tr("Det här steget gör du själv. Följ texten i rutan.")),
            }
        }
        if close {
            self.feat.tutorial = None;
        }
        self.vm_help_window(ctx);
        self.ai_window(ctx);
        self.data_clear_window(ctx);
        // Återställ disk.
        if let Some(id) = self.feat.confirm_reset {
            let name = self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
            let mut c = None;
            egui::Window::new(tr("Återställ disken?"))
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(420.0);
                    ui.label(trf(format!(
                        "Allt som ändrats inuti {name} raderas, och VM:en startar som ny nästa gång."
                    )));
                    ui.horizontal(|ui| {
                        if ui.button(tr("Återställ")).clicked() {
                            c = Some(true);
                        }
                        if ui.button(tr("Avbryt")).clicked() {
                            c = Some(false);
                        }
                    });
                });
            match c {
                Some(true) => {
                    self.feat.confirm_reset = None;
                    match vm::reset_disk(&name) {
                        Ok(()) => self.toast(tr("Disken är återställd.")),
                        Err(e) => self.message(tr("Kunde inte återställa disken"), format!("{e:#}")),
                    }
                }
                Some(false) => self.feat.confirm_reset = None,
                None => {}
            }
        }
    }

    /// Bekräftelsen innan sparade filer eller brev tas bort.
    fn data_clear_window(&mut self, ctx: &egui::Context) {
        let Some((id, index)) = self.feat.confirm_clear else {
            return;
        };
        // Mappen pekas ut av enhetens namn: bara det byggda nätets gäller.
        let Some(t) = self.samtid_trusted(id) else {
            self.feat.confirm_clear = None;
            return;
        };
        let data_lab = self.journal_key();
        let found = t.node(id).and_then(|n| {
            let s = n.ns.services.get(index)?;
            let dir = crate::svcdata::dir(s, &data_lab, &n.name)?;
            let what = if crate::mail::is_mail(s) {
                trf(format!(
                    "Alla brev i brevlådorna på {} tas bort, även i brevlådor som inte längre finns \
                     i listan, och breven som väntar i kön.",
                    n.name
                ))
            } else {
                trf(format!(
                    "Alla filer i utdelningarna på {} tas bort, även i utdelningar som inte längre \
                     finns i listan.",
                    n.name
                ))
            };
            Some((dir, what))
        });
        let Some((dir, what)) = found else {
            self.feat.confirm_clear = None;
            return;
        };
        let mut answer = None;
        egui::Window::new(tr("Ta bort sparade data?"))
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(420.0);
                ui.label(what);
                ui.label(RichText::new(&dir).monospace().small());
                ui.label(tr("Det går inte att ångra."));
                ui.horizontal(|ui| {
                    if ui.button(tr("Ta bort")).clicked() {
                        answer = Some(true);
                    }
                    if ui.button(tr("Avbryt")).clicked() {
                        answer = Some(false);
                    }
                });
            });
        match answer {
            Some(true) => {
                self.feat.confirm_clear = None;
                self.data_clear(dir);
            }
            Some(false) => self.feat.confirm_clear = None,
            None => {}
        }
    }

    fn data_clear(&mut self, dir: String) {
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let argv = crate::svcdata::clear_argv(&[&dir]);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let o = exec.run_blocking(argv, Duration::from_secs(120));
            let r = if o.ok() {
                Ok(())
            } else {
                Err(o.stderr.trim().to_string())
            };
            let _ = tx.send(r);
        });
        self.feat.svc_ops.push(SvcOp {
            what: tr("Borttagningen av sparade data").into(),
            rx,
        });
    }

    fn vm_help_window(&mut self, ctx: &egui::Context) {
        if !self.feat.help_vm {
            return;
        }
        let mut open = true;
        egui::Window::new(tr("Så kör du en VM")).default_pos(egui::pos2(240.0, 100.0)).open(&mut open).default_width(480.0).show(ctx, |ui| {
            for (i, t) in [
                tr("Lägg ut en Virtuell maskin från listan till vänster och dra en kabel från den till en switch."),
                tr("Markera VM:en och välj en avbild i panelen till höger. Alpine rekommenderas: den får sin adress automatiskt. CirrOS är minst, men där sätter du adressen själv."),
                tr("Tryck på Ladda ner. Avbilden hämtas en gång och delas av alla VM:ar av samma sort."),
                tr("Ge VM:en en adress under steg 3 (Föreslå hittar en ledig). Den sätts inuti VM:en när den startar."),
                tr("Tryck på Starta VM. Nätet byggs först vid behov. Konsolen öppnas längst ner: logga in med uppgifterna som visas och testa ping."),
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
            if !self.feat.kvm {
                ui.weak(tr("Den här datorn saknar /dev/kvm, så VM:ar går långsamt (emulering)."));
            }
        });
        self.feat.help_vm = open;
    }

    fn ai_window(&mut self, ctx: &egui::Context) {
        if !self.feat.ai_win {
            return;
        }
        let mut open = true;
        egui::Window::new(tr("Koppla en AI (MCP)")).default_pos(egui::pos2(240.0, 100.0)).open(&mut open).default_width(520.0).show(ctx, |ui| {
            ui.checkbox(&mut self.prefs.ai_enabled, tr("Låt AI-assistenter styra Nätlabb"))
                .on_hover_text(tr("När detta är av svarar Nätlabb nej på alla förfrågningar från AI-assistenter"));
            ui.add_enabled(
                self.prefs.ai_enabled,
                egui::Checkbox::new(&mut self.prefs.ai_auto_apply, tr("Låt AI:n ändra utan att fråga")),
            )
            .on_hover_text(tr("Av (rekommenderas): varje ändring visas först och görs bara om du godkänner"));
            if !self.prefs.ai_auto_apply {
                ui.weak(tr("AI:n analyserar och föreslår. Du godkänner ändringar innan de görs."));
            } else {
                ui.colored_label(Color32::from_rgb(230, 180, 80), tr("AI:n ändrar nätet direkt, utan att du godkänner varje ändring."));
            }
            ui.add_space(4.0);
            ui.label(
                tr("En AI-assistent (t.ex. Claude) kan läsa ritningen, följa vägen för ett paket, läsa routing-, MAC- och \
                 ARP-tabeller och köra läsande felsökning som ping och ip addr. Ändringar (lägga ut enheter, dra \
                 kablar, sätta adresser) visas för dig först. Den kan inte köra godtyckliga kommandon."),
            );
            ui.add_space(4.0);
            ui.weak(
                tr("Med den här kopplingen skickar Nätlabb inget till någon AI-tjänst: bara den assistent du själv kopplar in läser uppgifterna. Den inbyggda assistenten (knappen AI) är en annan sak och har egna inställningar."),
            );
            if self.feat.control.is_none() {
                ui.colored_label(Color32::from_rgb(230, 180, 80), tr("Lyssnaren startade inte (kanske kör ett annat Nätlabb redan)."));
            }
            ui.add_space(8.0);
            ui.label(RichText::new(tr("Claude Code")).strong());
            let cc = "claude mcp add natlabb -- natlabb mcp";
            ui.horizontal(|ui| {
                ui.label(RichText::new(cc).monospace());
                if ui.button(tr("Kopiera")).clicked() {
                    ctx.copy_text(cc.into());
                }
            });
            ui.add_space(6.0);
            ui.label(RichText::new(tr("Claude Desktop (claude_desktop_config.json)")).strong());
            let js = r#"{"mcpServers":{"natlabb":{"command":"natlabb","args":["mcp"]}}}"#;
            ui.horizontal(|ui| {
                ui.label(RichText::new(js).monospace());
                if ui.button(tr("Kopiera")).clicked() {
                    ctx.copy_text(js.into());
                }
            });
            ui.add_space(6.0);
            ui.weak(tr("Nätlabb måste vara öppet medan assistenten arbetar."));
            ui.weak(tr("Lösenord och nycklar i ritningen döljs för assistenten."));
        });
        self.feat.ai_win = open;
    }

    // -----------------------------------------------------------------------
    // AI-styrning

    /// Väntar en AI-förfrågan på ett bygge?
    pub(super) fn ai_waiting(&self) -> bool {
        !self.feat.waits.is_empty()
    }

    pub(super) fn control_tick(&mut self, ctx: &egui::Context) {
        if self.feat.control.is_some() {
            // Lyssna efter förfrågningar även när inget annat händer.
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        let pend = match &self.feat.control {
            Some(s) => s.poll(),
            None => Vec::new(),
        };
        for p in pend {
            self.handle_request(p);
        }
        // Svar som väntar på ett bygge.
        let finished = self.feat.plan_finished.take();
        let waits = std::mem::take(&mut self.feat.waits);
        for mut w in waits {
            match self.wait_step(&mut w, &finished) {
                Some(mut r) => {
                    if r.ok
                        && let Some(d) = &w.done
                    {
                        r.message = d.clone();
                    }
                    w.pending.reply(r)
                }
                None => self.feat.waits.push(w),
            }
        }
        // Felsökningar.
        let diag = std::mem::take(&mut self.feat.diag);
        for (rx, p) in diag {
            match rx.try_recv() {
                Ok(r) => p.reply(r),
                Err(std::sync::mpsc::TryRecvError::Empty) => self.feat.diag.push((rx, p)),
                Err(_) => p.reply(resp(false, tr("Kommandot avbröts oväntat."))),
            }
        }
        if !self.feat.waits.is_empty() || !self.feat.diag.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    fn wait_step(
        &mut self,
        w: &mut AiWait,
        finished: &Option<(bool, Option<(String, String)>)>,
    ) -> Option<Response> {
        if w.since.elapsed() > Duration::from_secs(180) {
            return Some(resp(false, tr("Tidsgränsen gick ut innan bygget blev klart.")));
        }
        if !w.started {
            if self.running.is_some() {
                return None;
            }
            match w.kind {
                WaitKind::Build => {
                    self.problems = validate::validate(&self.topo);
                    if validate::has_errors(&self.problems) {
                        let list: Vec<String> = self.problems.iter().map(|p| p.message.clone()).collect();
                        return Some(resp(
                            false,
                            trf(format!("Ritningen har fel: {}", list.join("; "))),
                        ));
                    }
                    if self.mode == Mode::Direct {
                        if direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo) {
                            return Some(resp(true, tr("Redan byggt.")));
                        }
                        self.pending_since = Some(Instant::now() - Duration::from_secs(1));
                    } else {
                        self.build();
                    }
                }
                WaitKind::Teardown => {
                    if self.applied.is_none() {
                        return Some(resp(true, tr("Inget var byggt.")));
                    }
                    self.mode = Mode::Manual;
                    self.pending_since = None;
                    self.teardown_real();
                }
            }
            w.started = true;
            return None;
        }
        if let Some((ok, failed)) = finished {
            if !*ok {
                let (line, out) = failed.clone().unwrap_or_default();
                return Some(resp(false, trf(format!("Kommandot misslyckades: {line}\n{out}"))));
            }
            let more = w.kind == WaitKind::Build
                && self.mode == Mode::Direct
                && !direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo);
            if !more {
                return Some(resp(
                    true,
                    if w.kind == WaitKind::Build {
                        tr("Nätet är byggt.")
                    } else {
                        tr("Nätet är rivet.")
                    },
                ));
            }
        }
        if self.running.is_none() && self.pending_since.is_none() && self.connect.is_none() {
            if w.kind == WaitKind::Build
                && direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo)
            {
                return Some(resp(true, tr("Nätet är byggt.")));
            }
            if !self.exec_alive() {
                return Some(resp(
                    false,
                    tr("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet."),
                ));
            }
        }
        None
    }

    pub(super) fn handle_request(&mut self, mut p: Pending) {
        if self.samtid_guest() {
            p.reply(resp(false, tr(GUEST_AI_OFF)));
            return;
        }
        if !self.prefs.ai_enabled {
            p.reply(resp(
                false,
                tr("AI-styrning är avstängd. Slå på den under Hjälp > Koppla en AI (MCP)."),
            ));
            return;
        }
        if let control::Origin::External(slot) = &p.origin {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = self.asst_secrets();
        }
        // Klienten såg [dold]; skickar den tillbaka det gäller det riktiga värdet.
        if let Request::Edit { edits } | Request::ProposeEdits { edits, .. } = &mut p.request {
            let restored = crate::assistant::endpoint::redactor()
                .and_then(|r| crate::assistant::mask::restore(&self.topo, edits, &r));
            if let Err(e) = restored {
                return p.reply(resp(false, e));
            }
        }
        self.serve_request(p);
    }

    /// Utför en förfrågan som redan är tillåten: från en extern AI-klient, eller
    /// från den inbyggda assistenten sedan panelen godkänt den.
    pub(super) fn serve_request(&mut self, p: Pending) {
        // Den inbyggda assistenten går hit utan att ha passerat `handle_request`.
        if self.samtid_guest() {
            return p.reply(resp(false, tr(GUEST_AI_OFF)));
        }
        let read = match &p.request {
            Request::GetNetwork => Some(tr("ritningen").to_string()),
            Request::Check => Some(tr("kontroll av ritningen").to_string()),
            Request::ListMachines => Some(tr("datorerna").to_string()),
            Request::Speedtest { from, to, .. } => Some(trf(format!("hastighetstest {from} till {to}"))),
            Request::Multicast { from, to, .. } => {
                Some(trf(format!("multicast från {from} till {}", to.join(", "))))
            }
            Request::Diagnose { device, command } => Some(trf(format!("{command} i {device}"))),
            Request::AzureStatus => Some(tr("Azure-status").to_string()),
            Request::AzureListVms { .. } => Some(tr("Azure-VM:ar").to_string()),
            Request::AwsStatus { .. } => Some(tr("AWS-status").to_string()),
            Request::AwsListInstances { .. } => Some(tr("EC2-instanser").to_string()),
            Request::ListContainers { .. } => Some(tr("containrar").to_string()),
            Request::Kubernetes { .. } => Some("Kubernetes".to_string()),
            Request::Sdwan => Some("SD-WAN".to_string()),
            Request::Test { .. } => Some(tr("labbtesterna").to_string()),
            _ => None,
        };
        if let Some(r) = read {
            self.ai_log_read(&r);
        }
        // I uppspelningen får inget ändras eller köras mot nätet.
        if self.rec.playing()
            && !matches!(
                p.request,
                Request::GetNetwork | Request::RecordingList | Request::RecordingShow { .. }
            )
        {
            return p.reply(resp(
                false,
                tr("Nätlabb visar en inspelning. Lämna uppspelningen först."),
            ));
        }
        match p.request.clone() {
            Request::GetNetwork => {
                let built = self
                    .applied
                    .as_ref()
                    .is_some_and(|a| direct::same_net(a, &self.topo));
                let data = serde_json::json!({
                    "topology": &self.topo,
                    "mode": if self.mode == Mode::Direct { "direkt" } else { "manuellt" },
                    "built": built,
                    "problems": self.problems.iter().map(|p| p.message.clone()).collect::<Vec<_>>(),
                    "running_vms": self.vm_names_running(),
                });
                p.reply(Response {
                    ok: true,
                    message: format!(
                        "{} enheter, {} kablar.",
                        self.topo.nodes.len(),
                        self.topo.links.len()
                    ),
                    data,
                });
            }
            Request::Edit { edits } => self.ai_propose(p, edits, String::new()),
            Request::ProposeEdits { edits, reason } => self.ai_propose(p, edits, reason),
            Request::Routes { .. }
            | Request::MacTable { .. }
            | Request::Neighbors { .. }
            | Request::Trace { .. }
            | Request::Troubleshoot { .. }
            | Request::Flows { .. }
            | Request::ZeroTrust {}
            | Request::Waf {}
            | Request::DnsAttempts {}
            | Request::WafProbe { .. }
            | Request::ZeroTrustProbe { .. } => self.ai_read(p),
            Request::Siem { .. } | Request::Test { .. } => self.ai_read(p),
            Request::Metrics { .. } => self.ai_read(p),
            Request::Netbox { .. } => self.ai_read(p),
            // Räknas på en egen tråd: de enda felpunkterna kan ta några sekunder.
            Request::AddressPlan { .. } | Request::WhatIf { .. } => self.ai_read(p),
            Request::ListMachines => p.reply(crate::control::machines_reply(&self.topo)),
            Request::Check => {
                self.problems = validate::validate(&self.topo);
                let list: Vec<String> = self.problems.iter().map(|p| p.message.clone()).collect();
                let ok = !validate::has_errors(&self.problems);
                p.reply(Response {
                    ok,
                    message: if list.is_empty() {
                        tr("Inga problem.").into()
                    } else {
                        list.join("; ")
                    },
                    data: serde_json::json!(list),
                });
            }
            Request::Export { format } => {
                let r = control::export_reply(&self.topo, format);
                p.reply(r);
            }
            Request::ImportConfig { .. } => self.config_request(p),
            Request::RecordingList
            | Request::RecordingShow { .. }
            | Request::RecordingStart
            | Request::RecordingStop => self.recording_request(p),
            Request::SnapshotSave { .. }
            | Request::SnapshotList
            | Request::SnapshotDiff { .. }
            | Request::SnapshotRestore { .. } => self.snapshot_request(p),
            Request::Grade => {
                if self.acad.win.exam_active() {
                    return p.reply(resp(false, tr("Rättningen är avstängd under provet.")));
                }
                p.reply(crate::assistant::tutor::grade(
                    &self.acad.win.exercise(),
                    &self.topo,
                    self.acad.live.as_ref(),
                    self.acad.win.pings(),
                    &self.prefs.progress,
                ));
            }
            Request::FaultTest {
                fel,
                mellan,
                sekunder,
                tjanster,
            } => self.ai_faulttest(p, &fel, &mellan, sekunder, &tjanster),
            Request::Build => self.feat.waits.push(AiWait {
                pending: p,
                kind: WaitKind::Build,
                started: false,
                since: Instant::now(),
                done: None,
            }),
            Request::Teardown => self.feat.waits.push(AiWait {
                pending: p,
                kind: WaitKind::Teardown,
                started: false,
                since: Instant::now(),
                done: None,
            }),
            Request::Diagnose { device, command } => {
                let argv = match control::diag_allowed(&command) {
                    Ok(a) => a,
                    Err(m) => return p.reply(resp(false, m)),
                };
                let Some(applied) = &self.applied else {
                    return p.reply(resp(false, tr("Nätet är inte byggt än.")));
                };
                let Some(node) = applied.nodes.iter().find(|n| n.name == device) else {
                    return p.reply(resp(
                        false,
                        trf(format!("Enheten {device} finns inte i det byggda nätet.")),
                    ));
                };
                let ns = applied.node_ns(node.id);
                // På värden skulle curl nå datorns egna tjänster och nät.
                if ns.is_none() && argv.first().is_some_and(|c| c == "curl") {
                    return p.reply(resp(
                        false,
                        tr("curl får bara köras i en enhet med egen namnrymd, inte på datorn själv."),
                    ));
                }
                let Some(exec) = self.live_exec() else {
                    return p.reply(resp(
                        false,
                        tr("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet."),
                    ));
                };
                let mut full: Vec<String> = Vec::new();
                if let Some(ns) = ns {
                    full.extend(["ip", "netns", "exec"].map(String::from));
                    full.push(ns);
                }
                full.extend(argv);
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let o = exec.run_blocking(full, Duration::from_secs(30));
                    let text = format!("{}{}", o.stdout, o.stderr);
                    let _ = tx.send(Response {
                        ok: o.ok(),
                        message: text,
                        data: serde_json::json!({ "code": o.code }),
                    });
                });
                self.feat.diag.push((rx, p));
            }
            Request::Speedtest { from, to, options } => self.speedtest_request(from, to, options, p),
            Request::Multicast { from, to, options } => self.multicast_request(from, to, options, p),
            Request::TrafficStart {
                profile,
                intensity,
                seconds,
            } => self.traffic_start_request(profile, intensity, seconds, p),
            Request::TrafficStop => self.traffic_stop_request(p),
            Request::TrafficStatus => self.traffic_status_request(p),
            Request::CallStart { from, to, seconds } => self.call_start_request(from, to, seconds, p),
            Request::Calls => self.calls_request(p),
            Request::Modbus => self.modbus_request(p),
            Request::ModbusWrite {
                plc,
                register,
                value,
                hmi,
            } => self.modbus_write_request(hmi, plc, register, value, p),
            Request::Iot => self.iot_request(p),
            Request::IotCommand { device, command } => self.iot_command_request(device, command, p),
            Request::ResetPort { device, iface } => {
                let Some(applied) = &self.applied else {
                    return p.reply(resp(false, tr("Nätet är inte byggt än.")));
                };
                let Some(id) = applied.nodes.iter().find(|n| n.name == device).map(|n| n.id) else {
                    return p.reply(resp(
                        false,
                        trf(format!("Switchen {device} finns inte i det byggda nätet.")),
                    ));
                };
                let Some(cmds) = portsecurity::reset_argv(applied, id, &iface) else {
                    return p.reply(resp(
                        false,
                        trf(format!("{iface} är ingen port security-port i {device}.")),
                    ));
                };
                let Some(exec) = self.live_exec() else {
                    return p.reply(resp(
                        false,
                        tr("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet."),
                    ));
                };
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    for argv in cmds {
                        let o = exec.run_blocking(argv, Duration::from_secs(8));
                        if !o.ok() {
                            let e = o.stderr.trim();
                            let e = if e.is_empty() {
                                "kommandot misslyckades".to_string()
                            } else {
                                e.to_string()
                            };
                            let _ = tx.send(resp(false, e));
                            return;
                        }
                    }
                    let _ = tx.send(resp(
                        true,
                        trf(format!("Porten {iface} i {device} är återställd.")),
                    ));
                });
                self.feat.diag.push((rx, p));
            }
            Request::AzureStatus => {
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let installed = std::panic::catch_unwind(crate::azure::installed).unwrap_or(false);
                    let acc = if installed {
                        std::panic::catch_unwind(|| crate::azure::account().ok().flatten()).unwrap_or(None)
                    } else {
                        None
                    };
                    let account = acc.as_ref().map(|a| {
                        serde_json::json!({
                            "user": a.user, "subscription_id": a.subscription_id,
                            "subscription_name": a.subscription_name, "tenant_id": a.tenant_id,
                        })
                    });
                    let message = match (&installed, &acc) {
                        (false, _) => tr("az (Azure CLI) är inte installerat.").to_string(),
                        (_, None) => {
                            tr("az är installerat men ingen är inloggad. Logga in under Nät, Azure.")
                                .to_string()
                        }
                        (_, Some(a)) => trf(format!("Inloggad som {} ({}).", a.user, a.subscription_name)),
                    };
                    let _ = tx.send(Response {
                        ok: true,
                        message,
                        data: serde_json::json!({ "installed": installed, "account": account }),
                    });
                });
                self.feat.diag.push((rx, p));
            }
            Request::AzureListVms { subscription } => {
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let r = std::panic::catch_unwind(|| {
                        crate::azure::list_vms(subscription.as_deref().unwrap_or(""))
                    })
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("az gick inte att köra")));
                    let resp = match r {
                        Ok(vms) => {
                            let data: Vec<_> = vms
                                .iter()
                                .map(|v| {
                                    serde_json::json!({
                                        "name": v.name, "resource_group": v.resource_group, "location": v.location,
                                        "size": v.size, "os_type": v.os_type, "power_state": v.power_state,
                                        "public_ip": v.public_ip, "private_ip": v.private_ip, "problem": v.problem(),
                                    })
                                })
                                .collect();
                            Response {
                                ok: true,
                                message: trf(format!("{} VM:ar.", data.len())),
                                data: serde_json::json!(data),
                            }
                        }
                        Err(e) => resp(false, format!("{e:#}")),
                    };
                    let _ = tx.send(resp);
                });
                self.feat.diag.push((rx, p));
            }
            Request::AwsStatus { profile, region } => {
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let profile = profile.unwrap_or_default();
                    let region = region.unwrap_or_default();
                    let installed = std::panic::catch_unwind(crate::aws::installed).unwrap_or(false);
                    let who = installed.then(|| crate::aws::identity(&profile, &region));
                    let (message, identity) = match who {
                        None => (
                            trl(crate::aws::install_help()).into_owned(),
                            serde_json::Value::Null,
                        ),
                        Some(Ok(i)) => (
                            trf(format!("Inloggad i konto {} som {}", i.account, i.arn)),
                            serde_json::json!({"account": i.account, "arn": i.arn, "user_id": i.user_id}),
                        ),
                        Some(Err(e)) => (
                            format!("{} {}", trl(&format!("{e:#}")), trl(crate::aws::login_help())),
                            serde_json::Value::Null,
                        ),
                    };
                    let _ = tx.send(Response {
                        ok: true,
                        message,
                        data: serde_json::json!({ "installed": installed, "identity": identity }),
                    });
                });
                self.feat.diag.push((rx, p));
            }
            Request::AwsListInstances { profile, region } => {
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let r = crate::aws::list_instances(
                        profile.as_deref().unwrap_or(""),
                        region.as_deref().unwrap_or(""),
                    );
                    let resp = match r {
                        Ok(list) => {
                            let data: Vec<_> = list
                                .iter()
                                .map(|v| {
                                    serde_json::json!({
                                        "instance_id": v.id, "name": v.name, "state": v.state,
                                        "instance_type": v.instance_type, "public_ip": v.public_ip,
                                        "private_ip": v.private_ip, "vpc_id": v.vpc_id, "zone": v.zone,
                                        "system": v.system, "problem": v.problem(),
                                    })
                                })
                                .collect();
                            Response {
                                ok: true,
                                message: trf(format!("{} instanser.", data.len())),
                                data: serde_json::json!(data),
                            }
                        }
                        Err(e) => resp(false, format!("{e:#}")),
                    };
                    let _ = tx.send(resp);
                });
                self.feat.diag.push((rx, p));
            }
            Request::AwsConnect { device } => self.aws_request(&device, "connect", p),
            Request::AwsDisconnect { device } => self.aws_request(&device, "disconnect", p),
            Request::AwsStartInstance { device } => self.aws_request(&device, "start", p),
            Request::AwsStopInstance { device } => self.aws_request(&device, "stop", p),
            Request::AzureConnect { device } => self.az_request(&device, "connect", p),
            Request::AzureDisconnect { device } => self.az_request(&device, "disconnect", p),
            Request::ListContainers { engine } => self.ct_ai_list(engine, p),
            Request::Kubernetes { cluster, from, to } => self.k8s_ai_status(cluster, from.zip(to), p),
            Request::Sdwan => self.sdwan_ai_status(p),
            Request::AzureStartVm { device } => self.az_request(&device, "start", p),
            Request::AzureStopVm { device } => self.az_request(&device, "stop", p),
            Request::StartVm { device } => {
                let id = self.topo.nodes.iter().find(|n| n.name == device).map(|n| n.id);
                match id {
                    Some(id) => self.vm_start(id, Some(p)),
                    None => p.reply(resp(false, trf(format!("Enheten {device} finns inte.")))),
                }
            }
        }
    }

    /// Svarar `done` när bygget efter en Azure-anslutning är klart (eller felet om det misslyckas).
    pub(super) fn ai_wait_build(&mut self, p: Pending, done: String) {
        self.feat.waits.push(AiWait {
            pending: p,
            kind: WaitKind::Build,
            started: false,
            since: Instant::now(),
            done: Some(done),
        });
    }

    pub(super) fn ai_connected(&self) -> bool {
        self.prefs.ai_enabled && self.feat.control.as_ref().is_some_and(|c| c.clients() > 0)
    }

    // -----------------------------------------------------------------------
    // Hjälptext på ritytan

    pub(super) fn canvas_hint(&self) -> String {
        // En gäst kan varken bygga, ansluta eller öppna något.
        if self.samtid_guest() && self.canvas.tool == Tool::Select {
            return tr("Värden bygger. Föreslå bygge när du är klar.").into();
        }
        if self.canvas.tool == Tool::Select
            && let Some((t, when)) = &self.feat.last_event
            && when.elapsed() < Duration::from_secs(8)
        {
            return t.clone();
        }
        let name = |id: NodeId| self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
        match self.canvas.tool {
            Tool::Cable => match self.canvas.cable_from {
                Some(f) => trf(format!(
                    "Välj den andra änden av kabeln från {}. Esc avbryter.",
                    name(f)
                )),
                None => tr("Klicka på två enheter för att dra en kabel. Esc avbryter.").into(),
            },
            Tool::Place(k) => trf(format!(
                "Placera {} med ett klick. Håll Skift för flera. Esc avbryter.",
                k.label()
            )),
            Tool::PlaceAppliance(a) => trf(format!(
                "Placera {} med ett klick. Håll Skift för flera. Esc avbryter.",
                a.label()
            )),
            Tool::Select => {
                if self.topo.nodes.is_empty() {
                    return tr("Du hittar färdiga labbar under Arkiv / Mallar.").into();
                }
                if let Selection::Node(n) = self.canvas.selection {
                    let nm = name(n);
                    if self.topo.links_of(n).next().is_none() {
                        return trf(format!(
                            "Dra en kabel: välj verktyget Kabel, klicka på {nm} och sedan på en annan enhet."
                        ));
                    }
                    if let Some(a) = self.topo.node(n).and_then(crate::model::Node::cloud) {
                        if a.connected {
                            return match a.addrs.first() {
                                Some(ad) => trf(format!(
                                    "{nm} är ansluten. Dubbelklicka på en dator och pinga {}.",
                                    ad.split('/').next().unwrap_or(ad)
                                )),
                                None => trf(format!(
                                    "{nm} är ansluten. Ge den en adress under steg 3 så kan du pinga den."
                                )),
                            };
                        }
                        let aws = self.topo.node(n).is_some_and(|x| x.kind == NodeKind::Aws);
                        return if aws {
                            tr("Följ stegen i panelen till höger: logga in, välj instans, ge adress och tryck på Anslut.").into()
                        } else {
                            tr("Följ stegen i panelen till höger: logga in, välj VM, ge adress och tryck på Anslut.").into()
                        };
                    }
                    if let Some(v) = self.topo.node(n).filter(|x| x.kind == NodeKind::Vm) {
                        if self.feat.run_set.contains(&n) {
                            return trf(format!(
                                "{nm} kör. Skriv i konsolen längst ner, eller tryck på Stoppa i panelen till höger."
                            ));
                        }
                        if v.system().is_none()
                            && v.vm.image.is_empty()
                            && v.vm.disk.trim().is_empty()
                            && !v.vm.netboot
                        {
                            return tr("Välj avbild i panelen till höger och tryck på Starta VM.").into();
                        }
                        return tr("Tryck på Starta VM i panelen till höger.").into();
                    }
                    return trf(format!("Dubbelklicka på {nm} för att öppna en konsol."));
                }
                if self.topo.links.is_empty() {
                    return tr("Välj verktyget Kabel och koppla ihop enheterna.").into();
                }
                if self.mode == Mode::Manual {
                    tr("Tryck på Bygg (F5) när du är klar.").into()
                } else if self.backend == Backend::DryRun {
                    tr("Torrkörning ändrar inte datorns nätverk.").into()
                } else if !self.exec_alive() && self.pending_since.is_some() {
                    tr("När du ansluter byggs väntande ändringar direkt.").into()
                } else {
                    tr("Dra för att flytta enheter. Högerklicka för fler val.").into()
                }
            }
        }
    }

    pub(super) fn canvas_bar(&mut self, ui: &mut egui::Ui) {
        ui.spacing_mut().item_spacing.x = 5.0;
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button(tr("Visa allt"))
                    .on_hover_text(tr("Anpassa hela nätet till ritytan"))
                    .clicked()
                {
                    self.want_fit = true;
                }
                let plus = ui.button("+").on_hover_text(tr("Zooma in"));
                let percent = format!("{:.0} %", self.canvas.zoom * 100.0);
                let reset = ui.button(percent).on_hover_text(tr("Återställ till 100 %"));
                let minus = ui.button("−").on_hover_text(tr("Zooma ut"));
                let factor = if plus.clicked() {
                    1.2
                } else if minus.clicked() {
                    1.0 / 1.2
                } else if reset.clicked() {
                    1.0 / self.canvas.zoom
                } else {
                    1.0
                };
                if factor != 1.0 && self.canvas_rect.is_positive() {
                    canvas::zoom_at(
                        &mut self.canvas,
                        self.canvas_rect,
                        self.canvas_rect.center(),
                        factor,
                    );
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let hint = self.canvas_hint();
                    ui.add(egui::Label::new(RichText::new(&hint).weak()).truncate())
                        .on_hover_text(hint);
                });
            });
        });
    }
}

impl App {
    pub(super) fn qemu_packages(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for t in self.feat.missing.iter().filter(|t| qemu_related(t)) {
            if !v.iter().any(|p| p == t.package) {
                v.push(t.package.to_string());
            }
        }
        v
    }

    /// Ett VM-jobb tog slut (avslutad, dödad eller hjälpprocessen föll).
    pub(super) fn vm_job_ended(&mut self, job: JobId) {
        let ids: Vec<NodeId> = self
            .feat
            .vm_jobs
            .iter()
            .filter(|(_, j)| **j == job)
            .map(|(n, _)| *n)
            .collect();
        for id in ids {
            self.feat.vm_jobs.remove(&id);
            self.feat.vm_live.remove(&id);
            let name = self.topo.node(id).map(|n| n.name.clone()).unwrap_or_default();
            self.event(trf(format!("{name} har stoppat.")));
        }
    }
}

/// Undertext och förklaring för en enhetstyp i paletten.
pub(super) fn kind_help(k: NodeKind) -> (&'static str, &'static str) {
    match k {
        NodeKind::Pc => (
            tr("en vanlig dator"),
            tr("En dator med eget nätverk. Ge den en adress och testa ping mellan datorer"),
        ),
        NodeKind::Router => (
            tr("kopplar ihop nät"),
            tr("En router skickar trafik mellan olika nät (olika adressområden)"),
        ),
        NodeKind::Switch => (
            tr("kopplar ihop datorer"),
            tr("En switch kopplar ihop flera enheter i samma nät, med VLAN på portarna. Börja här"),
        ),
        NodeKind::OvsSwitch => (
            tr("switch med VLAN"),
            tr("En switch med fler funktioner, bland annat VLAN och VXLAN"),
        ),
        NodeKind::Host => (
            tr("din egen dator"),
            tr("Representerar datorn du sitter vid, så att nätet kan nå den"),
        ),
        NodeKind::Vm => (
            tr("riktig virtuell dator"),
            tr("En virtuell maskin med eget operativsystem (kräver QEMU)"),
        ),
        NodeKind::Azure => (
            tr("VM i Microsoft Azure"),
            tr("En VM i Azure som kopplas in genom en tunnel (kräver az)"),
        ),
        NodeKind::Aws => (
            tr("instans i Amazon EC2"),
            tr("En EC2-instans som kopplas in genom en tunnel (kräver aws)"),
        ),
        NodeKind::Container => (
            tr("Docker eller Podman"),
            tr(
                "En Docker- eller Podman-container som kopplas in i nätet. Den får egna adresser som en dator",
            ),
        ),
        NodeKind::External => (
            tr("befintligt nätkort"),
            tr("Kopplar in ett nätkort som redan finns på datorn"),
        ),
    }
}
