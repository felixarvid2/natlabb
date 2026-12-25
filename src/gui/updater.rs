//! Sökning efter nya versioner och uppdatering från ett `.deb`-paket.

use super::*;
use crate::deps::Packages;
use crate::i18n::{tr, trf, trl};
use crate::update::{self, Release};

#[derive(Default)]
pub(super) enum Phase {
    #[default]
    Idle,
    Downloading,
    Installing,
    Done(String),
    Failed(String),
}

pub(super) enum CheckWin {
    Checking,
    UpToDate,
    Error(String),
    Newer,
}

#[derive(Default)]
pub(super) struct Upd {
    check_rx: Option<(bool, Receiver<anyhow::Result<Release>>)>,
    available: Option<Release>,
    hidden: bool,
    notes_open: bool,
    win: Option<CheckWin>,
    phase: Phase,
    dl_rx: Option<Receiver<anyhow::Result<update::Verified>>>,
    /// Paketet som klarat alla kontroller (kontrollsumma, version, adress). Bara
    /// det här får installeras, och bara om filen fortfarande är densamma.
    verified: Option<update::Verified>,
}

/// Kan Nätlabb installera `r` själv? Bara från ett installerat paket och när
/// releasen har paket, kontrollsumma och adresser som godkänns.
fn can_install(r: &Release) -> bool {
    Packages::detect() == Packages::Apt && update::installed_from_package() && r.install_blocker().is_none()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    Notes,
    Install,
    OpenRelease,
    NotNow,
    Skip,
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn buttons(ui: &mut egui::Ui, can_install: bool, with_skip: bool) -> Option<Act> {
    let mut act = None;
    if ui.button(tr("Nyheter")).clicked() {
        act = Some(Act::Notes);
    }
    if can_install {
        if ui.button(tr("Uppdatera")).clicked() {
            act = Some(Act::Install);
        }
    } else if ui.button(tr("Öppna releasen")).clicked() {
        act = Some(Act::OpenRelease);
    }
    if with_skip {
        if ui.button(tr("Inte nu")).clicked() {
            act = Some(Act::NotNow);
        }
        if ui.button(tr("Hoppa över versionen")).clicked() {
            act = Some(Act::Skip);
        }
    }
    act
}

impl App {
    /// Vid start: sök om det gått mer än 20 timmar sedan sist.
    pub(super) fn auto_update_check(&mut self) {
        if self.prefs.check_updates && now_secs() - self.prefs.last_update_check > 20 * 3600 {
            self.start_update_check(false);
        }
    }

    pub(super) fn start_update_check(&mut self, manual: bool) {
        if self.upd.check_rx.is_some() {
            return;
        }
        self.prefs.last_update_check = now_secs();
        if manual {
            self.upd.win = Some(CheckWin::Checking);
        }
        let (tx, rx) = channel();
        self.upd.check_rx = Some((manual, rx));
        std::thread::spawn(move || {
            let _ = tx.send(update::fetch_latest());
        });
    }

    pub(super) fn poll_update(&mut self, ctx: &egui::Context) {
        if let Some((manual, rx)) = &self.upd.check_rx {
            let manual = *manual;
            let res = match rx.try_recv() {
                Ok(r) => Some(r),
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(200));
                    None
                }
                Err(_) => Some(Err(anyhow::anyhow!("sökningen avbröts oväntat"))),
            };
            if let Some(res) = res {
                self.upd.check_rx = None;
                match res {
                    Ok(rel) if update::is_newer(&rel.version, update::CURRENT) => {
                        if manual || self.prefs.skipped_version.as_deref() != Some(&rel.version) {
                            self.upd.available = Some(rel);
                            self.upd.hidden = false;
                        }
                        if manual {
                            self.upd.win = Some(CheckWin::Newer);
                        }
                    }
                    Ok(_) => {
                        if manual {
                            self.upd.win = Some(CheckWin::UpToDate);
                        }
                    }
                    Err(e) => {
                        if manual {
                            self.upd.win = Some(CheckWin::Error(format!("{e:#}")));
                        } else {
                            eprintln!(
                                "{}",
                                trf(format!("natlabb: uppdateringssökningen misslyckades: {e:#}"))
                            );
                        }
                    }
                }
            }
        }
        if let Some(rx) = &self.upd.dl_rx {
            match rx.try_recv() {
                Ok(Ok(v)) => {
                    self.upd.dl_rx = None;
                    let path = v.path.clone();
                    self.upd.verified = Some(v);
                    self.begin_install(path);
                }
                Ok(Err(e)) => {
                    self.upd.dl_rx = None;
                    self.upd.phase = Phase::Failed(trf(format!("Nedladdningen misslyckades: {e:#}")));
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(200))
                }
                Err(_) => {
                    self.upd.dl_rx = None;
                    self.upd.phase = Phase::Failed(tr("Nedladdningen avbröts oväntat.").into());
                }
            }
        }
    }

    fn start_download(&mut self) {
        let Some(rel) = self.upd.available.clone() else {
            return;
        };
        if let Some(why) = rel.install_blocker() {
            self.upd.phase = Phase::Failed(why);
            return;
        }
        self.upd.verified = None;
        self.upd.phase = Phase::Downloading;
        let dir = dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("natlabb");
        let (tx, rx) = channel();
        self.upd.dl_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(update::download_verified(&rel, &dir));
        });
    }

    fn begin_install(&mut self, path: PathBuf) {
        self.upd.phase = Phase::Installing;
        if self.exec_alive() {
            self.install_now(path);
        } else {
            self.exec = None;
            self.connect = Some((Then::Install(path), 0));
        }
    }

    pub(super) fn install_now(&mut self, path: PathBuf) {
        // Filen kan ha legat och väntat på lösenordsrutan: kontrollera att den är densamma som
        // den som verifierades, annars installeras ingenting.
        let same = self
            .upd
            .verified
            .as_ref()
            .is_some_and(|v| v.path == path && update::sha256_of(&path).is_ok_and(|h| h == v.sha256));
        if !same {
            self.upd.phase = Phase::Failed(
                tr("Paketet är inte kontrollerat eller har ändrats efter kontrollen, så det installeras inte. Försök igen.")
                    .into(),
            );
            return;
        }
        let Some(exec) = self.live_exec() else { return };
        let argv = update::install_argv(&path);
        let key = self.bottom.push_log(plan::cmd_line(&argv), LogStatus::Running);
        self.bottom.tab = Tab::Log;
        let job = exec.spawn(argv);
        self.routes.insert(job, Route::Update(key));
    }

    /// Installationen är klar eller misslyckades.
    pub(super) fn install_exit(&mut self, key: u64, code: Option<i32>, error: Option<String>) {
        let ok = error.is_none() && code == Some(0);
        let tail = self
            .bottom
            .log_mut(key)
            .map(|e| {
                e.status = if ok { LogStatus::Ok } else { LogStatus::Failed };
                let lines: Vec<&str> = e.output.lines().collect();
                lines[lines.len().saturating_sub(8)..].join("\n")
            })
            .unwrap_or_default();
        self.upd.phase = if ok {
            Phase::Done(
                self.upd
                    .available
                    .as_ref()
                    .map(|r| r.version.clone())
                    .unwrap_or_default(),
            )
        } else {
            let why = error.unwrap_or_else(|| trf(format!("apt-get avslutades med kod {code:?}")));
            Phase::Failed(trf(format!("Uppdateringen misslyckades: {why}\n{tail}")))
        };
    }

    pub(super) fn install_down(&mut self) {
        if matches!(self.upd.phase, Phase::Installing) {
            self.upd.phase = Phase::Failed(tr("Hjälpprocessen stannade under installationen.").into());
        }
    }

    fn do_act(&mut self, act: Act) {
        match act {
            Act::Notes => self.upd.notes_open = true,
            Act::Install => {
                if matches!(self.upd.phase, Phase::Idle | Phase::Failed(_)) {
                    self.start_download();
                }
                self.upd.win = None;
            }
            Act::OpenRelease => {
                let url = self
                    .upd
                    .available
                    .as_ref()
                    .map(|r| r.html_url.clone())
                    .unwrap_or_default();
                if std::process::Command::new("xdg-open").arg(&url).spawn().is_err() {
                    self.toast(trf(format!("Kunde inte öppna webbläsaren. Adressen är {url}")));
                }
            }
            Act::NotNow => self.upd.hidden = true,
            Act::Skip => {
                self.prefs.skipped_version = self.upd.available.as_ref().map(|r| r.version.clone());
                self.upd.hidden = true;
            }
        }
    }

    fn restart_now(&mut self, ctx: &egui::Context) {
        if self.dirty {
            self.message(
                tr("Osparade ändringar"),
                tr("Spara ändringarna först och starta sedan om Nätlabb."),
            );
            return;
        }
        let mut cmd = std::process::Command::new("/usr/bin/natlabb");
        if let Some(p) = &self.path {
            cmd.arg(p);
        }
        match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_) => {
                self.quit_ok = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            Err(e) => self.message(tr("Kunde inte starta om"), format!("{e}")),
        }
    }

    /// Den smala raden under verktygsfältet.
    pub(super) fn update_banner(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let skipped = self.prefs.skipped_version.as_deref();
        let offer = self
            .upd
            .available
            .as_ref()
            .filter(|r| !self.upd.hidden && skipped != Some(&r.version))
            .cloned();
        let show = !matches!(self.upd.phase, Phase::Idle) || offer.is_some();
        if !show {
            return;
        }
        let mut act = None;
        let mut close = false;
        let mut restart = false;
        egui::Panel::top("update_banner").show(ui, |ui| {
            ui.horizontal(|ui| match &self.upd.phase {
                Phase::Downloading => {
                    ui.spinner();
                    ui.label(tr("Laddar ner…"));
                }
                Phase::Installing => {
                    ui.spinner();
                    let text = self
                        .upd
                        .verified
                        .as_ref()
                        .map(|v| v.installing_text())
                        .unwrap_or_else(|| tr("Installerar uppdateringen…").into());
                    let text = trl(&text).into_owned();
                    ui.add(egui::Label::new(text.as_str()).truncate())
                        .on_hover_text(text);
                }
                Phase::Done(v) => {
                    let from = self
                        .upd
                        .verified
                        .as_ref()
                        .map(|v| format!(" {}.", trl(&v.installed_text())))
                        .unwrap_or_default();
                    let text = trf(format!(
                        "Uppdaterad till {v}.{from} Starta om Nätlabb för att använda den nya versionen."
                    ));
                    ui.add(egui::Label::new(text.as_str()).truncate())
                        .on_hover_text(text);
                    if ui.button(tr("Starta om nu")).clicked() {
                        restart = true;
                    }
                    if ui.button(tr("Stäng")).clicked() {
                        close = true;
                    }
                }
                Phase::Failed(m) => {
                    ui.colored_label(egui::Color32::from_rgb(230, 110, 100), trl(m).replace('\n', "  "));
                    if ui.button(tr("Stäng")).clicked() {
                        close = true;
                    }
                }
                Phase::Idle => {
                    if let Some(r) = &offer {
                        ui.label(trf(format!(
                            "Nätlabb {} finns (du har {}).",
                            r.version,
                            update::CURRENT
                        )));
                        act = buttons(ui, can_install(r), true);
                        if let Some(help) = Packages::detect().update_help() {
                            ui.add(egui::Label::new(egui::RichText::new(trl(help)).weak()).truncate())
                                .on_hover_text(trl(help));
                        } else if update::installed_from_package()
                            && let Some(why) = r.install_blocker()
                        {
                            ui.weak(trl(&why))
                                .on_hover_text(tr("Öppna releasen och installera paketet för hand."));
                        }
                    }
                }
            });
        });
        if close {
            self.upd.phase = Phase::Idle;
            self.upd.hidden = true;
        }
        if restart {
            self.restart_now(&ctx);
        }
        if let Some(a) = act {
            self.do_act(a);
        }
    }

    pub(super) fn update_windows(&mut self, ctx: &egui::Context) {
        // Resultatet av en manuell sökning.
        if let Some(w) = &self.upd.win {
            let mut open = true;
            let mut act = None;
            let rel = self.upd.available.clone();
            egui::Window::new(tr("Sök efter uppdateringar"))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| match w {
                    CheckWin::Checking => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(tr("Söker…"));
                        });
                    }
                    CheckWin::UpToDate => {
                        ui.label(trf(format!("Du har senaste versionen ({}).", update::CURRENT)));
                    }
                    CheckWin::Error(m) => {
                        ui.label(trf(format!("Kunde inte söka efter uppdateringar: {m}")));
                    }
                    CheckWin::Newer => {
                        if let Some(r) = &rel {
                            ui.label(trf(format!(
                                "Nätlabb {} finns (du har {}).",
                                r.version,
                                update::CURRENT
                            )));
                            if let Some(help) = Packages::detect().update_help() {
                                ui.label(trl(help));
                            }
                            ui.horizontal(|ui| act = buttons(ui, can_install(r), false));
                        }
                    }
                });
            if !open {
                self.upd.win = None;
            }
            if let Some(a) = act {
                self.do_act(a);
            }
        }
        // Nyheter.
        if self.upd.notes_open {
            let mut open = true;
            let text = self
                .upd
                .available
                .as_ref()
                .map(|r| format!("{}\n\n{}", r.tag, r.notes))
                .unwrap_or_default();
            egui::Window::new(tr("Nyheter"))
                .default_pos(egui::pos2(240.0, 100.0))
                .open(&mut open)
                .default_size([520.0, 360.0])
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.label(text);
                        });
                });
            self.upd.notes_open = open;
        }
    }
}
