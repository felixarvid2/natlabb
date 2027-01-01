//! Åtgärder användaren kan utföra på ritningen och filerna: öppna/spara/ny/mall, köade
//! "spara först?"-steg (`request`/`perform`), skript och export, avläsning av datorn,
//! ångra/gör om och ta bort markering. Bygga och riva ligger i `build.rs`.

use super::*;

impl App {
    pub(super) fn save_to(&mut self, path: PathBuf) -> bool {
        let path = if path.extension().is_none() {
            path.with_extension("json")
        } else {
            path
        };
        // Tjänster utan data_id får det mappnamn de redan har, så att sparade
        // filer och brev följer med till det nya filnamnet.
        let data_lab = self.journal_key();
        crate::svcdata::pin(&mut self.topo, &data_lab);
        if let Some(applied) = &mut self.applied {
            crate::svcdata::pin(applied, &data_lab);
        }
        match crate::skydd::save(&path, &self.topo, self.skydd.pw.as_ref()) {
            Ok(()) => {
                // Den gamla filens lösenord behövs inte när labbet har bytt fil.
                if let Some(old) = self.path.as_deref().filter(|old| *old != path) {
                    crate::skydd::forget(old);
                }
                self.after_save(&path);
                self.prefs.last_file = Some(path.clone());
                self.path = Some(path);
                self.dirty = false;
                self.ssh_saved(&data_lab);
                true
            }
            Err(e) => {
                self.message(tr("Kunde inte spara"), format!("{e:#}"));
                false
            }
        }
    }

    pub(super) fn load_from(&mut self, path: PathBuf) {
        if crate::skydd::file_is_protected(&path) && crate::skydd::key_for(&path).is_none() {
            return self.ask_unlock(path);
        }
        match Topology::load(&path) {
            Ok(t) => self.replace_confirm(t, Some(path)),
            Err(e) => self.message(
                tr("Kunde inte öppna filen"),
                format!("{}\n\n{e:#}", path.display()),
            ),
        }
    }

    pub(super) fn replace_topo(&mut self, t: Topology) {
        // En annan ritning är inte den som delades.
        if self.samtid_active() {
            self.samtid_stop();
            self.toast(tr("Ritningen byttes ut, så delningen avslutades."));
        }
        self.samtid.changed.clear();
        // Labbet stängs: lösenordet nollställs.
        self.skydd.pw = None;
        self.topo = t;
        self.pf.reset();
        self.last_edit = None;
        self.undo.clear();
        self.redo.clear();
        self.dirty = false;
        self.skip = Skip::Reset;
        self.canvas.tool = Tool::Select;
        self.canvas.selection = Selection::None;
        self.canvas.cable_from = None;
        self.want_fit = true;
        self.problems = validate::validate(&self.topo);
    }

    pub(super) fn request(&mut self, what: After) {
        // Under ett prov får ritningen inte bytas ut: mallarna är facit.
        if !matches!(what, After::Quit) && self.acad.win.exam_active() {
            self.toast(tr("Avsluta eller avbryt provet först."));
            return;
        }
        if self.samtid_guest() {
            if what != After::Quit {
                return self.samtid_deny();
            }
            // Det egna tillbaka, så att frågan om att spara gäller det.
            self.samtid_stop();
        }
        if self.dirty {
            self.ask_save = Some(what)
        } else {
            self.perform(what)
        }
    }

    pub(super) fn perform(&mut self, what: After) {
        match what {
            After::New => self.replace_confirm(Topology::default(), None),
            After::Open => self.open_file_dialog(false, None),
            After::Template(i) => {
                if let Some(t) = templates::all().get(i) {
                    let topo = crate::gui::localized((t.build)());
                    self.replace_confirm(topo, None);
                }
            }
            After::Adopt => {
                if let Some(d) = self.pending_discovered.take() {
                    self.adopt(d);
                }
            }
            After::Import => self.take_import(),
            After::Tutorial => {
                self.replace_confirm(Topology::default(), None);
                self.start_tutorial();
            }
            After::Quit => {
                self.quit_ok = true;
            }
        }
    }

    pub(super) fn open_file_dialog(&mut self, save: bool, then: Option<After>) {
        let dir = lab_dir();
        let path = if save {
            match &self.path {
                Some(p) => p.display().to_string(),
                None => {
                    let n = self.topo.name.trim();
                    dir.join(format!("{}.json", if n.is_empty() { "natverk" } else { n }))
                        .display()
                        .to_string()
                }
            }
        } else {
            dir.display().to_string() + "/"
        };
        let purpose = if save { Purpose::Save } else { Purpose::Open };
        self.file_dialog = Some(FileDialog {
            purpose,
            path,
            files: list_files(&dir, "json"),
            dir,
            then,
        });
    }

    pub(super) fn script_dir(&self) -> PathBuf {
        self.prefs
            .last_script_dir
            .clone()
            .filter(|d| d.is_dir())
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")))
    }

    pub(super) fn open_script_dialog(&mut self) {
        let dir = self.script_dir();
        let path = dir.display().to_string() + "/";
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Script,
            path,
            files: list_files(&dir, "sh"),
            dir,
            then: None,
        });
    }

    pub(super) fn open_export_dialog(&mut self) {
        let dir = self.script_dir();
        let path = dir.display().to_string();
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Export,
            path,
            files: Vec::new(),
            dir,
            then: None,
        });
    }

    /// "Spara ljudet...": inspelningen `source` kopieras dit användaren väljer.
    pub(super) fn open_audio_dialog(&mut self, source: String) {
        let dir = self.script_dir();
        let path = dir.join("samtal.wav").display().to_string();
        self.voip.save_source = Some(source);
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Audio,
            path,
            files: list_files(&dir, "wav"),
            dir,
            then: None,
        });
    }

    pub(super) fn save_audio(&mut self, to: PathBuf) {
        let Some(from) = self.voip.save_source.take() else {
            return;
        };
        match std::fs::copy(&from, &to) {
            Ok(_) => self.toast(trf(format!("Sparade ljudet i {}.", to.display()))),
            Err(e) => self.message(tr("Kunde inte spara ljudet"), format!("{}\n\n{e}", to.display())),
        }
    }

    pub(super) fn export_scripts(&mut self, dir: PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let opts = self.plan_opts();
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.message(tr("Kunde inte skapa mappen"), format!("{}\n\n{e}", dir.display()));
            return;
        }
        self.prefs.last_script_dir = Some(dir.clone());
        self.bottom.tab = Tab::Log;
        for (name, kind) in [("bygg.sh", ScriptKind::Bygg), ("riv.sh", ScriptKind::Riv)] {
            let text = plan::script(&self.topo, &opts, kind);
            let p = dir.join(name);
            // Skripten bär lösenorden i klartext: då bara för ägaren.
            let secret = crate::skydd::has_secrets(&self.topo);
            let mode = if secret { 0o700 } else { 0o755 };
            let r = crate::skydd::write_file(&p, text.as_bytes(), secret)
                .and_then(|_| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)));
            match r {
                Ok(()) => {
                    self.bottom
                        .push_log(trf(format!("Skrev {}", p.display())), LogStatus::Ok);
                }
                Err(e) => self.message(
                    tr("Kunde inte skriva skriptet"),
                    format!("{}\n\n{e}", p.display()),
                ),
            }
        }
        self.toast(if crate::skydd::has_secrets(&self.topo) {
            trf(format!(
                "Exporterade bygg.sh och riv.sh till {}. De innehåller lösenorden i klartext.",
                dir.display()
            ))
        } else {
            trf(format!("Exporterade bygg.sh och riv.sh till {}.", dir.display()))
        });
    }

    // -----------------------------------------------------------------------
    // Egna skript och avläsning

    pub(super) fn run_script(&mut self, path: PathBuf) {
        if self.script_job.is_some() {
            self.message(
                tr("Ett skript körs redan"),
                tr("Vänta tills det är klart, eller tryck på Avbryt i fliken Skript."),
            );
            return;
        }
        if self.exec_alive() {
            self.run_script_now(path);
        } else {
            self.exec = None;
            self.connect = Some((Then::RunScript(path), 0));
        }
    }

    pub(super) fn run_script_now(&mut self, path: PathBuf) {
        let Some(exec) = self.live_exec() else { return };
        let job = exec.spawn(vec!["bash".into(), path.display().to_string()]);
        self.routes.insert(job, Route::Script);
        self.script_job = Some(job);
        let b = &mut self.bottom;
        b.script_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        b.script_lines.clear();
        b.script_lines.push_back(format!("$ bash {}", path.display()));
        b.script_running = true;
        b.script_exit = None;
        b.tab = Tab::Script;
    }

    pub(super) fn load_from_computer(&mut self) {
        if self.acad.win.exam_active() {
            self.toast(tr("Avsluta eller avbryt provet först."));
            return;
        }
        if self.discover_rx.is_some() {
            return;
        }
        if self.exec_alive() {
            self.discover_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Discover, 0));
        }
    }

    pub(super) fn discover_now(&mut self) {
        let Some(exec) = self.live_exec() else { return };
        let (tx, rx) = channel();
        self.discover_rx = Some(rx);
        std::thread::spawn(move || {
            let r = discover::discover(&|argv: &[String]| {
                exec.run_blocking(argv.to_vec(), Duration::from_secs(10))
            });
            let _ = tx.send(r);
        });
    }

    pub(super) fn poll_discover(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.discover_rx else { return };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(_) => Err(anyhow::anyhow!("avläsningen avbröts oväntat")),
        };
        self.discover_rx = None;
        match res {
            Ok(d) => {
                if self.dirty {
                    self.pending_discovered = Some(d);
                    self.ask_save = Some(After::Adopt);
                } else {
                    self.adopt(d);
                }
            }
            Err(e) => self.message(tr("Kunde inte läsa in nätet"), format!("{e:#}")),
        }
    }

    /// Gör det avlästa nätet till den öppna topologin, och till det som är byggt.
    pub(super) fn adopt(&mut self, d: Discovered) {
        self.applied = Some(d.topo.clone());
        self.replace_topo(d.topo);
        self.dirty = true;
        self.path = None;
        self.save_state();
        self.status.clear();
        self.stp.clear();
        self.activity.clear();
        self.prev_counters.clear();
        for n in &d.notes {
            self.bottom.push_log(trl(n).into_owned(), LogStatus::Info);
        }
        if d.notes.is_empty() {
            self.toast(tr("Nätet lästes in från datorn."));
        } else {
            self.bottom.tab = Tab::Log;
            self.message(
                tr("Nätet lästes in"),
                trf(format!(
                    "Följande kunde inte tolkas eller hoppades över:\n\n{}",
                    d.notes.join("\n")
                )),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Ångra

    pub(super) fn undo(&mut self) {
        if self.samtid_active() {
            return self.samtid_undo(false);
        }
        if let Some(prev) = self.undo.pop() {
            self.redo.push(std::mem::replace(&mut self.topo, prev));
            self.after_history();
        }
    }

    pub(super) fn redo(&mut self) {
        if self.samtid_active() {
            return self.samtid_undo(true);
        }
        if let Some(next) = self.redo.pop() {
            self.undo.push(std::mem::replace(&mut self.topo, next));
            self.after_history();
        }
    }

    pub(super) fn after_history(&mut self) {
        self.skip = Skip::NoPush;
        self.last_edit = None;
        self.sanitize_selection();
    }

    pub(super) fn sanitize_selection(&mut self) {
        let ok = match self.canvas.selection {
            Selection::None => true,
            Selection::Node(n) => self.topo.node(n).is_some(),
            Selection::Link(l) => self.topo.link(l).is_some(),
        };
        if !ok {
            self.canvas.selection = Selection::None;
        }
        if self
            .canvas
            .cable_from
            .is_some_and(|n| self.topo.node(n).is_none())
        {
            self.canvas.cable_from = None;
        }
    }

    pub(super) fn delete_selected(&mut self) {
        match self.canvas.selection {
            Selection::Node(n) => self.topo.remove_node(n),
            Selection::Link(l) => self.topo.remove_link(l),
            Selection::None => {}
        }
        self.canvas.selection = Selection::None;
    }

    pub(super) fn do_save(&mut self) {
        match self.path.clone() {
            Some(p) => {
                self.save_to(p);
            }
            None => self.open_file_dialog(true, None),
        }
    }
}
