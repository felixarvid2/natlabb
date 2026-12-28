//! Ögonblicksbilder: fönstrets åtgärder och AI-förfrågningarna. Avläsningen av
//! det byggda nätet går på en tråd.

use std::sync::mpsc::TryRecvError;

use super::*;
use crate::control::{Origin, Pending, Request, Response};
use crate::gui::snapshot_win::{Row, SnapAction, SnapshotWindow};
use crate::snapshot::{self, Diff, NetState, Snapshot};

const UNSAVED: &str = "Spara ritningen först (Arkiv, Spara). Bilderna läggs bredvid labbfilen.";

enum Done {
    Saved(Result<String, String>),
    Compared(Result<Diff, String>),
}

#[derive(Default)]
pub(super) struct SnapState {
    win: SnapshotWindow,
    jobs: Vec<(Receiver<Done>, Option<Pending>)>,
    /// Labbfilen som listan gäller.
    listed: Option<PathBuf>,
}

fn answer(ok: bool, message: impl Into<String>, data: serde_json::Value) -> Response {
    Response {
        ok,
        message: message.into(),
        data,
    }
}

impl App {
    pub(super) fn open_snapshots(&mut self) {
        self.snap.win.open = true;
        self.snap.win.status = self.path.is_none().then(|| UNSAVED.to_string());
        self.refresh_snapshots();
    }

    fn refresh_snapshots(&mut self) {
        self.snap.listed = self.path.clone();
        let Some(path) = &self.path else {
            self.snap.win.rows.clear();
            return;
        };
        match snapshot::list(path) {
            Ok((all, bad)) => {
                self.snap.win.rows = all
                    .iter()
                    .map(|s| Row {
                        name: s.name.clone(),
                        time: crate::journal::fmt_time(s.time),
                        live: s.live.is_some(),
                    })
                    .collect();
                if !bad.is_empty() {
                    self.snap.win.status = Some(trf(format!("Gick inte att läsa: {}", bad.join("; "))));
                }
            }
            Err(e) => self.snap.win.status = Some(format!("{e:#}")),
        }
    }

    /// Kör `finish` på en tråd, med läget i det byggda nätet om det finns.
    fn with_live(
        &mut self,
        p: Option<Pending>,
        finish: impl FnOnce(Option<NetState>) -> Done + Send + 'static,
    ) {
        let built = self.applied.clone();
        let exec = self.live_exec().filter(|e| e.backend() != Backend::DryRun);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let live = match (built, exec) {
                (Some(t), Some(e)) => snapshot::collect_live(&t, &|argv: &[String]| {
                    let o = e.run_blocking(argv.to_vec(), Duration::from_secs(10));
                    if o.ok() {
                        Ok(o.stdout)
                    } else {
                        Err(anyhow::anyhow!("{}", o.stderr.trim()))
                    }
                }),
                _ => None,
            };
            let _ = tx.send(finish(live));
        });
        self.snap.jobs.push((rx, p));
    }

    fn snapshot_save(&mut self, name: &str, p: Option<Pending>) {
        let Some(path) = self.path.clone() else {
            return self.snapshot_done(Done::Saved(Err(UNSAVED.into())), p);
        };
        let topo = self.topo.clone();
        let name = name.to_string();
        self.with_live(p, move |live| {
            let with = if live.is_some() {
                tr("med nätets läge")
            } else {
                tr("bara ritningen, nätet är inte byggt eller anslutet")
            };
            Done::Saved(
                snapshot::new(&name, &topo, live)
                    .and_then(|s| {
                        snapshot::save(&path, &s)?;
                        Ok(trf(format!("Sparade \"{}\" ({with}).", s.name)))
                    })
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }

    fn snapshot_compare(&mut self, a: &str, b: Option<&str>, p: Option<Pending>) {
        // Under ett prov kan en äldre bild visa vilket fel som lagts in.
        if self.acad.win.exam_active() {
            return self.snapshot_done(
                Done::Compared(Err(tr("Avsluta eller avbryt provet först.").into())),
                p,
            );
        }
        let Some(path) = self.path.clone() else {
            return self.snapshot_done(Done::Compared(Err(UNSAVED.into())), p);
        };
        let load = |n: &str| snapshot::load(&path, n).map_err(|e| format!("{e:#}"));
        let first = match load(a) {
            Ok(s) => s,
            Err(e) => return self.snapshot_done(Done::Compared(Err(e)), p),
        };
        match b {
            Some(b) => {
                let r = load(b).map(|s| snapshot::compare(&first, &s));
                self.snapshot_done(Done::Compared(r), p);
            }
            None => {
                let now = Snapshot {
                    version: snapshot::VERSION,
                    name: "nu".into(),
                    time: crate::journal::now(),
                    topology: self.topo.clone(),
                    live: None,
                };
                self.with_live(p, move |live| {
                    Done::Compared(Ok(snapshot::compare(&first, &Snapshot { live, ..now })))
                });
            }
        }
    }

    /// Sätter ritningen som i bilden (ångra-steget blir till av sig självt).
    fn snapshot_restore(&mut self, name: &str) -> Result<String, String> {
        if self.acad.win.exam_active() {
            return Err(tr("Avsluta eller avbryt provet först.").into());
        }
        let path = self.path.clone().ok_or(UNSAVED)?;
        let s = snapshot::load(&path, name).map_err(|e| format!("{e:#}"))?;
        let same_drawing = direct::same_net(&s.topology, &self.topo);
        self.topo = s.topology;
        self.last_edit = None;
        self.want_fit = true;
        self.sanitize_selection();
        let differs = self
            .applied
            .as_ref()
            .is_some_and(|a| !direct::same_net(a, &self.topo));
        self.snap.win.offer_build = differs && self.mode == Mode::Manual;
        let note = if differs && self.mode == Mode::Direct {
            tr("Skillnaden byggs automatiskt.")
        } else if differs {
            tr("Bygg nätet för att bygga skillnaden.")
        } else if same_drawing && self.applied.is_some() {
            tr("Nätets uppbyggnad var redan densamma. Avviker det byggda nätet ändå, riv det och bygg om.")
        } else {
            tr("Ångra med Ctrl+Z.")
        };
        Ok(trf(format!(
            "Ritningen är återställd till \"{}\". {note}",
            s.name
        )))
    }

    pub(super) fn snapshot_restore_reply(&mut self, name: &str) -> Response {
        match self.snapshot_restore(name) {
            Ok(m) => answer(true, m, serde_json::Value::Null),
            Err(m) => answer(false, m, serde_json::Value::Null),
        }
    }

    pub(super) fn snapshot_request(&mut self, p: Pending) {
        match p.request.clone() {
            Request::SnapshotSave { name } => self.snapshot_save(&name, Some(p)),
            Request::SnapshotDiff { a, b } => self.snapshot_compare(&a, b.as_deref(), Some(p)),
            Request::SnapshotList => {
                let r = match &self.path {
                    None => answer(false, UNSAVED, serde_json::Value::Null),
                    Some(path) => match snapshot::list(path) {
                        Ok((all, _)) => answer(
                            true,
                            trf(format!("{} ögonblicksbilder.", all.len())),
                            all.iter()
                                .map(|s| {
                                    serde_json::json!({"name": s.name,
                                        "time": crate::journal::fmt_time(s.time),
                                        "live": s.live.is_some()})
                                })
                                .collect(),
                        ),
                        Err(e) => answer(false, format!("{e:#}"), serde_json::Value::Null),
                    },
                };
                p.reply(r);
            }
            Request::SnapshotRestore { name } => {
                // Assistenten har redan frågat i panelen.
                let unasked = self.prefs.ai_auto_apply && self.samtid_ai_unasked();
                if matches!(p.origin, Origin::External(_)) && !unasked {
                    let found = self.path.as_deref().map(|f| snapshot::load(f, &name));
                    match found {
                        Some(Ok(s)) => {
                            let now = Snapshot {
                                topology: self.topo.clone(),
                                live: None,
                                ..s.clone()
                            };
                            let lines = snapshot::compare(&now, &Snapshot { live: None, ..s }).lines();
                            self.ai_ask_restore(p, name, lines);
                        }
                        Some(Err(e)) => p.reply(answer(false, format!("{e:#}"), serde_json::Value::Null)),
                        None => p.reply(answer(false, UNSAVED, serde_json::Value::Null)),
                    }
                } else {
                    let r = self.snapshot_restore_reply(&name);
                    p.reply(r);
                }
            }
            _ => p.reply(answer(false, tr("Okänd förfrågan."), serde_json::Value::Null)),
        }
    }

    fn snapshot_done(&mut self, done: Done, p: Option<Pending>) {
        match done {
            Done::Saved(r) => {
                let (ok, m) = match r {
                    Ok(m) => (true, m),
                    Err(m) => (false, m),
                };
                self.snap.win.status = Some(m.clone());
                self.refresh_snapshots();
                if let Some(p) = p {
                    p.reply(answer(ok, m, serde_json::Value::Null));
                }
            }
            Done::Compared(r) => match (r, p) {
                (Ok(d), Some(p)) => p.reply(answer(true, d.text(), serde_json::json!(d))),
                (Err(m), Some(p)) => p.reply(answer(false, m, serde_json::Value::Null)),
                (Ok(d), None) => self.snap.win.result = Some(d),
                (Err(m), None) => self.snap.win.status = Some(m),
            },
        }
    }

    pub(super) fn snapshot_windows(&mut self, ctx: &egui::Context) {
        let mut i = 0;
        while i < self.snap.jobs.len() {
            match self.snap.jobs[i].0.try_recv() {
                Ok(done) => {
                    let (_, p) = self.snap.jobs.remove(i);
                    self.snapshot_done(done, p);
                }
                Err(TryRecvError::Disconnected) => {
                    self.snap.jobs.remove(i);
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    i += 1;
                }
            }
        }
        if !self.snap.win.open {
            return;
        }
        if self.snap.listed != self.path {
            self.snap.win.result = None;
            self.refresh_snapshots();
        }
        self.snap.win.busy = !self.snap.jobs.is_empty();
        for a in self.snap.win.show(ctx) {
            match a {
                SnapAction::Save(name) => {
                    self.snap.win.result = None;
                    self.snapshot_save(&name, None);
                }
                SnapAction::Compare(a, b) => {
                    self.snap.win.result = None;
                    self.snap.win.status = None;
                    self.snapshot_compare(&a, b.as_deref(), None);
                }
                SnapAction::Restore(name) => {
                    let (Ok(m) | Err(m)) = self.snapshot_restore(&name);
                    self.snap.win.status = Some(m);
                    self.snap.win.result = None;
                }
                SnapAction::Delete(name) => {
                    if let Some(path) = &self.path
                        && let Err(e) = snapshot::delete(path, &name)
                    {
                        self.snap.win.status = Some(format!("{e:#}"));
                    }
                    self.refresh_snapshots();
                }
                SnapAction::Build => self.build(),
            }
        }
    }
}
