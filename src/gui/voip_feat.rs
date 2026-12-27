//! Telefonin i programmet: fönstret från `voip_win`, samtalen på en egen tråd
//! genom hjälpprocessen, uppspelningen och AI-klientens start och avläsning.

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::control::{Pending, Response};
use crate::gui::voip_win::{VoipAction, VoipWindow};
use crate::voip::calls::{self, CallReport, CdrRow, PhoneStatus, SECONDS_DEFAULT};

enum Answer {
    Progress(String),
    Call(Result<CallReport, String>, Vec<CdrRow>),
    Status(Vec<PhoneStatus>, Vec<CdrRow>),
}

#[derive(Default)]
pub(super) struct VoipState {
    pub win: VoipWindow,
    rx: Option<Receiver<Answer>>,
    cancel: Arc<AtomicBool>,
    /// Inspelningen som "Spara ljudet..." kopierar.
    pub save_source: Option<String>,
}

impl Drop for VoipState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Programmet som spelar upp en wav-fil, det första som finns.
fn player() -> Option<&'static str> {
    ["paplay", "aplay", "xdg-open"]
        .into_iter()
        .find(|p| crate::deps::find_in_path(p).is_some())
}

/// Spelar upp som den vanliga användaren, aldrig som root.
fn play(path: &str) -> Result<(), String> {
    let program = player().ok_or_else(|| tr("Inget program som spelar ljud hittades.").to_string())?;
    let mut argv = vec![program.to_string(), path.to_string()];
    if is_root() {
        let Ok(user) = std::env::var("SUDO_USER") else {
            return Err(tr("Nätlabb körs som root. Spara ljudet och spela upp det själv.").into());
        };
        let mut pre: Vec<String> = ["sudo", "-u", user.as_str(), "-E"].map(String::from).to_vec();
        pre.append(&mut argv);
        argv = pre;
    }
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

fn reply(ok: bool, message: impl Into<String>, data: serde_json::Value) -> Response {
    Response {
        ok,
        message: message.into(),
        data,
    }
}

impl App {
    pub(super) fn voip_open(&mut self, from: Option<NodeId>) {
        self.voip.win.open_from(&self.topo, from);
        if self.applied.is_some() && self.voip.rx.is_none() {
            let _ = self.voip_refresh();
        }
    }

    pub(super) fn voip_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.voip.rx {
            let mut done = false;
            while let Ok(a) = rx.try_recv() {
                match a {
                    Answer::Progress(p) => self.voip.win.calling = Some(p),
                    Answer::Call(r, cdr) => {
                        match r {
                            Ok(r) => self.voip.win.report = Some(r),
                            Err(e) => self.voip.win.error = Some(e),
                        }
                        self.voip.win.calls = cdr;
                        done = true;
                    }
                    Answer::Status(phones, cdr) => {
                        self.voip.win.phones = phones;
                        self.voip.win.calls = cdr;
                        done = true;
                    }
                }
            }
            if done {
                self.voip.rx = None;
                self.voip.win.calling = None;
                self.voip.win.refreshing = false;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        let built = self.applied.is_some();
        for a in self.voip.win.show(ctx, &self.topo, built) {
            let result = match a {
                VoipAction::Ring { from, to, seconds } => self.voip_ring(from, to, seconds),
                VoipAction::HangUp => {
                    self.voip.cancel.store(true, Ordering::SeqCst);
                    Ok(())
                }
                VoipAction::Refresh => self.voip_refresh(),
                VoipAction::Listen(p) => play(&p),
                VoipAction::Save(p) => {
                    self.open_audio_dialog(p);
                    Ok(())
                }
            };
            if let Err(e) = result {
                self.voip.win.error = Some(e);
            }
        }
    }

    /// Det byggda nätet och hjälpprocessen, om inget redan körs.
    fn voip_start(&mut self) -> Result<(Topology, Executor), String> {
        if self.voip.rx.is_some() {
            return Err("Ett samtal eller en avläsning pågår redan.".into());
        }
        let Some(applied) = self.applied.clone() else {
            return Err("Nätet är inte byggt än.".into());
        };
        let Some(exec) = self.live_exec() else {
            return Err("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
        };
        self.voip.cancel = Arc::new(AtomicBool::new(false));
        self.voip.win.error = None;
        Ok((applied, exec))
    }

    fn voip_refresh(&mut self) -> Result<(), String> {
        let (t, exec) = self.voip_start()?;
        let (tx, rx) = channel();
        self.voip.rx = Some(rx);
        self.voip.win.refreshing = true;
        std::thread::spawn(move || {
            let cmd = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let lines =
                |argv: &[String], input: &str, timeout, cancel: &AtomicBool, line: &mut dyn FnMut(&str)| {
                    exec.run_streaming(argv.to_vec(), Some(input), timeout, cancel, Some(line))
                };
            let _ = tx.send(Answer::Status(calls::status(&lines, &t), calls::cdr(&cmd, &t)));
        });
        Ok(())
    }

    fn voip_ring(&mut self, from: String, to: String, seconds: u32) -> Result<(), String> {
        let (t, exec) = self.voip_start()?;
        let (tx, rx) = channel();
        self.voip.rx = Some(rx);
        self.voip.win.report = None;
        self.voip.win.calling = Some("ringer".into());
        let cancel = self.voip.cancel.clone();
        std::thread::spawn(move || {
            let cmd = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let lines =
                |argv: &[String], input: &str, timeout, cancel: &AtomicBool, line: &mut dyn FnMut(&str)| {
                    exec.run_streaming(argv.to_vec(), Some(input), timeout, cancel, Some(line))
                };
            let result = calls::ring(&lines, &t, &from, &to, seconds, &cancel, &mut |p| {
                let _ = tx.send(Answer::Progress(p.to_string()));
            });
            let _ = tx.send(Answer::Call(result, calls::cdr(&cmd, &t)));
        });
        Ok(())
    }

    /// `natlabb_call_start` från en AI-klient: svarar när samtalet har börjat.
    pub(super) fn call_start_request(
        &mut self,
        from: String,
        to: String,
        seconds: Option<u32>,
        pending: Pending,
    ) {
        let r = match self.voip_ring(from, to, seconds.unwrap_or(SECONDS_DEFAULT)) {
            Ok(()) => {
                self.voip.win.open = true;
                reply(
                    true,
                    "Samtalet har börjat. Läs resultatet med natlabb_get_calls.",
                    serde_json::Value::Null,
                )
            }
            Err(e) => reply(false, e, serde_json::Value::Null),
        };
        pending.reply(r);
    }

    /// `natlabb_get_calls`: senaste samtalet, telefonernas läge och listan.
    pub(super) fn calls_request(&mut self, pending: Pending) {
        let w = &self.voip.win;
        let data = serde_json::json!({
            "running": w.calling.is_some(),
            "call": w.report,
            "phones": w.phones,
            "calls": w.calls,
            "error": w.error,
        });
        let message = match &w.report {
            Some(r) => r.lines().join("\n"),
            None if w.calling.is_some() => "Samtalet pågår.".into(),
            None => "Inget samtal än. Starta ett med natlabb_call_start.".into(),
        };
        // Läget och listan uppdateras till nästa fråga.
        if self.voip.rx.is_none() && self.applied.is_some() {
            let _ = self.voip_refresh();
        }
        pending.reply(reply(true, message, data));
    }
}
