//! IoT i programmet: fönstret från `iot_win`, avläsningen och kommandona på en
//! egen tråd genom hjälpprocessen, och AI-klientens frågor.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::control::{Pending, Response};
use crate::gui::iot_win::{IotAction, IotWindow};
use crate::iot::state::{self, Report};

/// Så ofta läses läget om medan fönstret är öppet.
const EVERY: Duration = Duration::from_secs(3);

struct Answer {
    report: Report,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct IotState {
    pub win: IotWindow,
    rx: Option<Receiver<Answer>>,
    last: Option<Instant>,
}

impl App {
    pub(super) fn iot_open(&mut self) {
        self.iot.win.open = true;
        let _ = self.iot_start(None);
    }

    pub(super) fn iot_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.iot.rx {
            match rx.try_recv() {
                Ok(a) => {
                    self.iot.win.report = a.report;
                    self.iot.win.error = a.error;
                    self.iot.rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.iot.rx = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let built = self.applied.is_some();
        if self.iot.win.open && built {
            if self.iot.rx.is_none() && self.iot.last.is_none_or(|t| t.elapsed() >= EVERY) {
                let _ = self.iot_start(None);
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        for a in self.iot.win.show(ctx, &self.topo, built) {
            let result = match a {
                IotAction::Refresh => self.iot_start(None),
                IotAction::Send { device, command } => self.iot_start(Some((device, command))),
            };
            if let Err(e) = result {
                self.iot.win.error = Some(e);
            }
        }
    }

    /// Läser läget, först efter att kommandot skickats om det finns ett.
    fn iot_start(&mut self, command: Option<(String, String)>) -> Result<(), String> {
        if self.iot.rx.is_some() {
            return Err("En avläsning pågår redan.".into());
        }
        let Some(t) = self.applied.clone() else {
            return Err("Nätet är inte byggt än.".into());
        };
        let Some(exec) = self.live_exec() else {
            return Err("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
        };
        self.iot.last = Some(Instant::now());
        let (tx, rx) = channel();
        self.iot.rx = Some(rx);
        std::thread::spawn(move || {
            let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let error = command.and_then(|(device, command)| {
                let sent = state::send(&run, &t, &device, &command);
                // Ge styrdonet och motorn tid att svara.
                std::thread::sleep(Duration::from_millis(700));
                sent.err()
            });
            let _ = tx.send(Answer {
                report: state::read(&run, &t),
                error,
            });
        });
        Ok(())
    }

    /// `natlabb_iot`: senaste avläsningen, och en ny till nästa fråga.
    pub(super) fn iot_request(&mut self, pending: Pending) {
        let report = &self.iot.win.report;
        let message = if self.applied.is_none() {
            "Nätet är inte byggt än.".to_string()
        } else if report.devices.is_empty() {
            "Läser av IoT-enheterna. Fråga igen om några sekunder.".to_string()
        } else {
            report.lines().join("\n")
        };
        let reply = Response {
            ok: self.applied.is_some(),
            message,
            data: serde_json::to_value(report).unwrap_or_default(),
        };
        if self.applied.is_some() && self.iot.rx.is_none() {
            let _ = self.iot_start(None);
        }
        pending.reply(reply);
    }

    /// `natlabb_iot_command`.
    pub(super) fn iot_command_request(&mut self, device: String, command: String, pending: Pending) {
        let sent = format!("Skickar {command} till {device}. Läs läget med natlabb_iot.");
        let (ok, message) = match self.iot_start(Some((device, command))) {
            Ok(()) => (true, sent),
            Err(e) => (false, e),
        };
        pending.reply(Response {
            ok,
            message,
            data: serde_json::Value::Null,
        });
    }
}
