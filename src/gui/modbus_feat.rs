//! Industrinätet i programmet: fönstret från `modbus_win`, avläsningen och
//! skrivningarna på en egen tråd genom hjälpprocessen, och AI-klientens frågor.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::control::{Pending, Response};
use crate::gui::modbus_win::{ModbusAction, ModbusWindow};
use crate::modbus::state::{self, Report};

/// Så ofta läses läget om medan fönstret är öppet.
const EVERY: Duration = Duration::from_secs(2);

struct Answer {
    report: Report,
    error: Option<String>,
}

/// En skrivning: (panel, styrenhet, register, värde).
type Write = (String, String, String, u16);

#[derive(Default)]
pub(super) struct ModbusState {
    pub win: ModbusWindow,
    rx: Option<Receiver<Answer>>,
    last: Option<Instant>,
}

impl App {
    pub(super) fn modbus_open(&mut self) {
        self.modbus.win.open = true;
        let _ = self.modbus_start(None);
    }

    pub(super) fn modbus_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.modbus.rx {
            match rx.try_recv() {
                Ok(a) => {
                    self.modbus.win.report = a.report;
                    if a.error.is_some() {
                        self.modbus.win.error = a.error;
                    }
                    self.modbus.rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.modbus.rx = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        let built = self.applied.is_some();
        if self.modbus.win.open && built {
            if self.modbus.rx.is_none() && self.modbus.last.is_none_or(|t| t.elapsed() >= EVERY) {
                let _ = self.modbus_start(None);
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        for a in self.modbus.win.show(ctx, &self.topo, built) {
            self.modbus.win.error = None;
            let result = match a {
                ModbusAction::Refresh => self.modbus_start(None),
                ModbusAction::Write {
                    hmi,
                    plc,
                    register,
                    value,
                } => {
                    // En pågående avläsning får inte tappa bort skrivningen.
                    self.modbus.rx = None;
                    self.modbus_start(Some((hmi, plc, register, value)))
                }
            };
            if let Err(e) = result {
                self.modbus.win.error = Some(e);
            }
        }
    }

    /// Läser läget, först efter att skrivningen gjorts om det finns en.
    fn modbus_start(&mut self, write: Option<Write>) -> Result<(), String> {
        if self.modbus.rx.is_some() {
            return Err("En avläsning pågår redan.".into());
        }
        let Some(t) = self.applied.clone() else {
            return Err("Nätet är inte byggt än.".into());
        };
        let Some(exec) = self.live_exec() else {
            return Err("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
        };
        self.modbus.last = Some(Instant::now());
        let (tx, rx) = channel();
        self.modbus.rx = Some(rx);
        std::thread::spawn(move || {
            let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let error = write.and_then(|(hmi, plc, register, value)| {
                state::write(&run, &t, &hmi, &plc, &register, value).err()
            });
            let _ = tx.send(Answer {
                report: state::read(&run, &t),
                error,
            });
        });
        Ok(())
    }

    /// `natlabb_modbus`: senaste avläsningen och zonerna, och en ny till nästa
    /// fråga.
    pub(super) fn modbus_request(&mut self, pending: Pending) {
        let report = &self.modbus.win.report;
        let mut lines = crate::modbus::zones::lines(&self.topo);
        if self.applied.is_none() {
            lines.insert(0, "Nätet är inte byggt än.".to_string());
        } else if report.plcs.iter().all(|p| p.reading.is_none()) {
            lines.insert(
                0,
                "Läser av styrenheterna. Fråga igen om några sekunder.".to_string(),
            );
        } else {
            let mut all = report.lines();
            let recent: Vec<_> = report.log.iter().chain(&report.denied).collect();
            for e in recent.iter().rev().take(20).rev() {
                let kind = report.plcs.iter().find(|p| p.name == e.plc).map(|p| p.process);
                all.push(e.text(kind.unwrap_or_default()));
            }
            lines.splice(0..0, all);
        }
        let reply = Response {
            ok: true,
            message: lines.join("\n"),
            data: serde_json::to_value(report).unwrap_or_default(),
        };
        if self.applied.is_some() && self.modbus.rx.is_none() {
            let _ = self.modbus_start(None);
        }
        pending.reply(reply);
    }

    /// `natlabb_modbus_write`.
    pub(super) fn modbus_write_request(
        &mut self,
        hmi: String,
        plc: String,
        register: String,
        value: u16,
        pending: Pending,
    ) {
        let sent = format!("Skriver {register} = {value} i {plc}. Läs läget med natlabb_modbus.");
        self.modbus.rx = None;
        let (ok, message) = match self.modbus_start(Some((hmi, plc, register, value))) {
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
