//! SIEM i programmet: avläsningen på en egen tråd så länge nätet är byggt,
//! fönstret från `siem_win` och larmen på ritytan.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::gui::siem_win::{SiemWindow, devices_of};
use crate::siem::{self, State, Status};
use crate::validate::{Problem, Severity};

#[derive(Default)]
pub(super) struct SiemState {
    pub win: SiemWindow,
    rx: Option<Receiver<Result<State, String>>>,
    read_at: Option<Instant>,
}

impl App {
    /// Läser SIEM:ets fil och visar fönstret.
    pub(super) fn siem_window(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.siem.rx
            && let Ok(answer) = rx.try_recv()
        {
            self.siem.rx = None;
            match answer {
                Ok(s) => {
                    self.siem.win.state = Some(s);
                    self.siem.win.error = None;
                }
                Err(e) => self.siem.win.error = Some(e),
            }
        }
        // Utan fönstret läses filen mer sällan, för märkena på ritytan.
        let every = Duration::from_secs(if self.siem.win.open { 2 } else { 5 });
        match &self.applied {
            None => self.siem.win.state = None,
            Some(applied)
                if self.siem.rx.is_none()
                    && self.siem.read_at.is_none_or(|t| t.elapsed() >= every)
                    && !siem::servers(applied).is_empty() =>
            {
                let applied = applied.clone();
                match self.live_exec() {
                    Some(exec) => {
                        let (tx, rx) = channel();
                        self.siem.rx = Some(rx);
                        self.siem.read_at = Some(Instant::now());
                        std::thread::spawn(move || {
                            let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                                exec.run_cancellable(argv.to_vec(), timeout, cancel)
                            };
                            let _ = tx.send(siem::read(&applied, &run).map(|s| s.0));
                        });
                    }
                    None => {
                        self.siem.win.error =
                            Some("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
                    }
                }
                ctx.request_repaint_after(every);
            }
            Some(_) => {}
        }
        if self.siem.win.open {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        let built = self.applied.is_some();
        self.siem.win.show(ctx, &mut self.topo, built);
    }

    /// Öppna larm som varningar på enheterna, för ritytan och översikten.
    pub(super) fn siem_alarms(&self) -> Vec<Problem> {
        let Some(state) = &self.siem.win.state else {
            return Vec::new();
        };
        let mut out: Vec<Problem> = Vec::new();
        for a in &state.alarms {
            if siem::status(&self.topo, &a.id) == Status::Closed {
                continue;
            }
            for id in devices_of(&self.topo, a) {
                let message = format!("SIEM: {} ({})", a.rule, a.who);
                if !out.iter().any(|p| p.node == Some(id) && p.message == message) {
                    out.push(Problem {
                        severity: Severity::Warning,
                        node: Some(id),
                        link: None,
                        message,
                    });
                }
            }
        }
        out
    }
}
