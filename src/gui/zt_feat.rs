//! Zero trust i programmet: fönstret från `zt_win`, avläsningen av gatewayens
//! beslutslogg och prov av åtkomst på egna trådar.

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::gui::zt_win::{Tab, ZtWindow};
use crate::zerotrust::{self, Entry, Probe};

#[derive(Default)]
pub(super) struct ZtState {
    pub win: ZtWindow,
    log: Option<Receiver<Result<Vec<Entry>, String>>>,
    probe: Option<Receiver<Result<Probe, String>>>,
    read_at: Option<Instant>,
}

impl App {
    pub(super) fn zt_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.zt.log
            && let Ok(r) = rx.try_recv()
        {
            self.zt.log = None;
            match r {
                Ok(l) => {
                    self.zt.win.log = Some(l);
                    self.zt.win.error = None;
                }
                Err(e) => self.zt.win.error = Some(e),
            }
        }
        if let Some(rx) = &self.zt.probe
            && let Ok(r) = rx.try_recv()
        {
            self.zt.probe = None;
            self.zt.win.probing = false;
            match r {
                Ok(p) => self.zt.win.probe = Some(p),
                Err(e) => self.zt.win.error = Some(e),
            }
        }
        if !self.zt.win.open {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        if self.zt.win.tab == Tab::Beslut
            && self.zt.log.is_none()
            && self
                .zt
                .read_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
            && let Some(applied) = self.applied.clone()
            && !zerotrust::gateways(&applied).is_empty()
            && let Some(exec) = self.live_exec()
        {
            let (tx, rx) = channel();
            self.zt.log = Some(rx);
            self.zt.read_at = Some(Instant::now());
            std::thread::spawn(move || {
                let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                    exec.run_cancellable(argv.to_vec(), timeout, cancel)
                };
                let _ = tx.send(zerotrust::read_log(&applied, 200, &run));
            });
        }
        let built = self.applied.is_some();
        let Some(p) = self.zt.win.show(ctx, &mut self.topo, built) else {
            return;
        };
        let Some(applied) = self.applied.clone() else {
            return;
        };
        let Some(exec) = self.live_exec() else {
            self.zt.win.error =
                Some("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
            return;
        };
        let (tx, rx) = channel();
        self.zt.probe = Some(rx);
        self.zt.win.probing = true;
        self.zt.win.probe = None;
        self.zt.win.error = None;
        std::thread::spawn(move || {
            let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let _ = tx.send(zerotrust::probe(
                &applied,
                &p.user,
                Some(&p.device),
                &p.app,
                Some(zerotrust::hour_now()),
                &run,
            ));
        });
    }
}
