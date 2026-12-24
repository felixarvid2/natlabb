//! Hastighetstestet i programmet: fönstret från `speedtest_win` och testet på
//! en egen tråd genom hjälpprocessen.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::control::{Pending, Response};
use crate::gui::speedtest_win::{SpeedtestAction, SpeedtestWindow};
use crate::speedtest::{self, Options, Report};

enum Answer {
    Progress(String),
    Done(Result<Report, String>),
}

#[derive(Default)]
pub(super) struct SpeedState {
    pub win: SpeedtestWindow,
    rx: Option<Receiver<Answer>>,
    cancel: Arc<AtomicBool>,
}

impl Drop for SpeedState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Startar testet på en tråd. `send` får framsteg och till sist resultatet.
fn spawn_test(
    exec: Executor,
    topo: Topology,
    from: String,
    to: String,
    options: Options,
    cancel: Arc<AtomicBool>,
    send: impl Fn(Answer) + Send + 'static,
) {
    std::thread::spawn(move || {
        let run = move |argv: &[String], timeout, cancel: &AtomicBool| {
            exec.run_cancellable(argv.to_vec(), timeout, cancel)
        };
        let progress = |p: &str| send(Answer::Progress(p.to_string()));
        let result = speedtest::test(&run, &topo, &from, &to, &options, &cancel, &progress);
        send(Answer::Done(result));
    });
}

impl App {
    pub(super) fn speedtest_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.speed.rx {
            let mut done = false;
            while let Ok(a) = rx.try_recv() {
                match a {
                    Answer::Progress(p) => self.speed.win.progress = Some(p),
                    Answer::Done(r) => {
                        self.speed.win.result = Some(r);
                        self.speed.win.progress = None;
                        done = true;
                    }
                }
            }
            if done {
                self.speed.rx = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(200));
            }
        }
        let built = self.applied.is_some();
        for a in self.speed.win.show(ctx, &self.topo, built) {
            match a {
                SpeedtestAction::Cancel => self.speed.cancel.store(true, Ordering::SeqCst),
                SpeedtestAction::Start { from, to, options } => self.speedtest_start(from, to, options),
            }
        }
    }

    fn speedtest_start(&mut self, from: String, to: String, options: Options) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            self.speed.win.result = Some(Err("Bygg nätet och tryck på Anslut (root) innan du mäter.".into()));
            return;
        };
        let (tx, rx) = channel();
        self.speed.rx = Some(rx);
        self.speed.cancel = Arc::new(AtomicBool::new(false));
        self.speed.win.result = None;
        self.speed.win.progress = Some("Startar".into());
        let cancel = self.speed.cancel.clone();
        spawn_test(exec, applied, from, to, options, cancel, move |a| {
            let _ = tx.send(a);
        });
    }

    /// `natlabb_speedtest` från en AI-klient: svaret skickas när testet är klart.
    pub(super) fn speedtest_request(&mut self, from: String, to: String, options: Options, p: Pending) {
        let fail = |m: &str| Response {
            ok: false,
            message: m.into(),
            data: serde_json::Value::Null,
        };
        let Some(applied) = self.applied.clone() else {
            return p.reply(fail("Nätet är inte byggt än."));
        };
        let Some(exec) = self.live_exec() else {
            return p.reply(fail(
                "Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.",
            ));
        };
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        spawn_test(exec, applied, from, to, options, cancel, move |a| {
            let Answer::Done(r) = a else { return };
            let _ = tx.send(match r {
                Ok(r) => Response {
                    ok: true,
                    message: r.lines().join("\n"),
                    data: serde_json::json!(r),
                },
                Err(e) => fail(&e),
            });
        });
        self.feat.diag.push((rx, p));
    }
}
