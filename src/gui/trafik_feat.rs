//! Trafikgeneratorn i programmet: fönstret från `trafik_win`, körningen på en
//! egen tråd genom hjälpprocessen och AI-klientens start, stopp och avläsning.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};

use super::*;
use crate::control::{Pending, Response};
use crate::gui::trafik_win::{TrafikAction, TrafikWindow};
use crate::trafik::profile::generate;
use crate::trafik::run::{self, Report};
use crate::trafik::{Intensity, Profile, SECONDS_DEFAULT, Traffic};

enum Answer {
    Update(Report),
    Done(Result<Report, String>),
}

#[derive(Default)]
pub(super) struct TrafficState {
    pub win: TrafikWindow,
    rx: Option<Receiver<Answer>>,
    cancel: Arc<AtomicBool>,
}

impl TrafficState {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

impl Drop for TrafficState {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_run(
    exec: Executor,
    topo: Topology,
    traffic: Traffic,
    seconds: u32,
    cancel: Arc<AtomicBool>,
    send: impl Fn(Answer) + Send + 'static,
) {
    std::thread::spawn(move || {
        let cmd = |argv: &[String], timeout, cancel: &AtomicBool| {
            exec.run_cancellable(argv.to_vec(), timeout, cancel)
        };
        let lines =
            |argv: &[String], input: &str, timeout, cancel: &AtomicBool, line: &mut dyn FnMut(&str)| {
                exec.run_streaming(argv.to_vec(), Some(input), timeout, cancel, Some(line))
            };
        let result = run::run(&cmd, &lines, &topo, &traffic, seconds, &cancel, &mut |r| {
            send(Answer::Update(r.clone()))
        });
        send(Answer::Done(result));
    });
}

fn reply(ok: bool, message: impl Into<String>) -> Response {
    Response {
        ok,
        message: message.into(),
        data: serde_json::Value::Null,
    }
}

impl App {
    pub(super) fn traffic_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.traffic.rx {
            let mut done = false;
            while let Ok(a) = rx.try_recv() {
                match a {
                    Answer::Update(r) => self.traffic.win.report = Some(r),
                    Answer::Done(r) => {
                        match r {
                            Ok(r) => self.traffic.win.report = Some(r),
                            Err(e) => self.traffic.win.error = Some(e),
                        }
                        done = true;
                    }
                }
            }
            if done {
                self.traffic.rx = None;
                self.traffic.win.running = false;
            } else {
                // Inget nät kvar: trafiken slutar.
                if self.applied.is_none() {
                    self.traffic.stop();
                }
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }
        let built = self.applied.is_some();
        for a in self.traffic.win.show(ctx, &mut self.topo, built) {
            match a {
                TrafikAction::Stop => self.traffic.stop(),
                TrafikAction::Start { seconds } => {
                    if let Err(e) = self.traffic_start(seconds) {
                        self.traffic.win.error = Some(e);
                    }
                }
            }
        }
    }

    fn traffic_start(&mut self, seconds: u32) -> Result<(), String> {
        if self.traffic.rx.is_some() {
            return Err("Trafiken går redan. Stoppa den först.".into());
        }
        let Some(mut applied) = self.applied.clone() else {
            return Err("Nätet är inte byggt än.".into());
        };
        let Some(exec) = self.live_exec() else {
            return Err("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
        };
        if self.samtid_changed().is_empty() {
            applied.traffic = self.topo.traffic.clone();
        }
        let traffic = applied.traffic.clone();
        let (tx, rx) = channel();
        self.traffic.rx = Some(rx);
        self.traffic.cancel = Arc::new(AtomicBool::new(false));
        self.traffic.win.running = true;
        self.traffic.win.report = None;
        self.traffic.win.error = None;
        let cancel = self.traffic.cancel.clone();
        spawn_run(exec, applied, traffic, seconds, cancel, move |a| {
            let _ = tx.send(a);
        });
        Ok(())
    }

    /// `natlabb_traffic_start` från en AI-klient: svarar när trafiken har startat.
    pub(super) fn traffic_start_request(
        &mut self,
        profile: Option<Profile>,
        intensity: Option<Intensity>,
        seconds: Option<u32>,
        p: Pending,
    ) {
        if self.traffic.rx.is_some() {
            return p.reply(reply(false, tr("Trafiken går redan. Stoppa den först.")));
        }
        let traffic = &self.topo.traffic;
        let intensity = intensity.unwrap_or(traffic.intensity);
        // Utan strömmar och utan val: kontor.
        let chosen = profile.or_else(|| traffic.streams.is_empty().then_some(Profile::Kontor));
        if chosen.is_some() && self.samtid_unbuilt() {
            return p.reply(reply(false, tr("Bygg nätet först.")));
        }
        if let Some(profile) = chosen.filter(|p| *p != Profile::Eget) {
            match generate(&self.topo, profile, intensity) {
                Ok(streams) => {
                    self.topo.traffic = Traffic {
                        profile,
                        intensity,
                        streams,
                    }
                }
                Err(e) => return p.reply(reply(false, e)),
            }
        }
        self.traffic.win.open = true;
        match self.traffic_start(seconds.unwrap_or(SECONDS_DEFAULT)) {
            Ok(()) => p.reply(reply(
                true,
                tr("Trafiken startade. Läs av den med natlabb_traffic_status."),
            )),
            Err(e) => p.reply(reply(false, e)),
        }
    }

    pub(super) fn traffic_stop_request(&mut self, p: Pending) {
        self.traffic.stop();
        p.reply(reply(true, tr("Trafiken stoppas.")));
    }

    pub(super) fn traffic_status_request(&mut self, p: Pending) {
        let running = self.traffic.win.running;
        let Some(r) = &self.traffic.win.report else {
            let message = match &self.traffic.win.error {
                Some(e) => e.clone(),
                None if running => tr("Trafiken har just startat.").into(),
                None => tr("Ingen trafik har körts.").into(),
            };
            return p.reply(reply(self.traffic.win.error.is_none(), message));
        };
        let mut lines = r.lines();
        lines.push(if running {
            "Trafiken går.".into()
        } else {
            "Trafiken är stoppad.".into()
        });
        p.reply(Response {
            ok: true,
            message: lines.join("\n"),
            data: serde_json::json!({ "running": running, "report": r }),
        });
    }
}
