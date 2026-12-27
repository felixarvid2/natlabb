//! Flöden i programmet: fönstret från `flode_win`, och avläsningen av
//! insamlaren och exportörerna på en egen tråd medan fönstret är öppet.

use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::flode::{self, Snapshot, export::Status};
use crate::gui::flode_win::FlodeWindow;

type Answer = (Result<Snapshot, String>, BTreeMap<NodeId, Status>);

#[derive(Default)]
pub(super) struct FlowState {
    pub win: FlodeWindow,
    rx: Option<Receiver<Answer>>,
    read_at: Option<Instant>,
}

fn read(exec: &Executor, t: &Topology) -> Answer {
    let run =
        |argv: &[String], timeout, cancel: &AtomicBool| exec.run_cancellable(argv.to_vec(), timeout, cancel);
    let snapshot = flode::read(t, &run).map(|s| s.0);
    let never = AtomicBool::new(false);
    let mut status = BTreeMap::new();
    for s in flode::setups(t).into_iter().filter(|s| s.ovs.is_none()) {
        let argv = vec!["cat".to_string(), flode::status_file(&s.name)];
        let out = exec.run_cancellable(argv, Duration::from_secs(5), &never);
        if let Ok(x) = serde_json::from_str::<Status>(&out.stdout) {
            status.insert(s.node, x);
        }
    }
    (snapshot, status)
}

impl App {
    pub(super) fn flow_windows(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.flows.rx
            && let Ok((snapshot, status)) = rx.try_recv()
        {
            self.flows.rx = None;
            self.flows.win.status = status;
            match snapshot {
                Ok(s) => {
                    self.flows.win.snapshot = Some(s);
                    self.flows.win.error = None;
                }
                Err(e) => self.flows.win.error = Some(e),
            }
        }
        if self.flows.win.open
            && self.flows.rx.is_none()
            && self
                .flows
                .read_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
            && let Some(applied) = self.applied.clone()
            && !flode::collectors(&applied).is_empty()
        {
            match self.live_exec() {
                Some(exec) => {
                    let (tx, rx) = channel();
                    self.flows.rx = Some(rx);
                    self.flows.read_at = Some(Instant::now());
                    std::thread::spawn(move || {
                        let _ = tx.send(read(&exec, &applied));
                    });
                }
                None => {
                    self.flows.win.error =
                        Some("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
                }
            }
        }
        if self.flows.win.open {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        let built = self.applied.is_some();
        if let Some(p) = self.flows.win.show(ctx, &self.topo, built) {
            self.tr.win.open_with(Some(p.from), &p.to);
            self.tr.win.open = true;
        }
    }
}
