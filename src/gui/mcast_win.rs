//! Fönstret "Prova multicast": välj sändare, mottagare, grupp, takt och tid,
//! och se vad varje mottagare fick. Testet körs på en egen tråd.

use crate::i18n::{tr, trl};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use eframe::egui::{self, RichText};

use super::*;
use crate::control::{Pending, Response};
use crate::stream::{self, Options, Report};

type Answer = Result<Report, String>;

#[derive(Default)]
pub struct McastState {
    pub open: bool,
    from: Option<String>,
    to: Vec<String>,
    options: Options,
    running: Option<Receiver<Answer>>,
    result: Option<Answer>,
    cancel: Arc<AtomicBool>,
}

impl Drop for McastState {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

/// Startar testet på en tråd; svaret kommer i `send`.
fn spawn(
    exec: Executor,
    topo: Topology,
    from: String,
    to: Vec<String>,
    options: Options,
    cancel: Arc<AtomicBool>,
    send: Sender<Answer>,
) {
    std::thread::spawn(move || {
        let run = move |argv: &[String], timeout, cancel: &AtomicBool| {
            exec.run_cancellable(argv.to_vec(), timeout, cancel)
        };
        let r = stream::test(&run, &topo, &from, &to, &options, &cancel, &|_| {});
        let _ = send.send(r);
    });
}

impl App {
    pub(super) fn multicast_windows(&mut self, ctx: &egui::Context) {
        if let Some(r) = self.mcast.running.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.mcast.result = Some(r);
            self.mcast.running = None;
        }
        if self.mcast.running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if !self.mcast.open {
            return;
        }
        let nodes: Vec<String> = self
            .topo
            .nodes
            .iter()
            .filter(|n| n.netns().is_some())
            .map(|n| n.name.clone())
            .collect();
        let running = self.mcast.running.is_some();
        let mut open = true;
        let mut start = false;
        let s = &mut self.mcast;
        if s.from.as_ref().is_none_or(|f| !nodes.contains(f)) {
            s.from = nodes.first().cloned();
        }
        s.to.retain(|t| nodes.contains(t) && Some(t) != s.from.as_ref());
        egui::Window::new(tr("Prova multicast"))
            .open(&mut open)
            .default_width(360.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| {
                ui.add_enabled_ui(!running, |ui| {
                    egui::Grid::new("mc_grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label(tr("Sändare:"));
                            egui::ComboBox::from_id_salt("mc_from")
                                .selected_text(s.from.clone().unwrap_or_default())
                                .show_ui(ui, |ui| {
                                    for n in &nodes {
                                        ui.selectable_value(&mut s.from, Some(n.clone()), n);
                                    }
                                });
                            ui.end_row();
                            ui.label(tr("Grupp:"));
                            ui.add(egui::TextEdit::singleline(&mut s.options.group).desired_width(145.0));
                            ui.end_row();
                            ui.label(tr("Paket per sekund:"));
                            ui.add(egui::DragValue::new(&mut s.options.pps).range(1..=stream::PPS_MAX));
                            ui.end_row();
                            ui.label(tr("Sekunder:"));
                            ui.add(
                                egui::DragValue::new(&mut s.options.seconds).range(1..=stream::SECONDS_MAX),
                            );
                            ui.end_row();
                        });
                    ui.label(tr("Mottagare:"));
                    ui.horizontal_wrapped(|ui| {
                        for n in nodes.iter().filter(|n| Some(*n) != s.from.as_ref()) {
                            let mut on = s.to.contains(n);
                            if ui.checkbox(&mut on, n).changed() {
                                s.to.retain(|t| t != n);
                                if on {
                                    s.to.push(n.clone());
                                }
                            }
                        }
                    });
                });
                if running {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr("Sänder och tar emot..."));
                        if ui.button(tr("Avbryt")).clicked() {
                            s.cancel.store(true, Ordering::SeqCst);
                        }
                    });
                } else {
                    let ready = s.from.is_some() && !s.to.is_empty();
                    start = ui.add_enabled(ready, egui::Button::new(tr("Starta"))).clicked();
                }
                match &s.result {
                    Some(Ok(r)) => {
                        for l in r.lines() {
                            ui.label(RichText::new(trl(&l)));
                        }
                    }
                    Some(Err(e)) => {
                        ui.colored_label(ui.visuals().warn_fg_color, trl(e));
                    }
                    None => {}
                }
            });
        self.mcast.open = open;
        if start {
            self.multicast_start();
        }
    }

    fn multicast_start(&mut self) {
        let (Some(applied), Some(exec)) = (self.applied.clone(), self.live_exec()) else {
            self.mcast.result = Some(Err(tr("Bygg nätet och tryck på Anslut (root) först.").into()));
            return;
        };
        let Some(from) = self.mcast.from.clone() else {
            return;
        };
        let (tx, rx) = channel();
        self.mcast.running = Some(rx);
        self.mcast.result = None;
        self.mcast.cancel = Arc::new(AtomicBool::new(false));
        let (to, options) = (self.mcast.to.clone(), self.mcast.options.clone());
        spawn(exec, applied, from, to, options, self.mcast.cancel.clone(), tx);
    }

    /// `natlabb_multicast` från en AI-klient: svaret skickas när testet är klart.
    pub(super) fn multicast_request(&mut self, from: String, to: Vec<String>, options: Options, p: Pending) {
        let fail = |m: &str| Response {
            ok: false,
            message: m.into(),
            data: serde_json::Value::Null,
        };
        let Some(applied) = self.applied.clone() else {
            return p.reply(fail(tr("Nätet är inte byggt än.")));
        };
        let Some(exec) = self.live_exec() else {
            return p.reply(fail(tr(
                "Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.",
            )));
        };
        let (tx, rx) = channel();
        let (answer_tx, answer_rx) = channel();
        spawn(
            exec,
            applied,
            from,
            to,
            options,
            Arc::new(AtomicBool::new(false)),
            tx,
        );
        std::thread::spawn(move || {
            let Ok(r) = rx.recv() else { return };
            let _ = answer_tx.send(match r {
                Ok(r) => Response {
                    ok: true,
                    message: r.lines().join("\n"),
                    data: serde_json::json!(r),
                },
                Err(e) => fail(&e),
            });
        });
        self.feat.diag.push((answer_rx, p));
    }
}
