//! Gästportalens fönster: de inloggade gästerna i det byggda nätet, med
//! Koppla från. Portalen läses genom hjälpprocessen på en egen tråd var
//! tredje sekund medan fönstret är öppet.

use super::*;
use crate::gastportal::{self, RouterGuest};
use crate::i18n::{tr, trl};

const EVERY: Duration = Duration::from_secs(3);

type Reply = Result<Vec<RouterGuest>, String>;

#[derive(Default)]
pub(super) struct PortalState {
    pub open: bool,
    live: Option<Reply>,
    rx: Option<Receiver<Reply>>,
    asked: Option<Instant>,
}

fn read(exec: &Executor, t: &Topology) -> Reply {
    let run = |argv: &[String]| {
        let out = exec.run_blocking(argv.to_vec(), Duration::from_secs(20));
        anyhow::ensure!(out.ok(), "{}", out.stderr.trim());
        Ok(out.stdout)
    };
    gastportal::live(t, &run).map_err(|e| e.to_string())
}

impl App {
    pub(super) fn portal_window(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.portal.rx
            && let Ok(r) = rx.try_recv()
        {
            self.portal.live = Some(r);
            self.portal.rx = None;
        }
        if !self.portal.open {
            return;
        }
        let built = self
            .applied
            .as_ref()
            .filter(|t| t.nodes.iter().any(gastportal::enabled) && self.backend != Backend::DryRun)
            .cloned();
        if let Some(t) = &built {
            ctx.request_repaint_after(Duration::from_millis(500));
            if self.portal.rx.is_none()
                && self.portal.asked.is_none_or(|t| t.elapsed() >= EVERY)
                && let Some(exec) = self.live_exec()
            {
                let t = t.clone();
                let (tx, rx) = channel();
                std::thread::spawn(move || {
                    let _ = tx.send(read(&exec, &t));
                });
                self.portal.rx = Some(rx);
                self.portal.asked = Some(Instant::now());
            }
        } else {
            self.portal.live = None;
        }
        let mut open = true;
        let mut disconnect = None;
        egui::Window::new(tr("Inloggade gäster"))
            .open(&mut open)
            .default_width(560.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| match &self.portal.live {
                None if built.is_some() => {
                    ui.spinner();
                }
                None => {
                    ui.label(tr("Bygg nätet för att se gästerna."));
                }
                Some(Err(e)) => {
                    ui.label(trl(e).into_owned());
                }
                Some(Ok(guests)) if guests.is_empty() => {
                    ui.label(tr("Inga gäster är inloggade."));
                }
                Some(Ok(guests)) => {
                    egui::ScrollArea::vertical().max_height(400.0).show(ui, |ui| {
                        egui::Grid::new("portal_guests")
                            .num_columns(7)
                            .striped(true)
                            .show(ui, |ui| {
                                for h in [
                                    "Router",
                                    tr("Gränssnitt"),
                                    tr("Adress"),
                                    "MAC",
                                    tr("Sätt"),
                                    tr("Kvar"),
                                ] {
                                    ui.strong(h);
                                }
                                ui.label("");
                                ui.end_row();
                                for g in guests {
                                    ui.label(&g.router);
                                    ui.label(&g.guest.iface);
                                    ui.label(&g.guest.ip);
                                    ui.label(&g.guest.mac);
                                    let method = trl(&g.guest.method).into_owned();
                                    if g.guest.user.is_empty() {
                                        ui.label(method);
                                    } else {
                                        ui.label(format!("{method} ({})", g.guest.user));
                                    }
                                    ui.label(gastportal::time_left(g.guest.left));
                                    if ui.button(tr("Koppla från")).clicked() {
                                        disconnect = Some(g.clone());
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                }
            });
        self.portal.open = open;
        if let (Some(g), Some(t)) = (disconnect, &built)
            && let Some(Ok(guests)) = &self.portal.live
            && let Ok(ip) = g.guest.ip.parse()
            && let Ok(argv) = gastportal::disconnect(t, guests, &g.router, ip)
            && let Some(exec) = self.live_exec()
        {
            let t = t.clone();
            let (tx, rx) = channel();
            std::thread::spawn(move || {
                let out = exec.run_blocking(argv, Duration::from_secs(20));
                let _ = tx.send(if out.ok() {
                    read(&exec, &t)
                } else {
                    Err(out.stderr.trim().to_string())
                });
            });
            self.portal.rx = Some(rx);
            self.portal.asked = Some(Instant::now());
        }
    }
}
