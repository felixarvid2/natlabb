//! Fönstret Webbrandvägg: händelser, regler och prov (se `crate::waf`).

use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use super::*;
use crate::waf::{self, Event, Probe};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Tab {
    #[default]
    Handelser,
    Regler,
    Prova,
}

#[derive(Default)]
pub(super) struct WafState {
    pub open: bool,
    tab: Tab,
    events: Vec<Event>,
    from: Option<String>,
    probes: Vec<Probe>,
    error: Option<String>,
    log: Option<Receiver<Result<Vec<Event>, String>>>,
    probing: Option<Receiver<Result<Vec<Probe>, String>>>,
    read_at: Option<Instant>,
}

const GREEN: Color32 = Color32::from_rgb(80, 200, 110);
const RED: Color32 = Color32::from_rgb(230, 100, 90);

/// Vad användaren bad om i fönstret.
enum Ask {
    Rule(u32, bool),
    Probe,
}

impl App {
    pub(super) fn waf_windows(&mut self, ctx: &egui::Context) {
        let w = &mut self.waf;
        if let Some(rx) = &w.log
            && let Ok(r) = rx.try_recv()
        {
            w.log = None;
            match r {
                Ok(l) => {
                    w.events = l;
                    w.error = None;
                }
                Err(e) => w.error = Some(e),
            }
        }
        if let Some(rx) = &w.probing
            && let Ok(r) = rx.try_recv()
        {
            w.probing = None;
            match r {
                Ok(p) => w.probes = p,
                Err(e) => w.error = Some(e),
            }
        }
        if !w.open {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        if self.waf.log.is_none()
            && self
                .waf
                .read_at
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
            && let Some(applied) = self.applied.clone()
            && !waf::wafs(&applied).is_empty()
            && let Some(exec) = self.live_exec()
        {
            let (tx, rx) = channel();
            self.waf.log = Some(rx);
            self.waf.read_at = Some(Instant::now());
            std::thread::spawn(move || {
                let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                    exec.run_cancellable(argv.to_vec(), timeout, cancel)
                };
                let _ = tx.send(waf::read_events(&applied, 200, &run));
            });
        }
        let built = self.applied.is_some();
        let mut open = true;
        let mut ask = None;
        egui::Window::new(tr("Webbrandvägg"))
            .open(&mut open)
            .default_width(620.0)
            .default_height(380.0)
            .vscroll(true)
            .show(ctx, |ui| ask = content(ui, &mut self.waf, &self.topo, built));
        self.waf.open = open;
        match ask {
            None => {}
            Some(Ask::Rule(id, off)) => {
                waf::set_rule(&mut self.topo, id, off);
            }
            Some(Ask::Probe) => self.waf_probe(),
        }
    }

    fn waf_probe(&mut self) {
        let Some(applied) = self.applied.clone() else {
            return;
        };
        let Some(exec) = self.live_exec() else {
            self.waf.error = Some("Nätlabb är inte anslutet för root. Tryck på Anslut i programmet.".into());
            return;
        };
        let (tx, rx) = channel();
        self.waf.probing = Some(rx);
        self.waf.probes.clear();
        self.waf.error = None;
        let from = self.waf.from.clone();
        std::thread::spawn(move || {
            let run = |argv: &[String], timeout, cancel: &AtomicBool| {
                exec.run_cancellable(argv.to_vec(), timeout, cancel)
            };
            let _ = tx.send(waf::probe(&applied, None, from.as_deref(), &run));
        });
    }
}

/// Knappen som stänger av en regel, eller texten när den redan är av.
fn rule_button(ui: &mut egui::Ui, topo: &Topology, id: u32, ask: &mut Option<Ask>) {
    if !waf::rule_ok(id) {
        ui.label("");
        return;
    }
    let off = waf::wafs(topo)
        .iter()
        .any(|(n, i)| waf::config_of(&n.ns.services[*i]).disabled.contains(&id));
    if off {
        if ui.small_button(tr("Slå på igen")).clicked() {
            *ask = Some(Ask::Rule(id, false));
        }
    } else if ui
        .small_button(tr("Stäng av regeln här"))
        .on_hover_text(tr("För falsklarm. Tryck sedan på Tillämpa."))
        .clicked()
    {
        *ask = Some(Ask::Rule(id, true));
    }
}

fn content(ui: &mut egui::Ui, w: &mut WafState, topo: &Topology, built: bool) -> Option<Ask> {
    let mut ask = None;
    let wafs = waf::wafs(topo);
    let Some((first, _)) = wafs.first() else {
        ui.label(tr(
            "Ritningen har ingen webbrandvägg. Dra in en från paletten eller öppna mallen waf.",
        ));
        return None;
    };
    let waf_id = first.id;
    ui.horizontal(|ui| {
        for (tab, text) in [
            (Tab::Handelser, tr("Händelser")),
            (Tab::Regler, tr("Regler")),
            (Tab::Prova, tr("Prova")),
        ] {
            ui.selectable_value(&mut w.tab, tab, text);
        }
    });
    ui.separator();
    if let Some(e) = &w.error {
        ui.colored_label(RED, trl(e));
    }
    if !built {
        ui.weak(tr("Bygg nätet för att se händelser och prova."));
    }
    match w.tab {
        Tab::Handelser => {
            if w.events.is_empty() {
                ui.weak(tr("Inga händelser än."));
            }
            egui::Grid::new("waf_events")
                .num_columns(6)
                .striped(true)
                .show(ui, |ui| {
                    for e in w.events.iter().rev().take(60) {
                        ui.label(e.tid.split('T').next_back().unwrap_or(""));
                        ui.label(&e.klient);
                        ui.label(format!("{} {}", e.metod, e.sokvag))
                            .on_hover_text(format!("Id: {}", e.id));
                        if e.blockerad {
                            ui.colored_label(RED, tr("stoppad"));
                        } else {
                            ui.colored_label(GREEN, tr("släppt"));
                        }
                        let rule = if e.regel == 0 {
                            trl(&e.vad).into_owned()
                        } else {
                            format!("{} {}", e.regel, trl(&e.allvar))
                        };
                        ui.label(rule).on_hover_text(trl(&e.vad));
                        rule_button(ui, topo, e.regel, &mut ask);
                        ui.end_row();
                    }
                });
        }
        Tab::Regler => {
            let stats = waf::stats(&w.events);
            if stats.is_empty() {
                ui.weak(tr("Inga regler har träffat än."));
            }
            egui::Grid::new("waf_stats")
                .num_columns(5)
                .striped(true)
                .show(ui, |ui| {
                    if !stats.is_empty() {
                        for h in [tr("Regel"), tr("Träffar"), tr("Stoppade")] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                    }
                    for (id, what, hits, stopped) in stats {
                        ui.label(id.to_string()).on_hover_text(trl(&what));
                        ui.label(hits.to_string());
                        ui.label(stopped.to_string());
                        rule_button(ui, topo, id, &mut ask);
                        ui.end_row();
                    }
                });
        }
        Tab::Prova => {
            ui.label(tr("Fyra ofarliga begäranden mot labbets egen webbrandvägg."));
            let clients = waf::clients(topo, waf_id);
            ui.horizontal(|ui| {
                ui.label(tr("Från"));
                let chosen = w
                    .from
                    .clone()
                    .or_else(|| clients.first().map(|c| c.name.clone()))
                    .unwrap_or_default();
                egui::ComboBox::from_id_salt("waf_from")
                    .selected_text(chosen)
                    .show_ui(ui, |ui| {
                        for c in &clients {
                            ui.selectable_value(&mut w.from, Some(c.name.clone()), &c.name);
                        }
                    });
                if ui
                    .add_enabled(built && w.probing.is_none(), egui::Button::new(tr("Prova")))
                    .clicked()
                {
                    ask = Some(Ask::Probe);
                }
                if w.probing.is_some() {
                    ui.spinner();
                }
            });
            egui::Grid::new("waf_probe")
                .num_columns(4)
                .striped(true)
                .show(ui, |ui| {
                    for p in &w.probes {
                        ui.label(trl(&p.check)).on_hover_text(&p.request);
                        let got = match (p.status, p.blocked) {
                            (0, _) => tr("inget svar").to_string(),
                            (s, true) => format!("{} ({s})", tr("stoppad")),
                            (s, false) => format!("{} ({s})", tr("släppt")),
                        };
                        ui.label(got);
                        ui.label(if p.expected_blocked {
                            tr("väntat: stoppas")
                        } else {
                            tr("väntat: släpps")
                        });
                        if p.ok() {
                            ui.colored_label(GREEN, tr("stämmer"));
                        } else {
                            ui.colored_label(RED, tr("stämmer inte"));
                        }
                        ui.end_row();
                    }
                });
        }
    }
    ask
}
