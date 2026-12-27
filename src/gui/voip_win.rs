//! Fönstret Telefoni: telefonernas läge, ring från en till en annan, kvaliteten
//! på samtalet, ljudet som kom fram och växelns samtalslista. Fönstret kör
//! ingenting själv; det ber appen om det.

use eframe::egui::{self, Color32, RichText};

use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, Topology};
use crate::speedtest::num;
use crate::trafik::metrics::mos_word;
use crate::voip::agent::{SECONDS_MAX, SECONDS_MIN};
use crate::voip::calls::{CallReport, CdrRow, PhoneStatus, SECONDS_DEFAULT};
use crate::voip::{ECHO_NUMBER, TALK_NUMBER, phone_of};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoipAction {
    Ring {
        from: String,
        to: String,
        seconds: u32,
    },
    HangUp,
    Refresh,
    /// Spela upp en inspelning som den vanliga användaren.
    Listen(String),
    /// Spara en kopia av en inspelning.
    Save(String),
}

#[derive(Default)]
pub struct VoipWindow {
    pub open: bool,
    from: String,
    to: String,
    seconds: Option<u32>,
    /// Ett samtal pågår; texten säger var det är.
    pub calling: Option<String>,
    pub refreshing: bool,
    pub phones: Vec<PhoneStatus>,
    pub report: Option<CallReport>,
    pub calls: Vec<CdrRow>,
    pub error: Option<String>,
}

fn mos_color(ui: &egui::Ui, mos: f64) -> Color32 {
    match mos {
        m if m >= 3.6 => Color32::from_rgb(46, 160, 67),
        m if m >= 3.1 => ui.visuals().warn_fg_color,
        _ => ui.visuals().error_fg_color,
    }
}

impl VoipWindow {
    /// Förvälj uppringaren (från inspektorn).
    pub fn open_from(&mut self, t: &Topology, id: Option<NodeId>) {
        self.open = true;
        if let Some(n) = id.and_then(|i| t.node(i)) {
            self.from = n.name.clone();
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, t: &Topology, built: bool) -> Vec<VoipAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let mut open = true;
        egui::Window::new(tr("Telefoni"))
            .open(&mut open)
            .default_width(560.0)
            .default_height(480.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .vscroll(true)
            .show(ctx, |ui| self.contents(ui, t, built, &mut actions));
        self.open = open;
        actions
    }

    fn contents(&mut self, ui: &mut egui::Ui, t: &Topology, built: bool, actions: &mut Vec<VoipAction>) {
        let phones: Vec<(String, String)> = t
            .nodes
            .iter()
            .filter_map(|n| phone_of(n).map(|p| (n.name.clone(), p.number.clone())))
            .collect();
        if phones.is_empty() {
            ui.label(tr(
                "Ritningen har ingen IP-telefon. Lägg till en telefonväxel och telefoner från paletten, eller öppna mallen telefoni.",
            ));
            return;
        }
        if !phones.iter().any(|p| p.0 == self.from) {
            self.from = phones[0].0.clone();
        }
        let mut targets: Vec<(String, String)> = phones
            .iter()
            .filter(|p| p.0 != self.from)
            .map(|p| (p.0.clone(), format!("{} ({})", p.0, p.1)))
            .collect();
        for n in &t.nodes {
            for s in &n.ns.services {
                if !s.ring_group.trim().is_empty() {
                    let g = s.ring_group.trim().to_string();
                    targets.push((g.clone(), trf(format!("ringgruppen ({g})"))));
                }
            }
        }
        targets.push((ECHO_NUMBER.into(), trf(format!("ekotest ({ECHO_NUMBER})"))));
        targets.push((TALK_NUMBER.into(), trf(format!("taltest ({TALK_NUMBER})"))));
        if !targets.iter().any(|p| p.0 == self.to) {
            self.to = targets[0].0.clone();
        }

        egui::Grid::new("voip_call")
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Från"));
                egui::ComboBox::from_id_salt("voip_from")
                    .width(160.0)
                    .selected_text(self.from.clone())
                    .show_ui(ui, |ui| {
                        for (name, number) in &phones {
                            ui.selectable_value(&mut self.from, name.clone(), format!("{name} ({number})"));
                        }
                    });
                ui.end_row();
                ui.label(tr("Till"));
                egui::ComboBox::from_id_salt("voip_to")
                    .width(160.0)
                    .selected_text(
                        targets
                            .iter()
                            .find(|p| p.0 == self.to)
                            .map_or_else(String::new, |p| p.1.clone()),
                    )
                    .show_ui(ui, |ui| {
                        for (value, text) in &targets {
                            ui.selectable_value(&mut self.to, value.clone(), text);
                        }
                    });
                ui.end_row();
                ui.label(tr("Längd (s)"));
                let seconds = self.seconds.get_or_insert(SECONDS_DEFAULT);
                ui.add(egui::DragValue::new(seconds).range(SECONDS_MIN..=SECONDS_MAX));
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if let Some(state) = &self.calling {
                ui.spinner();
                ui.label(trl(state));
                if ui.button(tr("Lägg på")).clicked() {
                    actions.push(VoipAction::HangUp);
                }
            } else {
                if ui.add_enabled(built, egui::Button::new(tr("Ring"))).clicked() {
                    actions.push(VoipAction::Ring {
                        from: self.from.clone(),
                        to: self.to.clone(),
                        seconds: self.seconds.unwrap_or(SECONDS_DEFAULT),
                    });
                }
                if ui
                    .add_enabled(built && !self.refreshing, egui::Button::new(tr("Uppdatera")))
                    .clicked()
                {
                    actions.push(VoipAction::Refresh);
                }
                if !built {
                    ui.weak(tr("Bygg nätet först."));
                }
            }
        });
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, trl(e));
        }

        if let Some(r) = &self.report {
            ui.separator();
            report(ui, r, actions);
        }

        if !self.phones.is_empty() {
            ui.separator();
            ui.label(RichText::new(tr("Telefonerna")).strong());
            egui::Grid::new("voip_phones")
                .num_columns(3)
                .striped(true)
                .show(ui, |ui| {
                    for p in &self.phones {
                        ui.label(&p.name);
                        ui.label(&p.number);
                        match &p.error {
                            Some(e) => ui.colored_label(ui.visuals().error_fg_color, trl(e)),
                            None if p.registered => {
                                ui.label(trf(format!("registrerad, {}", tr_state(&p.state))))
                            }
                            None => ui.colored_label(ui.visuals().warn_fg_color, tr("inte registrerad")),
                        };
                        ui.end_row();
                    }
                });
        }
        if !self.calls.is_empty() {
            ui.separator();
            ui.label(RichText::new(tr("Samtalslista")).strong());
            egui::Grid::new("voip_cdr")
                .num_columns(5)
                .striped(true)
                .show(ui, |ui| {
                    for c in self.calls.iter().rev().take(20) {
                        ui.label(&c.start);
                        ui.label(&c.from);
                        ui.label(&c.to);
                        ui.label(format!("{} s", c.seconds));
                        ui.label(trl(&c.result));
                        ui.end_row();
                    }
                });
        }
    }
}

fn tr_state(s: &str) -> &str {
    match s {
        "i samtal" => tr("i samtal"),
        "ringer" => tr("ringer"),
        _ => tr("ledig"),
    }
}

fn report(ui: &mut egui::Ui, r: &CallReport, actions: &mut Vec<VoipAction>) {
    let lines = r.lines();
    ui.label(RichText::new(trl(&lines[0])).strong());
    if r.answered && r.directions.is_empty() {
        ui.weak(tr(
            "Inga mätvärden. Ring minst 6 sekunder, så hinner telefonen få en rapport.",
        ));
    }
    for d in &r.directions {
        ui.group(|ui| {
            ui.label(trf(format!("{} till {}", d.from, d.to)));
            ui.colored_label(
                mos_color(ui, d.mos),
                trf(format!("MOS {} ({})", num(d.mos), tr(mos_word(d.mos)))),
            );
            ui.label(trf(format!(
                "Förlust {} %, jitter {} ms, tur och retur {} ms",
                num(d.loss_percent),
                num(d.jitter_ms),
                num(d.rtt_ms)
            )));
            if let Some(path) = &d.recording {
                ui.horizontal(|ui| {
                    if ui.button(tr("Lyssna")).clicked() {
                        actions.push(VoipAction::Listen(path.clone()));
                    }
                    if ui.button(tr("Spara ljudet...")).clicked() {
                        actions.push(VoipAction::Save(path.clone()));
                    }
                });
            }
        });
    }
    ui.weak(tr("MOS är en uppskattning med en förenklad E-modell."));
}
