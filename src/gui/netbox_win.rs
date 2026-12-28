//! Fönstret NetBox: adress och token, hämta och lämna adressplanen. Fönstret
//! gör inga anrop själv: det ber om dem och `netbox_feat` sköter tråden.

use eframe::egui::{self, Color32, RichText};

use crate::i18n::{tr, trl};
use crate::netbox::Settings;
use crate::netbox::hamta::Change;
use crate::netbox::lamna::{Options, Plan, Status};
use crate::netbox::read::{Choices, Named};

/// Det användaren har bett om.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetboxAction {
    Test,
    Forget,
    /// Ny ritning av det som finns.
    Draw,
    /// Vilka adresser i ritningen skiljer sig?
    Compare,
    ApplyChanges,
    DryRun,
    Write,
}

#[derive(Default)]
pub struct NetboxWindow {
    pub open: bool,
    pub url: String,
    /// Tom = den sparade.
    pub token: String,
    pub allow_http: bool,
    pub save_token: bool,
    pub site: String,
    pub prefix: String,
    pub with_devices: bool,
    pub role: String,
    pub device_type: String,
    pub choices: Choices,
    pub busy: bool,
    pub message: Option<(bool, String)>,
    /// Föreslagna ändringar i ritningen, och vilka som är valda.
    pub changes: Vec<(bool, Change)>,
    pub notes: Vec<String>,
    /// Den senaste torrkörningen och vad den gällde.
    pub plan: Option<(Options, Plan)>,
}

fn pick(ui: &mut egui::Ui, id: &str, value: &mut String, list: &[Named]) {
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(value).desired_width(180.0));
        if !list.is_empty() {
            egui::ComboBox::from_id_salt(id)
                .selected_text(tr("Välj"))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for n in list {
                        if ui.selectable_label(n.matches(value), &n.name).clicked() {
                            value.clone_from(&n.name);
                        }
                    }
                });
        }
    });
}

impl NetboxWindow {
    pub fn load(&mut self, s: &Settings) {
        if self.url.is_empty() {
            self.url.clone_from(&s.url);
            self.allow_http = s.allow_http;
            self.save_token = true;
        }
    }

    pub fn options(&self) -> Options {
        Options {
            site: self.site.trim().to_string(),
            role: if self.with_devices {
                self.role.trim().to_string()
            } else {
                String::new()
            },
            device_type: if self.with_devices {
                self.device_type.trim().to_string()
            } else {
                String::new()
            },
        }
    }

    /// Får den senaste torrkörningen skrivas?
    fn writable(&self) -> bool {
        self.plan
            .as_ref()
            .is_some_and(|(o, p)| *o == self.options() && p.writes())
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<NetboxAction> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut action = None;
        egui::Window::new("NetBox")
            .open(&mut open)
            .default_width(560.0)
            .default_height(560.0)
            // Under menyraden, så att menyn går att nå.
            .default_pos(egui::pos2(230.0, 90.0))
            .vscroll(true)
            .show(ctx, |ui| action = self.content(ui));
        self.open = open;
        action
    }

    fn content(&mut self, ui: &mut egui::Ui) -> Option<NetboxAction> {
        let mut action = None;
        let busy = self.busy;
        let mut button = |ui: &mut egui::Ui, on: bool, text: &str, a: NetboxAction| {
            if ui.add_enabled(on && !busy, egui::Button::new(text)).clicked() {
                action = Some(a);
            }
        };
        let http = self.url.trim_start().to_ascii_lowercase().starts_with("http://");
        egui::Grid::new("netbox_login").num_columns(2).show(ui, |ui| {
            ui.label(tr("Adress"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut self.url)
                        .desired_width(320.0)
                        .hint_text("https://netbox.exempel.se"),
                )
                .changed()
            {
                // Ett val om klartext gäller bara den adress det gjordes för.
                self.allow_http = false;
                self.plan = None;
            }
            ui.end_row();
            ui.label(tr("Token"));
            ui.add(
                egui::TextEdit::singleline(&mut self.token)
                    .password(true)
                    .desired_width(320.0)
                    .hint_text(tr("tomt = den sparade")),
            );
            ui.end_row();
        });
        if http {
            ui.label(
                RichText::new(tr("Utan TLS går token i klartext över nätet."))
                    .color(Color32::from_rgb(230, 150, 40)),
            );
            ui.checkbox(&mut self.allow_http, tr("Tillåt http:// ändå"));
        }
        ui.checkbox(
            &mut self.save_token,
            tr("Spara token (bara läsbar för dig, inte i labbfilen)"),
        );
        let ready = !self.url.trim().is_empty() && (!http || self.allow_http);
        ui.horizontal(|ui| {
            button(ui, ready, tr("Testa anslutningen"), NetboxAction::Test);
            button(
                ui,
                !self.url.trim().is_empty(),
                tr("Glöm token"),
                NetboxAction::Forget,
            );
            if busy {
                ui.spinner();
            }
        });
        if let Some((ok, text)) = &self.message {
            let text = trl(text);
            if *ok {
                ui.label(text);
            } else {
                ui.colored_label(Color32::from_rgb(222, 82, 72), text);
            }
        }

        ui.separator();
        ui.label(RichText::new(tr("Hämta")).strong());
        egui::Grid::new("netbox_scope").num_columns(2).show(ui, |ui| {
            ui.label("Site");
            pick(ui, "netbox_site", &mut self.site, &self.choices.sites);
            ui.end_row();
            ui.label(tr("eller prefix"));
            ui.add(
                egui::TextEdit::singleline(&mut self.prefix)
                    .desired_width(180.0)
                    .hint_text("10.0.0.0/16"),
            );
            ui.end_row();
        });
        let chosen = !self.site.trim().is_empty() || !self.prefix.trim().is_empty();
        ui.horizontal(|ui| {
            button(ui, ready && chosen, tr("Ny ritning"), NetboxAction::Draw);
            button(
                ui,
                ready && chosen,
                tr("Jämför adresserna med ritningen"),
                NetboxAction::Compare,
            );
        });
        if !self.changes.is_empty() {
            for (on, c) in &mut self.changes {
                ui.checkbox(on, trl(&c.line()));
            }
            let any = self.changes.iter().any(|c| c.0);
            button(
                ui,
                any,
                tr("Gör de valda ändringarna"),
                NetboxAction::ApplyChanges,
            );
        }
        for n in &self.notes {
            ui.label(RichText::new(trl(n)).weak());
        }

        ui.separator();
        ui.label(RichText::new(tr("Skicka till NetBox")).strong());
        ui.label(tr(
            "Prefix, VLAN och adresser lämnas till siten ovan (om en är vald). Inget tas bort.",
        ));
        ui.checkbox(&mut self.with_devices, tr("Också enheter och gränssnitt"));
        if self.with_devices {
            egui::Grid::new("netbox_devices").num_columns(2).show(ui, |ui| {
                ui.label(tr("Roll"));
                pick(ui, "netbox_role", &mut self.role, &self.choices.roles);
                ui.end_row();
                ui.label(tr("Enhetstyp"));
                pick(ui, "netbox_type", &mut self.device_type, &self.choices.types);
                ui.end_row();
            });
        }
        let complete = !self.with_devices
            || (!self.site.trim().is_empty()
                && !self.role.trim().is_empty()
                && !self.device_type.trim().is_empty());
        let writable = self.writable();
        ui.horizontal(|ui| {
            button(ui, ready && complete, tr("Torrkörning"), NetboxAction::DryRun);
            button(
                ui,
                ready && writable,
                tr("Skriv till NetBox"),
                NetboxAction::Write,
            );
        });
        if let Some((_, plan)) = &self.plan {
            ui.label(trl(&plan.summary()));
            for status in Status::ALL {
                let count = plan.count(status);
                if count == 0 {
                    continue;
                }
                egui::CollapsingHeader::new(format!("{} ({count})", tr(status.label())))
                    .default_open(status != Status::Same)
                    .show(ui, |ui| {
                        for i in plan.items.iter().filter(|i| i.status == status) {
                            ui.label(trl(&i.line()));
                        }
                    });
            }
            for n in &plan.notes {
                ui.label(RichText::new(trl(n)).weak());
            }
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fonstret_ritas_och_skriver_bara_efter_torrkorning() {
        let mut w = NetboxWindow {
            open: true,
            url: "http://127.0.0.1".into(),
            with_devices: true,
            plan: Some((Options::default(), Plan::default())),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        ctx.run_ui(Default::default(), |ui| {
            assert_eq!(w.content(ui), None);
        })
        .textures_delta
        .clear();
        assert!(!w.writable());
    }
}
