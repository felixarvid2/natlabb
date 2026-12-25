//! Menyraden.

use super::*;
use crate::actions::{self, Kind};

impl App {
    pub(super) fn menu(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            crate::gui::design::brand(ui);
            ui.separator();
            for m in actions::MENUS {
                ui.menu_button(tr(m.title), |ui| {
                    for item in m.items {
                        self.menu_item(ui, *item);
                    }
                    // Att öppna Visa har alltid låst det tema som syns.
                    if m.items.contains(&actions::Item::Label("Tema")) {
                        self.prefs.theme = Some(self.theme());
                    }
                });
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.ai_connected() {
                    ui.colored_label(green(ui.visuals().dark_mode), tr("AI ansluten"))
                        .on_hover_text(tr("En AI-assistent är kopplad till Nätlabb"));
                    ui.separator();
                }
                if self.exec_alive() {
                    let who = match (self.backend, self.exec.as_ref().and_then(|e| e.helper_uid())) {
                        (Backend::DryRun, _) => tr("Ansluten (torrkörning)").to_owned(),
                        (_, Some(uid)) => trf(format!("Ansluten som {}", user_label(uid))),
                        _ => tr("Ansluten").to_owned(),
                    };
                    ui.add(
                        egui::Label::new(RichText::new(who).color(green(ui.visuals().dark_mode))).truncate(),
                    );
                    ui.separator();
                }
                let name = self
                    .path
                    .as_deref()
                    .and_then(Path::file_name)
                    .map(|n| n.to_string_lossy())
                    .unwrap_or(tr("Namnlös ritning").into());
                let file = if self.dirty {
                    format!("•  {name}")
                } else {
                    name.into_owned()
                };
                ui.add(egui::Label::new(RichText::new(file).weak()).truncate());
            });
        });
    }

    fn menu_item(&mut self, ui: &mut egui::Ui, item: actions::Item) {
        match item {
            actions::Item::Line => {
                ui.separator();
            }
            actions::Item::Label(text) => {
                ui.label(tr(text));
            }
            actions::Item::Templates => {
                ui.menu_button(tr("Mallar"), |ui| {
                    for (i, t) in templates::all().iter().enumerate() {
                        if ui.button(tr(t.title)).on_hover_text(tr(t.description)).clicked() {
                            self.request(After::Template(i));
                            ui.close();
                        }
                    }
                });
            }
            actions::Item::Cmd(cmd) => {
                let d = actions::def(cmd);
                let enabled = self.cmd_enabled(cmd);
                let mut on = self.cmd_checked(cmd).unwrap_or(false);
                let mut r = match d.kind {
                    Kind::Button => {
                        let mut button = egui::Button::new(tr(d.text));
                        if !d.shortcuts.is_empty() {
                            button = button.shortcut_text(d.shortcut_text());
                        }
                        ui.add_enabled(enabled, button)
                    }
                    Kind::Toggle => ui.add_enabled(enabled, egui::Checkbox::new(&mut on, tr(d.text))),
                    Kind::Choice => ui.selectable_label(on, tr(d.text)),
                };
                if let Some(h) = d.hover {
                    r = r.on_hover_text(tr(h));
                }
                if r.clicked() {
                    self.run_cmd(cmd);
                    if d.kind == Kind::Button {
                        ui.close();
                    }
                }
            }
        }
    }
}
