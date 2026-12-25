//! Menyraden.

use super::interop;
use super::*;

impl App {
    pub(super) fn menu(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            crate::gui::design::brand(ui);
            ui.separator();
            ui.menu_button("Arkiv", |ui| {
                if ui.add(egui::Button::new("Ny").shortcut_text("Ctrl+N")).clicked() {
                    self.request(After::New);
                    ui.close();
                }
                if ui
                    .add(egui::Button::new("Öppna…").shortcut_text("Ctrl+O"))
                    .clicked()
                {
                    self.request(After::Open);
                    ui.close();
                }
                if ui
                    .add(egui::Button::new("Spara").shortcut_text("Ctrl+S"))
                    .clicked()
                {
                    self.do_save();
                    ui.close();
                }
                if ui.button("Spara som…").clicked() {
                    self.open_file_dialog(true, None);
                    ui.close();
                }
                ui.menu_button("Mallar", |ui| {
                    for (i, t) in templates::all().iter().enumerate() {
                        if ui.button(t.title).on_hover_text(t.description).clicked() {
                            self.request(After::Template(i));
                            ui.close();
                        }
                    }
                });
                if ui.button("Exportera bild (SVG/PNG)…").clicked() {
                    self.open_export_image();
                    ui.close();
                }
                if ui.button("Exportera rapport…").clicked() {
                    self.open_report_export();
                    ui.close();
                }
                if ui.button("Importera containerlab…").clicked() {
                    self.open_interop(interop::Kind::Import);
                    ui.close();
                }
                if ui.button("Exportera containerlab…").clicked() {
                    self.open_interop(interop::Kind::Clab);
                    ui.close();
                }
                if ui.button("Exportera Ansible…").clicked() {
                    self.open_interop(interop::Kind::Ansible);
                    ui.close();
                }
                if ui.button("Ögonblicksbilder…").clicked() {
                    self.open_snapshots();
                    ui.close();
                }
                ui.separator();
                if ui.button("Avsluta").clicked() {
                    self.request(After::Quit);
                    ui.close();
                }
            });
            ui.menu_button("Redigera", |ui| {
                if ui
                    .add_enabled(
                        !self.undo.is_empty(),
                        egui::Button::new("Ångra").shortcut_text("Ctrl+Z"),
                    )
                    .clicked()
                {
                    self.undo();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !self.redo.is_empty(),
                        egui::Button::new("Gör om").shortcut_text("Ctrl+Y / Ctrl+Skift+Z"),
                    )
                    .clicked()
                {
                    self.redo();
                    ui.close();
                }
                ui.separator();
                if ui
                    .add_enabled(
                        !self.topo.nodes.is_empty(),
                        egui::Button::new("Ordna automatiskt").shortcut_text("Ctrl+Skift+L"),
                    )
                    .on_hover_text("Lägger ut enheterna lagervis utan överlapp")
                    .clicked()
                {
                    self.auto_layout();
                    ui.close();
                }
                let can_del = self.canvas.selection != Selection::None;
                if ui
                    .add_enabled(
                        can_del,
                        egui::Button::new("Ta bort markerad").shortcut_text("Del"),
                    )
                    .clicked()
                {
                    self.delete_selected();
                    ui.close();
                }
            });
            ui.menu_button("Nät", |ui| {
                if ui
                    .add_enabled(
                        self.running.is_none(),
                        egui::Button::new("Bygg nätet").shortcut_text("F5"),
                    )
                    .clicked()
                {
                    self.build();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.applied.is_some() && self.running.is_none(),
                        egui::Button::new("Riv nätet"),
                    )
                    .clicked()
                {
                    self.teardown();
                    ui.close();
                }
                if ui
                    .button("Datorer…")
                    .on_hover_text("Dela labbet på flera datorer över ssh")
                    .clicked()
                {
                    self.machines.open = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Felsök nätet…").clicked() {
                    self.tr.win.open = true;
                    ui.close();
                }
                if ui.button("Visa paketets väg (animering)…").clicked() {
                    self.pf.win.open = true;
                    ui.close();
                }
                if ui.button("Mät hastighet…").clicked() {
                    self.speed.win.open_from(None);
                    ui.close();
                }
                if ui.button("Feltest…").clicked() {
                    self.ft.open_with(None);
                    ui.close();
                }
                if ui.button("Prova multicast…").clicked() {
                    self.mcast.open = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Felsökningsuppdrag…").clicked() {
                    self.acad.win.select_lesson(crate::gui::academy_win::FREE);
                    ui.close();
                }
                if ui.button("Egna uppdrag och slumpade fel…").clicked() {
                    self.acad.win.open_own();
                    ui.close();
                }
                ui.separator();
                if ui.button("Bygglogg…").clicked() {
                    self.open_journal(None);
                    ui.close();
                }
                ui.checkbox(
                    &mut self.prefs.keep_on_error,
                    "Behåll det som byggts om något går fel",
                )
                .on_hover_text(
                    "Av: allt som byggts ångras vid ett fel. På: det ligger kvar och du kan försöka igen.",
                );
                if ui.button("Visa skript…").clicked() {
                    self.script = Some(false);
                    ui.close();
                }
                if ui.button("Exportera bygg.sh och riv.sh…").clicked() {
                    self.open_export_dialog();
                    ui.close();
                }
                ui.separator();
                if ui
                    .add_enabled(self.script_job.is_none(), egui::Button::new("Kör skript…"))
                    .clicked()
                {
                    self.open_script_dialog();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.discover_rx.is_none(),
                        egui::Button::new("Läs in nätet från datorn"),
                    )
                    .on_hover_text(
                        "Läser av namnrymder, bryggor och Open vSwitch som finns nu och ritar upp dem",
                    )
                    .clicked()
                {
                    self.load_from_computer();
                    ui.close();
                }
                ui.separator();
                if ui
                    .button("Ge adresser automatiskt")
                    .on_hover_text("Ger alla datorer, routrar och VM:ar som saknar adress en ledig adress")
                    .clicked()
                {
                    self.auto_address_now();
                    ui.close();
                }
                if ui
                    .button("Azure…")
                    .on_hover_text("Logga in i Azure och koppla in dina VM:ar i nätet")
                    .clicked()
                {
                    self.az.win.open = true;
                    ui.close();
                }
                if ui
                    .button("Containrar…")
                    .on_hover_text("Docker- och Podman-containrar: lägg till en befintlig eller skapa en ny")
                    .clicked()
                {
                    self.ct_open_window();
                    ui.close();
                }
                ui.checkbox(
                    &mut self.prefs.auto_address,
                    "Ge nya datorer adresser automatiskt",
                )
                .on_hover_text("När du drar en kabel till en switch får datorn en adress direkt");
                ui.separator();
                if ui.button("Kontrollera").clicked() {
                    self.problems = validate::validate(&self.topo);
                    self.bottom.tab = Tab::Problems;
                    if self.problems.is_empty() {
                        self.toast("Inga problem hittades.");
                    }
                    ui.close();
                }
            });
            ui.menu_button("Visa", |ui| {
                ui.checkbox(&mut self.ov.panel.open, "Nätverksöversikt");
                ui.checkbox(&mut self.canvas.show_groups, "Nät som grupper");
                ui.add_enabled(
                    self.canvas.show_groups,
                    egui::Checkbox::new(&mut self.canvas.show_vlans, "Visa VLAN-grupper"),
                );
                ui.checkbox(&mut self.canvas.show_labels, "Etiketter på kablar");
                if ui.button("Zooma så allt syns").clicked() {
                    self.want_fit = true;
                    ui.close();
                }
                ui.separator();
                ui.label("Tema");
                let mut th = self.theme();
                for t in Theme::ALL {
                    ui.selectable_value(&mut th, t, t.label());
                }
                self.prefs.theme = Some(th);
            });
            ui.menu_button("Hjälp", |ui| {
                if ui.button("Välkommen och guide").clicked() {
                    self.feat.welcome = true;
                    ui.close();
                }
                if ui.button("Nätlabb Academy (övningar)…").clicked() {
                    self.acad.win.open = true;
                    ui.close();
                }
                if ui.button("Så kopplar du in Azure").clicked() {
                    self.az.help = true;
                    ui.close();
                }
                if ui.button("Så kör du en VM").clicked() {
                    self.feat.help_vm = true;
                    ui.close();
                }
                if ui.button("Så fungerar DHCP i Nätlabb").clicked() {
                    self.tr.dhcp_help = true;
                    ui.close();
                }
                if ui.button("Koppla en AI (MCP)…").clicked() {
                    self.feat.ai_win = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Om Nätlabb").clicked() {
                    self.help = Some(Help::About);
                    ui.close();
                }
                if ui.button("Kortkommandon").clicked() {
                    self.help = Some(Help::Keys);
                    ui.close();
                }
                if ui.button("VM för vana: TAP och egen QEMU").clicked() {
                    self.help = Some(Help::Vm);
                    ui.close();
                }
                ui.separator();
                if ui.button("Sök efter uppdateringar").clicked() {
                    self.start_update_check(true);
                    ui.close();
                }
                ui.checkbox(
                    &mut self.prefs.check_updates,
                    "Sök efter uppdateringar automatiskt",
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.ai_connected() {
                    ui.colored_label(green(ui.visuals().dark_mode), "AI ansluten")
                        .on_hover_text("En AI-assistent är kopplad till Nätlabb");
                    ui.separator();
                }
                if self.exec_alive() {
                    let who = match (self.backend, self.exec.as_ref().and_then(|e| e.helper_uid())) {
                        (Backend::DryRun, _) => "Ansluten (torrkörning)".to_owned(),
                        (_, Some(uid)) => format!("Ansluten som {}", user_label(uid)),
                        _ => "Ansluten".to_owned(),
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
                    .unwrap_or("Namnlös ritning".into());
                let file = if self.dirty {
                    format!("•  {name}")
                } else {
                    name.into_owned()
                };
                ui.add(egui::Label::new(RichText::new(file).weak()).truncate());
            });
        });
    }
}
