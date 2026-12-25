//! Modala dialoger och meddelanden som ritas ovanpå fönstret: meddelanden, spara-frågor,
//! fildialog, skript, hjälp, ping och notiser. Nya bekräftelse- och felrutor hör hemma här.

use super::*;

impl App {
    pub(super) fn dialogs(&mut self, ctx: &egui::Context) {
        let dark = self.prefs.dark;
        // Meddelande.
        if let Some((title, text)) = self.messages.front().cloned() {
            let mut close = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(480.0);
                    ui.label(text);
                    ui.add_space(8.0);
                    if ui.button("OK").clicked() {
                        close = true;
                    }
                });
            if close {
                self.messages.pop_front();
            }
        }
        // Väntar på lösenord.
        if self.connect.is_some() {
            egui::Window::new("Ansluter")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Väntar på lösenord…");
                    });
                    ui.weak("Skriv lösenordet i det fönster eller den terminal som öppnades.");
                });
        }
        // Spara ändringar?
        if let Some(what) = self.ask_save {
            let mut choice = None;
            egui::Window::new("Spara ändringarna?")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("Det finns osparade ändringar i nätet.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Spara").clicked() {
                            choice = Some(0);
                        }
                        if ui.button("Släng").clicked() {
                            choice = Some(1);
                        }
                        if ui.button("Avbryt").clicked() {
                            choice = Some(2);
                        }
                    });
                });
            match choice {
                Some(0) => {
                    self.ask_save = None;
                    match self.path.clone() {
                        Some(p) => {
                            if self.save_to(p) {
                                self.perform(what);
                            }
                        }
                        None => self.open_file_dialog(true, Some(what)),
                    }
                }
                Some(1) => {
                    self.ask_save = None;
                    self.dirty = false;
                    self.perform(what);
                }
                Some(_) => {
                    self.ask_save = None;
                    self.pending_discovered = None;
                }
                None => {}
            }
        }
        // Öppna / Spara som.
        if let Some(mut fd) = self.file_dialog.take() {
            let mut outcome: Option<bool> = None;
            let title = match fd.purpose {
                Purpose::Open => "Öppna",
                Purpose::Save => "Spara som",
                Purpose::Script => "Kör skript",
                Purpose::Export => "Exportera bygg.sh och riv.sh",
            };
            egui::Window::new(title)
                .collapsible(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_min_width(460.0);
                    ui.label(if fd.purpose == Purpose::Export {
                        "Mapp"
                    } else {
                        "Sökväg"
                    });
                    let r = ui.add(egui::TextEdit::singleline(&mut fd.path).desired_width(f32::INFINITY));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        outcome = Some(true);
                    }
                    ui.add_space(6.0);
                    if fd.purpose != Purpose::Export {
                        ui.label(format!("Filer i {}", fd.dir.display()));
                    } else {
                        ui.weak("Skripten bygg.sh och riv.sh skrivs i mappen (den skapas om den saknas).");
                    }
                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                        if fd.files.is_empty() {
                            ui.weak(if fd.purpose == Purpose::Script {
                                "Inga .sh-filer hittades."
                            } else {
                                "Inga .json-filer hittades."
                            });
                        }
                        for f in &fd.files {
                            let n = f
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();
                            if ui
                                .selectable_label(fd.path == f.display().to_string(), n)
                                .clicked()
                            {
                                fd.path = f.display().to_string();
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let ok_label = match fd.purpose {
                            Purpose::Open => "Öppna",
                            Purpose::Save => "Spara",
                            Purpose::Script => "Kör",
                            Purpose::Export => "Exportera",
                        };
                        if ui.button(ok_label).clicked() {
                            outcome = Some(true);
                        }
                        if ui.button("Avbryt").clicked() {
                            outcome = Some(false);
                        }
                    });
                });
            match outcome {
                None => self.file_dialog = Some(fd),
                Some(false) => {}
                Some(true) => {
                    let p = expand_home(&fd.path);
                    if fd.path.trim().is_empty()
                        || (fd.purpose != Purpose::Export && p.is_dir())
                        || (fd.purpose == Purpose::Export && p.is_file())
                    {
                        self.file_dialog = Some(fd);
                    } else {
                        match fd.purpose {
                            Purpose::Save => {
                                if self.save_to(p)
                                    && let Some(t) = fd.then
                                {
                                    self.perform(t);
                                }
                            }
                            Purpose::Open => self.load_from(p),
                            Purpose::Script => {
                                self.prefs.last_script_dir = p.parent().map(Path::to_path_buf);
                                self.run_script(p);
                            }
                            Purpose::Export => self.export_scripts(p),
                        }
                    }
                }
            }
        }
        // Avläsning pågår.
        if self.discover_rx.is_some() {
            egui::Window::new("Läser in nätet")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Läser av namnrymder, bryggor och Open vSwitch på datorn…");
                    });
                });
        }
        // Skript.
        if let Some(mut teardown) = self.script {
            let mut open = true;
            let src = if teardown {
                self.applied.as_ref().unwrap_or(&self.topo)
            } else {
                &self.topo
            };
            let kind = if teardown {
                ScriptKind::Riv
            } else {
                ScriptKind::Bygg
            };
            let text = plan::script(src, &self.plan_opts(), kind);
            egui::Window::new("Skript")
                .default_pos(egui::pos2(240.0, 100.0))
                .open(&mut open)
                .default_size([640.0, 480.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut teardown, false, "Bygg (bygg.sh)");
                        ui.selectable_value(&mut teardown, true, "Riv (riv.sh)");
                        if ui.button("Kopiera").clicked() {
                            ctx.copy_text(text.clone());
                        }
                    });
                    ui.weak("Samma kommandon som programmet kör, som ett skalskript du kan köra själv.");
                    egui::ScrollArea::both()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let mut t: &str = &text;
                            ui.add(
                                egui::TextEdit::multiline(&mut t)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    .code_editor(),
                            );
                        });
                });
            self.script = if open { Some(teardown) } else { None };
        }
        // Hjälp.
        if let Some(h) = self.help {
            let mut open = true;
            let title = match h {
                Help::About => "Om Nätlabb",
                Help::Keys => "Kortkommandon",
                Help::Vm => "VM för vana: TAP och egen QEMU",
            };
            egui::Window::new(title).open(&mut open).default_width(520.0).default_pos(egui::pos2(240.0, 100.0)).show(ctx, |ui| match h {
                Help::About => {
                    ui.label(RichText::new("Nätlabb").strong().size(18.0));
                    ui.label(format!("Version {}", crate::update::CURRENT));
                    ui.label(
                        "Rita ett nät som i Cisco Packet Tracer, men bygg det på riktigt i Linux: namnrymder \
                         (ip netns), veth-par, Linuxbryggor, Open vSwitch, VXLAN och TAP-gränssnitt för riktiga \
                         virtuella maskiner.",
                    );
                    ui.add_space(6.0);
                    ui.label(
                        "Kommandona körs som root i en hjälpprocess. Ett byggt nät finns kvar i datorn tills du \
                         river det, även om du stänger programmet. Vill du se kommandona väljer du Nät, Visa skript.",
                    );
                }
                Help::Keys => {
                    egui::Grid::new("keys_grid").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                        for (k, d) in [
                            ("Ctrl+N", "Nytt nät"),
                            ("Ctrl+O", "Öppna"),
                            ("Ctrl+S", "Spara"),
                            ("Ctrl+Z", "Ångra"),
                            ("Ctrl+Y / Ctrl+Skift+Z", "Gör om"),
                            ("F5", "Bygg nätet"),
                            ("Ctrl+J", "Öppna eller stäng AI-assistenten"),
                            ("Enter / Skift+Enter", "Skicka till assistenten / ny rad"),
                            ("Dubbelklick på enhet", "Öppna konsol"),
                            ("Högerklick", "Fler val (terminal, ping, fångst ...)"),
                            ("Upp / Ner i konsolen", "Bläddra i kommandohistoriken"),
                            ("Ctrl+C i konsolen", "Avbryt kommandot"),
                        ] {
                            ui.label(RichText::new(k).monospace());
                            ui.label(d);
                            ui.end_row();
                        }
                    });
                }
                Help::Vm => {
                    ui.label(RichText::new("Virtuell maskin").strong());
                    ui.label(
                        "En enhet av sorten Virtuell maskin skapar ett TAP-gränssnitt när nätet byggs. Dra en kabel \
                         från den till en switch eller en dator. TAP-namnet (t.ex. tap-vm1) ställer du in på kabeln.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("QEMU").strong());
                    ui.label(
                        "Ange en diskavbild och tryck på Starta VM, eller kopiera QEMU-kommandot och kör det själv. \
                         Kommandot använder TAP-gränssnittet med `-netdev tap,ifname=...,script=no`.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("libvirt").strong());
                    ui.label(
                        "Kopiera libvirt-XML:en och klistra in den som ett <interface type='ethernet'>-block i \
                         VM:ens XML (virsh edit). libvirt använder då det färdiga TAP-gränssnittet.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("VirtualBox").strong());
                    ui.label(
                        "Välj Bryggat nätverkskort i VM:ens inställningar och ange TAP-gränssnittet som \
                         \"Namn\". (Eller använd ett Befintligt gränssnitt, se nedan.)",
                    );
                    ui.add_space(6.0);
                    ui.label(RichText::new("Befintligt gränssnitt").strong());
                    ui.label(
                        "En enhet av sorten Befintligt gränssnitt kopplar in ett gränssnitt som redan finns på datorn \
                         i en switch. Skriv dess namn, t.ex. virbr0, vnet0 (libvirt), vboxnet0 (VirtualBox) eller \
                         eth1. Då kan en VM som du startat med libvirt eller VirtualBox delta i nätet du ritat.",
                    );
                }
            });
            if !open {
                self.help = None;
            }
        }
        // Ping.
        if let Some(mut p) = self.ping.take() {
            let mut open = true;
            let mut run = false;
            let nodes: Vec<(NodeId, String)> =
                self.topo.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
            let mut addrs: Vec<(String, String)> = Vec::new();
            for l in &self.topo.links {
                for e in [&l.a, &l.b] {
                    let nn = self.topo.node(e.node).map(|n| n.name.clone()).unwrap_or_default();
                    for a in &e.iface.addrs {
                        let ip = a.split('/').next().unwrap_or(a).to_string();
                        if !ip.is_empty() && !addrs.iter().any(|(x, _)| *x == ip) {
                            addrs.push((ip, nn.clone()));
                        }
                    }
                }
            }
            egui::Window::new("Ping")
                .default_pos(egui::pos2(240.0, 100.0))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::Grid::new("ping_grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Från");
                            let cur = nodes
                                .iter()
                                .find(|(i, _)| *i == p.node)
                                .map(|(_, n)| n.clone())
                                .unwrap_or_default();
                            egui::ComboBox::from_id_salt("ping_src")
                                .selected_text(cur)
                                .show_ui(ui, |ui| {
                                    for (id, n) in &nodes {
                                        ui.selectable_value(&mut p.node, *id, n);
                                    }
                                });
                            ui.end_row();
                            ui.label("Till");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut p.dest)
                                        .desired_width(150.0)
                                        .hint_text("adress eller namn"),
                                );
                                egui::ComboBox::from_id_salt("ping_dst")
                                    .selected_text("...")
                                    .width(40.0)
                                    .show_ui(ui, |ui| {
                                        for (ip, n) in &addrs {
                                            if ui
                                                .selectable_label(p.dest == *ip, format!("{ip}  ({n})"))
                                                .clicked()
                                            {
                                                p.dest = ip.clone();
                                            }
                                        }
                                    });
                            });
                            ui.end_row();
                            ui.label("Antal");
                            ui.add(egui::DragValue::new(&mut p.count).range(1..=1000));
                            ui.end_row();
                            ui.label("Storlek");
                            ui.add(egui::DragValue::new(&mut p.size).range(0..=65000).suffix(" byte"));
                            ui.end_row();
                        });
                    ui.checkbox(&mut p.nofrag, "Fragmentera inte (-M do)");
                    ui.add_space(6.0);
                    if ui
                        .add_enabled(!p.dest.trim().is_empty(), egui::Button::new("Kör"))
                        .clicked()
                    {
                        run = true;
                    }
                });
            if run {
                let mut line = format!("ping -c {} -s {}", p.count, p.size);
                if p.nofrag {
                    line.push_str(" -M do");
                }
                line.push(' ');
                line.push_str(p.dest.trim());
                self.run_ping(p.node, line);
            }
            if open {
                self.ping = Some(p);
            }
        }
        // Notis.
        if let Some((text, t)) = &self.toast {
            if t.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
                egui::Area::new(egui::Id::unique("toast"))
                    .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            // Utan detta radbryts korta meddelanden mitt i ord.
                            let label = egui::Label::new(RichText::new(text.as_str()).color(green(dark)));
                            if text.chars().count() <= 60 {
                                ui.add(label.wrap_mode(egui::TextWrapMode::Extend));
                            } else {
                                ui.set_width(380.0);
                                ui.add(label.wrap());
                            }
                        });
                    });
            }
        }
    }
}

impl App {
    /// Bekräftelser från Nätlabb Academy: ersätt ritningen, visa och tillämpa lösningen.
    pub(super) fn academy_dialogs(&mut self, ctx: &egui::Context) {
        let Some(ask) = &self.acad.ask else { return };
        let (title, text, yes) = match ask {
            AcademyAsk::Replace(_) => (
                "Ersätt nuvarande ritning?",
                "Övningen ersätter ritningen. Du kan ångra med Ctrl+Z. Är nätet byggt rivs det som inte finns i övningen.",
                "Ersätt",
            ),
            AcademyAsk::Solution(..) => (
                "Visa och tillämpa lösningen?",
                "Lösningen görs på ritningen som ett ångra-steg (Ctrl+Z tar bort den).",
                "Tillämpa",
            ),
        };
        let mut c = None;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_max_width(440.0);
                ui.label(text);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(yes).clicked() {
                        c = Some(true);
                    }
                    if ui.button("Avbryt").clicked() {
                        c = Some(false);
                    }
                });
            });
        let Some(yes) = c else { return };
        match self.acad.ask.take() {
            Some(AcademyAsk::Replace(t)) if yes => self.academy_do_replace(t),
            Some(AcademyAsk::Replace(_)) => self.academy_cancel_replace(),
            Some(AcademyAsk::Solution(l, t)) if yes => self.academy_apply_solution(&l, &t),
            _ => {}
        }
    }
}

/// Färg på märket för en risknivå.
fn risk_color(l: crate::preview::RiskLevel) -> Color32 {
    use crate::preview::RiskLevel::*;
    match l {
        Info => Color32::from_rgb(70, 130, 200),
        Warning => Color32::from_rgb(200, 140, 20),
        Danger => Color32::from_rgb(200, 50, 50),
    }
}

fn risk_badge(ui: &mut egui::Ui, l: crate::preview::RiskLevel) {
    let text = match l {
        crate::preview::RiskLevel::Info => "Info",
        crate::preview::RiskLevel::Warning => "Varning",
        crate::preview::RiskLevel::Danger => "Fara",
    };
    egui::Frame::new()
        .fill(risk_color(l))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(Color32::WHITE).strong().small());
        });
}

/// Åtgärd i dialogen "Bygget misslyckades".
enum FailAct {
    Retry,
    Rollback,
    Rebuild,
    Log,
    Ask,
    Close,
}

impl App {
    /// Dialogerna för transaktioner: granska ändringarna, bygget misslyckades, kvarlämnat vid riv.
    pub(super) fn tx_dialogs(&mut self, ctx: &egui::Context) {
        self.review_dialog(ctx);
        self.failed_dialog(ctx);
        self.skipped_dialog(ctx);
    }

    fn review_dialog(&mut self, ctx: &egui::Context) {
        use crate::preview::RiskLevel;
        let Some(rv) = &mut self.tx.review else { return };
        let p = &rv.ready.preview;
        let danger = p.max_risk() == Some(RiskLevel::Danger);
        let update = rv.ready.current.is_some();
        let direct = rv.ready.purpose == TxPurpose::Direct;
        let plain = !update && !p.needs_confirmation && p.max_risk().is_none_or(|l| l <= RiskLevel::Info);
        let mut go = None;
        let max_h = (ctx.content_rect().height() - 220.0).max(180.0);
        egui::Window::new("Granska ändringarna")
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(600.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(p.summary()).strong());
                ui.label(if self.backend == Backend::DryRun {
                    "Torrkörning. Datorns nätverk påverkas inte."
                } else if update {
                    "Uppdatering av det byggda nätet: bara skillnaden mot det som är byggt körs."
                } else {
                    "Nytt nät: allt nedan skapas på datorn."
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .max_height(max_h)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if !p.risks.is_empty() {
                            ui.label(RichText::new("Risker").strong());
                            let mut risks: Vec<_> = p.risks.iter().collect();
                            risks.sort_by_key(|r| std::cmp::Reverse(r.level));
                            for r in risks {
                                ui.horizontal_wrapped(|ui| {
                                    risk_badge(ui, r.level);
                                    let l = ui.label(&r.text);
                                    if let Some(res) = &r.resource {
                                        l.on_hover_text(res.label());
                                    }
                                });
                            }
                            ui.add_space(4.0);
                        }
                        ui.checkbox(&mut rv.only_risks, "Visa bara risker");
                        if rv.only_risks {
                            return;
                        }
                        for (title, list, open) in [
                            ("Skapas", &p.creates, true),
                            ("Ändras", &p.changes, !p.changes.is_empty()),
                            ("Tas bort", &p.deletes, !p.deletes.is_empty()),
                        ] {
                            egui::CollapsingHeader::new(format!("{title} ({})", list.len()))
                                .id_salt(title)
                                .default_open(open)
                                .show(ui, |ui| {
                                    for c in list {
                                        ui.label(c.res.label()).on_hover_text(&c.detail);
                                    }
                                });
                        }
                        egui::CollapsingHeader::new(format!("Kommandon ({})", p.commands.len()))
                            .id_salt("cmds")
                            .default_open(false)
                            .show(ui, |ui| {
                                let mut text = p
                                    .command_lines(p.commands.iter())
                                    .iter()
                                    .map(|l| l.strip_prefix("$ ").unwrap_or(l))
                                    .collect::<Vec<_>>()
                                    .join("\n");
                                if ui.button("Kopiera").clicked() {
                                    ui.ctx().copy_text(text.clone());
                                }
                                ui.add(
                                    egui::TextEdit::multiline(&mut text)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(f32::INFINITY),
                                );
                            });
                    });
                if plain {
                    ui.checkbox(&mut rv.dont_show_again, "Visa inte igen för vanliga byggen");
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let (label, fill) = if danger {
                        ("Bygg ändå", Some(risk_color(RiskLevel::Danger)))
                    } else if direct {
                        ("Ändra", None)
                    } else {
                        ("Bygg", None)
                    };
                    let mut b = egui::Button::new(RichText::new(label).strong());
                    if let Some(f) = fill {
                        b = b.fill(f);
                    }
                    if ui.add(b).clicked() {
                        go = Some(true);
                    }
                    if ui.button("Avbryt").clicked() {
                        go = Some(false);
                    }
                });
            });
        match go {
            Some(true) => self.tx_approve_review(),
            Some(false) => self.tx_cancel_review(),
            None => {}
        }
    }

    fn failed_dialog(&mut self, ctx: &egui::Context) {
        let Some(f) = &self.tx.failed else { return };
        let r = &f.result;
        let kept = f.ctx.mode == crate::backend::ApplyMode::StopAndKeep
            && r.rollback_failed.is_empty()
            && r.rolled_back.is_empty();
        let update = f.ctx.current.is_some();
        let created = r.created();
        let mut act = None;
        let dark = self.prefs.dark;
        egui::Window::new("Bygget misslyckades")
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(560.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(360.0).auto_shrink([false, true]).show(ui, |ui| {
                    if let Some(x) = r.failures.first() {
                        ui.label(RichText::new(format!("Steg {}: {}", x.pos.step + 1, x.step_title)).strong());
                        ui.label(RichText::new(format!("$ {}", plan::cmd_line(&x.argv))).monospace());
                        let e = x.stderr.trim();
                        ui.label(RichText::new(if e.is_empty() { "(inget felmeddelande)" } else { e }).color(Color32::from_rgb(220, 90, 90)));
                    }
                    ui.add_space(6.0);
                    if kept {
                        ui.label(format!(
                            "Det som hann byggas ligger kvar ({} resurser). Rätta orsaken och försök igen, eller återställ.",
                            created.len()
                        ));
                    } else if r.rollback_failed.is_empty() {
                        let n = r.rolled_back.len();
                        if update && r.restored {
                            ui.label(RichText::new("Nätet är som före ändringen.").color(green(dark)).strong());
                        } else if update {
                            ui.label(RichText::new("Nätet är som före ändringen (inget gammalt behövde återskapas).").color(green(dark)));
                        } else {
                            ui.label(RichText::new(format!("Det som byggts ångrades ({n} kommandon). Inget ligger kvar.")).color(green(dark)));
                        }
                    } else {
                        ui.label(RichText::new("Något gick inte att ångra och ligger kvar. Riv nätet för att städa.").color(amber(dark)));
                        for x in &r.rollback_failed {
                            ui.label(RichText::new(format!("{} ({})", plan::cmd_line(&x.argv), x.stderr.trim())).small().monospace());
                        }
                    }
                    if !created.is_empty() {
                        egui::CollapsingHeader::new(format!("Skapades före felet och finns kvar ({})", created.len()))
                            .default_open(kept)
                            .show(ui, |ui| {
                                for c in &created {
                                    ui.label(c.label());
                                }
                            });
                    }
                    if !r.rolled_back.is_empty() {
                        egui::CollapsingHeader::new(format!("Ångrat ({})", r.rolled_back.len()))
                            .default_open(false)
                            .show(ui, |ui| {
                                for c in &r.rolled_back {
                                    ui.label(RichText::new(plan::cmd_line(&c.argv)).monospace().small());
                                }
                            });
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if kept {
                        if ui.button("Försök igen").on_hover_text("Fortsätt från kommandot som föll").clicked() {
                            act = Some(FailAct::Retry);
                        }
                        if ui.button("Återställ").on_hover_text("Ångra det som byggts").clicked() {
                            act = Some(FailAct::Rollback);
                        }
                    } else if ui.button("Bygg om").clicked() {
                        act = Some(FailAct::Rebuild);
                    }
                    if ui.button("Visa logg").clicked() {
                        act = Some(FailAct::Log);
                    }
                    if ui
                        .button("Fråga AI:n")
                        .on_hover_text("Fyller i assistentens textfält. Inget skickas förrän du trycker.")
                        .clicked()
                    {
                        act = Some(FailAct::Ask);
                    }
                    if ui.button("Stäng").clicked() {
                        act = Some(FailAct::Close);
                    }
                });
            });
        match act {
            Some(FailAct::Retry) => self.tx_retry(),
            Some(FailAct::Rollback) => self.tx_rollback(),
            Some(FailAct::Rebuild) => {
                self.tx.failed = None;
                self.build_now();
            }
            Some(FailAct::Log) => {
                let id = self.tx.failed.as_ref().and_then(|f| f.result.run_id);
                self.open_journal(id);
            }
            Some(FailAct::Ask) => {
                if let Some(x) = self.tx.failed.as_ref().and_then(|f| f.result.failures.first()) {
                    let text = super::super::assistant_panel::failure_question(
                        &x.step_title,
                        &plan::cmd_line(&x.argv),
                        &x.stderr,
                    );
                    self.ask_ai(&text);
                }
            }
            Some(FailAct::Close) => self.tx.failed = None,
            None => {}
        }
    }

    fn skipped_dialog(&mut self, ctx: &egui::Context) {
        let Some(d) = &mut self.tx.skipped else { return };
        let mut act = None;
        egui::Window::new("Nätet är rivet, men något lämnades kvar")
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.label("Det här skapades inte av Nätlabb (eller av en äldre version) och lämnas kvar:");
                egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    for k in &d.skipped {
                        ui.label(format!("\u{2022} {}", k.reason));
                    }
                });
                ui.add_space(6.0);
                if d.armed {
                    ui.label(
                        RichText::new("Det här kan ta bort nät som inte är Nätlabbs. Är du säker?")
                            .color(risk_color(crate::preview::RiskLevel::Danger)),
                    );
                }
                ui.horizontal(|ui| {
                    let label = if d.armed {
                        "Ja, riv ändå"
                    } else {
                        "Riv ändå (force)"
                    };
                    if ui
                        .add(egui::Button::new(label).fill(risk_color(crate::preview::RiskLevel::Danger)))
                        .clicked()
                    {
                        if d.armed {
                            act = Some(true);
                        } else {
                            d.armed = true;
                        }
                    }
                    if ui.button("Låt vara").clicked() {
                        act = Some(false);
                    }
                });
            });
        match act {
            Some(true) => self.tx_force_teardown(),
            Some(false) => {
                self.tx.skipped = None;
                self.toast("Nätet är rivet. Det som inte är Nätlabbs lämnades kvar.");
            }
            None => {}
        }
    }
}
