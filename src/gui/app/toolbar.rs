//! Verktygsraden överst och verktygspanelen till vänster (enhetstyper, kabel, markering).

use super::*;
use crate::model::Appliance;

impl App {
    pub(super) fn toolbar(&mut self, ui: &mut egui::Ui, changed_since_build: bool) {
        let dark = ui.visuals().dark_mode;
        ui.horizontal(|ui| {
            let idle = self.running.is_none();
            let direct = self.mode == Mode::Direct;
            // Läge.
            let mut want = None;
            let rd = ui
                .selectable_label(direct, "Bygg direkt")
                .on_hover_text("Varje ändring i ritningen byggs på datorn direkt");
            self.feat.rects.retain(|(h, _)| *h != Highlight::BuildButton);
            self.feat.rects.push((Highlight::BuildButton, rd.rect));
            if rd.clicked() {
                want = Some(Mode::Direct);
            }
            if ui
                .selectable_label(!direct, "Bygg med knappen")
                .on_hover_text("Ändra fritt och tryck på Bygg när du är klar")
                .clicked()
            {
                want = Some(Mode::Manual);
            }
            if let Some(m) = want {
                self.request_mode(m);
            }
            ui.separator();
            if !direct {
                let build =
                    egui::Button::new(RichText::new("Bygg").strong()).fill(ui.visuals().selection.bg_fill);
                if ui
                    .add_enabled(idle, build)
                    .on_hover_text("Bygg nätet på riktigt (F5)")
                    .clicked()
                {
                    self.build();
                }
            }
            if ui
                .add_enabled(
                    idle && self.applied.is_some(),
                    egui::Button::new(if direct { "Töm" } else { "Riv" }),
                )
                .on_hover_text("Riv det byggda nätet")
                .clicked()
            {
                self.teardown();
            }
            if ui
                .add_enabled(self.script_job.is_none(), egui::Button::new("Kör skript…"))
                .on_hover_text("Kör ett eget skript (t.ex. bygg.sh) som root")
                .clicked()
            {
                self.open_script_dialog();
            }
            // Läge.
            let direct_chip = self.direct_chip(dark);
            let (text, color) = match (&self.running, &self.applied) {
                _ if direct => direct_chip,
                (Some(r), _) => (
                    format!(
                        "{}… {}/{}",
                        if r.build { "Bygger" } else { "River" },
                        r.done.min(r.total),
                        r.total
                    ),
                    amber(dark),
                ),
                (None, _) if self.script_job.is_some() => {
                    (format!("Skript: {}…", self.bottom.script_name), amber(dark))
                }
                (None, None) => ("Inte byggt".to_string(), ui.visuals().weak_text_color()),
                (None, Some(_)) if changed_since_build => ("Ändrat sedan bygget".to_string(), amber(dark)),
                (None, Some(_)) => ("Byggt".to_string(), green(dark)),
            };
            let (dot, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 5.0, color);
            ui.label(RichText::new(text).color(color).strong());
            if let Some(r) = &self.running {
                ui.add(egui::ProgressBar::new(r.done as f32 / r.total.max(1) as f32).desired_width(120.0));
            }
            if direct {
                if let Some(c) = &self.last_change {
                    // Kort, så att resten av verktygsraden får plats.
                    let short: String = if c.chars().count() > 40 {
                        c.chars().take(39).chain(std::iter::once('…')).collect()
                    } else {
                        c.clone()
                    };
                    ui.weak(short).on_hover_text(format!("Senaste ändring: {c}"));
                }
            } else if self.applied.is_some() && self.running.is_none() {
                ui.weak("Nätet finns kvar tills du river det.");
            }
            ui.separator();
            ui.label("Rättigheter:");
            let before = self.backend;
            egui::ComboBox::from_id_salt("backend")
                .selected_text(self.backend.label())
                .show_ui(ui, |ui| {
                    for b in [Backend::Direct, Backend::Sudo, Backend::Pkexec, Backend::DryRun] {
                        ui.selectable_value(&mut self.backend, b, b.label());
                    }
                });
            if before != self.backend {
                self.kill_jobs();
                self.script_job = None;
                self.bottom.script_running = false;
                self.exec = None;
            }
            if self.exec_alive() {
                let who = match (self.backend, self.exec.as_ref().and_then(|e| e.helper_uid())) {
                    (Backend::DryRun, _) => "Ansluten (torrkörning)".to_string(),
                    (_, Some(uid)) => format!("Ansluten som {}", user_label(uid)),
                    (_, None) => "Ansluten".to_string(),
                };
                ui.label(RichText::new(who).color(green(dark)));
            } else {
                ui.label(RichText::new("Inte ansluten").color(ui.visuals().weak_text_color()));
                if ui
                    .add_enabled(self.connect.is_none(), egui::Button::new("Anslut"))
                    .clicked()
                {
                    self.connect = Some((Then::Nothing, 0));
                }
            }
            if ui
                .button(RichText::new("Azure").color(Color32::from_rgb(70, 160, 235)))
                .on_hover_text("Logga in i Azure och koppla in dina VM:ar i nätet")
                .clicked()
            {
                self.az.win.open = true;
            }
            if self.ai_connected() {
                ui.separator();
                ui.label(RichText::new("AI ansluten").color(green(dark)))
                    .on_hover_text("En AI-assistent är kopplad till Nätlabb (Hjälp, Koppla en AI)");
            }
            ui.separator();
            let name = self
                .path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "(namnlös)".into());
            ui.label(format!("{name}{}", if self.dirty { " *" } else { "" }));
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn tool_button(
        ui: &mut egui::Ui,
        selected: bool,
        label: &str,
        kind: Option<NodeKind>,
        appliance: Option<Appliance>,
        cable: bool,
        sub: &str,
        tip: &str,
    ) -> egui::Response {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
        let v = ui.visuals();
        let bg = if selected {
            Some(v.selection.bg_fill)
        } else if resp.hovered() {
            Some(v.widgets.hovered.bg_fill)
        } else {
            None
        };
        let fg = if selected {
            v.selection.stroke.color
        } else {
            v.text_color()
        };
        let strong = v.strong_text_color();
        let v_weak = v.weak_text_color();
        if let Some(bg) = bg {
            ui.painter().rect_filled(rect, 4.0, bg);
        }
        let icon = egui::Rect::from_min_size(rect.min + Vec2::new(4.0, 3.0), Vec2::splat(32.0));
        match (kind, appliance) {
            (Some(k), _) => canvas::paint_icon(ui.painter(), icon, k, if selected { fg } else { strong }),
            (None, Some(a)) => {
                canvas::paint_appliance_icon(ui.painter(), icon, a, if selected { fg } else { strong })
            }
            (None, None) if cable => {
                ui.painter().line_segment(
                    [
                        icon.left_bottom() + Vec2::new(3.0, -6.0),
                        icon.right_top() + Vec2::new(-3.0, 6.0),
                    ],
                    egui::Stroke::new(2.5, fg),
                );
            }
            (None, None) => {
                ui.painter().text(
                    icon.center(),
                    Align2::CENTER_CENTER,
                    "^",
                    FontId::proportional(22.0),
                    fg,
                );
            }
        }
        if sub.is_empty() {
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                FontId::proportional(14.0),
                fg,
            );
        } else {
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y - 7.0),
                Align2::LEFT_CENTER,
                label,
                FontId::proportional(14.0),
                fg,
            );
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y + 9.0),
                Align2::LEFT_CENTER,
                sub,
                FontId::proportional(10.5),
                v_weak,
            );
        }
        if tip.is_empty() {
            resp
        } else {
            resp.on_hover_text(tip)
        }
    }

    pub(super) fn tools_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Verktyg").strong());
        if Self::tool_button(
            ui,
            self.canvas.tool == Tool::Select,
            "Markera",
            None,
            None,
            false,
            "",
            "Klicka på enheter och kablar för att välja dem och flytta dem",
        )
        .clicked()
        {
            self.canvas.tool = Tool::Select;
            self.canvas.cable_from = None;
        }
        let cable = Self::tool_button(
            ui,
            self.canvas.tool == Tool::Cable,
            "Kabel",
            None,
            None,
            true,
            "",
            "Klicka på två enheter för att koppla ihop dem. Du kan också dra från en enhet till en annan",
        );
        self.feat.rects.retain(|(h, _)| *h != Highlight::CableTool);
        self.feat.rects.push((Highlight::CableTool, cable.rect));
        if cable.clicked() {
            self.canvas.tool = Tool::Cable;
            self.canvas.cable_from = None;
        }
        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Enheter").strong());
        egui::ScrollArea::vertical().id_salt("tools_scroll").show(ui, |ui| {
            for kind in NodeKind::ALL {
                let (sub, tip) = features::kind_help(kind);
                let r = Self::tool_button(
                    ui,
                    self.canvas.tool == Tool::Place(kind),
                    kind.label(),
                    Some(kind),
                    None,
                    false,
                    sub,
                    tip,
                );
                self.feat.rects.retain(|(h, _)| *h != Highlight::Palette(kind));
                self.feat.rects.push((Highlight::Palette(kind), r.rect));
                if r.clicked() {
                    self.canvas.tool = Tool::Place(kind);
                    self.canvas.cable_from = None;
                }
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Förinställningar").strong());
            for appliance in Appliance::ALL {
                let (sub, tip) = appliance.help();
                let r = Self::tool_button(
                    ui,
                    matches!(self.canvas.tool, Tool::PlaceAppliance(a) if a == appliance),
                    appliance.label(),
                    None,
                    Some(appliance),
                    false,
                    sub,
                    tip,
                );
                if r.clicked() {
                    self.canvas.tool = Tool::PlaceAppliance(appliance);
                    self.canvas.cable_from = None;
                }
            }
            ui.add_space(8.0);
            ui.weak(
                "Välj en enhet och klicka i ritytan för att placera den. Välj Kabel och klicka på två enheter. \
                 Dubbelklicka på en enhet för att öppna en konsol, högerklicka för fler val.",
            );
        });
    }
}
