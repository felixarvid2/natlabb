//! Verktygsraden överst och verktygspanelen till vänster (enhetstyper, kabel, markering).

use super::*;
use crate::gui::{design, overview_win::kind_color};
use crate::model::Appliance;
use egui::{Align, Layout, Rect, Stroke, vec2};

impl App {
    pub(super) fn toolbar(&mut self, ui: &mut egui::Ui, changed_since_build: bool) {
        let narrow = ui.available_width() < 985.0;
        ui.spacing_mut().interact_size.y = 28.0;
        ui.spacing_mut().button_padding.x = 10.0;
        ui.horizontal(|ui| {
            let idle = self.running.is_none() && !self.tx.busy();
            let direct = self.mode == Mode::Direct;
            let dry = self.backend == Backend::DryRun;
            // En gäst har inget att bygga eller köra: knapparna är grå och säger varför.
            let guest = self.samtid_guest();
            let why = tr("Det kan bara värden göra.");
            // Läge.
            let mut want = None;
            let rd = ui
                .selectable_label(direct, tr("Bygg direkt"))
                .on_hover_text(if dry {
                    tr("Varje ändring simuleras direkt")
                } else {
                    tr("Varje ändring i ritningen byggs på datorn direkt")
                });
            self.feat.rects.retain(|(h, _)| *h != Highlight::BuildButton);
            self.feat.rects.push((Highlight::BuildButton, rd.rect));
            if rd.clicked() {
                want = Some(Mode::Direct);
            }
            if ui
                .selectable_label(!direct, tr("Bygg med knappen"))
                .on_hover_text(tr("Ändra fritt och tryck på Bygg när du är klar"))
                .clicked()
            {
                want = Some(Mode::Manual);
            }
            if let Some(m) = want {
                self.request_mode(m);
            }
            ui.separator();
            if !direct {
                let build = design::primary(ui, tr("Bygg"));
                if ui
                    .add_enabled(idle && !guest, build)
                    .on_disabled_hover_text(why)
                    .on_hover_text(if dry {
                        tr("Simulera bygget (F5)")
                    } else {
                        tr("Bygg nätet på riktigt (F5)")
                    })
                    .clicked()
                {
                    self.build();
                }
            }
            if ui
                .add_enabled(
                    idle && !guest && self.applied.is_some(),
                    egui::Button::new(if direct { tr("Töm") } else { tr("Riv") }),
                )
                .on_hover_text(if dry {
                    tr("Ta bort det simulerade nätet")
                } else {
                    tr("Riv det byggda nätet")
                })
                .clicked()
            {
                self.teardown();
            }
            if ui
                .add_enabled(
                    !guest && self.script_job.is_none(),
                    egui::Button::new(tr("Kör skript…")),
                )
                .on_disabled_hover_text(why)
                .on_hover_text(tr("Kör ett eget skript (t.ex. bygg.sh) som root"))
                .clicked()
            {
                self.open_script_dialog();
            }
            if !narrow {
                ui.separator();
                self.build_status(ui, changed_since_build);
                self.rec_chip(ui);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.exec_alive()
                    && ui
                        .add_enabled(
                            !guest && self.connect.is_none(),
                            design::primary(ui, tr("Anslut")),
                        )
                        .on_disabled_hover_text(why)
                        .on_hover_text(if dry {
                            tr("Starta en torrkörning utan att ändra datorns nätverk.")
                        } else if direct && self.pending_since.is_some() {
                            tr("När du ansluter byggs väntande ändringar direkt.")
                        } else {
                            tr("Anslut till hjälpprogrammet för att kunna bygga nätet.")
                        })
                        .clicked()
                {
                    self.connect = Some((Then::Nothing, 0));
                }
                let can_switch = idle
                    && !guest
                    && !self.confirm_riv
                    && self.confirm_mode.is_none()
                    && self.pending_replace.is_none()
                    && self.connect.is_none()
                    && self.discover_rx.is_none()
                    && self.pending_discovered.is_none()
                    && self.script_job.is_none();
                ui.add_enabled_ui(can_switch, |ui| self.backend_picker(ui))
                    .response
                    .on_disabled_hover_text(tr("Vänta tills den pågående åtgärden är klar."));
                if !narrow {
                    ui.label(tr("Rättigheter"));
                }
                ui.separator();
                let ai = self.acad.win.aids().ai;
                let open = self.prefs.ai_panel && !guest;
                if ui
                    .add_enabled(ai && !guest, egui::Button::selectable(open, tr("AI")))
                    .on_hover_text(tr("AI-assistenten (Ctrl+J)"))
                    .on_disabled_hover_text(if guest {
                        why
                    } else {
                        tr("Avstängd för det här uppdraget")
                    })
                    .clicked()
                {
                    self.asst_toggle();
                }
                let azure = RichText::new(tr("Azure")).color(kind_color(NodeKind::Azure, self.theme()));
                if ui
                    .add_enabled(!guest, egui::Button::new(azure))
                    .on_hover_text(tr("Logga in i Azure och koppla in dina VM:ar i nätet"))
                    .on_disabled_hover_text(why)
                    .clicked()
                {
                    self.az.win.open = true;
                }
                if !narrow {
                    let aws = RichText::new("AWS").color(kind_color(NodeKind::Aws, self.theme()));
                    if ui
                        .add_enabled(!guest, egui::Button::new(aws))
                        .on_hover_text(tr("Koppla in dina EC2-instanser i nätet"))
                        .on_disabled_hover_text(why)
                        .clicked()
                    {
                        self.aw.win.open = true;
                    }
                }
                if !narrow
                    && direct
                    && let Some(c) = &self.last_change
                {
                    ui.add(egui::Label::new(RichText::new(trl(c)).weak()).truncate())
                        .on_hover_text(trf(format!("Senaste ändring: {c}")));
                }
            });
        });
        if narrow {
            ui.horizontal(|ui| {
                self.build_status(ui, changed_since_build);
                self.rec_chip(ui);
            });
        }
    }

    fn build_status(&self, ui: &mut egui::Ui, changed_since_build: bool) {
        let dark = ui.visuals().dark_mode;
        let (text, color) = match (&self.running, &self.applied) {
            _ if self.mode == Mode::Direct => self.direct_chip(dark, changed_since_build),
            (Some(r), _) => (
                format!(
                    "{}… {}/{}",
                    if r.build { tr("Bygger") } else { tr("River") },
                    r.done.min(r.total),
                    r.total
                ),
                amber(dark),
            ),
            (None, _) if self.script_job.is_some() => (tr("Kör skript…").to_owned(), amber(dark)),
            (None, None) => (tr("Inte byggt").to_owned(), ui.visuals().weak_text_color()),
            (None, Some(_)) if changed_since_build => (tr("Ändrat sedan bygget").to_owned(), amber(dark)),
            (None, Some(_)) if self.backend == Backend::DryRun => (tr("Simulerat").to_owned(), amber(dark)),
            (None, Some(_)) => (tr("Byggt").to_owned(), green(dark)),
        };
        let (dot, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
        ui.painter().circle_filled(dot.center(), 4.0, color);
        let response = ui.colored_label(color, text);
        if self.script_job.is_some() {
            response.on_hover_text(&self.bottom.script_name);
        } else if self.backend != Backend::DryRun && self.applied.is_some() && self.mode == Mode::Manual {
            response.on_hover_text(tr("Nätet finns kvar tills du river det."));
        }
        if let Some(r) = &self.running
            && ui.available_width() > 465.0
        {
            ui.add(egui::ProgressBar::new(r.done as f32 / r.total.max(1) as f32).desired_width(90.0));
        }
    }

    fn backend_picker(&mut self, ui: &mut egui::Ui) {
        let mut next = self.backend;
        egui::ComboBox::from_id_salt("backend")
            .width(112.0)
            .selected_text(tr(self.backend.label()))
            .show_ui(ui, |ui| {
                for b in [Backend::Direct, Backend::Sudo, Backend::Pkexec, Backend::DryRun] {
                    ui.selectable_value(&mut next, b, tr(b.label()));
                }
            })
            .response
            .on_hover_text(tr("Rättigheter för att bygga nätet"));
        if next != self.backend {
            self.change_backend(next);
        }
    }

    pub(super) fn tools_panel(&mut self, ui: &mut egui::Ui) {
        let theme = self.theme();
        ui.label(RichText::new(tr("Verktyg")).strong().size(16.0));
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let width = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
            for tool in [Tool::Select, Tool::Cable] {
                let r = tool_button(ui, tool, self.canvas.tool == tool, theme, width);
                if tool == Tool::Cable {
                    self.feat.rects.retain(|(h, _)| *h != Highlight::CableTool);
                    self.feat.rects.push((Highlight::CableTool, r.rect));
                }
                if r.clicked() {
                    self.canvas.tool = tool;
                    self.canvas.cable_from = None;
                }
            }
        });
        ui.add_space(4.0);
        ui.separator();
        let mut reset_scroll = false;
        ui.horizontal(|ui| {
            let width = if self.tool_search.is_empty() {
                ui.available_width()
            } else {
                ui.available_width() - 34.0
            };
            reset_scroll = ui
                .add(
                    egui::TextEdit::singleline(&mut self.tool_search)
                        .desired_width(width)
                        .margin(egui::Margin::symmetric(8, 6))
                        .hint_text(tr("Sök enhet eller tjänst…")),
                )
                .changed();
            if !self.tool_search.is_empty() && ui.button("×").on_hover_text(tr("Rensa sökning")).clicked() {
                self.tool_search.clear();
                reset_scroll = true;
            }
        });
        let query = self.tool_search.trim().to_lowercase();
        let mut scroll = egui::ScrollArea::vertical().id_salt("tools_scroll");
        if reset_scroll {
            scroll = scroll.vertical_scroll_offset(0.0);
        }
        self.feat
            .rects
            .retain(|(h, _)| !matches!(h, Highlight::Palette(_)));
        scroll.show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let mut found = false;
            let devices = NodeKind::ALL.map(Tool::Place);
            let presets = Appliance::ALL.map(Tool::PlaceAppliance);
            for (heading, tools) in [
                (tr("Enheter"), devices.as_slice()),
                (tr("Förinställningar"), presets.as_slice()),
            ] {
                let mut first = true;
                for &tool in tools {
                    if !matches_search(tool, &query) {
                        continue;
                    }
                    if first {
                        ui.add_space(9.0);
                        ui.label(RichText::new(heading).strong().size(14.0));
                        ui.add_space(3.0);
                        first = false;
                    }
                    found = true;
                    let r = tool_button(ui, tool, self.canvas.tool == tool, theme, ui.available_width());
                    if let Tool::Place(kind) = tool {
                        self.feat.rects.push((Highlight::Palette(kind), r.rect));
                    }
                    if r.clicked() {
                        self.canvas.tool = tool;
                        self.canvas.cable_from = None;
                    }
                }
            }
            if !found {
                ui.add_space(10.0);
                ui.weak(tr("Ingen enhet matchar sökningen."));
            }
        });
    }
}

fn tool_text(tool: Tool) -> (&'static str, &'static str, &'static str) {
    match tool {
        Tool::Select => (
            tr("Markera"),
            "",
            tr("Klicka för att markera, dra för att flytta. Högerklicka för fler val."),
        ),
        Tool::Cable => (
            tr("Kabel"),
            "",
            tr("Klicka på två enheter för att koppla ihop dem."),
        ),
        Tool::Place(k) => {
            let (sub, tip) = features::kind_help(k);
            (tr(k.label()), sub, tip)
        }
        Tool::PlaceAppliance(a) => {
            let (sub, tip) = a.help();
            let (sub, tip) = (tr(sub), tr(tip));
            (tr(a.label()), sub, tip)
        }
    }
}

fn matches_search(tool: Tool, query: &str) -> bool {
    let (label, sub, tip) = tool_text(tool);
    query.is_empty()
        || [label, sub, tip]
            .iter()
            .any(|text| text.to_lowercase().contains(query))
}

fn tool_button(ui: &mut egui::Ui, tool: Tool, selected: bool, theme: Theme, width: f32) -> egui::Response {
    let (label, sub, tip) = tool_text(tool);
    let compact = sub.is_empty();
    let (r, resp) = ui.allocate_exact_size(vec2(width, if compact { 34.0 } else { 43.0 }), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, label));
    let style = ui.style().interact_selectable(&resp, selected);
    let fg = style.text_color();
    let p = ui.painter_at(r);
    if selected || compact || resp.hovered() || resp.has_focus() {
        let border = if selected {
            Stroke::new(1.0, ui.visuals().hyperlink_color)
        } else {
            style.bg_stroke
        };
        p.rect(r, 7, style.bg_fill, border, egui::StrokeKind::Inside);
    }
    let center = r.left_center() + vec2(if compact { 18.0 } else { 22.0 }, 0.0);
    let icon = Rect::from_center_size(center, Vec2::splat(27.0));
    let color = |kind| if selected { fg } else { kind_color(kind, theme) };
    match tool {
        Tool::Place(k) => canvas::paint_icon(&p, icon, k, color(k)),
        Tool::PlaceAppliance(a) => canvas::paint_appliance_icon(&p, icon, a, color(a.node_kind())),
        Tool::Cable => {
            let a = center + vec2(-6.0, 5.0);
            let b = center + vec2(6.0, -5.0);
            p.line_segment([a, b], Stroke::new(1.8, fg));
            for end in [a, b] {
                p.circle_filled(end, 2.6, fg);
            }
        }
        Tool::Select => {
            let path = [
                (-6., -8.),
                (-3., 6.),
                (0., 2.),
                (4., 8.),
                (7., 6.),
                (3., 0.),
                (8., -1.),
                (-6., -8.),
            ];
            p.add(egui::Shape::line(
                path.map(|(x, y)| center + vec2(x, y)).to_vec(),
                Stroke::new(1.5, fg),
            ));
        }
    }
    let origin = r.left_center() + vec2(if compact { 34.0 } else { 45.0 }, 0.0);
    let title = origin - vec2(0.0, if compact { 0.0 } else { 7.5 });
    p.text(title, Align2::LEFT_CENTER, label, FontId::proportional(14.0), fg);
    if !compact {
        let sub_color = if selected {
            fg
        } else {
            ui.visuals().weak_text_color()
        };
        p.text(
            origin + vec2(0.0, 9.0),
            Align2::LEFT_CENTER,
            sub,
            FontId::proportional(11.5),
            sub_color,
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_uses_name_subtitle_and_help() {
        assert!(matches_search(Tool::Place(NodeKind::External), "gränssnitt"));
        assert!(matches_search(Tool::Place(NodeKind::Container), "podman"));
        assert!(matches_search(
            Tool::PlaceAppliance(Appliance::Webbserver),
            "nginx"
        ));
        assert!(!matches_search(Tool::Place(NodeKind::Router), "nginx"));
        assert!(matches_search(Tool::Place(NodeKind::Vm), ""));
    }
}
