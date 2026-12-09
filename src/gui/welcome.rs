//! Välkomstfönstret som visas första gången (och från Hjälp-menyn).

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Rect, Sense, Stroke, StrokeKind, Vec2, vec2,
};

use crate::model::NodeKind;
use crate::templates;

use crate::deps::Tool;

/// Vad användaren valde i välkomstfönstret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WelcomeAction {
    /// Starta den interaktiva guiden.
    StartTutorial,
    /// Öppna en mall (id i `templates::all()`).
    OpenTemplate(String),
    /// Börja med en tom ritning.
    Empty,
    /// Öppna Nätlabb Academy.
    OpenAcademy,
    /// Installera paketen (körs som root av appen).
    InstallPackages(Vec<String>),
    /// Stäng fönstret utan att välja.
    Close,
}

/// Ett stort klickbart kort med ikon, rubrik och förklaring.
fn card(ui: &mut egui::Ui, width: f32, kind: NodeKind, color: Color32, title: &str, text: &str) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 150.0), Sense::click());
    let v = ui.visuals();
    let fill = if resp.hovered() {
        v.widgets.hovered.bg_fill
    } else {
        v.widgets.inactive.bg_fill
    };
    let stroke = if resp.hovered() {
        Stroke::new(1.5, color)
    } else {
        v.widgets.inactive.bg_stroke
    };
    let p = ui.painter();
    p.rect(rect, CornerRadius::same(8), fill, stroke, StrokeKind::Inside);
    let icon = Rect::from_center_size(rect.center_top() + vec2(0.0, 34.0), Vec2::splat(44.0));
    super::canvas::paint_icon(p, icon, kind, color);
    p.text(
        rect.center_top() + vec2(0.0, 70.0),
        Align2::CENTER_TOP,
        title,
        FontId::proportional(15.0),
        v.strong_text_color(),
    );
    let g = p.layout(
        text.to_string(),
        FontId::proportional(12.0),
        v.weak_text_color(),
        width - 20.0,
    );
    p.galley(pos_below(rect, &g), g, v.weak_text_color());
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

fn pos_below(rect: Rect, g: &egui::Galley) -> egui::Pos2 {
    egui::pos2(rect.center().x - g.size().x / 2.0, rect.min.y + 94.0)
}

/// Visar välkomstfönstret mitt i fönstret. `missing` är det som saknas
/// (`deps::missing()`), `has_kvm` om VM:ar går snabbt. Returnerar ett val när
/// användaren klickat.
pub fn show(ctx: &egui::Context, missing: &[&Tool], has_kvm: bool) -> Option<WelcomeAction> {
    let mut action = None;
    let list_id = egui::Id::unique("natlabb_welcome_templates");
    let show_list = ctx.data(|d| d.get_temp::<bool>(list_id)).unwrap_or(false);
    egui::Window::new("Välkommen till Nätlabb")
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .default_width(620.0)
        .show(ctx, |ui| {
            let h = (ctx.content_rect().height() - 80.0).max(200.0);
            // min_scrolled_height: annars krymper rutan till 64 px när innehållet
            // är högre än vad fönstret hann mäta upp första bildrutan.
            egui::ScrollArea::vertical().max_height(h).min_scrolled_height(h).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading("Välkommen till Nätlabb");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Stäng").clicked() {
                            action = Some(WelcomeAction::Close);
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    "Du ritar ett nät med datorer, switchar och kablar \u{2013} och Nätlabb bygger det på riktigt i Linux, \
                     så att du kan pinga, fånga trafik och felsöka precis som i labbarna.",
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "Obs: Nätlabb ändrar datorns nät och kör som root. Använd en labbdator eller en virtuell maskin. \
                         Allt som byggts försvinner när du trycker på Töm.",
                    )
                    .color(Color32::from_rgb(235, 190, 80)),
                );
                ui.add_space(10.0);

                let w = (ui.available_width() - 2.0 * ui.spacing().item_spacing.x) / 3.0;
                ui.horizontal(|ui| {
                    if card(ui, w, NodeKind::Pc, Color32::from_rgb(120, 155, 255), "Gå igenom guiden (5 min)", "Vi bygger ett första nät tillsammans, steg för steg.") {
                        action = Some(WelcomeAction::StartTutorial);
                    }
                    if card(ui, w, NodeKind::Router, Color32::from_rgb(255, 165, 70), "Öppna en labb", "Färdiga nät att utforska och ändra på.") {
                        ctx.data_mut(|d| d.insert_temp(list_id, !show_list));
                    }
                    if card(ui, w, NodeKind::Switch, Color32::from_rgb(90, 205, 140), "Börja med en tom ritning", "Rita ditt eget nät från början.") {
                        action = Some(WelcomeAction::Empty);
                    }
                });

                ui.add_space(6.0);
                if ui.button("Öppna övningarna (Academy)").clicked() {
                    action = Some(WelcomeAction::OpenAcademy);
                }

                if show_list {
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new("Välj en labb").strong());
                    for t in templates::all() {
                        let r = ui.add(egui::Button::new(egui::RichText::new(t.title).strong()).min_size(vec2(ui.available_width(), 0.0)));
                        ui.label(egui::RichText::new(t.description).weak().small());
                        if r.clicked() {
                            action = Some(WelcomeAction::OpenTemplate(t.id.to_string()));
                        }
                    }
                }

                ui.add_space(10.0);
                ui.separator();
                ui.label(egui::RichText::new("Kontroll av datorn").strong());
                if missing.is_empty() {
                    ui.label("Allt som behövs finns.");
                } else {
                    for t in missing {
                        let tag = if t.manual {
                            " (valfritt, se Nät > Azure…)"
                        } else if t.required {
                            " (behövs)"
                        } else {
                            " (valfritt)"
                        };
                        ui.label(format!("{} \u{2013} {}{tag}", t.cmd, t.why));
                    }
                    // Paket som går att installera med apt (inte az, som har en egen knapp).
                    let mut pk: Vec<String> = Vec::new();
                    for t in missing.iter().filter(|t| !t.manual && !t.package.is_empty()) {
                        if !pk.iter().any(|p| p == t.package) {
                            pk.push(t.package.to_string());
                        }
                    }
                    if !pk.is_empty() && ui.button("Installera det som saknas").clicked() {
                        action = Some(WelcomeAction::InstallPackages(pk));
                    }
                }
                if has_kvm {
                    ui.label("VM:ar går snabbt (KVM finns).");
                } else {
                    ui.label("VM:ar går långsamt här (KVM saknas) \u{2013} de fungerar men startar på några minuter.");
                }
            });
        });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && action.is_none() {
        action = Some(WelcomeAction::Close);
    }
    action
}
