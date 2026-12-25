//! Välkomstfönstret som visas första gången (och från Hjälp-menyn).

use crate::i18n::{tr, trf, trl};
use eframe::egui::{self, Align2, FontId, RichText, Sense, Stroke, StrokeKind, Ui, vec2};

use super::design;
use super::overview_win::{Theme, kind_color};
use crate::deps::{Packages, Tool};
use crate::model::NodeKind;
use crate::templates;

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
    /// Öppna AI-assistenten på en tom ritning.
    AskAi,
    /// Installera paketen (körs som root av appen).
    InstallPackages(Vec<String>),
    /// Stäng fönstret utan att välja.
    Close,
}

enum Choice {
    Guide,
    Templates,
    Empty,
}

fn card(ui: &mut Ui, width: f32, theme: Theme, choice: Choice) -> bool {
    let (kind, title, text) = match choice {
        Choice::Guide => (
            NodeKind::Pc,
            tr("Starta guiden"),
            tr("Bygg ditt första nät steg för steg på fem minuter."),
        ),
        Choice::Templates => (
            NodeKind::Router,
            tr("Öppna en labb"),
            tr("Välj ett färdigt nät att utforska och ändra."),
        ),
        Choice::Empty => (
            NodeKind::Switch,
            tr("Tom ritning"),
            tr("Börja från grunden med egna enheter och kablar."),
        ),
    };
    let (rect, resp) = ui.allocate_exact_size(vec2(width, 132.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, title));
    let color = kind_color(kind, theme);
    let v = ui.visuals();
    let (fill, stroke) = if resp.hovered() || resp.has_focus() {
        (v.widgets.hovered.bg_fill, Stroke::new(1.5, color))
    } else {
        (v.faint_bg_color, v.window_stroke)
    };
    let p = ui.painter();
    p.rect(rect, 10, fill, stroke, StrokeKind::Inside);
    let c = rect.min + vec2(27.0, 27.0);
    let pen = Stroke::new(1.8, color);
    // Bok, staplade ritningar och plustecken.
    match choice {
        Choice::Guide => {
            for dx in [-10.0, 10.0] {
                p.add(egui::Shape::line(
                    vec![
                        c + vec2(0., 8.),
                        c + vec2(dx, 5.),
                        c + vec2(dx, -9.),
                        c + vec2(0., -6.),
                        c + vec2(0., 8.),
                    ],
                    pen,
                ));
            }
        }
        Choice::Templates => {
            let layer = [c + vec2(-11., -2.), c + vec2(0., 3.), c + vec2(11., -2.)];
            p.add(egui::Shape::closed_line(
                vec![layer[0], layer[1], layer[2], c - vec2(0., 8.)],
                pen,
            ));
            p.add(egui::Shape::line(layer.map(|x| x + vec2(0., 5.)).to_vec(), pen));
        }
        Choice::Empty => {
            for delta in [vec2(9., 0.), vec2(0., 9.)] {
                p.line_segment([c - delta, c + delta], pen);
            }
        }
    }
    p.arrow(rect.right_top() + vec2(-34., 27.), vec2(16., 0.), pen);
    p.text(
        rect.min + vec2(16., 49.),
        Align2::LEFT_TOP,
        title,
        FontId::proportional(17.),
        v.strong_text_color(),
    );
    let g = p.layout(
        text.into(),
        FontId::proportional(13.5),
        v.weak_text_color(),
        width - 32.0,
    );
    p.galley(rect.min + vec2(16., 78.), g, v.weak_text_color());
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

fn system_check(ui: &mut Ui, missing: &[&Tool], has_kvm: bool, action: &mut Option<WelcomeAction>) {
    let required = missing.iter().filter(|t| t.required).count();
    let summary = if required == 1 {
        tr("Ett obligatoriskt verktyg saknas").to_owned()
    } else if required > 0 {
        trf(format!("{} obligatoriska verktyg saknas", required))
    } else if missing.len() == 1 {
        tr("Ett valfritt verktyg saknas").to_owned()
    } else if missing.is_empty() {
        tr("Alla verktyg finns").to_owned()
    } else {
        trf(format!(
            "Grundkraven är uppfyllda. {} valfria verktyg saknas.",
            missing.len()
        ))
    };
    let color = if required > 0 {
        ui.visuals().warn_fg_color
    } else {
        ui.visuals().text_color()
    };
    egui::CollapsingHeader::new(
        RichText::new(trf(format!("Kontroll av datorn   ·   {summary}"))).color(color),
    )
    .id_salt("system_check")
    .show(ui, |ui| {
        let mut packages = Vec::new();
        for t in missing {
            let tag = if t.manual {
                tr("valfritt, se Azure i verktygsraden")
            } else if t.required {
                tr("obligatoriskt")
            } else {
                tr("valfritt")
            };
            ui.label(format!("{} ({tag}) – {}", t.cmd, trl(&t.why)));
            if !t.manual && !t.package.is_empty() && !packages.iter().any(|p| p == t.package) {
                packages.push(t.package.to_owned());
            }
        }
        let label = if Packages::detect() == Packages::Apt {
            tr("Installera det som saknas")
        } else {
            tr("Så installerar du det som saknas")
        };
        if !packages.is_empty() && ui.button(label).clicked() {
            *action = Some(WelcomeAction::InstallPackages(packages));
        }
        ui.weak(if has_kvm {
            tr("KVM finns och kan snabba upp virtuella maskiner.")
        } else {
            tr("KVM saknas. Virtuella maskiner kan ta några minuter att starta.")
        });
    });
}

/// Välkomstfönstret håller anslutning och redigering i bakgrunden tills ett val gjorts.
pub fn show(ctx: &egui::Context, missing: &[&Tool], has_kvm: bool, theme: Theme) -> Option<WelcomeAction> {
    let mut action = None;
    let id = egui::Id::unique("natlabb_welcome");
    let list_id = id.with("templates");
    let mut list = ctx.data(|d| d.get_temp::<bool>(list_id)).unwrap_or(false);
    let frame = egui::Frame::window(&ctx.global_style())
        .corner_radius(16)
        .inner_margin(24);
    let modal = egui::Modal::new(id)
        .frame(frame)
        .backdrop_color(egui::Color32::from_black_alpha(148))
        .show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 84.0).clamp(340.0, 680.0));
            let height = (ctx.content_rect().height() - 90.0).max(170.0);
            ui.set_max_height(height);
            egui::ScrollArea::vertical().id_salt(("welcome", list)).max_height(height).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let title = if list { tr("Välj en labb") } else { tr("Välkommen till Nätlabb") };
                    ui.label(RichText::new(title).size(27.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("×").on_hover_text(tr("Stäng (Esc)")).clicked() {
                            action = Some(WelcomeAction::Close);
                        }
                    });
                });
                if list {
                    if ui.link(tr("Tillbaka")).clicked() {
                        list = false;
                    }
                    ui.add_space(6.0);
                    for t in templates::all() {
                        let r = ui.add(egui::Button::new(RichText::new(tr(t.title)).strong())
                            .min_size(vec2(ui.available_width(), 32.0)));
                        ui.weak(tr(t.description));
                        ui.add_space(5.0);
                        if r.clicked() {
                            action = Some(WelcomeAction::OpenTemplate(t.id.to_string()));
                        }
                    }
                    return;
                }
                let wide = ui.available_width() >= 610.0;
                let top = ui.cursor().min;
                if wide {
                    let center = top + vec2(ui.available_width() - 151.0, 5.0);
                    design::network(ui.painter(), center, theme);
                }
                ui.allocate_ui(vec2(if wide { 380.0 } else { ui.available_width() }, 0.0), |ui| {
                    ui.label(RichText::new(tr("Rita ett nät och bygg det i Linux. Koppla ihop datorer, följ trafiken och testa dina inställningar.")).size(15.0));
                });
                ui.add_space(22.0);
                let mut options = |ui: &mut Ui| {
                    let w = if wide { (ui.available_width() - 24.0) / 3.0 } else { ui.available_width() };
                    ui.spacing_mut().item_spacing.x = 12.0;
                    if card(ui, w, theme, Choice::Guide) {
                        action = Some(WelcomeAction::StartTutorial);
                    }
                    if card(ui, w, theme, Choice::Templates) {
                        list = true;
                    }
                    if card(ui, w, theme, Choice::Empty) {
                        action = Some(WelcomeAction::Empty);
                    }
                };
                if wide { ui.horizontal(options); } else { options(ui); }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 20.0;
                    if ui.link(tr("Öppna övningarna i Nätlabb Academy")).clicked() {
                        action = Some(WelcomeAction::OpenAcademy);
                    }
                    if ui.link(tr("Be AI:n rita ett nät")).clicked() {
                        action = Some(WelcomeAction::AskAi);
                    }
                });
                ui.add_space(9.0);
                let warn = ui.visuals().warn_fg_color;
                egui::Frame::new().fill(warn.gamma_multiply(0.08)).corner_radius(8).inner_margin(12).show(ui, |ui| {
                    ui.colored_label(warn, tr("Använd en labbdator eller en virtuell maskin"));
                    ui.set_width(ui.available_width());
                    ui.label(tr("När du bygger ett nät kör Nätlabb kommandon som root och ändrar datorns nätverk. Välj Töm eller Riv för att ta bort nätet igen."));
                });
                ui.add_space(5.0);
                system_check(ui, missing, has_kvm, &mut action);
            });
        });
    if modal.should_close() && action.is_none() {
        action = Some(WelcomeAction::Close);
    }
    ctx.data_mut(|d| d.insert_temp(list_id, list && action.is_none()));
    action
}
