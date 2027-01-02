//! Panelen "Nätverksöversikt": hela nätet på en sida (antal enheter, nät,
//! VLAN, gränssnitt som är nere, problem, VM-last och trafik) utan att öppna
//! varje enhet. Samma fil har teman och färgerna per enhetsslag.
//!
//! Panelen läser bara det den får: `overview::Summary` (från
//! `overview::summary`) och, om det finns, `OverviewStats`. Den kör inget
//! själv utan returnerar en `OverviewAction` som appen utför.

use crate::i18n::{tr, trf, trl};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontId, Painter, Pos2, RichText, Sense, Shape, Stroke,
    StrokeKind, Ui, vec2,
};

use super::graphs::{self, TrafficGraph};
use crate::export::{self, SvgTheme};
use crate::model::{LinkId, NodeId, NodeKind};
use crate::overview::{DownReason, Summary};
use crate::stats::{RateTracker, VmStats};

// ---------- Teman ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Theme {
    #[default]
    Mörkt,
    Ljust,
    HögKontrast,
}

impl Theme {
    pub const ALL: [Theme; 3] = [Theme::Mörkt, Theme::Ljust, Theme::HögKontrast];

    pub fn label(self) -> &'static str {
        match self {
            Theme::Mörkt => tr("Mörkt"),
            Theme::Ljust => tr("Ljust"),
            Theme::HögKontrast => tr("Hög kontrast"),
        }
    }

    /// Motsvarande tema för SVG-exporten (samma färger som ritytan).
    pub fn svg(self) -> SvgTheme {
        match self {
            Theme::Mörkt => SvgTheme::Dark,
            Theme::Ljust => SvgTheme::Light,
            Theme::HögKontrast => SvgTheme::HighContrast,
        }
    }

    pub fn is_dark(self) -> bool {
        self != Theme::Ljust
    }

    /// Ritytans bakgrund.
    pub fn canvas_bg(self) -> Color32 {
        match self {
            Theme::Mörkt => Color32::from_rgb(16, 22, 32),
            Theme::Ljust => Color32::from_rgb(242, 246, 251),
            Theme::HögKontrast => Color32::BLACK,
        }
    }

    /// Kablarnas färg.
    pub fn link_color(self) -> Color32 {
        match self {
            Theme::Mörkt => Color32::from_rgb(138, 147, 162),
            Theme::Ljust => Color32::from_rgb(107, 117, 135),
            Theme::HögKontrast => Color32::WHITE,
        }
    }

    /// Fylld yta bakom en ikon.
    pub fn node_fill(self) -> Color32 {
        match self {
            Theme::Mörkt => Color32::from_rgb(35, 40, 48),
            Theme::Ljust => Color32::from_rgb(241, 243, 246),
            Theme::HögKontrast => Color32::BLACK,
        }
    }

    /// Grön, röd och gul för status: ljusare i de mörka temana.
    pub fn ok(self) -> Color32 {
        if self.is_dark() {
            Color32::from_rgb(80, 200, 110)
        } else {
            Color32::from_rgb(20, 130, 55)
        }
    }

    pub fn bad(self) -> Color32 {
        if self.is_dark() {
            Color32::from_rgb(240, 85, 85)
        } else {
            Color32::from_rgb(200, 30, 30)
        }
    }

    pub fn warn(self) -> Color32 {
        if self.is_dark() {
            Color32::from_rgb(245, 200, 50)
        } else {
            Color32::from_rgb(170, 110, 0)
        }
    }
}

/// Slår på temat för hela programmet (ytor, text, markering, linjer).
pub fn apply_theme(ctx: &egui::Context, theme: Theme) {
    let mut v = if theme.is_dark() {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    let rgb = Color32::from_rgb;
    if theme == Theme::HögKontrast {
        v.panel_fill = Color32::BLACK;
        v.window_fill = Color32::BLACK;
        v.extreme_bg_color = Color32::BLACK;
        v.faint_bg_color = Color32::from_gray(28);
        v.selection.bg_fill = rgb(255, 235, 0);
        v.selection.stroke = Stroke::new(2.0, Color32::BLACK);
        v.hyperlink_color = rgb(0, 229, 255);
        v.weak_text_color = Some(Color32::WHITE);
        v.window_stroke = Stroke::new(2.0, Color32::WHITE);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.bg_stroke = Stroke::new(1.5, Color32::WHITE);
            w.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        }
        v.widgets.hovered.bg_fill = Color32::from_gray(60);
        v.widgets.active.bg_fill = Color32::from_gray(90);
    } else {
        let pick = |dark, light| if theme.is_dark() { dark } else { light };
        let line = pick(rgb(49, 62, 80), rgb(211, 221, 231));
        let text = pick(rgb(210, 220, 234), rgb(40, 54, 75));
        let strong = pick(rgb(244, 248, 255), rgb(15, 29, 48));
        let accent = pick(rgb(95, 225, 203), rgb(0, 104, 96));
        v.panel_fill = pick(rgb(24, 32, 45), Color32::WHITE);
        v.window_fill = pick(rgb(28, 37, 52), Color32::WHITE);
        v.window_stroke = Stroke::new(1.0, line);
        v.weak_text_color = Some(pick(rgb(154, 172, 194), rgb(83, 101, 125)));
        v.extreme_bg_color = pick(rgb(15, 22, 33), rgb(243, 247, 251));
        v.faint_bg_color = pick(rgb(34, 45, 62), rgb(238, 243, 249));
        v.selection.bg_fill = pick(rgb(22, 70, 72), rgb(210, 246, 239));
        v.selection.stroke = Stroke::new(1.5, accent);
        v.hyperlink_color = accent;
        v.warn_fg_color = pick(rgb(255, 198, 104), rgb(145, 80, 5));
        v.error_fg_color = pick(rgb(235, 110, 110), rgb(180, 35, 35));
        v.widgets.noninteractive.fg_stroke.color = text;
        v.widgets.noninteractive.bg_stroke = v.window_stroke;
        let button = pick(rgb(40, 53, 72), rgb(240, 244, 249));
        let hover = pick(rgb(50, 67, 89), rgb(225, 235, 245));
        for (w, fill, border, fg) in [
            (&mut v.widgets.inactive, button, line, text),
            (&mut v.widgets.hovered, hover, accent, strong),
            (&mut v.widgets.active, hover, accent, strong),
            (&mut v.widgets.open, button, line, strong),
        ] {
            w.bg_fill = fill;
            w.weak_bg_fill = fill;
            w.bg_stroke = Stroke::new(1.0, border);
            w.fg_stroke.color = fg;
            w.corner_radius = CornerRadius::same(6);
            w.expansion = 0.0;
        }
    }
    v.window_corner_radius = CornerRadius::same(10);
    let which = if theme.is_dark() {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(if theme.is_dark() {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
    ctx.style_mut_of(which, |style| {
        style.visuals = v;
        style.spacing.window_margin = egui::Margin::same(12);
        style.spacing.button_padding = vec2(7.0, 4.0);
        style.spacing.item_spacing = vec2(7.0, 5.0);
        style.spacing.interact_size.y = 24.0;
        style.visuals.interact_cursor = Some(CursorIcon::PointingHand);
    });
}

/// Färgen för ett enhetsslag. Olika för alla slag i alla teman.
pub fn kind_color(kind: NodeKind, theme: Theme) -> Color32 {
    let [r, g, b] = export::kind_rgb(kind, theme.svg());
    Color32::from_rgb(r, g, b)
}

/// Ritar en enhets ikon (samma former som i SVG-exporten, förenklade) i en ruta med sidan `size`.
pub fn paint_kind_icon(painter: &Painter, center: Pos2, size: f32, kind: NodeKind, theme: Theme) {
    let c = kind_color(kind, theme);
    let st = Stroke::new((size / 12.0).max(1.2), c);
    let s = size / 52.0; // måtten nedan är för en ikon på 52 enheter
    let p = |x: f32, y: f32| center + vec2(x, y) * s;
    let rect = |x0: f32, y0: f32, x1: f32, y1: f32| egui::Rect::from_two_pos(p(x0, y0), p(x1, y1));
    let cr = CornerRadius::same((4.0 * s).round().clamp(0.0, 255.0) as u8);
    let fill = theme.node_fill();
    match kind {
        NodeKind::Pc => {
            painter.rect(rect(-20.0, -19.0, 20.0, 8.0), cr, fill, st, StrokeKind::Middle);
            painter.rect_filled(rect(-15.0, -14.0, 15.0, 3.0), 0, c.gamma_multiply(0.3));
            painter.line_segment([p(0.0, 8.0), p(0.0, 16.0)], st);
            painter.line_segment([p(-11.0, 17.0), p(11.0, 17.0)], st);
        }
        NodeKind::Router => {
            painter.circle(center, 22.0 * s, fill, st);
            painter.line_segment([p(-14.0, 0.0), p(14.0, 0.0)], st);
            painter.line_segment([p(0.0, -14.0), p(0.0, 14.0)], st);
            for (dx, dy) in [(-1.0, 0.0), (1.0, 0.0), (0.0, -1.0), (0.0, 1.0)] {
                painter.circle_filled(p(dx * 14.0, dy * 14.0), 3.0 * s, c);
            }
        }
        NodeKind::Switch | NodeKind::OvsSwitch => {
            painter.rect(rect(-24.0, -14.0, 24.0, 14.0), cr, fill, st, StrokeKind::Middle);
            painter.line_segment([p(-14.0, -4.0), p(14.0, -4.0)], st);
            painter.line_segment([p(-14.0, 6.0), p(14.0, 6.0)], st);
            if kind == NodeKind::OvsSwitch {
                painter.rect_filled(rect(4.0, -27.0, 30.0, -14.0), cr, c);
            }
        }
        NodeKind::Host => {
            painter.rect(rect(-21.0, -21.0, 21.0, -3.0), cr, fill, st, StrokeKind::Middle);
            painter.rect(rect(-21.0, 3.0, 21.0, 21.0), cr, fill, st, StrokeKind::Middle);
            painter.circle_filled(p(-13.0, -12.0), 2.5 * s, c);
            painter.circle_filled(p(-13.0, 12.0), 2.5 * s, c);
        }
        NodeKind::Vm => {
            let r = rect(-23.0, -19.0, 23.0, 19.0);
            painter.rect_filled(r, cr, fill);
            let pts = [
                r.left_top(),
                r.right_top(),
                r.right_bottom(),
                r.left_bottom(),
                r.left_top(),
            ];
            painter.extend(Shape::dashed_line(&pts, st, 6.0 * s, 4.0 * s));
            painter.text(
                center,
                Align2::CENTER_CENTER,
                tr("VM"),
                FontId::proportional(17.0 * s),
                c,
            );
        }
        NodeKind::Container => {
            // En låda med travade lister och en liten ögla ovanpå.
            painter.rect(rect(-21.0, -15.0, 21.0, 17.0), cr, fill, st, StrokeKind::Middle);
            for y in [-4.0, 7.0] {
                painter.line_segment([p(-21.0, y), p(21.0, y)], st);
            }
            painter.line_segment([p(-8.0, -15.0), p(-8.0, -21.0)], st);
            painter.line_segment([p(8.0, -15.0), p(8.0, -21.0)], st);
        }
        NodeKind::External => {
            painter.rect(rect(-19.0, -17.0, 19.0, 7.0), 2, fill, st, StrokeKind::Middle);
            for x in [-12.0, -6.0, 0.0, 6.0, 12.0] {
                painter.line_segment([p(x, 7.0), p(x, 16.0)], Stroke::new(st.width * 1.2, c));
            }
        }
        NodeKind::Azure | NodeKind::Aws => {
            let a = c.gamma_multiply(0.25);
            painter.circle(p(-9.0, 5.0), 10.0 * s, a, st);
            painter.circle(p(3.0, -4.0), 13.0 * s, a, st);
            painter.circle(p(12.0, 5.0), 9.0 * s, a, st);
            painter.rect_filled(rect(-9.0, 2.0, 12.0, 14.0), 0, a);
        }
    }
}

// ---------- Panelen ----------

/// Vad panelen ber appen göra.
#[derive(Clone, Debug, PartialEq)]
pub enum OverviewAction {
    SelectNode(NodeId),
    SelectLink(LinkId),
    /// Rita nät och VLAN som hullar bakom noderna.
    ShowGroups(bool),
    ShowVlans(bool),
    /// Kör `layout::auto_layout` och lägg ut noderna (ångringsbart i appen).
    AutoLayout,
    /// Spara `export::to_svg` (använd `Theme::svg` för temat).
    ExportSvg,
    /// Ta en skärmdump av ritytan och spara med `export::encode_png_rgba`.
    ExportPng,
    /// Visa IP-adresser (och gränssnittsnamn) vid kablarnas ändar.
    ToggleIpLabels(bool),
    SetTheme(Theme),
}

/// Ett gränssnitt som går att välja för trafikgrafer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatIface {
    pub node: NodeId,
    /// Namnrymd eller `None` för värdens egen.
    pub ns: Option<String>,
    pub name: String,
}

/// VM-rad: CPU och minne när det finns.
#[derive(Clone, Debug, Default)]
pub struct VmRow {
    pub node: NodeId,
    pub stats: Option<VmStats>,
    /// Tidigare CPU-procent, äldst först (till grafen).
    pub cpu_history: Vec<f32>,
}

/// Statistik som appen har samlat in. Allt är frivilligt.
#[derive(Clone, Copy, Default)]
pub struct OverviewStats<'a> {
    pub rates: Option<&'a RateTracker>,
    pub ifaces: &'a [StatIface],
    pub vms: &'a [VmRow],
}

pub struct OverviewPanel {
    pub open: bool,
    pub show_groups: bool,
    pub show_vlans: bool,
    pub ip_labels: bool,
    pub theme: Theme,
    /// Gränssnitten som visas som grafer: (namnrymd, namn).
    selected: Vec<(Option<String>, String)>,
}

impl Default for OverviewPanel {
    fn default() -> Self {
        OverviewPanel {
            open: false,
            show_groups: false,
            show_vlans: false,
            ip_labels: true,
            theme: Theme::default(),
            selected: Vec::new(),
        }
    }
}

const MAX_GRAPHS: usize = 6;

/// En klickbar textetikett.
fn clickable(ui: &mut Ui, text: impl Into<String>, color: Option<Color32>) -> bool {
    let mut rt = RichText::new(text);
    if let Some(c) = color {
        rt = rt.color(c);
    }
    ui.add(egui::Label::new(rt).sense(Sense::click()))
        .on_hover_cursor(CursorIcon::PointingHand)
        .clicked()
}

fn dot(ui: &mut Ui, color: Color32) {
    let (r, painter) = ui.allocate_painter(vec2(10.0, 14.0), Sense::hover());
    painter.circle_filled(r.rect.center(), 4.0, color);
}

impl OverviewPanel {
    pub fn new() -> OverviewPanel {
        OverviewPanel::default()
    }

    /// Lägger till ett gränssnitt bland graferna (t.ex. när en kabel markeras på ritytan).
    pub fn select_iface(&mut self, ns: Option<String>, name: String) {
        let key = (ns, name);
        if !self.selected.contains(&key) {
            if self.selected.len() >= MAX_GRAPHS {
                self.selected.remove(0);
            }
            self.selected.push(key);
        }
    }

    /// Fönstret. Gör ingenting när `open` är falskt.
    pub fn ui(
        &mut self,
        ctx: &egui::Context,
        summary: &Summary,
        stats: Option<&OverviewStats>,
    ) -> Option<OverviewAction> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut action = None;
        egui::Window::new(tr("Nätverksöversikt"))
            .open(&mut open)
            .default_size([470.0, 640.0])
            .default_pos(egui::pos2((ctx.content_rect().right() - 490.0).max(0.0), 70.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        action = self.contents(ui, summary, stats);
                    });
            });
        self.open = open;
        action
    }

    /// Innehållet utan fönster, för t.ex. en sidopanel.
    pub fn contents(
        &mut self,
        ui: &mut Ui,
        summary: &Summary,
        stats: Option<&OverviewStats>,
    ) -> Option<OverviewAction> {
        let mut action: Option<OverviewAction> = None;
        let th = self.theme;
        let mut set = |a: OverviewAction| {
            if action.is_none() {
                action = Some(a);
            }
        };

        // Knappar och visningsval.
        ui.horizontal_wrapped(|ui| {
            if ui
                .button(tr("Placera automatiskt"))
                .on_hover_text(tr("Lägger ut enheterna lagervis utan att något överlappar"))
                .clicked()
            {
                set(OverviewAction::AutoLayout);
            }
            if ui.button(tr("Exportera SVG")).clicked() {
                set(OverviewAction::ExportSvg);
            }
            if ui.button(tr("Exportera PNG")).clicked() {
                set(OverviewAction::ExportPng);
            }
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .checkbox(&mut self.show_groups, tr("Visa nät som grupper"))
                .changed()
            {
                set(OverviewAction::ShowGroups(self.show_groups));
            }
            if ui
                .add_enabled(
                    self.show_groups,
                    egui::Checkbox::new(&mut self.show_vlans, tr("Visa VLAN")),
                )
                .changed()
            {
                set(OverviewAction::ShowVlans(self.show_vlans));
            }
            if ui
                .checkbox(&mut self.ip_labels, tr("IP-adresser på kablarna"))
                .changed()
            {
                set(OverviewAction::ToggleIpLabels(self.ip_labels));
            }
            let before = self.theme;
            egui::ComboBox::from_id_salt("overview_theme")
                .selected_text(trf(format!("Tema: {}", self.theme.label())))
                .show_ui(ui, |ui| {
                    for t in Theme::ALL {
                        ui.selectable_value(&mut self.theme, t, tr(t.label()));
                    }
                });
            if self.theme != before {
                set(OverviewAction::SetTheme(self.theme));
            }
        });
        ui.separator();

        // Räknare.
        ui.horizontal_wrapped(|ui| {
            let containers = summary
                .by_kind
                .iter()
                .find(|(k, _)| *k == NodeKind::Container)
                .map_or(0, |(_, n)| *n);
            let tiles: [(usize, &str, Option<Color32>); 9] = [
                (summary.nodes, tr("Enheter"), None),
                (summary.links, tr("Länkar"), None),
                (
                    summary.routers,
                    tr("Routrar"),
                    Some(kind_color(NodeKind::Router, th)),
                ),
                (
                    summary.switches,
                    tr("Switchar"),
                    Some(kind_color(NodeKind::Switch, th)),
                ),
                (summary.vms, tr("VM"), Some(kind_color(NodeKind::Vm, th))),
                (
                    containers,
                    tr("Containrar"),
                    Some(kind_color(NodeKind::Container, th)),
                ),
                (summary.namespaces, tr("Namnrymder"), None),
                (summary.subnets.len(), tr("Nät"), None),
                (summary.vlans.len(), tr("VLAN"), None),
            ];
            // Rutan för containrar visas bara när labbet har några.
            for (n, label, color) in tiles.into_iter().filter(|t| t.1 != tr("Containrar") || t.0 > 0) {
                egui::Frame::NONE
                    .fill(ui.visuals().faint_bg_color)
                    .corner_radius(6)
                    .inner_margin(egui::Margin::symmetric(10, 5))
                    .show(ui, |ui| {
                        ui.set_min_width(58.0);
                        ui.vertical(|ui| {
                            let mut v = RichText::new(n.to_string()).size(20.0).strong();
                            if let Some(c) = color {
                                v = v.color(c);
                            }
                            ui.label(v);
                            ui.label(RichText::new(label).small().weak());
                        });
                    });
            }
        });
        ui.add_space(4.0);

        // Status.
        ui.horizontal_wrapped(|ui| {
            dot(ui, th.ok());
            let built = stats.is_some_and(|s| s.rates.is_some());
            ui.label(trf(format!(
                "{} gränssnitt {}",
                summary.ifaces_up,
                if built { tr("uppe") } else { tr("uppe i ritningen") }
            )));
            ui.add_space(8.0);
            let down = summary.ifaces_down.len();
            dot(ui, if down > 0 { th.bad() } else { th.ok() });
            ui.label(RichText::new(trf(format!("{down} nere"))).color(if down > 0 {
                th.bad()
            } else {
                ui.visuals().text_color()
            }));
            ui.add_space(8.0);
            let (errs, devs) = (summary.nodes_with_errors(), summary.nodes_with_problems());
            if devs == 0 {
                dot(ui, th.ok());
                ui.label(tr("Inga problem"));
            } else {
                dot(ui, if errs > 0 { th.bad() } else { th.warn() });
                ui.label(trf(format!("{errs} enheter med fel, {} avvikande", devs - errs)));
            }
        });

        // Slag.
        egui::CollapsingHeader::new(tr("Enheter per slag"))
            .default_open(true)
            .show(ui, |ui| {
                let max = summary.by_kind.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1) as f32;
                for (kind, n) in summary.by_kind.iter().filter(|(_, n)| *n > 0) {
                    ui.horizontal(|ui| {
                        let (r, painter) = ui.allocate_painter(vec2(22.0, 22.0), Sense::hover());
                        paint_kind_icon(&painter, r.rect.center(), 20.0, *kind, th);
                        ui.allocate_ui_with_layout(
                            vec2(150.0, 18.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| ui.label(tr(kind.label())),
                        );
                        let (r, painter) =
                            ui.allocate_painter(vec2(120.0 * *n as f32 / max + 2.0, 12.0), Sense::hover());
                        painter.rect_filled(r.rect, 3, kind_color(*kind, th));
                        ui.label(RichText::new(n.to_string()).strong());
                    });
                }
            });

        // Nät.
        egui::CollapsingHeader::new(trf(format!("Nät ({})", summary.subnets.len())))
            .default_open(true)
            .show(ui, |ui| {
                if summary.subnets.is_empty() {
                    ui.label(RichText::new(tr("Inga nät med adresser än.")).weak());
                }
                for s in &summary.subnets {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(&s.cidr).monospace().strong());
                        if let Some(v) = s.vlan {
                            ui.label(RichText::new(trf(format!("VLAN {v}"))).color(th.warn()));
                        }
                        if !s.gateways.is_empty() {
                            ui.label(RichText::new(trf(format!("gateway {}", s.gateways.join(", ")))).weak());
                        }
                    });
                    ui.indent("ov_sn", |ui| name_list(ui, summary, &s.nodes, th, &mut set));
                }
            });

        // VLAN.
        if !summary.vlans.is_empty() {
            egui::CollapsingHeader::new(trf(format!("VLAN ({})", summary.vlans.len())))
                .default_open(true)
                .show(ui, |ui| {
                    for v in &summary.vlans {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(trf(format!("VLAN {}", v.vid))).strong());
                            ui.label(RichText::new(trf(format!("{} portar", v.ports))).weak());
                            if !v.subnets.is_empty() {
                                ui.label(RichText::new(v.subnets.join(", ")).monospace());
                            }
                        });
                        ui.indent("ov_vl", |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(tr("Switchar:")).weak());
                            });
                            name_list(ui, summary, &v.switches, th, &mut set);
                        });
                    }
                });
        }

        // Gränssnitt som är nere.
        if !summary.ifaces_down.is_empty() {
            egui::CollapsingHeader::new(
                RichText::new(trf(format!("Gränssnitt nere ({})", summary.ifaces_down.len())))
                    .color(th.bad()),
            )
            .default_open(true)
            .show(ui, |ui| {
                for d in &summary.ifaces_down {
                    ui.horizontal(|ui| {
                        dot(ui, th.bad());
                        if clickable(
                            ui,
                            format!("{}: {}", summary.name(d.node), d.iface),
                            Some(th.bad()),
                        ) {
                            set(OverviewAction::SelectNode(d.node));
                        }
                        ui.label(
                            RichText::new(match d.reason {
                                DownReason::Model => tr("avstängt i modellen"),
                                DownReason::Live => tr("nere i nätet"),
                            })
                            .weak(),
                        );
                    });
                }
            });
        }

        // Problem.
        egui::CollapsingHeader::new(trf(format!("Problem ({})", summary.problems.len())))
            .default_open(true)
            .show(ui, |ui| {
                if summary.problems.is_empty() {
                    ui.label(RichText::new(tr("Inga enheter med fel eller avvikelser.")).color(th.ok()));
                }
                for p in &summary.problems {
                    ui.horizontal_wrapped(|ui| {
                        dot(ui, if p.error { th.bad() } else { th.warn() });
                        if clickable(
                            ui,
                            summary.name(p.node),
                            Some(if p.error { th.bad() } else { th.warn() }),
                        ) {
                            set(match p.link {
                                Some(l) if p.on_link => OverviewAction::SelectLink(l),
                                _ => OverviewAction::SelectNode(p.node),
                            });
                        }
                        ui.label(trl(&p.text));
                    });
                }
            });

        // VM-last.
        if let Some(st) = stats.filter(|s| !s.vms.is_empty()) {
            egui::CollapsingHeader::new(trf(format!("Virtuella maskiner ({})", st.vms.len())))
                .default_open(true)
                .show(ui, |ui| {
                    for vm in st.vms {
                        ui.horizontal(|ui| {
                            if clickable(ui, summary.name(vm.node), Some(kind_color(NodeKind::Vm, th))) {
                                set(OverviewAction::SelectNode(vm.node));
                            }
                            match vm.stats {
                                Some(s) => {
                                    ui.add(
                                        egui::ProgressBar::new((s.cpu_percent / 100.0).clamp(0.0, 1.0))
                                            .desired_width(110.0)
                                            .text(trf(format!("CPU {:.0} %", s.cpu_percent))),
                                    );
                                    ui.label(trf(format!("Minne {:.0} MB", s.rss_mb)));
                                    if vm.cpu_history.len() >= 2 {
                                        graphs::sparkline_with(
                                            ui,
                                            &vm.cpu_history,
                                            vec2(90.0, 22.0),
                                            kind_color(NodeKind::Vm, th),
                                            "",
                                            &|v| format!("{v:.0} %"),
                                        );
                                    }
                                }
                                None => {
                                    ui.label(RichText::new(tr("ingen mätning (körs inte?)")).weak());
                                }
                            }
                        });
                    }
                });
        }

        // Trafik.
        if let Some(st) = stats.filter(|s| s.rates.is_some()) {
            let rates = st.rates.unwrap();
            egui::CollapsingHeader::new(tr("Trafik"))
                .default_open(true)
                .show(ui, |ui| {
                    let free: Vec<&StatIface> = st
                        .ifaces
                        .iter()
                        .filter(|i| !self.selected.contains(&(i.ns.clone(), i.name.clone())))
                        .collect();
                    if self.selected.len() < MAX_GRAPHS && !free.is_empty() {
                        let mut pick: Option<(Option<String>, String)> = None;
                        egui::ComboBox::from_id_salt("ov_add_iface")
                            .selected_text(tr("Lägg till gränssnitt"))
                            .height(300.0)
                            .show_ui(ui, |ui| {
                                for i in &free {
                                    if ui
                                        .selectable_label(
                                            false,
                                            format!("{}: {}", summary.name(i.node), i.name),
                                        )
                                        .clicked()
                                    {
                                        pick = Some((i.ns.clone(), i.name.clone()));
                                    }
                                }
                            });
                        if let Some((ns, name)) = pick {
                            self.select_iface(ns, name);
                        }
                    }
                    if self.selected.is_empty() {
                        ui.label(
                            RichText::new(tr("Välj gränssnitt ovan för att se trafiken (byte/s).")).weak(),
                        );
                    }
                    let mut remove: Option<usize> = None;
                    for (idx, (ns, name)) in self.selected.iter().enumerate() {
                        let owner = st
                            .ifaces
                            .iter()
                            .find(|i| &i.ns == ns && &i.name == name)
                            .map(|i| summary.name(i.node).to_string());
                        let title = match owner {
                            Some(o) => format!("{o}: {name}"),
                            None => name.clone(),
                        };
                        let rx = rates.rx_series(ns.as_deref(), name);
                        let tx = rates.tx_series(ns.as_deref(), name);
                        ui.horizontal(|ui| {
                            TrafficGraph::new(&rx, &tx)
                                .title(&title)
                                .size(vec2(360.0, 100.0))
                                .show(ui);
                            if ui.small_button("x").on_hover_text(tr("Ta bort grafen")).clicked() {
                                remove = Some(idx);
                            }
                        });
                        if let Some(c) = rates.counters(ns.as_deref(), name) {
                            let bad = c.rx_errors + c.tx_errors + c.rx_dropped + c.tx_dropped;
                            if bad > 0 {
                                ui.label(
                                    RichText::new(trf(format!(
                                        "Fel {}/{}, tappade paket {}/{} (mottaget/skickat)",
                                        c.rx_errors, c.tx_errors, c.rx_dropped, c.tx_dropped
                                    )))
                                    .small()
                                    .color(th.bad()),
                                );
                            }
                        }
                    }
                    if let Some(i) = remove {
                        self.selected.remove(i);
                    }
                });
        } else if stats.is_none() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr("Starta nätet för att se trafik och VM-last."))
                    .weak()
                    .small(),
            );
        }
        action
    }
}

/// Nodnamn som går att klicka på (högst 8, resten som "+N").
fn name_list(
    ui: &mut Ui,
    summary: &Summary,
    nodes: &[NodeId],
    th: Theme,
    set: &mut impl FnMut(OverviewAction),
) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        if nodes.is_empty() {
            ui.label("-");
        }
        for id in nodes.iter().take(8) {
            let color = summary.node_kinds.get(id).map(|k| kind_color(*k, th));
            if clickable(ui, summary.name(*id), color) {
                set(OverviewAction::SelectNode(*id));
            }
        }
        if nodes.len() > 8 {
            ui.label(RichText::new(format!("+{}", nodes.len() - 8)).weak());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::LiveState;
    use crate::model::Topology;
    use crate::overview;
    use crate::stats::IfCounters;
    use crate::templates;
    use crate::validate;
    use eframe::egui::pos2;
    use std::collections::BTreeSet;
    use std::time::{Duration, Instant};

    fn frame(ctx: &egui::Context, time: f64, events: Vec<egui::Event>, f: impl FnMut(&mut Ui)) {
        let input = egui::RawInput {
            time: Some(time),
            screen_rect: Some(egui::Rect::from_min_size(pos2(0.0, 0.0), vec2(1200.0, 900.0))),
            events,
            ..Default::default()
        };
        ctx.run_ui(input, f).textures_delta.clear();
    }

    fn tpl(id: &str) -> Topology {
        (templates::all().into_iter().find(|t| t.id == id).unwrap().build)()
    }

    #[test]
    fn farger_ar_olika_per_slag_och_tema() {
        for th in Theme::ALL {
            let set: BTreeSet<[u8; 4]> = NodeKind::ALL
                .iter()
                .map(|k| kind_color(*k, th).to_array())
                .collect();
            assert_eq!(set.len(), NodeKind::ALL.len(), "{th:?}");
        }
        assert_ne!(Theme::Mörkt.canvas_bg(), Theme::Ljust.canvas_bg());
        assert_eq!(Theme::HögKontrast.svg(), SvgTheme::HighContrast);
    }

    #[test]
    fn teman_slas_pa() {
        let ctx = egui::Context::default();
        for th in Theme::ALL {
            apply_theme(&ctx, th);
            frame(&ctx, 0.0, vec![], |_| {});
            assert_eq!(ctx.global_style().visuals.dark_mode, th.is_dark(), "{th:?}");
        }
        apply_theme(&ctx, Theme::HögKontrast);
        frame(&ctx, 1.0, vec![], |_| {});
        assert_eq!(ctx.global_style().visuals.panel_fill, Color32::BLACK);
    }

    #[test]
    fn ikoner_ritas_for_alla_slag() {
        let ctx = egui::Context::default();
        for th in Theme::ALL {
            frame(&ctx, 0.0, vec![], |ui| {
                let (r, painter) = ui.allocate_painter(vec2(200.0, 30.0), Sense::hover());
                for k in NodeKind::ALL {
                    paint_kind_icon(&painter, r.rect.center(), 24.0, k, th);
                }
            });
        }
    }

    #[test]
    fn panelen_ritas_for_alla_mallar_utan_panik() {
        let ctx = egui::Context::default();
        for (n, tp) in templates::all().into_iter().enumerate() {
            let t = (tp.build)();
            let s = overview::summary(&t, None, &validate::validate(&t));
            let mut panel = OverviewPanel::new();
            assert_eq!(panel.ui(&ctx, &s, None), None); // stängd
            panel.open = true;
            for i in 0..3 {
                let a = {
                    let mut a = None;
                    frame(&ctx, (n * 10 + i) as f64, vec![], |ui| {
                        a = panel.ui(ui.ctx(), &s, None);
                    });
                    a
                };
                assert_eq!(a, None, "ingen åtgärd utan klick");
            }
        }
    }

    #[test]
    fn panelen_med_problem_nere_och_statistik() {
        let mut t = tpl("01b");
        // Ett gränssnitt avstängt, ett fel i valideringen.
        t.links[0].a.iface.up = false;
        let b = t.nodes[1].id;
        t.node_mut(b).unwrap().name = t.nodes[2].name.clone();
        let live = LiveState {
            missing_ns: vec![t.nodes[3].name.clone()],
            ..Default::default()
        };
        let s = overview::summary(&t, Some(&live), &validate::validate(&t));
        assert!(!s.problems.is_empty() && !s.ifaces_down.is_empty());

        let t0 = Instant::now();
        let mut rates = RateTracker::new(30);
        let c = |rx: u64, tx: u64| {
            vec![IfCounters {
                name: "eth0".into(),
                rx_bytes: rx,
                tx_bytes: tx,
                rx_errors: 2,
                ..Default::default()
            }]
        };
        for i in 0..10u64 {
            rates.feed(Some("fil"), t0 + Duration::from_secs(i), &c(i * 1500, i * 300));
        }
        let ifaces = vec![
            StatIface {
                node: t.nodes[0].id,
                ns: Some("fil".into()),
                name: "eth0".into(),
            },
            StatIface {
                node: t.nodes[1].id,
                ns: None,
                name: "v-fil".into(),
            },
        ];
        let vms = vec![
            VmRow {
                node: t.nodes[0].id,
                stats: Some(VmStats {
                    cpu_percent: 42.0,
                    rss_mb: 512.0,
                }),
                cpu_history: vec![1.0, 20.0, 42.0],
            },
            VmRow {
                node: t.nodes[1].id,
                stats: None,
                cpu_history: vec![],
            },
        ];
        let stats = OverviewStats {
            rates: Some(&rates),
            ifaces: &ifaces,
            vms: &vms,
        };
        let mut panel = OverviewPanel::new();
        panel.open = true;
        panel.select_iface(Some("fil".into()), "eth0".into());
        panel.select_iface(Some("fil".into()), "eth0".into()); // dubblett ignoreras
        assert_eq!(panel.selected.len(), 1);
        let ctx = egui::Context::default();
        for i in 0..4 {
            frame(&ctx, i as f64, vec![], |ui| {
                assert_eq!(panel.ui(ui.ctx(), &s, Some(&stats)), None);
            });
        }
        // Utan trafik men med VM-rader, och med tom statistik.
        let only_vm = OverviewStats {
            vms: &vms,
            ..Default::default()
        };
        frame(&ctx, 9.0, vec![], |ui| {
            panel.ui(ui.ctx(), &s, Some(&only_vm));
            panel.ui(ui.ctx(), &s, Some(&OverviewStats::default()));
        });
    }

    #[test]
    fn graf_valet_ar_begransat() {
        let mut p = OverviewPanel::new();
        for i in 0..10 {
            p.select_iface(None, format!("i{i}"));
        }
        assert_eq!(p.selected.len(), MAX_GRAPHS);
        assert_eq!(p.selected[0].1, "i4");
    }

    /// Klickar på en knapp i panelen: hittar den genom att provkalla med musen på varje punkt i en rad.
    #[test]
    fn knapparna_ger_atgarder() {
        let t = tpl("01a");
        let s = overview::summary(&t, None, &[]);
        let ctx = egui::Context::default();
        let mut panel = OverviewPanel::new();
        panel.open = true;
        // Första bildrutan: lägg fönstret på plats och mät.
        frame(&ctx, 0.0, vec![], |ui| {
            panel.ui(ui.ctx(), &s, None);
        });
        let mut got: Vec<OverviewAction> = Vec::new();
        let mut time = 1.0;
        // Svep över översta raderna med klick och samla åtgärderna.
        for y in (108..200).step_by(8) {
            for x in (600..1150).step_by(24) {
                let p = pos2(x as f32, y as f32);
                for pressed in [true, false] {
                    time += 0.1;
                    let ev = vec![
                        egui::Event::PointerMoved(p),
                        egui::Event::PointerButton {
                            pos: p,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: Default::default(),
                        },
                    ];
                    frame(&ctx, time, ev, |ui| {
                        if let Some(a) = panel.ui(ui.ctx(), &s, None) {
                            got.push(a);
                        }
                    });
                }
            }
        }
        assert!(got.contains(&OverviewAction::AutoLayout), "{got:?}");
        assert!(got.contains(&OverviewAction::ExportSvg), "{got:?}");
        assert!(got.contains(&OverviewAction::ExportPng), "{got:?}");
        assert!(
            got.iter().any(|a| matches!(a, OverviewAction::ShowGroups(true))),
            "{got:?}"
        );
    }
}
