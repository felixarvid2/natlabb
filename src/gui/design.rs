//! Gemensamma detaljer i huvudfönstret och välkomstfönstret.

use crate::i18n::tr;
use eframe::egui::{self, Align2, FontId, Painter, Pos2, Rect, RichText, Sense, Stroke, Ui, vec2};

use super::canvas::paint_icon;
use super::overview_win::{Theme, kind_color};
use crate::model::NodeKind;

pub fn primary(ui: &Ui, label: &'static str) -> egui::Button<'static> {
    let v = ui.visuals();
    egui::Button::new(RichText::new(label).color(v.panel_fill))
        .fill(v.hyperlink_color)
        .stroke(Stroke::NONE)
        .min_size(vec2(72.0, 28.0))
}

pub fn brand(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(98.0, 26.0), Sense::hover());
    let p = ui.painter();
    let accent = ui.visuals().hyperlink_color;
    let c = r.min + vec2(13.0, 13.0);
    p.rect_filled(Rect::from_center_size(c, vec2(26.0, 26.0)), 7, accent);
    let ink = ui.visuals().panel_fill;
    let top = c - vec2(0.0, 5.0);
    for a in [c + vec2(-6.0, 5.0), c + vec2(6.0, 5.0)] {
        p.line_segment([top, a], Stroke::new(1.7, ink));
        p.circle_filled(a, 2.8, ink);
    }
    p.circle_filled(top, 3.2, ink);
    p.text(
        r.min + vec2(34.0, 13.0),
        Align2::LEFT_CENTER,
        tr("Nätlabb"),
        FontId::proportional(17.5),
        ui.visuals().strong_text_color(),
    );
}

/// En liten nätkarta med samma symboler som på ritytan.
pub fn network(p: &Painter, center: Pos2, theme: Theme) {
    let switch = center - vec2(0.0, 18.0);
    let device = |kind, at| {
        let color = kind_color(kind, theme);
        let tile = Rect::from_center_size(at, vec2(46.0, 46.0));
        p.rect_filled(tile, 12, theme.canvas_bg());
        p.rect(
            tile,
            12,
            color.gamma_multiply(0.10),
            Stroke::new(1.0, color.gamma_multiply(0.55)),
            egui::StrokeKind::Inside,
        );
        paint_icon(p, tile.shrink(8.0), kind, color);
    };
    for (dx, kind) in [(-83.0, NodeKind::Pc), (83.0, NodeKind::Router)] {
        let end = center + vec2(dx, 18.0);
        let bend = switch + vec2(dx, 0.0);
        let color = kind_color(NodeKind::Switch, theme);
        p.add(egui::Shape::line(
            vec![switch, bend, end],
            Stroke::new(1.6, color),
        ));
        p.circle_filled(bend, 3.0, color);
        device(kind, end);
    }
    device(NodeKind::Switch, switch);
}
