//! Små grafer för trafik: en kompakt `sparkline` och en större `TrafficGraph`
//! med mottaget/skickat i byte/s, axeletiketter och värde under muspekaren.

use crate::i18n::{tr, trf};
use eframe::egui::{
    Align2, Color32, CornerRadius, FontId, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui, Vec2,
    pos2, vec2,
};

/// Mottaget (blått) och skickat (orange).
pub const RX_COLOR: Color32 = Color32::from_rgb(90, 170, 255);
pub const TX_COLOR: Color32 = Color32::from_rgb(255, 170, 60);

/// `1234.0` -> `1,2 kB/s`. Decimaler med komma, SI-enheter (1 kB = 1000 B).
pub fn format_rate(bytes_s: f32) -> String {
    let v = bytes_s.max(0.0);
    let (n, unit) = if v >= 1e9 {
        (v / 1e9, tr("GB/s"))
    } else if v >= 1e6 {
        (v / 1e6, tr("MB/s"))
    } else if v >= 1e3 {
        (v / 1e3, "kB/s")
    } else {
        return trf(format!("{} B/s", v.round() as u64));
    };
    let s = if n >= 100.0 {
        format!("{n:.0}")
    } else if n >= 10.0 {
        format!("{n:.1}")
    } else {
        format!("{n:.2}")
    };
    format!("{} {unit}", s.replace('.', ","))
}

/// Närmaste "snygga" tal (1, 2, 5 gånger en tiopotens) som är minst `v`; minst 1.
pub fn nice_max(v: f32) -> f32 {
    if !v.is_finite() || v <= 1.0 {
        return 1.0;
    }
    let mag = 10f32.powf(v.log10().floor());
    let f = v / mag;
    let n = if f <= 1.0 {
        1.0
    } else if f <= 2.0 {
        2.0
    } else if f <= 5.0 {
        5.0
    } else {
        10.0
    };
    n * mag
}

/// Punkterna för en kurva som växer åt höger: sista värdet längst till höger.
/// `window` = hur många värden som ryms på bredden (äldre värden saknas till vänster).
fn curve(samples: &[f32], rect: Rect, max: f32, window: usize) -> Vec<Pos2> {
    let window = window.max(2);
    let step = rect.width() / (window - 1) as f32;
    let n = samples.len().min(window);
    let skip = samples.len() - n;
    samples[skip..]
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = rect.right() - (n - 1 - i) as f32 * step;
            let y = rect.bottom() - (v.max(0.0) / max).clamp(0.0, 1.0) * rect.height();
            pos2(x, y)
        })
        .collect()
}

/// En liten kurva utan axlar. `label` skrivs uppe till vänster, senaste
/// värdet (byte/s) uppe till höger; tooltip med toppvärdet.
#[allow(dead_code)] // del av API:t för kompakta grafer
pub fn sparkline(ui: &mut Ui, samples: &[f32], size: Vec2, color: Color32, label: &str) -> Response {
    sparkline_with(ui, samples, size, color, label, &format_rate)
}

/// Som `sparkline`, men med eget sätt att skriva värden (t.ex. procent för CPU).
pub fn sparkline_with(
    ui: &mut Ui,
    samples: &[f32],
    size: Vec2,
    color: Color32,
    label: &str,
    fmt: &dyn Fn(f32) -> String,
) -> Response {
    let (resp, painter) = ui.allocate_painter(size, Sense::hover());
    let rect = resp.rect;
    let bg = ui.visuals().extreme_bg_color;
    painter.rect_filled(rect, CornerRadius::same(3), bg);
    let inner = rect.shrink2(vec2(3.0, 4.0));
    let peak = samples.iter().copied().fold(0.0f32, f32::max);
    let max = nice_max(peak);
    if samples.len() >= 2 {
        let pts = curve(samples, inner, max, samples.len());
        let mut fill = pts.clone();
        fill.push(pos2(inner.right(), inner.bottom()));
        fill.push(pos2(pts[0].x, inner.bottom()));
        painter.add(Shape::convex_polygon(
            fill,
            color.gamma_multiply(0.18),
            Stroke::NONE,
        ));
        painter.add(Shape::line(pts, Stroke::new(1.5, color)));
    }
    let font = FontId::proportional(10.0);
    let weak = ui.visuals().weak_text_color();
    if !label.is_empty() {
        painter.text(
            rect.left_top() + vec2(4.0, 2.0),
            Align2::LEFT_TOP,
            label,
            font.clone(),
            weak,
        );
    }
    if let Some(last) = samples.last() {
        painter.text(
            rect.right_top() + vec2(-4.0, 2.0),
            Align2::RIGHT_TOP,
            fmt(*last),
            font,
            color,
        );
    }
    painter.rect_stroke(
        rect,
        CornerRadius::same(3),
        Stroke::new(1.0, ui.visuals().widgets.noninteractive.bg_stroke.color),
        StrokeKind::Inside,
    );
    resp.on_hover_text(if samples.is_empty() {
        tr("Ingen statistik än").to_string()
    } else {
        trf(format!("Högst {}", fmt(peak)))
    })
}

/// Trafikgraf: mottaget och skickat, byte/s, äldst till vänster.
pub struct TrafficGraph<'a> {
    rx: &'a [f32],
    tx: &'a [f32],
    size: Vec2,
    window: usize,
    title: &'a str,
    names: [&'a str; 2],
    format: fn(f32) -> String,
}

impl<'a> TrafficGraph<'a> {
    pub fn new(rx: &'a [f32], tx: &'a [f32]) -> Self {
        TrafficGraph {
            rx,
            tx,
            size: vec2(320.0, 110.0),
            window: 60,
            title: "",
            names: [tr("Mottaget"), tr("Skickat")],
            format: format_rate,
        }
    }

    pub fn size(mut self, size: Vec2) -> Self {
        self.size = size;
        self
    }

    /// Antal värden som ryms på bredden (standard 60).
    #[allow(dead_code)]
    pub fn window(mut self, n: usize) -> Self {
        self.window = n;
        self
    }

    pub fn title(mut self, title: &'a str) -> Self {
        self.title = title;
        self
    }

    /// Egna namn på kurvorna och egen talform (standard: mottaget/skickat i byte/s).
    pub fn series(mut self, names: [&'a str; 2], format: fn(f32) -> String) -> Self {
        self.names = names;
        self.format = format;
        self
    }

    pub fn show(self, ui: &mut Ui) -> Response {
        let (resp, painter) = ui.allocate_painter(self.size, Sense::hover());
        let rect = resp.rect;
        let vis = ui.visuals();
        let (bg, grid, text) = (
            vis.extreme_bg_color,
            vis.widgets.noninteractive.bg_stroke.color,
            vis.weak_text_color(),
        );
        painter.rect_filled(rect, CornerRadius::same(4), bg);

        // Plats för axeletiketterna till vänster och titeln/förklaringen överst.
        let plot = Rect::from_min_max(rect.min + vec2(58.0, 18.0), rect.max - vec2(8.0, 6.0));
        let peak = self.rx.iter().chain(self.tx).copied().fold(0.0f32, f32::max);
        let max = nice_max(peak);
        let font = FontId::proportional(10.0);
        for k in 0..=2 {
            let f = k as f32 / 2.0;
            let y = plot.bottom() - f * plot.height();
            painter.hline(
                plot.x_range(),
                y,
                Stroke::new(1.0, grid.gamma_multiply(if k == 0 { 1.0 } else { 0.5 })),
            );
            painter.text(
                pos2(plot.left() - 5.0, y),
                Align2::RIGHT_CENTER,
                (self.format)(max * f),
                font.clone(),
                text,
            );
        }
        for (samples, color) in [(self.rx, RX_COLOR), (self.tx, TX_COLOR)] {
            if samples.len() >= 2 {
                painter.add(Shape::line(
                    curve(samples, plot, max, self.window),
                    Stroke::new(1.8, color),
                ));
            } else if let Some(v) = samples.first() {
                let p = curve(&[*v], plot, max, self.window)[0];
                painter.circle_filled(p, 2.5, color);
            }
        }
        if !self.title.is_empty() {
            painter.text(
                rect.left_top() + vec2(6.0, 3.0),
                Align2::LEFT_TOP,
                self.title,
                FontId::proportional(11.0),
                ui.visuals().text_color(),
            );
        }
        // En serie utan värden nämns inte när den andra har några.
        let only = |a: &[f32], b: &[f32]| a.is_empty() && !b.is_empty();
        let legend = [
            (self.names[0], RX_COLOR, only(self.rx, self.tx)),
            (self.names[1], TX_COLOR, only(self.tx, self.rx)),
        ];
        for (i, (name, color, hidden)) in legend.into_iter().enumerate() {
            if hidden {
                continue;
            }
            let x = rect.right() - 8.0 - (2 - i) as f32 * 72.0;
            painter.circle_filled(pos2(x, rect.top() + 9.0), 3.5, color);
            painter.text(
                pos2(x + 7.0, rect.top() + 9.0),
                Align2::LEFT_CENTER,
                name,
                font.clone(),
                text,
            );
        }
        painter.rect_stroke(
            rect,
            CornerRadius::same(4),
            Stroke::new(1.0, grid),
            StrokeKind::Inside,
        );

        // Värde under muspekaren: närmaste mätpunkt i sidled.
        let n = self.rx.len().max(self.tx.len());
        let hover = resp
            .hover_pos()
            .filter(|p| plot.expand2(vec2(0.0, 20.0)).contains(*p));
        if let (Some(p), true) = (hover, n >= 1) {
            let window = self.window.max(2);
            let step = plot.width() / (window - 1) as f32;
            let shown = n.min(window);
            let back = (((plot.right() - p.x) / step).round().max(0.0) as usize).min(shown - 1);
            let at = |s: &[f32]| -> Option<f32> { (s.len() > back).then(|| s[s.len() - 1 - back]) };
            let x = plot.right() - back as f32 * step;
            painter.vline(x, plot.y_range(), Stroke::new(1.0, text));
            let ago = back;
            return resp.on_hover_ui_at_pointer(|ui| {
                ui.label(if ago == 0 {
                    tr("Senaste mätningen").to_string()
                } else {
                    trf(format!("{ago} mätningar tidigare"))
                });
                if let Some(v) = at(self.rx) {
                    ui.colored_label(RX_COLOR, format!("{}: {}", self.names[0], (self.format)(v)));
                }
                if let Some(v) = at(self.tx) {
                    ui.colored_label(TX_COLOR, format!("{}: {}", self.names[1], (self.format)(v)));
                }
            });
        }
        if n == 0 {
            painter.text(
                plot.center(),
                Align2::CENTER_CENTER,
                tr("Ingen statistik än"),
                FontId::proportional(12.0),
                text,
            );
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;

    fn run(f: impl FnMut(&mut Ui)) {
        let ctx = egui::Context::default();
        let mut f = f;
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0))),
            ..Default::default()
        };
        ctx.run_ui(input, |ui| f(ui)).textures_delta.clear();
    }

    #[test]
    fn format_och_axel() {
        assert_eq!(format_rate(0.0), "0 B/s");
        assert_eq!(format_rate(999.4), "999 B/s");
        assert_eq!(format_rate(1234.0), "1,23 kB/s");
        assert_eq!(format_rate(15_000.0), "15,0 kB/s");
        assert_eq!(format_rate(2_500_000.0), "2,50 MB/s");
        assert_eq!(format_rate(-5.0), "0 B/s");
        assert_eq!(nice_max(0.0), 1.0);
        assert_eq!(nice_max(f32::NAN), 1.0);
        assert_eq!(nice_max(1.0), 1.0);
        assert_eq!(nice_max(1.1), 2.0);
        assert_eq!(nice_max(300.0), 500.0);
        assert_eq!(nice_max(5001.0), 10_000.0);
    }

    #[test]
    fn kurvan_vaxer_at_hoger() {
        let rect = Rect::from_min_size(pos2(0.0, 0.0), vec2(100.0, 50.0));
        let p = curve(&[0.0, 5.0, 10.0], rect, 10.0, 11);
        assert_eq!(p.len(), 3);
        assert_eq!(p[2], pos2(100.0, 0.0));
        assert_eq!(p[0], pos2(80.0, 50.0));
        // Fler värden än fönstret: de äldsta tappas.
        assert_eq!(curve(&[1.0; 30], rect, 1.0, 10).len(), 10);
    }

    #[test]
    fn ritas_utan_panik() {
        run(|ui| {
            sparkline(ui, &[], vec2(100.0, 24.0), RX_COLOR, "eth0");
            sparkline(ui, &[1.0], vec2(100.0, 24.0), RX_COLOR, "");
            sparkline(
                ui,
                &[0.0, 1e6, 3e5, f32::NAN, 2.0],
                vec2(100.0, 24.0),
                TX_COLOR,
                "eth0",
            );
            TrafficGraph::new(&[], &[]).show(ui);
            TrafficGraph::new(&[5.0], &[]).title("pc1 eth0").show(ui);
            TrafficGraph::new(&[1.0, 2e3, 5e6], &[0.0, 10.0, 20.0, 30.0])
                .window(4)
                .size(vec2(200.0, 80.0))
                .show(ui);
            TrafficGraph::new(&[1.0; 500], &[2.0; 500]).window(1).show(ui);
        });
    }

    #[test]
    fn hover_ger_vardet() {
        let ctx = egui::Context::default();
        let mut shown = false;
        for hover in [None, Some(pos2(150.0, 70.0))] {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(800.0, 600.0))),
                ..Default::default()
            };
            if let Some(p) = hover {
                input.events.push(egui::Event::PointerMoved(p));
            }
            for _ in 0..3 {
                ctx.run_ui(input.clone(), |ui| {
                    shown |= TrafficGraph::new(&[1.0, 2.0, 3.0], &[3.0, 2.0, 1.0])
                        .show(ui)
                        .hovered();
                })
                .textures_delta
                .clear();
                input.events.clear();
            }
        }
        assert!(shown, "pekaren borde ligga över grafen");
    }
}
