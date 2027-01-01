//! Fönstret Industrinät: processbilden med värden som operatörspanelen har
//! hämtat över labbets nät, skrivningar genom panelen, en kurva,
//! förbindelseloggen och zonerna. Fönstret kör ingenting självt; det ber appen
//! om det.

use std::collections::HashMap;

use eframe::egui::{self, Color32, RichText};

use crate::i18n::{tr, trl};
use crate::modbus::process::{self, Table};
use crate::modbus::state::{PlcState, Report};
use crate::modbus::{self, ProcessKind, zones};
use crate::model::Topology;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModbusAction {
    Refresh,
    Write {
        hmi: String,
        plc: String,
        register: String,
        value: u16,
    },
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Process,
    Logg,
    Zoner,
}

#[derive(Default)]
pub struct ModbusWindow {
    pub open: bool,
    pub tab: Tab,
    pub report: Report,
    pub error: Option<String>,
    /// Värden som användaren skriver men inte skickat än: (styrenhet, register).
    edits: HashMap<(String, &'static str), u16>,
    /// Zonerna räknas bara om när ritningen har ändrats.
    zones: Option<(u64, Vec<String>)>,
}

const GREEN: Color32 = Color32::from_rgb(46, 160, 67);
const WATER: Color32 = Color32::from_rgb(56, 132, 214);
const RED: Color32 = Color32::from_rgb(210, 60, 50);
const ORANGE: Color32 = Color32::from_rgb(220, 130, 40);

fn on_color(ui: &egui::Ui, on: bool) -> Color32 {
    if on { GREEN } else { ui.visuals().weak_text_color() }
}

/// En rund symbol för en pump eller motor med texten under.
fn motor(painter: &egui::Painter, ui: &egui::Ui, at: egui::Pos2, on: bool, label: &str) {
    painter.circle_filled(at, 11.0, on_color(ui, on));
    painter.circle_stroke(at, 11.0, egui::Stroke::new(1.5, ui.visuals().text_color()));
    painter.text(
        at + egui::vec2(0.0, 22.0),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(11.0),
        ui.visuals().text_color(),
    );
}

/// Processbilden.
fn picture(ui: &mut egui::Ui, p: &PlcState) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(320.0, 160.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let text = ui.visuals().text_color();
    let line = egui::Stroke::new(1.5, text);
    let font = egui::FontId::proportional(13.0);
    let at = |x: f32, y: f32| rect.min + egui::vec2(x, y);
    let value = |name: &str| p.value(name);
    let flag = |name: &str| value(name).is_some_and(|v| v != 0);
    match p.process {
        ProcessKind::Tank => {
            let tank = egui::Rect::from_min_max(at(100.0, 10.0), at(200.0, 130.0));
            let level = f32::from(value("niva").unwrap_or(0).min(100)) / 100.0;
            let water = egui::Rect::from_min_max(
                egui::pos2(tank.left(), tank.bottom() - tank.height() * level),
                tank.max,
            );
            painter.rect_filled(water, 0.0, WATER);
            painter.rect_stroke(tank, 0.0, line, egui::StrokeKind::Outside);
            for (name, color) in [("borvarde", GREEN), ("larmgrans", RED)] {
                if let Some(v) = value(name) {
                    let y = tank.bottom() - tank.height() * f32::from(v.min(100)) / 100.0;
                    painter.line_segment(
                        [egui::pos2(tank.left(), y), egui::pos2(tank.right() + 10.0, y)],
                        egui::Stroke::new(1.5, color),
                    );
                }
            }
            painter.line_segment([at(20.0, 25.0), at(100.0, 25.0)], line);
            painter.line_segment([at(200.0, 115.0), at(290.0, 115.0)], line);
            motor(&painter, ui, at(55.0, 25.0), flag("pump_gar"), tr("Pump"));
            motor(
                &painter,
                ui,
                at(245.0, 115.0),
                flag("utlopp") && !flag("nodstopp"),
                tr("Utlopp"),
            );
            painter.text(
                tank.center(),
                egui::Align2::CENTER_CENTER,
                value("niva").map_or("?".into(), |v| format!("{v} %")),
                egui::FontId::proportional(18.0),
                text,
            );
        }
        ProcessKind::Band => {
            painter.line_segment([at(40.0, 80.0), at(280.0, 80.0)], line);
            painter.line_segment([at(40.0, 104.0), at(280.0, 104.0)], line);
            for x in [40.0, 280.0] {
                painter.circle_stroke(at(x, 92.0), 12.0, line);
            }
            let count = value("lador").unwrap_or(0);
            for i in 0..4u16 {
                let x = 60.0 + f32::from(count.wrapping_mul(17).wrapping_add(i * 60) % 200);
                let b = egui::Rect::from_min_size(at(x, 58.0), egui::vec2(20.0, 20.0));
                painter.rect_filled(b, 2.0, ORANGE);
            }
            motor(&painter, ui, at(280.0, 125.0), flag("motor_gar"), tr("Motor"));
            painter.text(
                at(160.0, 25.0),
                egui::Align2::CENTER_CENTER,
                format!("{} %, {} {}", value("hastighet").unwrap_or(0), count, tr("lådor")),
                egui::FontId::proportional(18.0),
                text,
            );
        }
        ProcessKind::Varme => {
            let tube = egui::Rect::from_min_max(at(145.0, 10.0), at(165.0, 110.0));
            let heat = f32::from(value("temperatur").unwrap_or(0).min(120)) / 120.0;
            let fill = egui::Rect::from_min_max(
                egui::pos2(tube.left(), tube.bottom() - tube.height() * heat),
                tube.max,
            );
            painter.rect_filled(fill, 0.0, ORANGE);
            painter.rect_stroke(tube, 0.0, line, egui::StrokeKind::Outside);
            motor(&painter, ui, at(100.0, 110.0), flag("varmer"), tr("Värmare"));
            painter.text(
                at(220.0, 60.0),
                egui::Align2::CENTER_CENTER,
                value("temperatur").map_or("?".into(), |v| format!("{v} °C")),
                egui::FontId::proportional(20.0),
                text,
            );
        }
    }
    let alarm = match p.process {
        ProcessKind::Tank => flag("hoglarm").then(|| tr("HÖG NIVÅ")),
        ProcessKind::Band => flag("larm").then(|| tr("NÖDSTOPP")),
        ProcessKind::Varme => flag("hoglarm").then(|| tr("FÖR VARMT")),
    };
    if let Some(a) = alarm {
        painter.text(at(315.0, 15.0), egui::Align2::RIGHT_CENTER, a, font, RED);
    }
}

/// Kurvan över huvudvärdet.
fn graph(ui: &mut egui::Ui, values: &[u16]) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(320.0, 60.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_stroke(
        rect,
        0.0,
        egui::Stroke::new(1.0, ui.visuals().weak_text_color()),
        egui::StrokeKind::Inside,
    );
    let high = f32::from(values.iter().copied().max().unwrap_or(0).max(100));
    let n = crate::modbus::state::HISTORY - 1;
    let points: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = rect.left() + rect.width() * i as f32 / n as f32;
            let y = rect.bottom() - 2.0 - (rect.height() - 4.0) * f32::from(*v) / high;
            egui::pos2(x, y)
        })
        .collect();
    if points.len() > 1 {
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.5, WATER)));
    }
}

impl ModbusWindow {
    pub fn show(&mut self, ctx: &egui::Context, t: &Topology, built: bool) -> Vec<ModbusAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let mut open = true;
        egui::Window::new(tr("Industrinät"))
            .open(&mut open)
            .default_width(620.0)
            .default_height(520.0)
            .default_pos(egui::pos2(240.0, 80.0))
            .vscroll(true)
            .show(ctx, |ui| self.contents(ui, t, built, &mut actions));
        self.open = open;
        actions
    }

    fn contents(&mut self, ui: &mut egui::Ui, t: &Topology, built: bool, actions: &mut Vec<ModbusAction>) {
        if !modbus::used(t) {
            ui.label(tr(
                "Ritningen har inga styrenheter. Välj styrenhet eller operatörspanel i inspektorn på en dator, eller öppna mallen industri.",
            ));
            return;
        }
        ui.weak(tr(
            "Modbus har ingen inloggning och ingen kryptering. Skyddet är att bara rätt datorer når porten.",
        ));
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Process, tr("Process"));
            ui.selectable_value(&mut self.tab, Tab::Logg, tr("Logg"));
            ui.selectable_value(&mut self.tab, Tab::Zoner, tr("Zoner"));
        });
        ui.separator();
        if self.tab == Tab::Zoner {
            self.zone_tab(ui, t);
            return;
        }
        if !built {
            ui.weak(tr("Bygg nätet först."));
            return;
        }
        if ui.button(tr("Uppdatera")).clicked() {
            actions.push(ModbusAction::Refresh);
        }
        if let Some(e) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, trl(e));
        }
        for p in &self.report.problems {
            ui.colored_label(ui.visuals().warn_fg_color, trl(p));
        }
        match self.tab {
            Tab::Logg => self.log_tab(ui),
            _ => {
                for p in &self.report.plcs {
                    process_section(ui, p, &mut self.edits, actions);
                }
            }
        }
    }

    fn zone_tab(&mut self, ui: &mut egui::Ui, t: &Topology) {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut h = DefaultHasher::new();
        serde_json::to_string(t).unwrap_or_default().hash(&mut h);
        let key = h.finish();
        if self.zones.as_ref().is_none_or(|z| z.0 != key) {
            self.zones = Some((key, zones::lines(t)));
        }
        ui.weak(tr(
            "Vad ritningens brandväggar och access-listor släpper mellan zonerna.",
        ));
        for line in self.zones.iter().flat_map(|z| &z.1) {
            ui.label(trl(line));
        }
        for (_, w) in zones::warnings(t) {
            ui.colored_label(ui.visuals().warn_fg_color, trl(&w));
        }
    }

    fn log_tab(&self, ui: &mut egui::Ui) {
        let kind = |plc: &str| {
            self.report
                .plcs
                .iter()
                .find(|p| p.name == plc)
                .map_or_else(Default::default, |p| p.process)
        };
        for (title, list) in [
            ("Nekat i filtret", &self.report.denied),
            ("Anrop i styrenheterna", &self.report.log),
        ] {
            ui.label(RichText::new(tr(title)).strong());
            if list.is_empty() {
                ui.weak(tr("Inget än."));
            }
            for e in list.iter().rev().take(60) {
                let text = RichText::new(trl(&e.text(kind(&e.plc)))).monospace().size(11.0);
                if e.access.code != 0 {
                    ui.colored_label(RED, text);
                } else {
                    ui.label(text);
                }
            }
        }
        ui.weak(tr("Klockan är i UTC."));
    }
}

/// En styrenhet: bilden, knapparna och kurvan.
fn process_section(
    ui: &mut egui::Ui,
    p: &PlcState,
    edits: &mut HashMap<(String, &'static str), u16>,
    actions: &mut Vec<ModbusAction>,
) {
    ui.label(RichText::new(format!("{}: {}", p.name, tr(p.process.label()))).strong());
    match &p.reading {
        _ if p.hmi.is_empty() => {
            ui.weak(tr("Ingen operatörspanel läser den."));
            return;
        }
        None => {
            ui.weak(tr("Inget värde än."));
            return;
        }
        Some(r) if !r.error.is_empty() => {
            ui.colored_label(
                ui.visuals().error_fg_color,
                format!("{} {}", p.hmi, trl(&format!("når inte styrenheten: {}", r.error))),
            );
            return;
        }
        Some(_) => {}
    }
    ui.weak(format!("{} {}", tr("Värden genom panelen"), p.hmi));
    picture(ui, p);
    let mut write = |register: &str, value: u16| {
        actions.push(ModbusAction::Write {
            hmi: p.hmi.clone(),
            plc: p.name.clone(),
            register: register.into(),
            value,
        });
    };
    ui.horizontal_wrapped(|ui| {
        for r in process::registers(p.process)
            .iter()
            .filter(|r| r.table == Table::Coil)
        {
            let mut on = p.value(r.name).is_some_and(|v| v != 0);
            if ui.checkbox(&mut on, tr(r.label)).changed() {
                write(r.name, u16::from(on));
            }
        }
    });
    egui::Grid::new(("modbus_grid", &p.name))
        .num_columns(3)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            for r in process::registers(p.process)
                .iter()
                .filter(|r| r.table == Table::Holding)
            {
                let now = p.value(r.name).unwrap_or(0);
                ui.label(tr(r.label));
                let key = (p.name.clone(), r.name);
                let mut v = edits.get(&key).copied().unwrap_or(now);
                let field = ui.add_sized(
                    [80.0, 18.0],
                    egui::DragValue::new(&mut v)
                        .range(r.min..=r.max)
                        .suffix(format!(" {}", r.unit)),
                );
                if field.changed() {
                    edits.insert(key.clone(), v);
                }
                if ui.button(tr("Skriv")).clicked() {
                    write(r.name, v);
                    edits.remove(&key);
                }
                ui.end_row();
            }
            for r in process::registers(p.process)
                .iter()
                .filter(|r| r.table == Table::Input)
            {
                ui.label(tr(r.label));
                ui.label(format!("{} {}", p.value(r.name).unwrap_or(0), r.unit));
                ui.end_row();
            }
        });
    graph(ui, &p.history);
    ui.separator();
}
