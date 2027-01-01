//! Fönstret **Adressplanerare**: dela upp ett nät efter antalet enheter, se
//! förslaget och vad som ändras, och lägg in det i ritningen. Fliken
//! Kalkylator räknar på ett enskilt nät.

use std::collections::BTreeSet;

use eframe::egui::{self, Color32, RichText, Vec2};

use crate::adressplan::{self as ap, Options, Plan};
use crate::i18n::{tr, trf, trl};
use crate::model::Topology;

const WARN: Color32 = Color32::from_rgb(200, 140, 40);

#[derive(Default, PartialEq)]
enum Tab {
    #[default]
    Plan,
    Calc,
}

#[derive(Default)]
pub struct AdressplanWindow {
    pub open: bool,
    tab: Tab,
    blocks: String,
    gateway_last: bool,
    link31: bool,
    group: bool,
    gap: bool,
    wanted: std::collections::BTreeMap<String, u32>,
    locked: BTreeSet<String>,
    unlocked: BTreeSet<String>,
    /// Förslaget och ritningen det gjordes för.
    plan: Option<(Topology, Plan)>,
    error: Option<String>,
    status: String,
    path: String,
    calc: String,
    parts: u32,
}

/// Vad fönstret ber appen göra.
pub enum AdressplanAction {
    /// Lägg in ritningen med de nya adresserna (ett ångra-steg).
    Apply(Box<Topology>),
}

impl AdressplanWindow {
    fn options(&self) -> Result<Options, String> {
        let (nets, v6) = ap::parse_blocks(&self.blocks)?;
        Ok(Options {
            nets,
            v6,
            gateway_last: self.gateway_last,
            link31: self.link31,
            group: self.group,
            gap: self.gap,
            wanted: self.wanted.clone(),
            locked: self.locked.clone(),
            unlocked: self.unlocked.clone(),
        })
    }

    pub fn preview(&mut self, t: &Topology) {
        self.status.clear();
        match self.options().and_then(|o| ap::plan(t, &o)) {
            Ok(p) => {
                self.error = None;
                self.plan = Some((t.clone(), p));
            }
            Err(e) => {
                self.error = Some(e);
                self.plan = None;
            }
        }
    }

    pub fn show(&mut self, ctx: &egui::Context, t: &Topology, guest: bool) -> Option<AdressplanAction> {
        if !self.open {
            return None;
        }
        if self.blocks.is_empty() {
            self.blocks = "10.10.0.0/16".into();
            self.calc = "10.0.0.0/22".into();
            self.parts = 4;
        }
        // Ett förslag för en annan ritning gäller inte längre.
        if self.plan.as_ref().is_some_and(|(old, _)| old != t) {
            self.plan = None;
        }
        let mut open = true;
        let mut action = None;
        egui::Window::new(tr("Adressplanerare"))
            .open(&mut open)
            .default_width(700.0)
            .default_height(560.0)
            .default_pos(egui::pos2(200.0, 70.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.tab, Tab::Plan, tr("Plan"));
                    ui.selectable_value(&mut self.tab, Tab::Calc, tr("Kalkylator"));
                });
                ui.separator();
                egui::ScrollArea::both()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        Tab::Plan => action = self.plan_tab(ui, t, guest),
                        Tab::Calc => self.calc_tab(ui),
                    });
            });
        self.open = open;
        action
    }

    fn plan_tab(&mut self, ui: &mut egui::Ui, t: &Topology, guest: bool) -> Option<AdressplanAction> {
        let mut action = None;
        ui.horizontal(|ui| {
            ui.label(tr("Nät att dela upp"));
            ui.add(egui::TextEdit::singleline(&mut self.blocks).desired_width(140.0))
                .on_hover_text(tr("Ett eller flera nät med komma emellan, och kanske ett IPv6-block, t.ex. 10.10.0.0/16, 2001:db8:10::/48"));
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.gateway_last, tr("Gateway sist"));
            ui.checkbox(&mut self.link31, tr("/31 på routerlänkar"));
            ui.checkbox(&mut self.group, tr("Samla per router"));
            ui.checkbox(&mut self.gap, tr("Ledigt efter varje nät"));
        });
        let segments = ap::segments(t);
        if segments.is_empty() {
            ui.label(tr("Ritningen har inga nät att adressera."));
            return None;
        }
        ui.add_space(4.0);
        let locks = Options {
            locked: self.locked.clone(),
            unlocked: self.unlocked.clone(),
            ..Options::default()
        };
        let mut toggle = None;
        egui::Grid::new("adressplan_segment")
            .striped(true)
            .show(ui, |ui| {
                for h in [
                    tr("Nät i ritningen"),
                    tr("I dag"),
                    tr("Enheter"),
                    tr("Plats för"),
                    tr("Lås"),
                    tr("Förslag"),
                ] {
                    ui.label(RichText::new(h).strong());
                }
                ui.end_row();
                for s in &segments {
                    ui.add(egui::Label::new(trl(&s.name)).truncate());
                    ui.label(s.old.map_or_else(String::new, |n| n.to_string()));
                    ui.label(s.devices.to_string());
                    let mut wanted = self.wanted.get(&s.key).copied().unwrap_or(s.wanted);
                    let locked = locks.is_locked(s);
                    if s.loopback {
                        ui.label("1");
                    } else if ui
                        .add_enabled(!locked, egui::DragValue::new(&mut wanted).range(1..=65000))
                        .changed()
                    {
                        self.wanted.insert(s.key.clone(), wanted);
                        self.plan = None;
                    }
                    let mut on = locked;
                    let why = if s.nested {
                        tr("Nätet överlappar ett annat nät i ritningen")
                    } else if s.external {
                        tr("Nätet går till ett gränssnitt på datorn")
                    } else if s.public() {
                        tr("Publika adresser, till exempel leverantörens")
                    } else {
                        tr("Behåll nätets adresser")
                    };
                    if ui.checkbox(&mut on, "").on_hover_text(why).changed() {
                        toggle = Some((s.key.clone(), on, s.locked_at_first()));
                    }
                    let row = self
                        .plan
                        .as_ref()
                        .and_then(|(_, p)| p.rows.iter().find(|r| r.seg.key == s.key));
                    ui.label(row.map_or_else(String::new, |r| {
                        let mut text = ap::cells(r)[1].clone();
                        if let Some(g) = r.gateway {
                            text.push_str(&format!(", gw {g}"));
                        }
                        if let Some((a, b)) = r.pool {
                            text.push_str(&trf(format!(", DHCP {a} - {b}")));
                        }
                        text
                    }));
                    ui.end_row();
                }
            });
        if let Some((key, on, by_default)) = toggle {
            match (on, by_default) {
                (true, false) => {
                    self.locked.insert(key);
                }
                (true, true) => {
                    self.unlocked.remove(&key);
                }
                (false, false) => {
                    self.locked.remove(&key);
                }
                (false, true) => {
                    self.locked.remove(&key);
                    self.unlocked.insert(key);
                }
            }
            self.plan = None;
        }
        ui.add_space(6.0);
        if ui.button(tr("Förhandsvisa")).clicked() {
            self.preview(t);
        }
        if let Some(e) = &self.error {
            ui.colored_label(WARN, trl(e));
        }
        let Some((_, plan)) = &self.plan else {
            if !self.status.is_empty() {
                ui.label(&self.status);
            }
            return None;
        };
        ui.add_space(6.0);
        bar(ui, plan);
        let free: Vec<String> = plan.free.iter().take(8).map(ToString::to_string).collect();
        ui.label(trf(format!("Outnyttjat i näten: {} %", plan.waste())));
        if !free.is_empty() {
            ui.add(egui::Label::new(trf(format!("Ledigt: {}", free.join(", ")))).wrap());
        }
        egui::CollapsingHeader::new(trf(format!("Ändringar ({})", plan.changes.len())))
            .id_salt("adressplan_andringar")
            .default_open(true)
            .show(ui, |ui| {
                for c in &plan.changes {
                    let line = if c.old.is_empty() {
                        trf(format!("{}: {} (ny)", c.place, c.new))
                    } else {
                        trf(format!("{}: {} blir {}", c.place, c.old, c.new))
                    };
                    ui.label(line);
                }
            });
        if !plan.review.is_empty() {
            egui::CollapsingHeader::new(trf(format!("Se över själv ({})", plan.review.len())))
                .id_salt("adressplan_se_over")
                .default_open(true)
                .show(ui, |ui| {
                    for r in &plan.review {
                        ui.add(egui::Label::new(RichText::new(trl(r)).color(WARN)).wrap());
                    }
                });
        }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    !guest && !plan.changes.is_empty(),
                    egui::Button::new(tr("Använd")),
                )
                .on_hover_text(tr("Lägger in adresserna i ritningen. Går att ångra."))
                .clicked()
            {
                action = Some(AdressplanAction::Apply(Box::new(plan.result.clone())));
            }
            if ui.button(tr("Kopiera som CSV")).clicked() {
                ui.ctx().copy_text(ap::csv(plan));
                self.status = tr("CSV-texten är kopierad.").into();
            }
        });
        ui.horizontal(|ui| {
            ui.label(tr("Fil"));
            ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(140.0))
                .on_hover_text(tr(
                    "En .csv-fil får planen, en .html-fil får labbrapporten med de nya adresserna.",
                ));
            if ui
                .add_enabled(!self.path.trim().is_empty(), egui::Button::new(tr("Spara")))
                .clicked()
            {
                self.status = save(plan, self.path.trim()).unwrap_or_else(|e| e);
            }
        });
        if !self.status.is_empty() {
            ui.label(&self.status);
        }
        if action.is_some() {
            self.plan = None;
            self.status = tr("Adresserna är inlagda. Ångra med Ctrl+Z.").into();
        }
        action
    }

    fn calc_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(tr("Nät"));
            ui.add(egui::TextEdit::singleline(&mut self.calc).desired_width(140.0));
            ui.label(tr("Dela i"));
            ui.add(egui::DragValue::new(&mut self.parts).range(1..=ap::MAX_SPLIT));
        });
        let Some(net) = ap::Net::parse(&self.calc) else {
            ui.label(tr("Skriv ett nät, t.ex. 10.0.0.0/22."));
            return;
        };
        let c = ap::calc(net);
        egui::Grid::new("adressplan_kalkylator")
            .striped(true)
            .show(ui, |ui| {
                for (k, v) in [
                    (tr("Nätadress"), c.network.clone()),
                    (tr("Broadcast"), c.broadcast.clone()),
                    (tr("Mask"), c.mask.clone()),
                    (tr("Wildcardmask"), c.wildcard.clone()),
                    (tr("Första adress"), c.first.clone()),
                    (tr("Sista adress"), c.last.clone()),
                    (tr("Användbara"), c.usable.to_string()),
                ] {
                    ui.label(k);
                    ui.monospace(v);
                    ui.end_row();
                }
            });
        ui.add_space(6.0);
        match ap::split(net, self.parts) {
            Ok(parts) => {
                egui::Grid::new("adressplan_delar").striped(true).show(ui, |ui| {
                    for p in parts.iter().take(64) {
                        let c = ap::calc(*p);
                        ui.monospace(c.network);
                        ui.monospace(format!("{} - {}", c.first, c.last));
                        ui.end_row();
                    }
                });
                if parts.len() > 64 {
                    ui.label(trf(format!("och {} till", parts.len() - 64)));
                }
            }
            Err(e) => {
                ui.colored_label(WARN, trl(&e));
            }
        }
    }
}

/// En stapel över det första blocket: upptaget färgat, ledigt grått.
fn bar(ui: &mut egui::Ui, plan: &Plan) {
    let Some(block) = plan.blocks.first() else { return };
    let width = ui.available_width().clamp(200.0, 640.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 18.0), egui::Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 3.0, Color32::from_gray(110));
    let size = block.size() as f32;
    let x = |a: u32| rect.left() + (a.saturating_sub(block.base)) as f32 / size * rect.width();
    let mut hover = None;
    for (i, r) in plan.rows.iter().enumerate() {
        let Some(n) = r.net.filter(|n| block.covers(*n)) else {
            continue;
        };
        let part = egui::Rect::from_min_max(
            egui::pos2(x(n.base), rect.top()),
            egui::pos2(
                x(n.base) + (n.size() as f32 / size * rect.width()).max(1.5),
                rect.bottom(),
            ),
        );
        let hue = (i as f32 * 0.17) % 1.0;
        p.rect_filled(part, 0.0, egui::ecolor::Hsva::new(hue, 0.65, 0.75, 1.0));
        if response.hover_pos().is_some_and(|h| part.contains(h)) {
            hover = Some(format!("{}: {n}", trl(&r.seg.name)));
        }
    }
    let text = hover.unwrap_or_else(|| block.to_string());
    response.on_hover_text(text);
}

fn save(plan: &Plan, path: &str) -> Result<String, String> {
    let path = std::path::PathBuf::from(path);
    let path = match path.strip_prefix("~") {
        Ok(rest) => std::env::var_os("HOME").map_or(path.clone(), |h| std::path::PathBuf::from(h).join(rest)),
        Err(_) => path.clone(),
    };
    let fail = |e: std::io::Error| trf(format!("Kunde inte spara {}: {e}", path.display()));
    if path.exists() {
        return Err(trf(format!("{} finns redan.", path.display())));
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("csv") => std::fs::write(&path, ap::csv(plan)).map_err(fail)?,
        Some("html" | "htm") => {
            let extra = crate::report::Extra {
                nets: true,
                weak_points: false,
            };
            crate::report::write_with(&plan.result, &path, None, None, extra)
                .map_err(|e| trl(&format!("{e:#}")).into_owned())?;
        }
        _ => return Err(tr("Filen ska sluta på .csv eller .html.").into()),
    }
    Ok(trf(format!("Sparade {}.", path.display())))
}
