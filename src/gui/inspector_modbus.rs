//! Egenskapspanelen för zonen, styrenheten, operatörspanelen och
//! Modbusfiltret (`crate::modbus`).

use super::*;
use crate::i18n::{tr, trf};
use crate::modbus::zones::Zone;
use crate::modbus::{self, FilterConfig, FilterRule, FilterTarget, HmiConfig, PlcConfig, ProcessKind};

/// `plcs` och `filters` är ritningens styrenheter och enheter med filter.
pub(super) fn section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    plcs: &[String],
    filters: &[String],
    actions: &mut Vec<InspectorAction>,
) {
    // Avsnittet är hopfällt för enheter utan något med styrnätet.
    let used = modbus::on_node(n) || n.ns.purdue.is_some();
    egui::CollapsingHeader::new(tr("Industrinät"))
        .id_salt(("modbus", id))
        .default_open(used)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Zon"));
                egui::ComboBox::from_id_salt(("zone", id))
                    .width(145.0)
                    .selected_text(n.ns.purdue.map_or(tr("ingen"), |z| tr(z.label())))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut n.ns.purdue, None, tr("ingen"));
                        for z in Zone::ALL {
                            ui.selectable_value(&mut n.ns.purdue, Some(z), tr(z.label()));
                        }
                    });
            });
            if n.kind == NodeKind::Pc {
                plc(ui, n, id);
                hmi(ui, n, id, plcs, filters);
            }
            if matches!(n.kind, NodeKind::Pc | NodeKind::Router) {
                filter(ui, n, id, plcs);
            }
            if modbus::on_node(n) && ui.button(tr("Visa industrinätet...")).clicked() {
                actions.push(InspectorAction::OpenModbus);
            }
        });
}

fn plc(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    let mut on = n.ns.plc.is_some();
    if ui.checkbox(&mut on, tr("Styrenhet (PLC)")).changed() {
        n.ns.plc = on.then(PlcConfig::default);
    }
    let Some(c) = &mut n.ns.plc else { return };
    egui::Grid::new(("plc_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Process"));
            egui::ComboBox::from_id_salt(("plc_process", id))
                .width(145.0)
                .selected_text(tr(c.process.label()))
                .show_ui(ui, |ui| {
                    for k in ProcessKind::ALL {
                        ui.selectable_value(&mut c.process, k, tr(k.label()));
                    }
                });
            ui.end_row();
            ui.label(tr("TCP-port"));
            ui.add(egui::DragValue::new(&mut c.port))
                .on_hover_text(tr("0 ger port 502."));
            ui.end_row();
            ui.label(tr("Unit id"));
            ui.add(egui::DragValue::new(&mut c.unit).range(0..=247))
                .on_hover_text(tr("0 ger unit id 1."));
            ui.end_row();
        });
}

fn hmi(ui: &mut egui::Ui, n: &mut Node, id: NodeId, plcs: &[String], filters: &[String]) {
    let mut on = n.ns.hmi.is_some();
    if ui.checkbox(&mut on, tr("Operatörspanel (HMI)")).changed() {
        n.ns.hmi = on.then(HmiConfig::default);
    }
    let Some(c) = &mut n.ns.hmi else { return };
    egui::Grid::new(("hmi_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Genom filter"));
            egui::ComboBox::from_id_salt(("hmi_via", id))
                .width(145.0)
                .selected_text(if c.via.is_empty() {
                    tr("direkt").to_string()
                } else {
                    c.via.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut c.via, String::new(), tr("direkt"));
                    for f in filters {
                        ui.selectable_value(&mut c.via, f.clone(), f);
                    }
                });
            ui.end_row();
            ui.label(tr("Intervall (s)"));
            ui.add(egui::DragValue::new(&mut c.interval).range(0..=modbus::INTERVAL_MAX))
                .on_hover_text(tr("0 ger 2 sekunder."));
            ui.end_row();
        });
    ui.weak(tr("Läser (inget valt = alla):"));
    for p in plcs {
        let mut wanted = c.plcs.contains(p);
        if ui.checkbox(&mut wanted, p).changed() {
            if wanted {
                c.plcs.push(p.clone());
            } else {
                c.plcs.retain(|x| x != p);
            }
        }
    }
}

fn filter(ui: &mut egui::Ui, n: &mut Node, id: NodeId, plcs: &[String]) {
    let mut on = n.ns.modbus_filter.is_some();
    if ui.checkbox(&mut on, tr("Modbusfilter")).changed() {
        n.ns.modbus_filter = on.then(FilterConfig::default);
    }
    let Some(f) = &mut n.ns.modbus_filter else {
        return;
    };
    ui.label(RichText::new(tr("Portar")).strong());
    let mut remove = None;
    for (i, x) in f.targets.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut x.port).range(1..=u16::MAX));
            egui::ComboBox::from_id_salt(("filter_plc", id, i))
                .width(100.0)
                .selected_text(x.plc.clone())
                .show_ui(ui, |ui| {
                    for p in plcs {
                        ui.selectable_value(&mut x.plc, p.clone(), p);
                    }
                });
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        f.targets.remove(i);
    }
    if ui
        .add_enabled(!plcs.is_empty(), egui::Button::new(tr("Lägg till port")))
        .clicked()
    {
        let port = f
            .targets
            .iter()
            .map(|x| x.port)
            .max()
            .map_or(modbus::PORT, |p| p.saturating_add(1));
        f.targets.push(FilterTarget {
            port,
            plc: plcs[0].clone(),
        });
    }
    ui.label(RichText::new(tr("Regler")).strong());
    ui.weak(tr("Passar ingen regel släpps läsning och skrivning nekas."));
    let mut remove = None;
    for (i, r) in f.rules.iter_mut().enumerate() {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(trf(format!("Regel {}", i + 1)));
            egui::ComboBox::from_id_salt(("filter_allow", id, i))
                .width(70.0)
                .selected_text(if r.allow { tr("släpp") } else { tr("neka") })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut r.allow, true, tr("släpp"));
                    ui.selectable_value(&mut r.allow, false, tr("neka"));
                });
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
        ui.add(
            egui::TextEdit::singleline(&mut r.source)
                .desired_width(145.0)
                .char_limit(18)
                .hint_text(tr("alla källor")),
        );
        ui.horizontal(|ui| {
            ui.label(tr("Unit id"));
            ui.add(egui::DragValue::new(&mut r.unit).range(0..=247))
                .on_hover_text(tr("0 = alla."));
        });
        ui.weak(tr("Funktionskoder (inga = alla):"));
        for row in [[1u8, 2, 3, 4], [5, 6, 15, 16]] {
            ui.horizontal(|ui| {
                for code in row {
                    let mut wanted = r.functions.contains(&code);
                    if ui.checkbox(&mut wanted, code.to_string()).changed() {
                        if wanted {
                            r.functions.push(code);
                            r.functions.sort_unstable();
                        } else {
                            r.functions.retain(|x| *x != code);
                        }
                    }
                }
            });
        }
        ui.horizontal(|ui| {
            ui.label(tr("Register"));
            ui.add(egui::DragValue::new(&mut r.first));
            ui.label("-");
            let mut last = r.last.unwrap_or(u16::MAX);
            if ui.add(egui::DragValue::new(&mut last)).changed() {
                r.last = (last != u16::MAX).then_some(last);
            }
        });
    }
    if let Some(i) = remove {
        f.rules.remove(i);
    }
    if ui.button(tr("Lägg till regel")).clicked() {
        f.rules.push(FilterRule {
            allow: true,
            ..FilterRule::default()
        });
    }
}
