//! Egenskapspanelen för SIEM:et: samla loggarna från alla enheter, och
//! reglerna.

use super::*;
use crate::i18n::{tr, trf};
use crate::siem::event::{Kind, Severity};
use crate::siem::{self, Rule, RuleType};

fn combo<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    salt: (&str, usize),
    value: &mut T,
    all: &[T],
    label: fn(T) -> &'static str,
) {
    egui::ComboBox::from_id_salt(salt)
        .width(130.0)
        .selected_text(tr(label(*value)))
        .show_ui(ui, |ui| {
            for &v in all {
                ui.selectable_value(value, v, tr(label(v)));
            }
        });
}

fn number(ui: &mut egui::Ui, value: &mut u32, max: u32, label: &str) {
    ui.horizontal(|ui| {
        ui.add(egui::DragValue::new(value).range(1..=max));
        ui.label(label);
    });
}

fn rule_fields(ui: &mut egui::Ui, i: usize, r: &mut Rule) {
    ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(140.0));
    let mut on = !r.off;
    ui.checkbox(&mut on, tr("På"));
    r.off = !on;
    combo(ui, ("siem_rule", i), &mut r.rule, &RuleType::ALL, RuleType::label);
    if matches!(
        r.rule,
        RuleType::Threshold | RuleType::Sequence | RuleType::FirstSeen
    ) {
        combo(ui, ("siem_on", i), &mut r.on, &Kind::ALL, Kind::label);
    }
    if r.rule == RuleType::Sequence {
        ui.label(tr("följt av"));
        combo(ui, ("siem_then", i), &mut r.then, &Kind::ALL, Kind::label);
        ui.checkbox(&mut r.any_order, tr("valfri ordning"));
    }
    if matches!(r.rule, RuleType::Threshold | RuleType::Sequence) {
        number(ui, &mut r.count, siem::rules::COUNT_MAX, tr("gånger"));
    }
    if r.rule == RuleType::Threshold {
        ui.checkbox(&mut r.ports, tr("olika portar"));
    }
    if r.rule == RuleType::Outflow {
        r.megabytes = r.megabytes.max(1);
        number(ui, &mut r.megabytes, siem::rules::MEGABYTES_MAX, "MB");
        ui.weak(tr("Kräver en flödesinsamlare."));
    }
    number(ui, &mut r.seconds, siem::rules::SECONDS_MAX, tr("sekunder"));
    combo(
        ui,
        ("siem_sev", i),
        &mut r.severity,
        &Severity::ALL,
        Severity::label,
    );
}

pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(index) = topo
        .node(id)
        .and_then(|n| n.ns.services.iter().position(siem::is_siem))
    else {
        return;
    };
    heading(ui, "SIEM");
    if ui.button(tr("Öppna SIEM")).clicked() {
        actions.push(InspectorAction::OpenSiem);
    }
    let changes = siem::collect_all(topo, id);
    if changes.is_empty() {
        ui.weak(tr("Alla enheter som kan logga skickar hit."));
    } else {
        egui::CollapsingHeader::new(trf(format!("Ändringar: {} enheter", changes.len())))
            .id_salt(("siem_changes", id))
            .show(ui, |ui| {
                for c in &changes {
                    let old = if c.old.is_empty() { "-" } else { c.old.as_str() };
                    ui.label(trf(format!("{}: loggserver {old} blir {}", c.name, c.new)));
                }
            });
        if ui
            .button(tr("Samla från alla"))
            .on_hover_text(tr("Ställer in loggservern på alla enheter som kan logga"))
            .clicked()
        {
            siem::apply(topo, &changes);
        }
    }
    let Some(s) = topo.node_mut(id).and_then(|n| n.ns.services.get_mut(index)) else {
        return;
    };
    egui::CollapsingHeader::new(tr("Regler"))
        .id_salt(("siem_rules", id))
        .show(ui, |ui| {
            let before = siem::rules_of(s);
            let mut rules = before.clone();
            let mut remove = None;
            for (i, r) in rules.iter_mut().enumerate() {
                ui.group(|ui| {
                    rule_fields(ui, i, r);
                    if ui.small_button(tr("Ta bort")).clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                rules.remove(i);
            }
            if rules.len() < siem::rules::RULES_MAX && ui.button(tr("+ Lägg till regel")).clicked() {
                rules.push(Rule {
                    name: trf(format!("Regel {}", rules.len() + 1)),
                    ..Rule::default()
                });
            }
            if rules != before {
                s.siem_rules = rules;
            }
            if !s.siem_rules.is_empty() && ui.button(tr("Återställ förvalda regler")).clicked() {
                s.siem_rules.clear();
            }
        });
}
