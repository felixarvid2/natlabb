//! Egenskapspanelen för IoT-enheterna och MQTT-mäklaren (`crate::iot`).

use super::*;
use crate::i18n::{tr, trf};
use crate::iot::{self, IotKind, MqttAccess, MqttAcl, MqttRule, RuleOp};
use crate::model::{Account, ServiceKind};

/// Enhetens inställningar. `brokers` är ritningens mäklare.
pub(super) fn device_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    brokers: &[String],
    actions: &mut Vec<InspectorAction>,
) {
    let Some(c) = &mut n.ns.iot else { return };
    heading(ui, tr("IoT-enhet"));
    egui::Grid::new(("iot_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Slag"));
            let kinds: &[IotKind] = if c.kind.is_sensor() {
                &IotKind::SENSORS
            } else {
                &IotKind::ACTUATORS
            };
            egui::ComboBox::from_id_salt(("iot_kind", id))
                .width(145.0)
                .selected_text(tr(c.kind.label()))
                .show_ui(ui, |ui| {
                    for k in kinds {
                        ui.selectable_value(&mut c.kind, *k, tr(k.label()));
                    }
                });
            ui.end_row();
            ui.label(tr("Mäklare"));
            egui::ComboBox::from_id_salt(("iot_broker", id))
                .width(145.0)
                .selected_text(if c.broker.is_empty() {
                    tr("ritningens mäklare").to_string()
                } else {
                    c.broker.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut c.broker, String::new(), tr("ritningens mäklare"));
                    for b in brokers {
                        ui.selectable_value(&mut c.broker, b.clone(), b);
                    }
                });
            ui.end_row();
            ui.label(tr("Användare"));
            ui.add(
                egui::TextEdit::singleline(&mut c.user)
                    .desired_width(145.0)
                    .char_limit(32)
                    .hint_text(tr("anonym")),
            );
            ui.end_row();
            ui.label(tr("Lösenord"));
            ui.add(
                egui::TextEdit::singleline(&mut c.password)
                    .desired_width(145.0)
                    .char_limit(64)
                    .password(true)
                    .hint_text("natlabb"),
            );
            ui.end_row();
            ui.label(tr("Ämne"));
            ui.add(
                egui::TextEdit::singleline(&mut c.topic)
                    .desired_width(145.0)
                    .char_limit(100),
            )
            .on_hover_text(tr("Tomt ger iot/ och enhetens namn."));
            ui.end_row();
            if c.kind.is_sensor() {
                ui.label(tr("Intervall (s)"));
                ui.add(egui::DragValue::new(&mut c.interval).range(0..=iot::INTERVAL_MAX))
                    .on_hover_text(tr("0 ger 5 sekunder."));
                ui.end_row();
            }
        });
    if ui
        .button(tr("Visa IoT..."))
        .on_hover_text(tr("Öppnar fönstret IoT."))
        .clicked()
    {
        actions.push(InspectorAction::OpenIot);
    }
}

fn choose(ui: &mut egui::Ui, salt: (&str, NodeId, usize), value: &mut String, list: &[String]) {
    egui::ComboBox::from_id_salt(salt)
        .width(110.0)
        .selected_text(value.clone())
        .show_ui(ui, |ui| {
            for v in list {
                ui.selectable_value(value, v.clone(), v);
            }
        });
}

/// Mäklarens användare, ACL och regler. `sensors` är sensorernas namn och
/// `actuators` styrdonens, med kommandona.
pub(super) fn broker_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    sensors: &[String],
    actuators: &[(String, IotKind)],
) {
    let Some(s) = n.ns.services.iter_mut().find(|s| s.kind == ServiceKind::Mqtt) else {
        return;
    };
    heading(ui, tr("MQTT-mäklare"));
    ui.checkbox(&mut s.mqtt_anonymous, tr("Tillåt anonyma"));

    ui.label(RichText::new(tr("Användare")).strong());
    let mut remove = None;
    for (i, a) in s.accounts.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut a.name)
                    .desired_width(90.0)
                    .char_limit(32),
            );
            ui.add(
                egui::TextEdit::singleline(&mut a.password)
                    .desired_width(90.0)
                    .char_limit(64)
                    .password(true)
                    .hint_text("natlabb"),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        s.accounts.remove(i);
    }
    if ui.button(tr("Lägg till användare")).clicked() {
        s.accounts.push(Account {
            name: format!("enhet{}", s.accounts.len() + 1),
            ..Account::default()
        });
    }

    ui.add_space(4.0);
    ui.label(RichText::new(tr("ACL")).strong());
    ui.weak(tr("Utan rader får alla inloggade läsa och skriva allt."));
    let mut remove = None;
    for (i, a) in s.mqtt_acl.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut a.user)
                    .desired_width(70.0)
                    .hint_text(tr("anonym")),
            );
            ui.add(egui::TextEdit::singleline(&mut a.topic).desired_width(110.0));
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
        egui::ComboBox::from_id_salt(("acl_access", id, i))
            .width(145.0)
            .selected_text(tr(a.access.label()))
            .show_ui(ui, |ui| {
                for x in MqttAccess::ALL {
                    ui.selectable_value(&mut a.access, x, tr(x.label()));
                }
            });
    }
    if let Some(i) = remove {
        s.mqtt_acl.remove(i);
    }
    if ui.button(tr("Lägg till ACL-rad")).clicked() {
        s.mqtt_acl.push(MqttAcl {
            topic: "iot/#".into(),
            ..MqttAcl::default()
        });
    }

    ui.add_space(4.0);
    ui.label(RichText::new(tr("Regler")).strong());
    let names: Vec<String> = actuators.iter().map(|a| a.0.clone()).collect();
    let mut remove = None;
    for (i, r) in s.mqtt_rules.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label(tr("När"));
            choose(ui, ("rule_sensor", id, i), &mut r.sensor, sensors);
            if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt(("rule_op", id, i))
                .width(35.0)
                .selected_text(r.op.label())
                .show_ui(ui, |ui| {
                    for op in RuleOp::ALL {
                        ui.selectable_value(&mut r.op, op, op.label());
                    }
                });
            ui.add(egui::TextEdit::singleline(&mut r.value).desired_width(60.0));
        });
        ui.horizontal(|ui| {
            ui.label(tr("skicka"));
            choose(ui, ("rule_device", id, i), &mut r.device, &names);
        });
        let commands: Vec<String> = actuators
            .iter()
            .find(|a| a.0 == r.device)
            .map(|a| a.1.commands().map(String::from).to_vec())
            .unwrap_or_default();
        choose(ui, ("rule_command", id, i), &mut r.command, &commands);
    }
    if let Some(i) = remove {
        s.mqtt_rules.remove(i);
    }
    if ui
        .add_enabled(
            !sensors.is_empty() && !actuators.is_empty(),
            egui::Button::new(tr("Lägg till regel")),
        )
        .clicked()
    {
        let (device, kind) = actuators[0].clone();
        s.mqtt_rules.push(MqttRule {
            sensor: sensors[0].clone(),
            op: RuleOp::Over,
            value: "0".into(),
            device,
            command: kind.commands()[1].into(),
        });
    }
    ui.weak(trf(format!(
        "Regler körs hos mäklaren. Utan TLS är porten {}, med TLS {}.",
        iot::PORT,
        iot::TLS_PORT
    )));
}
