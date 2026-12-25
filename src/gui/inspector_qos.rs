//! QoS på ett gränssnitt i inspektorn: klasserna, villkoren och räknarna i det
//! byggda nätet.

use crate::i18n::{tr, trf};
use eframe::egui::{self, RichText};

use super::{InspectorAction, InspectorInfo};
use crate::model::{Iface, Placement};
use crate::qos::{self, Qos, QosClass, QosMatch, QosProto};

/// Ett kbit/s-värde; 0 visas som `zero`.
fn kbit(ui: &mut egui::Ui, v: &mut u32, zero: &'static str) {
    ui.add(
        egui::DragValue::new(v)
            .range(0..=crate::netem::RATE_MAX)
            .speed(50.0)
            .custom_formatter(move |n, _| {
                if n == 0.0 {
                    tr(zero).to_string()
                } else {
                    format!("{n} kbit/s")
                }
            })
            .custom_parser(|s| s.split_whitespace().next()?.parse().ok()),
    );
}

/// Ett valfritt DSCP-värde: kryssruta och tal.
fn dscp(ui: &mut egui::Ui, v: &mut Option<u8>) {
    ui.horizontal(|ui| {
        let mut on = v.is_some();
        if ui.checkbox(&mut on, "").changed() {
            *v = on.then_some(46);
        }
        if let Some(d) = v {
            ui.add(egui::DragValue::new(d).range(0..=63))
                .on_hover_text(tr("46 = EF (tal), 34 = AF41 (video), 8 = CS1 (bakgrund)"));
        }
    });
}

fn match_fields(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug, m: &mut QosMatch) {
    let salt = egui::IdSalt::new(key);
    egui::Grid::new(salt)
        .num_columns(2)
        .spacing([4.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Protokoll"));
            egui::ComboBox::from_id_salt(("qos_proto", salt))
                .selected_text(tr(m.proto.label()))
                .show_ui(ui, |ui| {
                    for p in [QosProto::Any, QosProto::Tcp, QosProto::Udp, QosProto::Icmp] {
                        ui.selectable_value(&mut m.proto, p, tr(p.label()));
                    }
                });
            ui.end_row();
            ui.label(tr("Port"));
            ui.add(egui::DragValue::new(&mut m.port).custom_formatter(|n, _| {
                if n == 0.0 {
                    tr("alla").into()
                } else {
                    format!("{n}")
                }
            }));
            ui.end_row();
            ui.label(tr("Källa"));
            ui.add(
                egui::TextEdit::singleline(&mut m.source)
                    .desired_width(130.0)
                    .hint_text(tr("alla")),
            );
            ui.end_row();
            ui.label(tr("Mål"));
            ui.add(
                egui::TextEdit::singleline(&mut m.destination)
                    .desired_width(130.0)
                    .hint_text(tr("alla")),
            );
            ui.end_row();
            ui.label(tr("DSCP"));
            dscp(ui, &mut m.dscp);
            ui.end_row();
        });
    if let Some(p) = m.problem() {
        ui.weak(trf(format!("Byggs inte: {p}.")));
    }
}

fn class_fields(ui: &mut egui::Ui, i: usize, c: &mut QosClass) {
    egui::Grid::new(("qos_class", i))
        .num_columns(2)
        .spacing([4.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Namn"));
            ui.add(egui::TextEdit::singleline(&mut c.name).desired_width(130.0));
            ui.end_row();
            ui.label(tr("Garanterat"));
            kbit(ui, &mut c.min_kbit, "inget");
            ui.end_row();
            ui.label(tr("Högst"));
            kbit(ui, &mut c.max_kbit, tr("hela länken"));
            ui.end_row();
            ui.label(tr("Prioritet"));
            ui.add(egui::DragValue::new(&mut c.priority).range(0..=qos::PRIO_MAX))
                .on_hover_text(tr("0 går först, 7 sist"));
            ui.end_row();
            ui.label(tr("Märk DSCP"));
            dscp(ui, &mut c.set_dscp);
            ui.end_row();
        });
    let mut remove = None;
    for (j, m) in c.matches.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.weak(trf(format!("Villkor {}", j + 1)));
            if ui.small_button(tr("Ta bort")).clicked() {
                remove = Some(j);
            }
        });
        match_fields(ui, ("qos_match", i, j), m);
    }
    if let Some(j) = remove {
        c.matches.remove(j);
    }
    if c.matches.is_empty() {
        ui.weak(tr("Inga villkor: standardklassen för övrig trafik."));
    }
    if c.matches.len() < qos::MATCHES_MAX && ui.button(tr("Lägg till villkor")).clicked() {
        c.matches.push(QosMatch {
            proto: QosProto::Udp,
            port: 5004,
            ..QosMatch::default()
        });
    }
}

/// Redigerar `iface.qos`.
pub(super) fn qos_fields(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug, iface: &mut Iface) {
    let count = iface.qos.as_ref().map_or(0, |q| q.classes.len());
    let title = if count == 0 {
        tr("QoS").to_string()
    } else {
        trf(format!("QoS ({count} klasser)"))
    };
    // Id:t måste skilja gränssnitten åt även inuti rutan.
    let id = egui::IdSalt::new(("qos", key));
    egui::CollapsingHeader::new(title)
        .id_salt(id)
        .show(ui, |ui| ui.push_id(id, |ui| class_list(ui, iface)));
}

/// Hastigheten och klasserna.
fn class_list(ui: &mut egui::Ui, iface: &mut Iface) {
    let mut q = iface.qos.clone().unwrap_or_default();
    ui.weak(tr("Gäller det som skickas ut här."));
    ui.horizontal(|ui| {
        ui.label(tr("Hastighet"));
        kbit(ui, &mut q.rate_kbit, "kabelns");
    });
    let mut remove = None;
    for (i, c) in q.classes.iter_mut().enumerate() {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(RichText::new(trf(format!("Klass {}", i + 1))).strong());
            if ui.small_button(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
        ui.push_id(i, |ui| class_fields(ui, i, c));
    }
    if let Some(i) = remove {
        q.classes.remove(i);
    }
    if q.classes.len() < qos::CLASSES_MAX && ui.button(tr("Lägg till klass")).clicked() {
        q.classes.push(QosClass {
            name: format!("klass {}", q.classes.len() + 1),
            ..QosClass::default()
        });
    }
    for p in q.problems() {
        ui.weak(trf(format!("Fel: {p}.")));
    }
    let new: Option<Qos> = (!q.is_empty()).then_some(q);
    if new != iface.qos {
        iface.qos = new;
    }
}

/// Byte och tappade paket per klass just nu.
pub(super) fn qos_status(
    ui: &mut egui::Ui,
    iface: &Iface,
    place: Option<&Placement>,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let (true, Some(q), Some(p)) = (info.applied, iface.qos.as_ref(), place) else {
        return;
    };
    let Some(ns) = p.ns.as_deref() else { return };
    let key = format!("qos:{ns}:{}", p.ifname);
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv: qos::show_argv(ns, &p.ifname),
        every_ms: 2_000,
    });
    ui.label(RichText::new(tr("QoS just nu")).italics());
    let stats = match info.reads.get(&key) {
        None => return drop(ui.weak(tr("läser ..."))),
        Some(o) if o.error.is_some() => return drop(ui.weak(tr("gick inte att läsa"))),
        Some(o) => qos::parse_stats(&o.text),
    };
    if stats.is_empty() {
        ui.weak(tr("ingen QoS-kö"));
        return;
    }
    egui::Grid::new(("qos_stats", ns, &p.ifname))
        .num_columns(3)
        .spacing([8.0, 2.0])
        .show(ui, |ui| {
            ui.weak(tr("Klass"));
            ui.weak(tr("Byte"));
            ui.weak(tr("Tappade"));
            ui.end_row();
            for s in stats {
                ui.label(q.class_name(s.id).unwrap_or("?"));
                ui.label(s.bytes.to_string());
                ui.label(s.dropped.to_string());
                ui.end_row();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// egui skriver ut en varning i ritningen när två fält delar id. Då öppnas
    /// till exempel alla rullistor samtidigt.
    #[test]
    fn alla_falt_har_eget_id() {
        let class = QosClass {
            matches: vec![QosMatch::default(); 3],
            ..QosClass::default()
        };
        let mut iface = Iface {
            qos: Some(Qos {
                classes: vec![class.clone(), class],
                ..Qos::default()
            }),
            ..Iface::default()
        };
        let texts = super::super::tests::drawn(&mut |ui| class_list(ui, &mut iface));
        assert!(texts.contains("Villkor 3"));
        assert!(!texts.contains("use of widget ID"));
    }
}
