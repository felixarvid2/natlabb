//! Gästportalen i egenskapspanelen: vilka gränssnitt som har portal, hur
//! gästen loggar in, texten, koderna och undantagen.

use super::*;
use crate::gastportal::{self, Account, Method, Portal};
use crate::i18n::{tr, trf, trl};

/// Sektionen för en router.
pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo
        .node(id)
        .filter(|n| n.kind == NodeKind::Router && n.creates_netns())
    else {
        return;
    };
    let ifaces: Vec<String> = gastportal::ifaces(topo, n).into_iter().map(|x| x.0).collect();
    let wan = n.ns.nat_iface.trim().to_string();
    heading(ui, tr("Gästportal"));
    let Some(n) = topo.node_mut(id) else { return };
    let mut remove = None;
    for (i, p) in n.ns.portals.iter_mut().enumerate() {
        ui.push_id(("portal", id, i), |ui| {
            portal_fields(ui, p, &ifaces);
            if ui.button(tr("Ta bort portalen")).clicked() {
                remove = Some(i);
            }
        });
        ui.separator();
    }
    if let Some(i) = remove {
        n.ns.portals.remove(i);
    }
    // Ett nytt gränssnitt: inte WAN och inte ett som redan har en portal.
    let free = ifaces
        .iter()
        .rev()
        .find(|i| **i != wan && n.ns.portals.iter().all(|p| p.iface != **i));
    if let Some(free) = free
        && n.ns.portals.len() < gastportal::MAX_PORTALS
        && ui
            .button(tr("+ Gästportal"))
            .on_hover_text(tr(
                "Gäster på gränssnittet får adress och DNS men kommer ingenstans förrän de har loggat in på en webbsida.",
            ))
            .clicked()
    {
        n.ns.portals.push(Portal {
            iface: free.clone(),
            ..Portal::default()
        });
        n.ns.forwarding = true;
    }
    if !n.ns.portals.is_empty() && ui.button(tr("Inloggade gäster")).clicked() {
        actions.push(InspectorAction::OpenPortal);
    }
}

fn portal_fields(ui: &mut egui::Ui, p: &mut Portal, ifaces: &[String]) {
    egui::Grid::new("portal_grid")
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Gränssnitt"));
            dev_combo(ui, "portal_dev", &mut p.iface, ifaces, 90.0);
            ui.end_row();
            ui.label(tr("Sätt"));
            egui::ComboBox::from_id_salt("portal_method")
                .width(120.0)
                .selected_text(trl(p.method.label()).into_owned())
                .show_ui(ui, |ui| {
                    for m in Method::ALL {
                        ui.selectable_value(&mut p.method, m, trl(m.label()).into_owned());
                    }
                });
            ui.end_row();
            ui.label(tr("Rubrik"));
            ui.add(
                egui::TextEdit::singleline(&mut p.title)
                    .desired_width(145.0)
                    .char_limit(gastportal::MAX_TITLE)
                    .hint_text(tr("Gästnätet")),
            );
            ui.end_row();
            ui.label(tr("Tid"));
            let mut minutes = p.minutes();
            if ui
                .add(
                    egui::DragValue::new(&mut minutes)
                        .range(1..=gastportal::MAX_MINUTES)
                        .suffix(" min"),
                )
                .changed()
            {
                p.minutes = minutes;
            }
            ui.end_row();
            ui.label(tr("Flest gäster"));
            ui.add(egui::DragValue::new(&mut p.max_guests).range(0..=10_000))
                .on_hover_text(tr("0 = inget tak"));
            ui.end_row();
        });
    ui.label(tr("Villkor"));
    ui.add(
        egui::TextEdit::multiline(&mut p.terms)
            .desired_width(145.0)
            .desired_rows(3)
            .char_limit(gastportal::MAX_TEXT)
            .hint_text(tr("Standardtexten")),
    );
    match p.method {
        Method::Terms => {}
        Method::Code => codes(ui, p),
        Method::Account => accounts(ui, p),
    }
    ui.label(tr("Nås utan inloggning"));
    list_field(ui, "portal_open", &mut p.open, "203.0.113.5");
    ui.checkbox(&mut p.local, tr("Även lokala nät")).on_hover_text(tr(
        "Annars når en inloggad gäst bara adresser utanför de privata näten, till exempel inte kontoret.",
    ));
}

/// En kommaseparerad lista som behåller det man skriver medan fältet har fokus.
fn list_field(ui: &mut egui::Ui, salt: &str, list: &mut Vec<String>, hint: &str) {
    let key = ui.scope_id().with(salt);
    let mut text = ui
        .data_mut(|d| d.get_temp::<String>(key))
        .unwrap_or_else(|| list.join(", "));
    let r = ui.add(
        egui::TextEdit::singleline(&mut text)
            .desired_width(145.0)
            .hint_text(hint),
    );
    if r.changed() {
        *list = text
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(String::from)
            .collect();
    }
    if r.has_focus() {
        ui.data_mut(|d| d.insert_temp(key, text));
    } else {
        ui.data_mut(|d| d.remove::<String>(key));
    }
}

fn codes(ui: &mut egui::Ui, p: &mut Portal) {
    ui.label(trf(format!("Besökskoder: {}", p.codes.len())));
    let mut remove = None;
    egui::ScrollArea::vertical()
        .id_salt("portal_codes")
        .max_height(110.0)
        .show(ui, |ui| {
            for (i, c) in p.codes.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut c.code).desired_width(80.0));
                    ui.checkbox(&mut c.single, tr("en gång"));
                    if ui.small_button("x").on_hover_text(tr("Ta bort koden")).clicked() {
                        remove = Some(i);
                    }
                });
                if !c.until.is_empty() {
                    ui.weak(trf(format!("gäller till {}", c.until)));
                }
            }
        });
    if let Some(i) = remove {
        p.codes.remove(i);
    }
    let key = ui.scope_id().with("portal_new_codes");
    let (mut single, mut until) = ui
        .data_mut(|d| d.get_temp::<(bool, String)>(key))
        .unwrap_or_default();
    ui.checkbox(&mut single, tr("Engångskoder"));
    ui.horizontal(|ui| {
        ui.label(tr("Till"));
        ui.add(
            egui::TextEdit::singleline(&mut until)
                .desired_width(110.0)
                .hint_text(tr("ÅÅÅÅ-MM-DD")),
        );
    });
    if ui.button(tr("Skapa 5 koder")).clicked() && p.codes.len() + 5 <= gastportal::MAX_CODES {
        let date = if gastportal::date_ok(until.trim()) {
            until.trim().to_string()
        } else {
            String::new()
        };
        p.codes.extend((0..5).map(|_| gastportal::Code {
            code: gastportal::new_code(),
            single,
            until: date.clone(),
        }));
    }
    ui.data_mut(|d| d.insert_temp(key, (single, until)));
}

fn accounts(ui: &mut egui::Ui, p: &mut Portal) {
    let mut remove = None;
    for (i, a) in p.accounts.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut a.user)
                    .desired_width(60.0)
                    .hint_text(tr("namn")),
            );
            ui.add(
                egui::TextEdit::singleline(&mut a.password)
                    .desired_width(60.0)
                    .password(true)
                    .hint_text(tr("lösenord")),
            );
            if ui.small_button("x").on_hover_text(tr("Ta bort kontot")).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        p.accounts.remove(i);
    }
    if p.accounts.len() < gastportal::MAX_ACCOUNTS && ui.button(tr("+ Konto")).clicked() {
        p.accounts.push(Account::default());
    }
}
