//! Egenskapspanelen för tid, loggar och övervakning: fälten och livevisningen
//! för tidsservern och tidssynken (`crate::ntp`).

use super::*;
use crate::ntp;

/// En redigerbar lista med en rad per värde. `add` är knappens text.
fn list_edit(ui: &mut egui::Ui, list: &mut Vec<String>, hint: &str, add: &str) {
    let mut del = None;
    for (i, v) in list.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(v).desired_width(150.0).hint_text(hint));
            if ui.small_button("×").on_hover_text("Ta bort raden").clicked() {
                del = Some(i);
            }
        });
    }
    if let Some(i) = del {
        list.remove(i);
    }
    if ui.button(add).clicked() {
        list.push(String::new());
    }
}

/// Fälten för en tidsserver.
pub(super) fn ntp_fields(ui: &mut egui::Ui, s: &mut Service) {
    ui.add_space(4.0);
    ui.label(RichText::new("Tillåtna nät").strong());
    ui.weak("Nät som får fråga tidsservern, t.ex. 10.0.0.0/24. Utan nät får alla fråga.");
    list_edit(ui, &mut s.allowed_networks, "10.0.0.0/24", "+ Lägg till nät");
    ui.weak("Tidsservern ändrar aldrig datorns klocka.");
}

/// Källorna och den uppmätta skillnaden hos en `chronyd` i katalogen `dir`.
fn chrony_live(
    ui: &mut egui::Ui,
    key: &str,
    ns: &str,
    dir: &str,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    if !info.applied {
        ui.weak("Bygg nätet för att se tidssynken.");
        return;
    }
    for query in ntp::QUERIES {
        let k = format!("ntp-{query}:{key}");
        want(actions, k.clone(), ntp::show_argv(ns, dir, query), 2_000);
        let Some(o) = info.reads.get(&k) else {
            ui.weak("Läser av...");
            continue;
        };
        if o.error.is_some() {
            ui.weak("chronyd svarar inte.");
            continue;
        }
        if query == "tracking" {
            for line in ntp::tracking_lines(&o.text) {
                ui.label(line);
            }
        } else {
            match ntp::selected_source(&o.text) {
                Some(a) => ui.label(format!("Vald källa: {a}")),
                None => ui.weak("Ingen vald källa än."),
            };
            egui::CollapsingHeader::new("chronyc sources")
                .id_salt(("ntp_sources", key))
                .show(ui, |ui| ui.label(mono(o.text.clone())));
        }
    }
}

/// Liveinfon för en tidsserver (tjänst nummer `i`).
pub(super) fn ntp_live(
    ui: &mut egui::Ui,
    node: &str,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let dir = services::paths(node, i).dir;
    chrony_live(ui, &format!("{node}:{i}"), node, &dir, info, actions);
}

/// Nodens egna klientinställningar: tidssynk.
pub(in crate::gui) fn client_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let id = n.id;
    egui::CollapsingHeader::new("Tidssynk")
        .id_salt(("ntp_client", id))
        .default_open(!n.ns.ntp_servers.is_empty())
        .show(ui, |ui| {
            ui.weak("Tidsservrar (IPv4) som enheten synkar mot. Klockan ändras aldrig.");
            list_edit(ui, &mut n.ns.ntp_servers, "10.0.0.1", "+ Lägg till tidsserver");
            if ntp::has_client(n) {
                let dir = ntp::client_dir(&n.name);
                chrony_live(ui, &format!("{id:?}"), &n.name, &dir, info, actions);
            }
        });
}
