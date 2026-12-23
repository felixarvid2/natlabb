//! Egenskapspanelen för tid, loggar och övervakning: fälten och livevisningen
//! för tidsservern och tidssynken (`crate::ntp`).

use super::*;
use crate::{ntp, syslog};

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

/// Loggservern har inga egna inställningar.
pub(super) fn syslog_fields(ui: &mut egui::Ui) {
    ui.add_space(4.0);
    ui.weak("Tar emot på UDP och TCP 514. Ange serverns adress under Loggar på de andra enheterna.");
}

/// Serverns samlade logg, med filter på nod. Texten kommer från andra noder
/// och visas rensad (`syslog::parse_log`).
pub(super) fn syslog_live(
    ui: &mut egui::Ui,
    node: &str,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.label(RichText::new("Mottagna loggar").strong());
    if !info.applied {
        ui.weak("Bygg nätet för att se loggarna.");
        return;
    }
    let key = format!("syslog:{node}:{i}");
    let argv = ["tail", "-n", "200", &syslog::log_file(node, i)].map(String::from);
    want(actions, key.clone(), argv.to_vec(), 2_000);
    let Some(o) = info.reads.get(&key) else {
        ui.weak("Läser av...");
        return;
    };
    let lines = syslog::parse_log(&o.text);
    if lines.is_empty() {
        ui.weak("Inga rader än.");
        return;
    }
    let filter_id = ui.make_persistent_id(("syslog_filter", node, i));
    let mut filter: String = ui.data(|d| d.get_temp(filter_id)).unwrap_or_default();
    let mut nodes: Vec<&str> = lines.iter().map(|l| l.node.as_str()).collect();
    nodes.sort_unstable();
    nodes.dedup();
    egui::ComboBox::from_id_salt(("syslog_filter_box", node, i))
        .selected_text(if filter.is_empty() {
            "alla noder"
        } else {
            filter.as_str()
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut filter, String::new(), "alla noder");
            for n in nodes {
                ui.selectable_value(&mut filter, n.to_string(), n);
            }
        });
    ui.data_mut(|d| d.insert_temp(filter_id, filter.clone()));
    egui::ScrollArea::vertical()
        .id_salt(("syslog_lines", node, i))
        .max_height(200.0)
        .stick_to_bottom(true)
        .show(ui, |ui| {
            for l in lines.iter().filter(|l| filter.is_empty() || l.node == filter) {
                ui.label(mono(l.text.clone()));
            }
        });
}

/// Nodens egna klientinställningar: tidssynk och loggar.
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
    egui::CollapsingHeader::new("Loggar")
        .id_salt(("syslog_client", id))
        .default_open(!n.ns.syslog_server.is_empty())
        .show(ui, |ui| {
            ui.weak("Skicka tjänsternas loggar och gränssnittens händelser till en loggserver.");
            ui.add(
                egui::TextEdit::singleline(&mut n.ns.syslog_server)
                    .desired_width(150.0)
                    .hint_text("loggserverns adress"),
            );
            ui.checkbox(&mut n.ns.syslog_tcp, "Skicka med TCP");
        });
}
