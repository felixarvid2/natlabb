//! Egenskapspanelen för tid, loggar och övervakning: fälten och livevisningen
//! för tidsservern och tidssynken (`crate::ntp`).

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::{monitor, ntp, syslog};

/// En redigerbar lista med en rad per värde. `add` är knappens text.
fn list_edit(ui: &mut egui::Ui, list: &mut Vec<String>, hint: &str, add: &str) {
    let mut del = None;
    for (i, v) in list.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(v)
                    .desired_width(150.0)
                    .hint_text(trl(hint).into_owned()),
            );
            if ui.small_button("×").on_hover_text(tr("Ta bort raden")).clicked() {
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
    ui.label(RichText::new(tr("Tillåtna nät")).strong());
    ui.weak(tr(
        "Nät som får fråga tidsservern, t.ex. 10.0.0.0/24. Utan nät får alla fråga.",
    ));
    list_edit(ui, &mut s.allowed_networks, "10.0.0.0/24", tr("+ Lägg till nät"));
    ui.weak(tr("Tidsservern ändrar aldrig datorns klocka."));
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
        ui.weak(tr("Bygg nätet för att se tidssynken."));
        return;
    }
    for query in ntp::QUERIES {
        let k = format!("ntp-{query}:{key}");
        want(actions, k.clone(), ntp::show_argv(ns, dir, query), 2_000);
        let Some(o) = info.reads.get(&k) else {
            ui.weak(tr("Läser av..."));
            continue;
        };
        if o.error.is_some() {
            ui.weak(tr("chronyd svarar inte."));
            continue;
        }
        if query == "tracking" {
            for line in ntp::tracking_lines(&o.text) {
                ui.label(line);
            }
        } else {
            match ntp::selected_source(&o.text) {
                Some(a) => ui.label(trf(format!("Vald källa: {a}"))),
                None => ui.weak(tr("Ingen vald källa än.")),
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
    ui.weak(tr(
        "Tar emot på UDP och TCP 514. Ange serverns adress under Loggar på de andra enheterna.",
    ));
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
    ui.label(RichText::new(tr("Mottagna loggar")).strong());
    if !info.applied {
        ui.weak(tr("Bygg nätet för att se loggarna."));
        return;
    }
    let key = format!("syslog:{node}:{i}");
    let argv = ["tail", "-n", "200", &syslog::log_file(node, i)].map(String::from);
    want(actions, key.clone(), argv.to_vec(), 2_000);
    let Some(o) = info.reads.get(&key) else {
        ui.weak(tr("Läser av..."));
        return;
    };
    let lines = syslog::parse_log(&o.text);
    if lines.is_empty() {
        ui.weak(tr("Inga rader än."));
        return;
    }
    let filter_id = ui.make_persistent_id(("syslog_filter", node, i));
    let mut filter: String = ui.data(|d| d.get_temp(filter_id)).unwrap_or_default();
    let mut nodes: Vec<&str> = lines.iter().map(|l| l.node.as_str()).collect();
    nodes.sort_unstable();
    nodes.dedup();
    egui::ComboBox::from_id_salt(("syslog_filter_box", node, i))
        .selected_text(if filter.is_empty() {
            tr("alla noder")
        } else {
            filter.as_str()
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(&mut filter, String::new(), tr("alla noder"));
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

/// Communitysträngen, dold som ett lösenord.
pub(super) fn community_field(ui: &mut egui::Ui, s: &mut Service) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(tr("Community"));
        ui.add(
            egui::TextEdit::singleline(&mut s.community)
                .password(true)
                .desired_width(150.0)
                .hint_text(monitor::DEFAULT_COMMUNITY),
        )
        .on_hover_text(tr(
            "SNMP v2c, bara läsning. Samma sträng på agenten och övervakningen",
        ));
    });
}

/// Fälten för en övervakare.
pub(super) fn monitor_fields(ui: &mut egui::Ui, s: &mut Service) {
    community_field(ui, s);
    ui.label(RichText::new(tr("Mål att övervaka")).strong());
    ui.weak(tr("Adresser till enheter med SNMP-agent."));
    list_edit(ui, &mut s.targets, "10.0.0.1", tr("+ Lägg till mål"));
}

/// Den senaste avläsningen hos en övervakare.
pub(super) fn monitor_live(
    ui: &mut egui::Ui,
    node: &str,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.label(RichText::new(tr("Avläsning")).strong());
    if !info.applied {
        ui.weak(tr("Bygg nätet för att se avläsningen."));
        return;
    }
    let key = format!("monitor:{node}:{i}");
    let argv = vec!["cat".to_string(), monitor::status_file(node, i)];
    want(actions, key.clone(), argv, 3_000);
    let Some(o) = info.reads.get(&key).filter(|o| o.error.is_none()) else {
        ui.weak(tr("Ingen avläsning än."));
        return;
    };
    for t in monitor::parse_status(&o.text).targets {
        if !t.answering {
            ui.colored_label(red(ui), trf(format!("{}: svarar inte", t.address)));
            continue;
        }
        let ifaces: Vec<String> = t
            .ifaces
            .iter()
            .filter(|i| i.name != "lo")
            .map(|i| format!("{} {}", i.name, if i.up { tr("uppe") } else { tr("nere") }))
            .collect();
        ui.label(format!("{}: {}", t.address, ifaces.join(", ")));
    }
}

/// Nodens egna klientinställningar: tidssynk och loggar.
pub(in crate::gui) fn client_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let id = n.id;
    egui::CollapsingHeader::new(tr("Tidssynk"))
        .id_salt(("ntp_client", id))
        .default_open(!n.ns.ntp_servers.is_empty())
        .show(ui, |ui| {
            ui.weak(tr(
                "Tidsservrar (IPv4) som enheten synkar mot. Klockan ändras aldrig.",
            ));
            list_edit(
                ui,
                &mut n.ns.ntp_servers,
                "10.0.0.1",
                tr("+ Lägg till tidsserver"),
            );
            if ntp::has_client(n) {
                let dir = ntp::client_dir(&n.name);
                chrony_live(ui, &format!("{id:?}"), &n.name, &dir, info, actions);
            }
        });
    egui::CollapsingHeader::new(tr("Loggar"))
        .id_salt(("syslog_client", id))
        .default_open(!n.ns.syslog_server.is_empty())
        .show(ui, |ui| {
            ui.weak(tr(
                "Skicka tjänsternas loggar och gränssnittens händelser till en loggserver.",
            ));
            ui.add(
                egui::TextEdit::singleline(&mut n.ns.syslog_server)
                    .desired_width(150.0)
                    .hint_text(tr("loggserverns adress")),
            );
            ui.checkbox(&mut n.ns.syslog_tcp, tr("Skicka med TCP"));
        });
}
