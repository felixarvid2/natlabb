//! Trådlöst i egenskapspanelen: accesspunktens inställningar, datorns
//! trådlösa länk och läget i det byggda nätet.

use super::*;
use crate::i18n::{tr, trf};
use crate::model::Node;
use crate::wifi::{self, ApConfig, Security};

/// Accesspunktens inställningar (för en värd).
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    if n.kind != NodeKind::Host || !n.creates_netns() {
        return;
    }
    heading(ui, tr("Trådlöst"));
    let mut on = n.ns.ap.is_some();
    if ui
        .checkbox(&mut on, tr("Accesspunkt"))
        .on_hover_text(tr(
            "Värden sänder ett trådlöst nät som ligger i samma brygga som kablarna.",
        ))
        .changed()
    {
        n.ns.ap = on.then(ApConfig::default);
    }
    let Some(c) = &mut n.ns.ap else { return };
    let mut vlan = c.vlan.map(|v| v.to_string()).unwrap_or_default();
    egui::Grid::new(("wifi_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("SSID"));
            ui.add(egui::TextEdit::singleline(&mut c.ssid).desired_width(145.0));
            ui.end_row();
            ui.label(tr("Skydd"));
            egui::ComboBox::from_id_salt(("wifi_security", id))
                .selected_text(tr(c.security.label()))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for s in Security::ALL {
                        ui.selectable_value(&mut c.security, s, tr(s.label()));
                    }
                });
            ui.end_row();
            if c.security != Security::Open {
                ui.label(tr("Lösenord"));
                ui.add(
                    egui::TextEdit::singleline(&mut c.password)
                        .password(true)
                        .desired_width(145.0)
                        .hint_text(wifi::DEFAULT_PASSWORD),
                );
                ui.end_row();
            }
            ui.label(tr("Kanal"));
            egui::ComboBox::from_id_salt(("wifi_channel", id))
                .selected_text(channel_label(c.channel))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for ch in wifi::CHANNELS {
                        ui.selectable_value(&mut c.channel, ch, channel_label(ch));
                    }
                });
            ui.end_row();
            ui.label(tr("VLAN"));
            if ui
                .add(
                    egui::TextEdit::singleline(&mut vlan)
                        .desired_width(145.0)
                        .hint_text(tr("otaggat")),
                )
                .changed()
            {
                c.vlan = vlan.trim().parse().ok().filter(|v| (1..=4094).contains(v));
            }
            ui.end_row();
        });
    if c.security != Security::Open && !wifi::password_ok(c.key()) {
        ui.colored_label(yellow(ui), tr("Lösenordet ska vara 8 till 63 tecken."));
    }
}

fn channel_label(ch: u8) -> String {
    let band = if ch > 14 { "5" } else { "2,4" };
    trf(format!("{ch} ({band} GHz)"))
}

/// Är `node`s ände av länken accesspunktens sida av en trådlös länk? Den har
/// inget eget gränssnitt och inget att ställa in.
pub(super) fn is_shared_end(topo: &Topology, id: LinkId, node: NodeId) -> bool {
    topo.link(id)
        .and_then(|l| l.ends_for(node))
        .is_some_and(|(_, peer)| peer.iface.wifi.is_some())
}

/// Raden för en trådlös dator i accesspunktens panel.
pub(super) fn client_row(
    ui: &mut egui::Ui,
    topo: &Topology,
    ap: NodeId,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some((_, peer)) = topo.link(id).and_then(|l| l.ends_for(ap)) else {
        return;
    };
    let Some(n) = topo.node(peer.node) else { return };
    ui.label(RichText::new(trf(format!("{} (trådlös)", n.name))).strong());
    if info.applied {
        let argv = wifi::show_argv(&n.name, &peer.iface.name, false);
        let key = format!("wifi-sta:{:?}", n.id);
        if let Some(s) = read(ui, info, actions, key, argv) {
            match &s.ssid {
                Some(_) => {
                    let signal = s.signal.map(|s| format!(", {s} dBm")).unwrap_or_default();
                    ui.label(trf(format!("Ansluten{signal}")));
                }
                None => {
                    ui.colored_label(yellow(ui), tr("Inte ansluten"));
                }
            }
        }
    }
    if ui
        .small_button(tr("Visa den trådlösa länken"))
        .on_hover_text(tr("Lösenord och datorns inställningar finns på länken."))
        .clicked()
    {
        actions.push(InspectorAction::SelectLink(id));
    }
    ui.add_space(4.0);
}

/// Valet mellan kabel och trådlöst på en länk till en accesspunkt, och datorns
/// lösenord.
pub(super) fn link_settings(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let Some(l) = topo.link(id) else { return };
    let is_ap = |n: NodeId| topo.node(n).is_some_and(|n| n.ns.ap.is_some());
    let station = |n: NodeId| topo.node(n).is_some_and(wifi::can_be_station);
    let possible = (is_ap(l.a.node) && station(l.b.node)) || (is_ap(l.b.node) && station(l.a.node));
    let mut radio = l.is_radio();
    if !(possible || radio) {
        return;
    }
    if ui
        .checkbox(&mut radio, tr("Trådlös"))
        .on_hover_text(tr(
            "Datorn får ett eget radiokort och loggar in på accesspunkten.",
        ))
        .changed()
    {
        wifi::set_radio(topo, id, radio);
    }
    let Some(l) = topo.link_mut(id) else { return };
    for ep in [&mut l.a, &mut l.b] {
        if let Some(login) = &mut ep.iface.wifi {
            ui.label(tr("Datorns lösenord"));
            ui.add(
                egui::TextEdit::singleline(&mut login.password)
                    .password(true)
                    .desired_width(145.0)
                    .hint_text(tr("accesspunktens")),
            );
        }
    }
}

fn read(
    ui: &mut egui::Ui,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    key: String,
    argv: Vec<String>,
) -> Option<wifi::Status> {
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv,
        every_ms: 2_000,
    });
    match info.reads.get(&key) {
        Some(o) if o.error.is_none() => Some(wifi::parse_status(&o.text)),
        Some(_) => {
            ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
            None
        }
        None => {
            ui.weak(tr("Läser av..."));
            None
        }
    }
}

/// Anslutna datorer hos accesspunkten, eller datorns anslutning.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    let ap = wifi::ap(n);
    let station = topo
        .nodes
        .iter()
        .filter(|a| wifi::ap(a).is_some())
        .flat_map(|a| wifi::stations(topo, a.id))
        .find(|s| s.node.id == id);
    if ap.is_none() && station.is_none() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Trådlöst just nu")).strong())
        .id_salt(("wifi_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se det trådlösa."));
                return;
            }
            let log = if let Some(c) = ap {
                let argv = wifi::show_argv(&n.name, wifi::AP_IFACE, true);
                let key = format!("wifi-ap:{id:?}");
                let Some(s) = read(ui, info, actions, key, argv) else {
                    return;
                };
                let what = if s.running { tr("sänder") } else { tr("stoppad") };
                ui.label(trf(format!("{} {what}, {} datorer", c.ssid, s.clients.len())));
                for c in &s.clients {
                    let state = if c.authorized {
                        tr("ansluten")
                    } else {
                        tr("loggar in")
                    };
                    let signal = c.signal.map(|s| format!(", {s} dBm")).unwrap_or_default();
                    ui.label(format!("{} {state}{signal}", c.mac));
                }
                s.log
            } else {
                let Some(st) = &station else { return };
                let argv = wifi::show_argv(&n.name, st.iface, false);
                let key = format!("wifi-sta:{id:?}");
                let Some(s) = read(ui, info, actions, key, argv) else {
                    return;
                };
                match &s.ssid {
                    Some(ssid) => {
                        ui.label(RichText::new(trf(format!("Ansluten till {ssid}"))).strong());
                        if let Some(signal) = s.signal {
                            ui.label(trf(format!("Signal {signal} dBm")));
                        }
                    }
                    None => {
                        ui.colored_label(yellow(ui), tr("Inte ansluten"));
                    }
                }
                s.log
            };
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Logg")).strong());
            for line in log.iter().rev().take(5).rev() {
                ui.label(RichText::new(line).monospace().size(11.0));
            }
        });
}
