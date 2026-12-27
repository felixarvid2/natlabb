//! SD-WAN i egenskapspanelen: om routern är med, navet och underlagen.

use super::*;
use crate::i18n::tr;
use crate::sdwan::{self, Member, Underlay};

/// Sektionen för en router.
pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id).filter(|n| sdwan::capable(n)) else {
        return;
    };
    let ifaces: Vec<String> = crate::vrf::ifaces(topo, n).into_iter().map(|x| x.0).collect();
    heading(ui, "SD-WAN");
    let mut on = topo.sdwan.as_ref().is_some_and(|s| s.member(id).is_some());
    if ui
        .checkbox(&mut on, tr("Med i SD-WAN"))
        .on_hover_text(tr(
            "Krypterade tunnlar till de andra kontoren, med vägval efter förlust, fördröjning och jitter.",
        ))
        .changed()
    {
        if on {
            topo.sdwan
                .get_or_insert_with(Default::default)
                .members
                .push(Member {
                    node: id,
                    underlays: vec![Underlay {
                        colour: "internet".into(),
                        iface: ifaces.first().cloned().unwrap_or_else(|| "eth0".into()),
                        gateway: String::new(),
                    }],
                    prefixes: Vec::new(),
                });
            if let Some(n) = topo.node_mut(id) {
                n.ns.forwarding = true;
            }
        } else if let Some(s) = topo.sdwan.as_mut() {
            s.forget(id);
            if s.members.is_empty() {
                topo.sdwan = None;
            }
        }
    }
    let Some(s) = topo.sdwan.as_mut() else { return };
    let mut hub = s.hub == Some(id);
    if s.member(id).is_none() {
        return;
    }
    if ui
        .checkbox(&mut hub, tr("Nav"))
        .on_hover_text(tr(
            "Med ett nav går kontorens tunnlar bara dit. Utan nav har alla tunnlar till alla.",
        ))
        .changed()
    {
        s.hub = hub.then_some(id);
    }
    let Some(m) = s.members.iter_mut().find(|m| m.node == id) else {
        return;
    };
    let mut remove = None;
    for (i, u) in m.underlays.iter_mut().enumerate() {
        egui::Grid::new(("sdwan_under", id, i))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Underlag"));
                ui.add(
                    egui::TextEdit::singleline(&mut u.colour)
                        .desired_width(145.0)
                        .hint_text("internet"),
                );
                ui.end_row();
                ui.label(tr("Gränssnitt"));
                dev_combo(ui, ("sdwan_dev", id, i), &mut u.iface, &ifaces, 90.0);
                ui.end_row();
                ui.label("Gateway");
                ui.add(egui::TextEdit::singleline(&mut u.gateway).desired_width(145.0));
                ui.end_row();
            });
        if ui.small_button(tr("Ta bort underlaget")).clicked() {
            remove = Some(i);
        }
    }
    if let Some(i) = remove {
        m.underlays.remove(i);
    }
    if m.underlays.len() < sdwan::MAX_COLOURS && ui.button(tr("+ Lägg till underlag")).clicked() {
        m.underlays.push(Underlay::default());
    }
    ui.label(tr("Nät bakom kontoret"));
    let key = ui.scope_id().with(("sdwan_nets", id));
    let joined = m.prefixes.join(", ");
    let mut text = ui
        .data_mut(|d| d.get_temp::<String>(key))
        .unwrap_or_else(|| joined.clone());
    let r = ui.add(
        egui::TextEdit::singleline(&mut text)
            .desired_width(145.0)
            .hint_text(tr("egna nät")),
    );
    if r.changed() {
        m.prefixes = text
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
    if ui.button(tr("Öppna SD-WAN-fönstret")).clicked() {
        actions.push(InspectorAction::OpenSdwan);
    }
}
