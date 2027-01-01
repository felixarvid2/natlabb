//! Redundant gateway (HSRP) i egenskapspanelen: grupperna och det byggda
//! nätets tillstånd (Active, Standby osv.).

use super::*;
use crate::hsrp::{self, HsrpGroup, State, Track};
use crate::i18n::{tr, trf};
use crate::model::Node;

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.forwarding || !n.ns.hsrp.is_empty()) {
        return;
    }
    heading(ui, tr("Redundant gateway (HSRP)"));
    let mut remove = None;
    for (nr, g) in n.ns.hsrp.iter_mut().enumerate() {
        egui::Grid::new(("hsrp_grid", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Gränssnitt"));
                dev_combo(ui, ("hsrp_if", id, nr), &mut g.iface, ifaces, 90.0);
                ui.end_row();
                ui.label(tr("Virtuell adress"));
                ui.add(
                    egui::TextEdit::singleline(&mut g.address)
                        .desired_width(145.0)
                        .hint_text("10.0.0.254/24"),
                )
                .on_hover_text(tr("IPv4 med prefix. Datorerna har den som gateway."));
                ui.end_row();
                ui.label(tr("Grupp"));
                let max = g.max_group();
                ui.add(egui::DragValue::new(&mut g.group).range(0..=max))
                    .on_hover_text(tr("Samma på alla routrar som delar adressen."));
                ui.end_row();
                ui.label(tr("Version"));
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut g.v2, false, "1");
                    ui.selectable_value(&mut g.v2, true, "2");
                });
                ui.end_row();
                ui.label(tr("Prioritet"));
                ui.add(egui::DragValue::new(&mut g.priority).range(0..=255))
                    .on_hover_text(tr("Högst blir Active. 100 är standard."));
                ui.end_row();
                ui.label(tr("Hello (s)"));
                ui.add(super::routing::auto(&mut g.hello, 254, "3"));
                ui.end_row();
                ui.label(tr("Hold (s)"));
                ui.add(super::routing::auto(&mut g.hold, 255, "10"))
                    .on_hover_text(tr("Så länge väntar standby innan den tar över."));
                ui.end_row();
                ui.label(tr("Lösenord"));
                ui.add(
                    egui::TextEdit::singleline(&mut g.password)
                        .password(true)
                        .char_limit(8)
                        .desired_width(90.0)
                        .hint_text("cisco"),
                )
                .on_hover_text(tr("Skickas i klartext, som i Ciscos text-läge. Högst 8 tecken."));
                ui.end_row();
                if g.preempt {
                    ui.label(tr("Dröjsmål (s)"));
                    ui.add(egui::DragValue::new(&mut g.preempt_delay).range(0..=3600));
                    ui.end_row();
                }
            });
        ui.checkbox(&mut g.preempt, tr("Preempt"))
            .on_hover_text(tr("Ta över från en aktiv router med lägre prioritet."));
        let mut drop = None;
        for (i, t) in g.track.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.label(tr("Bevaka"));
                dev_combo(ui, ("hsrp_track", id, nr, i), &mut t.iface, ifaces, 70.0);
                ui.add(egui::DragValue::new(&mut t.decrement).range(1..=255))
                    .on_hover_text(tr("Så mycket sänks prioriteten när gränssnittet är nere."));
                if ui.small_button("x").clicked() {
                    drop = Some(i);
                }
            });
        }
        if let Some(i) = drop {
            g.track.remove(i);
        }
        if g.track.len() < hsrp::MAX_TRACKS && ui.small_button(tr("+ Bevaka gränssnitt")).clicked() {
            g.track.push(Track {
                iface: ifaces.last().cloned().unwrap_or_else(|| "eth1".into()),
                decrement: hsrp::DEFAULT_DECREMENT,
            });
        }
        if let Err(e) = hsrp::check(g) {
            ui.colored_label(yellow(ui), e);
        }
        if ui.small_button(tr("Ta bort gruppen")).clicked() {
            remove = Some(nr);
        }
        ui.add_space(4.0);
    }
    if let Some(i) = remove {
        n.ns.hsrp.remove(i);
    }
    if n.ns.hsrp.len() < hsrp::MAX_GROUPS
        && ui
            .button(tr("+ Lägg till HSRP-grupp"))
            .on_hover_text(tr("Två routrar delar en gateway, som på Cisco."))
            .clicked()
    {
        n.ns.forwarding = true;
        let group = (1..=255).find(|v| n.ns.hsrp.iter().all(|g| g.group != *v));
        n.ns.hsrp.push(HsrpGroup {
            iface: ifaces.first().cloned().unwrap_or_else(|| "eth0".into()),
            group: group.unwrap_or(1),
            ..HsrpGroup::default()
        });
    }
}

/// Tillståndet i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !hsrp::enabled(n) {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("HSRP-status")).strong())
        .id_salt(("hsrp_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se vem som är Active."));
                return;
            }
            let key = format!("hsrp-status:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: hsrp::show_argv(&n.name),
                every_ms: 2_000,
            });
            let status = match info.reads.get(&key) {
                Some(o) if o.error.is_none() => hsrp::parse_status(&o.text),
                Some(_) => {
                    ui.colored_label(yellow(ui), tr("HSRP-tjänsten kör inte."));
                    return;
                }
                None => {
                    ui.weak(tr("Läser av..."));
                    return;
                }
            };
            if status.is_empty() {
                ui.colored_label(yellow(ui), tr("HSRP-tjänsten kör inte."));
            }
            for g in &status {
                ui.horizontal(|ui| {
                    let label = g.state.label();
                    match g.state {
                        State::Active => ui.label(RichText::new(label).strong()),
                        State::Initial => ui.colored_label(yellow(ui), label),
                        _ => ui.weak(label),
                    };
                    ui.label(trf(format!("{} på {} (grupp {})", g.vip, g.iface, g.group)));
                });
                ui.weak(trf(format!("prioritet {}, virtuell MAC {}", g.priority, g.mac)));
            }
        });
}
