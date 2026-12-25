//! Redundant gateway (VRRP) i egenskapspanelen: instanserna och det byggda
//! nätets tillstånd (MASTER, BACKUP eller FAULT).

use super::*;
use crate::i18n::{tr, trf};
use crate::model::Node;
use crate::vrrp::{self, State, VrrpInstance};

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.forwarding || !n.ns.vrrp.is_empty()) {
        return;
    }
    heading(ui, tr("Redundant gateway (VRRP)"));
    let mut remove = None;
    for (nr, v) in n.ns.vrrp.iter_mut().enumerate() {
        egui::Grid::new(("vrrp_grid", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Gränssnitt"));
                dev_combo(ui, ("vrrp_if", id, nr), &mut v.iface, ifaces, 90.0);
                ui.end_row();
                ui.label(tr("Virtuell adress"));
                ui.add(
                    egui::TextEdit::singleline(&mut v.address)
                        .desired_width(190.0)
                        .hint_text("10.0.0.254/24"),
                )
                .on_hover_text(
                    tr("IPv4 eller IPv6 (fd00:10::254/64). Datorerna har den som gateway. Dual stack: en adress av varje."),
                );
                ui.end_row();
                if let [(ll, _), _] = vrrp::addresses(v)[..] {
                    ui.label(tr("Länklokal"));
                    ui.label(RichText::new(ll.to_string()).monospace())
                        .on_hover_text(tr("VRRPv3 kräver en länklokal adress. Den läggs till av sig själv."));
                    ui.end_row();
                }
                ui.label(tr("VRRP-id"));
                ui.add(egui::DragValue::new(&mut v.vrid).range(1..=255))
                    .on_hover_text(tr("Samma på alla routrar som delar adressen."));
                ui.end_row();
                ui.label(tr("Prioritet"));
                ui.add(egui::DragValue::new(&mut v.priority).range(1..=254))
                    .on_hover_text(tr("Högst blir MASTER."));
                ui.end_row();
                ui.label(tr("Annonsering (s)"));
                ui.add(super::routing::auto(&mut v.advert, 255, "1"))
                    .on_hover_text(tr("1 sekund är standard. Samma på alla i gruppen."));
                ui.end_row();
                ui.label(tr("Bevaka"));
                dev_combo(ui, ("vrrp_track", id, nr), &mut v.track, ifaces, 90.0);
                ui.end_row();
            });
        let mut preempt = !v.nopreempt;
        if ui
            .checkbox(&mut preempt, tr("Ta tillbaka rollen"))
            .on_hover_text(tr(
                "Routern med högst prioritet blir MASTER igen när den kommer tillbaka.",
            ))
            .changed()
        {
            v.nopreempt = !preempt;
        }
        if let Err(e) = vrrp::check(v) {
            ui.colored_label(yellow(ui), e);
        }
        if ui.small_button(tr("Ta bort adressen")).clicked() {
            remove = Some(nr);
        }
        ui.add_space(4.0);
    }
    if let Some(i) = remove {
        n.ns.vrrp.remove(i);
    }
    if ui
        .button(tr("+ Lägg till virtuell adress"))
        .on_hover_text(tr("Två routrar delar en gateway med keepalived."))
        .clicked()
    {
        n.ns.forwarding = true;
        n.ns.vrrp.push(VrrpInstance {
            iface: ifaces.first().cloned().unwrap_or_else(|| "eth0".into()),
            ..VrrpInstance::default()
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
    if !vrrp::enabled(n) {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("VRRP-status")).strong())
        .id_salt(("vrrp_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se vem som är MASTER."));
                return;
            }
            let key = format!("vrrp-status:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: vrrp::show_argv(&n.name),
                every_ms: 2_000,
            });
            let status = match info.reads.get(&key) {
                Some(o) if o.error.is_none() => vrrp::parse_status(&o.text, n),
                Some(_) => {
                    ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
                    return;
                }
                None => {
                    ui.weak(tr("Läser av..."));
                    return;
                }
            };
            for (v, state) in n.ns.vrrp.iter().zip(&status.states) {
                ui.horizontal(|ui| {
                    let text = RichText::new(tr(state.label())).strong();
                    match state {
                        State::Master => ui.label(text),
                        State::Backup => ui.weak(tr(state.label())),
                        State::Fault | State::Stopped => ui.colored_label(yellow(ui), tr(state.label())),
                    };
                    ui.label(trf(format!("{} på {} (VRRP-id {})", v.address, v.iface, v.vrid)));
                });
            }
            if status.states.contains(&State::Stopped) {
                ui.weak(tr("keepalived kör inte. Är paketet keepalived installerat?"));
            }
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Logg")).strong());
            for line in status.log.iter().rev().take(5).rev() {
                ui.label(RichText::new(line).monospace().size(11.0));
            }
        });
}
