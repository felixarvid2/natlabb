//! Dynamisk routing (OSPF) i egenskapspanelen: inställningarna och det byggda
//! nätets grannar och rutter.

use super::*;
use crate::frr::{self, Ospf, OspfIface};
use crate::inspect;
use crate::model::Node;

/// Sektionerna för en nod. `ifaces` är nodens gränssnitt och `defaults` det
/// OSPF får när det slås på.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String], defaults: &Ospf) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.forwarding || n.ns.routing.ospf.is_some()) {
        return;
    }
    heading(ui, "Dynamisk routing");
    let mut on = n.ns.routing.ospf.is_some();
    if ui
        .checkbox(&mut on, "OSPF")
        .on_hover_text("Routrarna lär sig varandras nät med FRR (zebra och ospfd).")
        .changed()
    {
        if on {
            n.ns.forwarding = true;
        }
        n.ns.routing.ospf = on.then(|| defaults.clone());
    }
    let Some(o) = &mut n.ns.routing.ospf else {
        return;
    };
    egui::Grid::new(("ospf_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Router-id");
            ui.add(
                egui::TextEdit::singleline(&mut o.router_id)
                    .desired_width(190.0)
                    .hint_text("automatiskt"),
            );
            ui.end_row();
            ui.label("Hello-tid (s)");
            ui.add(egui::DragValue::new(&mut o.hello).range(0..=16000))
                .on_hover_text("0 = standard (10 s). Dead-tiden blir fyra gånger så lång.");
            ui.end_row();
        });
    ui.checkbox(&mut o.default_originate, "Annonsera standardrutten")
        .on_hover_text("Grannarna får en standardrutt hit om noden själv har en.");

    // Nodens gränssnitt, och de i listan som inte längre finns.
    let mut names: Vec<String> = ifaces.to_vec();
    for i in &o.ifaces {
        if !names.contains(&i.iface) {
            names.push(i.iface.clone());
        }
    }
    egui::Grid::new(("ospf_ifaces", id))
        .num_columns(4)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            ui.weak("Gränssnitt");
            ui.weak("Area");
            ui.weak("Kostnad");
            ui.weak("Passivt");
            ui.end_row();
            for name in &names {
                let at = o.ifaces.iter().position(|i| &i.iface == name);
                let mut takes_part = at.is_some();
                let label = if ifaces.contains(name) {
                    name.clone()
                } else {
                    format!("{name} (saknas)")
                };
                if ui.checkbox(&mut takes_part, label).changed() {
                    match at {
                        Some(i) => {
                            o.ifaces.remove(i);
                        }
                        None => o.ifaces.push(OspfIface {
                            iface: name.clone(),
                            ..OspfIface::default()
                        }),
                    }
                    ui.end_row();
                    continue;
                }
                if let Some(x) = at.map(|i| &mut o.ifaces[i]) {
                    ui.add(
                        egui::TextEdit::singleline(&mut x.area)
                            .desired_width(55.0)
                            .hint_text("0"),
                    );
                    ui.add(egui::DragValue::new(&mut x.cost).range(0..=65535))
                        .on_hover_text("0 = OSPF räknar ut den");
                    ui.checkbox(&mut x.passive, "")
                        .on_hover_text("Nätet annonseras, men inga grannar söks här.");
                }
                ui.end_row();
            }
        });
}

/// Grannarna och de inlärda rutterna i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    let Some(ns) = n.netns() else { return };
    if n.ns.routing.ospf.is_none() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new("OSPF-grannar").strong())
        .id_salt(("ospf_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak("Bygg nätet för att se grannarna och de inlärda rutterna.");
                return;
            }
            let key = format!("ospf-neighbors:{id:?}");
            let routes_key = format!("ospf-routes:{id:?}");
            for (key, argv) in [
                (key.clone(), frr::neighbors_argv(&n.name)),
                (routes_key.clone(), inspect::routes_argv(Some(ns))),
            ] {
                actions.push(InspectorAction::Read {
                    key,
                    argv,
                    every_ms: 2_000,
                });
            }
            match info.reads.get(&key) {
                Some(o) if o.error.is_none() => neighbors(ui, id, &frr::parse_neighbors(&o.text)),
                Some(_) => {
                    ui.colored_label(yellow(ui), "ospfd svarar inte. Är paketet frr installerat?");
                }
                None => {
                    ui.weak("Läser av...");
                }
            }
            let Some(Ok(routes)) = info
                .reads
                .get(&routes_key)
                .map(|o| inspect::parse_routes(&o.text))
            else {
                return;
            };
            ui.add_space(4.0);
            ui.label(RichText::new("Rutter från OSPF").strong());
            let learned: Vec<_> = routes.iter().filter(|r| r.proto == "ospf").collect();
            if learned.is_empty() {
                ui.weak("Inga än.");
            }
            for r in learned {
                ui.label(RichText::new(format!("{} via {} på {}", r.dst, r.via, r.dev)).monospace());
            }
        });
}

fn neighbors(ui: &mut egui::Ui, id: NodeId, list: &[frr::Neighbor]) {
    if list.is_empty() {
        ui.weak("Inga grannar än. Det kan ta upp till 40 sekunder med standardtiderna.");
        return;
    }
    egui::Grid::new(("ospf_neighbors", id))
        .num_columns(4)
        .striped(true)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            for h in ["Router-id", "Tillstånd", "Adress", "Gränssnitt"] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for x in list {
                ui.label(&x.router_id);
                ui.label(&x.state);
                ui.label(&x.address);
                ui.label(&x.iface);
                ui.end_row();
            }
        });
}
