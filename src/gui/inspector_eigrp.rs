//! EIGRP i egenskapspanelen: inställningarna och det byggda nätets grannar och
//! topologi.

use super::*;
use crate::eigrp::{self, Eigrp};
use crate::i18n::{tr, trf};
use crate::model::Node;

/// `network`-rader för nätens adresser, som förslag när EIGRP slås på.
pub(super) fn suggested_networks(ifaces: &[(String, Vec<String>)]) -> Vec<String> {
    let mut out: Vec<String> = ifaces
        .iter()
        .flat_map(|(_, a)| a)
        .filter_map(|a| {
            let (_, len) = a.trim().split_once('/')?;
            let (net, _) = eigrp::parse_network(a.trim())?;
            Some(format!("{net}/{len}"))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Sektionen för en nod. `ifaces` är nodens gränssnitt och `suggested` deras
/// nät.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String], suggested: &[String]) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.forwarding || n.ns.eigrp.is_some()) {
        return;
    }
    heading(ui, "EIGRP");
    let mut on = n.ns.eigrp.is_some();
    if ui
        .checkbox(&mut on, tr("Kör EIGRP"))
        .on_hover_text(tr("Nätlabbs egen tjänst, IPv4 och klassisk metrik."))
        .changed()
    {
        if on {
            n.ns.forwarding = true;
            n.ns.eigrp = Some(Eigrp {
                asn: 1,
                networks: if suggested.is_empty() {
                    vec!["10.0.0.0".into()]
                } else {
                    suggested.to_vec()
                },
                ..Eigrp::default()
            });
        } else {
            n.ns.eigrp = None;
        }
    }
    let Some(e) = &mut n.ns.eigrp else { return };
    egui::Grid::new(("eigrp_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("AS-nummer"));
            ui.add(egui::DragValue::new(&mut e.asn).range(1..=65535))
                .on_hover_text(tr("Samma på alla routrar som ska bli grannar."));
            ui.end_row();
            ui.label(tr("Router-id"));
            ui.add(
                egui::TextEdit::singleline(&mut e.router_id)
                    .desired_width(145.0)
                    .hint_text(tr("automatiskt")),
            );
            ui.end_row();
            ui.label(tr("Variance"));
            ui.add(super::routing::auto(&mut e.variance, 128, "1"))
                .on_hover_text(tr("Även dyrare vägar upp till så många gånger den bästa."));
            ui.end_row();
        });
    ui.label(tr("Nät (network)"));
    let mut remove = None;
    for (i, net) in e.networks.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(net)
                    .desired_width(145.0)
                    .hint_text("10.0.0.0/24"),
            );
            if ui.small_button("x").clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        e.networks.remove(i);
    }
    if e.networks.len() < eigrp::MAX_NETWORKS && ui.small_button(tr("+ Nät")).clicked() {
        e.networks.push("10.0.0.0".into());
    }
    ui.checkbox(&mut e.redistribute_connected, tr("Omfördela anslutna nät"));
    ui.checkbox(&mut e.redistribute_static, tr("Omfördela statiska rutter"));
    egui::CollapsingHeader::new(tr("Gränssnitt i EIGRP"))
        .id_salt(("eigrp_ifaces", id))
        .show(ui, |ui| {
            for name in ifaces {
                ui.label(RichText::new(name).strong());
                let mut passive = e.is_passive(name);
                if ui
                    .checkbox(&mut passive, tr("Passivt"))
                    .on_hover_text(tr("Nätet annonseras, men inga grannar söks."))
                    .changed()
                {
                    e.passive.retain(|p| p != name);
                    if passive {
                        e.passive.push(name.clone());
                    }
                }
                let mut c = e.iface(name);
                let before = c.clone();
                egui::Grid::new(("eigrp_if", id, name))
                    .num_columns(2)
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        ui.label(tr("Bandbredd (kbit/s)"));
                        ui.add(super::routing::auto(&mut c.bandwidth, 10_000_000, "100000"));
                        ui.end_row();
                        ui.label(tr("Delay (10 us)"));
                        ui.add(super::routing::auto(&mut c.delay, 16_000_000, "10"));
                        ui.end_row();
                        ui.label(tr("Hello (s)"));
                        ui.add(super::routing::auto(&mut c.hello, 60_000, "5"));
                        ui.end_row();
                        ui.label(tr("Hold (s)"));
                        ui.add(super::routing::auto(&mut c.hold, 65_000, "15"));
                        ui.end_row();
                    });
                if c != before {
                    *e.iface_mut(name) = c;
                }
            }
        });
    if let Err(err) = eigrp::check(e) {
        ui.colored_label(yellow(ui), err);
    }
}

/// Grannar och topologi i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !eigrp::enabled(n) {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("EIGRP-status")).strong())
        .id_salt(("eigrp_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se grannarna."));
                return;
            }
            let key = format!("eigrp-status:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: eigrp::show_argv(&n.name),
                every_ms: 2_000,
            });
            let status = match info.reads.get(&key) {
                Some(o) if o.error.is_none() => eigrp::parse_status(&o.text),
                Some(_) => None,
                None => {
                    ui.weak(tr("Läser av..."));
                    return;
                }
            };
            let Some(s) = status else {
                ui.colored_label(yellow(ui), tr("EIGRP-tjänsten kör inte."));
                return;
            };
            if s.neighbors.is_empty() {
                ui.colored_label(yellow(ui), tr("Inga grannar."));
            }
            for x in &s.neighbors {
                ui.label(trf(format!("{} på {}", x.address, x.iface)));
                ui.weak(trf(format!("hold {} s, uppe {} s", x.hold, x.uptime)));
            }
            egui::CollapsingHeader::new(tr("Topologi"))
                .id_salt(("eigrp_topology", id))
                .show(ui, |ui| {
                    for r in s.routes.iter().take(200) {
                        let state = if r.active { "A" } else { "P" };
                        let fd = if r.fd == u64::MAX {
                            "-".to_string()
                        } else {
                            r.fd.to_string()
                        };
                        ui.label(format!("{state} {}  FD {fd}", r.prefix));
                        for p in &r.paths {
                            let mark = if p.successor { "*" } else { " " };
                            ui.weak(format!(
                                " {mark} {} ({}/{})",
                                p.via, p.distance, p.reported
                            ));
                        }
                    }
                });
        });
}
