//! Egenskapspanelen för flödesanalysen: routerns och switchens export, och
//! insamlarens läge.

use super::*;
use crate::flode::{self, export::Status, view};
use crate::i18n::{tr, trf, trl};
use crate::model::{FlowExport, FlowVersion, NodeKind};

pub(super) fn collector_fields(ui: &mut egui::Ui) {
    ui.weak(tr("Tar emot NetFlow och IPFIX på 2055 och sFlow på 6343."));
    ui.weak(tr("Öppna Flöden för att se trafiken."));
}

fn read(
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    key: String,
    path: String,
) -> Option<String> {
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv: vec!["cat".into(), path],
        every_ms: 3_000,
    });
    info.reads
        .get(&key)
        .filter(|o| o.error.is_none())
        .map(|o| o.text.clone())
}

/// Vad insamlaren har hört, i ett byggt nät.
fn collector_live(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    let Some(index) = n.ns.services.iter().position(flode::is_collector) else {
        return;
    };
    if !info.applied {
        return;
    }
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Insamlaren")).strong());
    let text = read(
        info,
        actions,
        format!("flow-data:{id:?}"),
        flode::data_file(&n.name, index),
    );
    let Some(s) = text.and_then(|t| flode::Snapshot::parse(&t)) else {
        ui.weak(tr("Läser av..."));
        return;
    };
    let summary = view::summarize(
        topo,
        &s,
        view::Filter {
            minutes: 30,
            ..Default::default()
        },
    );
    if summary.exporters.is_empty() {
        ui.weak(tr("Ingen har skickat något än."));
    }
    for e in &summary.exporters {
        ui.label(trf(format!(
            "{}: {} flöden, {} sekunder sedan",
            e.name, e.records, e.seen_secs
        )));
    }
}

pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    collector_live(ui, topo, id, info, actions);
    let Some(n) = topo.node(id) else { return };
    if !flode::can_export(n) {
        return;
    }
    let collectors: Vec<(NodeId, String)> = flode::collectors(topo)
        .into_iter()
        .filter_map(|c| Some((c.0, topo.node(c.0)?.name.clone())))
        .collect();
    // Utan insamlare och utan inställning finns inget att välja.
    if collectors.is_empty() && n.flow_export.is_none() {
        return;
    }
    let (kind, name) = (n.kind, n.name.clone());
    let have = flode::link_interfaces(topo, id);
    let vrfs: Vec<String> = n.ns.vrfs.iter().map(|v| v.name.clone()).collect();
    let mut export = n.flow_export.clone();
    egui::CollapsingHeader::new(tr("Flödesexport"))
        .id_salt(("flow_export", id))
        .default_open(export.is_some())
        .show(ui, |ui| {
            let mut on = export.is_some();
            if ui.checkbox(&mut on, tr("Skicka flöden")).changed() {
                export = on.then(|| FlowExport::new(collectors.first().map_or(0, |c| c.0)));
            }
            let Some(f) = export.as_mut() else { return };
            egui::Grid::new(("flow_grid", id)).num_columns(2).show(ui, |ui| {
                ui.label(tr("Till"));
                let chosen = collectors
                    .iter()
                    .find(|c| c.0 == f.collector)
                    .map_or_else(|| tr("(saknas)").to_string(), |c| c.1.clone());
                egui::ComboBox::from_id_salt(("flow_to", id))
                    .width(120.0)
                    .selected_text(chosen)
                    .show_ui(ui, |ui| {
                        for (c, n) in &collectors {
                            ui.selectable_value(&mut f.collector, *c, n);
                        }
                    });
                ui.end_row();
                if kind == NodeKind::OvsSwitch {
                    ui.label(tr("Protokoll"));
                    ui.label("sFlow");
                    ui.end_row();
                    ui.label(tr("Vart N:te paket"));
                    ui.add(egui::DragValue::new(&mut f.sampling).range(1..=flode::SAMPLING_MAX));
                    ui.end_row();
                    return;
                }
                ui.label(tr("Protokoll"));
                egui::ComboBox::from_id_salt(("flow_version", id))
                    .width(120.0)
                    .selected_text(f.version.label())
                    .show_ui(ui, |ui| {
                        for v in FlowVersion::ALL {
                            ui.selectable_value(&mut f.version, v, v.label());
                        }
                    });
                ui.end_row();
                ui.label(tr("Aktiv tid"));
                ui.add(
                    egui::DragValue::new(&mut f.active_secs)
                        .range(1..=flode::SECS_MAX)
                        .suffix(" s"),
                )
                .on_hover_text(tr("Ett pågående flöde skickas så här ofta."));
                ui.end_row();
                ui.label(tr("Tyst tid"));
                ui.add(
                    egui::DragValue::new(&mut f.inactive_secs)
                        .range(1..=flode::SECS_MAX)
                        .suffix(" s"),
                )
                .on_hover_text(tr("Ett tyst flöde skickas efter så här lång tid."));
                ui.end_row();
                if !vrfs.is_empty() && !kind.is_switch() {
                    ui.label("VRF");
                    egui::ComboBox::from_id_salt(("flow_vrf", id))
                        .width(120.0)
                        .selected_text(if f.vrf.is_empty() { tr("ingen") } else { &f.vrf })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut f.vrf, String::new(), tr("ingen"));
                            for v in &vrfs {
                                ui.selectable_value(&mut f.vrf, v.clone(), v);
                            }
                        });
                    ui.end_row();
                }
            });
            if kind != NodeKind::OvsSwitch {
                ui.label(tr("Gränssnitt (inkommande)"));
                for i in &have {
                    let mut used = f.interfaces.is_empty() || f.interfaces.contains(i);
                    if ui.checkbox(&mut used, i).changed() {
                        if f.interfaces.is_empty() {
                            f.interfaces = have.clone();
                        }
                        f.interfaces.retain(|x| x != i);
                        if used {
                            f.interfaces.push(i.clone());
                        }
                        // Alla valda är samma sak som inget val.
                        if have.iter().all(|x| f.interfaces.contains(x)) {
                            f.interfaces.clear();
                        }
                    }
                }
            }
        });
    if let Some(n) = topo.node_mut(id) {
        n.flow_export = export;
    }
    if info.applied
        && topo
            .node(id)
            .is_some_and(|n| n.flow_export.is_some() && n.kind != NodeKind::OvsSwitch)
    {
        let text = read(
            info,
            actions,
            format!("flow-status:{id:?}"),
            flode::status_file(&name),
        );
        let status = text.and_then(|t| serde_json::from_str::<Status>(&t).ok());
        let now = status.as_ref().map_or(0, |s| s.time_ms);
        ui.weak(trl(&view::exporter_state(topo, id, status.as_ref(), now)));
    }
}
