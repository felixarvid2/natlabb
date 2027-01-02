//! SRv6 i egenskapspanelen: locator, delade VRF:er, styrda vägar, tabellen ur
//! ritningen och rutterna i det byggda nätet.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::srv6::{self, Policy};

fn field(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    );
}

/// En lista skriven som ord med kommatecken eller blanksteg emellan.
fn words(ui: &mut egui::Ui, value: &mut Vec<String>, hint: &str) {
    let mut text = value.join(" ");
    let edit = ui.add(
        egui::TextEdit::singleline(&mut text)
            .desired_width(145.0)
            .hint_text(hint),
    );
    if edit.changed() {
        *value = text.split([' ', ',']).map(String::from).collect();
    }
    if edit.lost_focus() {
        value.retain(|x| !x.is_empty());
    }
}

/// Inställningarna för en router med SRv6.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    let vrfs: Vec<String> = n.ns.vrfs.iter().map(|v| v.name.clone()).collect();
    let Some(s) = &mut n.ns.routing.srv6 else {
        return;
    };
    heading(ui, tr("SRv6"));
    ui.horizontal(|ui| {
        ui.label(tr("Locator")).on_hover_text(tr(
            "Routerns eget nät för SID (/48 eller /64). Tomt: Nätlabb väljer.",
        ));
        field(ui, &mut s.locator, "fc00:0:1::/48");
    });
    if !vrfs.is_empty() {
        ui.label(tr("L3VPN: VRF:er att dela"))
            .on_hover_text(tr("Samma VRF-namn i en annan SRv6-router kopplas ihop."));
        ui.horizontal_wrapped(|ui| {
            for v in &vrfs {
                let mut on = s.vrfs.iter().any(|x| x == v);
                if ui.checkbox(&mut on, v).changed() {
                    s.vrfs.retain(|x| x != v);
                    if on {
                        s.vrfs.push(v.clone());
                    }
                }
            }
        });
    }
    ui.label(RichText::new(tr("Styrda vägar")).strong());
    let mut remove = None;
    for (k, p) in s.policies.iter_mut().enumerate() {
        egui::Grid::new(("srv6_policy", id, k))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Namn"));
                field(ui, &mut p.name, "bakvagen");
                ui.end_row();
                ui.label(tr("Mål"));
                field(ui, &mut p.endpoint, "pe2");
                ui.end_row();
                ui.label(tr("Via")).on_hover_text(tr(
                    "Routrar i ordning. p2>p3 tvingar paketet över just den länken.",
                ));
                words(ui, &mut p.via, "p2 p3");
                ui.end_row();
                ui.label(tr("VRF:er"));
                words(ui, &mut p.vrfs, "kund");
                ui.end_row();
                ui.label(tr("Nät"));
                words(ui, &mut p.prefixes, "10.9.0.0/24");
                ui.end_row();
            });
        if ui.button(tr("Ta bort vägen")).clicked() {
            remove = Some(k);
        }
    }
    if let Some(k) = remove {
        s.policies.remove(k);
    }
    if ui.button(tr("Lägg till väg")).clicked() {
        s.policies.push(Policy {
            name: format!("vag{}", s.policies.len() + 1),
            ..Policy::default()
        });
    }
}

/// SID och vägar ur ritningen, och rutterna i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id).filter(|n| srv6::of(n).is_some()) else {
        return;
    };
    let Some(table) = srv6::table(topo).into_iter().find(|t| t.node == n.name) else {
        return;
    };
    egui::CollapsingHeader::new(RichText::new(tr("SRv6: locator, SID och vägar")).strong())
        .id_salt(("srv6_table", id))
        .default_open(true)
        .show(ui, |ui| {
            ui.label(trf(format!("Locator {}", table.locator)));
            let rows = table
                .sids
                .iter()
                .map(|s| vec![s.sid.clone(), trl(&s.action).into_owned()])
                .collect();
            super::routing::table(ui, ("srv6_sids", id), &[tr("SID"), tr("Gör")], rows);
            if !table.routes.is_empty() {
                ui.add_space(4.0);
                ui.label(tr("Vägar ur ritningen"));
                for r in &table.routes {
                    let vrf = if r.vrf.is_empty() {
                        String::new()
                    } else {
                        format!(" (VRF {})", r.vrf)
                    };
                    let text = format!("{}{vrf}: {}", r.prefix, r.path);
                    ui.label(text).on_hover_text(r.segments.join("\n"));
                }
            }
            ui.add_space(4.0);
            ui.label(RichText::new(tr("I det byggda nätet")).strong());
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se rutterna i kärnan."));
                return;
            }
            let key = format!("srv6-state:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: srv6::show_argv(&n.name),
                every_ms: 2_000,
            });
            match info.reads.get(&key) {
                Some(o) if o.error.is_none() => {
                    let live = srv6::parse_show(&o.text);
                    let rows = live
                        .routes
                        .iter()
                        .map(|r| {
                            let table = if r.table.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", r.table)
                            };
                            vec![format!("{}{table}", r.dst), r.what.replace(", ", "\n")]
                        })
                        .collect();
                    super::routing::table(ui, ("srv6_live", id), &[tr("Mål"), tr("Rutt")], rows);
                    ui.label(trf(format!("Kastade utifrån: {} paket", live.dropped)));
                }
                Some(_) => {
                    ui.colored_label(yellow(ui), tr("Kunde inte läsa rutterna."));
                }
                None => {
                    ui.weak(tr("Läser av..."));
                }
            }
        });
}
