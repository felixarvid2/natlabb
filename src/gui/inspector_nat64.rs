//! NAT64 i egenskapspanelen: påslag, prefix och pool, och översättarens läge i
//! det byggda nätet.

use super::*;
use crate::i18n::{tr, trf};
use crate::model::Node;
use crate::nat64::{self, Nat64};

/// Inställningarna för en router.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    if n.kind != NodeKind::Router && n.ns.nat64.is_none() {
        return;
    }
    ui.add_space(6.0);
    let mut on = n.ns.nat64.is_some();
    if ui
        .checkbox(&mut on, tr("NAT64 (IPv6 till IPv4)"))
        .on_hover_text(tr(
            "Datorer med bara IPv6 når servrar med IPv4, med tayga. Kryssa i IPv6 i enheten.",
        ))
        .changed()
    {
        n.ns.nat64 = on.then(Nat64::default);
        if on {
            n.ns.forwarding = true;
            n.ns.disable_ipv6 = false;
        }
    }
    let Some(c) = &mut n.ns.nat64 else { return };
    egui::Grid::new(("nat64_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Prefix"));
            ui.add(
                egui::TextEdit::singleline(&mut c.prefix)
                    .desired_width(145.0)
                    .hint_text(nat64::DEFAULT_PREFIX),
            );
            ui.end_row();
            ui.label(tr("IPv4-pool"));
            ui.add(
                egui::TextEdit::singleline(&mut c.pool)
                    .desired_width(145.0)
                    .hint_text(nat64::DEFAULT_POOL),
            );
            ui.end_row();
        });
    ui.weak(tr(
        "Slå även på DNS64 i en Bind9-server, så att namnen får IPv6-adresser.",
    ));
}

/// Översättarens läge i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if nat64::of(n).is_none() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("NAT64-status")).strong())
        .id_salt(("nat64_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se översättaren."));
                return;
            }
            let key = format!("nat64:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: nat64::show_argv(&n.name),
                every_ms: 2_000,
            });
            let live = match info.reads.get(&key) {
                Some(o) if o.error.is_none() => nat64::parse_show(&o.text),
                Some(_) => {
                    ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
                    return;
                }
                None => {
                    ui.weak(tr("Läser av..."));
                    return;
                }
            };
            if live.running {
                ui.label(RichText::new(tr("tayga kör")).strong());
            } else {
                ui.colored_label(yellow(ui), tr("tayga kör inte"));
            }
            ui.label(trf(format!(
                "Paket: {} in, {} ut",
                live.packets.0, live.packets.1
            )));
            for (v6, v4) in &live.mappings {
                ui.label(RichText::new(trf(format!("{v6} är {v4}"))).monospace().size(11.0));
            }
            if live.mappings.is_empty() {
                ui.weak(tr("Inga adresser utdelade ännu (tabellen skrivs då och då)."));
            }
        });
}
