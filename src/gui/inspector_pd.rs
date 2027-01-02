//! Prefixdelegering i egenskapspanelen: inställningarna för leverantören och
//! kunden, och leasarna i det byggda nätet.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::pd::{self, PdClient, PdServer};

fn field(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    );
}

/// Inställningarna för prefixdelegering i en router.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifs: &[String]) {
    heading(ui, tr("IPv6-prefix (DHCPv6-PD)"));
    ui.weak(tr("IA_PD: leverantören ger kundens router ett helt nät, t.ex. ett /56 (256 st /64). Routern ger varje LAN ett eget /64."));
    let mut server = n.ns.pd_server.is_some();
    if ui
        .checkbox(&mut server, tr("Delar ut prefix (leverantör)"))
        .changed()
    {
        n.ns.pd_server = server.then(|| PdServer {
            iface: ifs.first().cloned().unwrap_or_default(),
            pool: "fd00:100::/48".into(),
            ..PdServer::default()
        });
        on(n, server);
    }
    if let Some(s) = &mut n.ns.pd_server {
        egui::Grid::new(("pd_server", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Mot kunden"));
                iface_box(ui, ("pd_server_if", id), &mut s.iface, ifs);
                ui.end_row();
                ui.label(tr("Pool")).on_hover_text(tr("Nätet prefixen tas ur."));
                field(ui, &mut s.pool, "fd00:100::/48");
                ui.end_row();
                ui.label(tr("Längd"))
                    .on_hover_text(tr("Varje kunds prefix. /56 ger 256 LAN, /64 bara ett."));
                let mut len = s.delegated();
                if ui
                    .add(egui::DragValue::new(&mut len).range(48..=64).prefix("/"))
                    .changed()
                {
                    s.len = len;
                }
                ui.end_row();
                ui.label(tr("Lånetid"));
                let mut secs = s.lease();
                if ui
                    .add(egui::DragValue::new(&mut secs).range(60..=86400).suffix(" s"))
                    .changed()
                {
                    s.lease_secs = secs;
                }
                ui.end_row();
            });
    }
    let mut client = n.ns.pd_client.is_some();
    if ui.checkbox(&mut client, tr("Begär prefix (kund)")).changed() {
        n.ns.pd_client = client.then(|| PdClient {
            iface: ifs.first().cloned().unwrap_or_default(),
            lans: ifs.iter().skip(1).cloned().collect(),
        });
        on(n, client);
    }
    if let Some(c) = &mut n.ns.pd_client {
        ui.horizontal(|ui| {
            ui.label(tr("Mot leverantören"));
            iface_box(ui, ("pd_client_if", id), &mut c.iface, ifs);
        });
        ui.label(tr("LAN-portar"));
        ui.horizontal_wrapped(|ui| {
            for i in ifs.iter().filter(|i| **i != c.iface) {
                let mut used = c.lans.contains(i);
                if ui.checkbox(&mut used, i).changed() {
                    c.lans.retain(|x| x != i);
                    if used {
                        c.lans.push(i.clone());
                    }
                }
            }
        });
    }
}

fn on(n: &mut Node, enabled: bool) {
    if enabled {
        n.ns.forwarding = true;
        n.ns.disable_ipv6 = false;
    }
}

fn iface_box(ui: &mut egui::Ui, salt: (&str, NodeId), value: &mut String, ifs: &[String]) {
    egui::ComboBox::from_id_salt(salt)
        .width(145.0)
        .selected_text(value.clone())
        .show_ui(ui, |ui| {
            for i in ifs {
                ui.selectable_value(value, i.clone(), i);
            }
        });
}

/// Leasarna och hur prefixet delats upp i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo
        .node(id)
        .filter(|n| pd::server_of(n).is_some() || pd::client_of(n).is_some())
    else {
        return;
    };
    egui::CollapsingHeader::new(RichText::new(tr("Delegerade prefix")).strong())
        .id_salt(("pd_leases", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se leasarna."));
                return;
            }
            let key = format!("pd-state:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: pd::show_argv(&n.name),
                every_ms: 2_000,
            });
            let Some(o) = info.reads.get(&key) else {
                ui.weak(tr("Läser av..."));
                return;
            };
            if o.error.is_some() {
                ui.colored_label(yellow(ui), tr("Kunde inte läsa leasarna."));
                return;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let live = pd::parse_show(&o.text, now);
            if pd::server_of(n).is_some() {
                let rows = live
                    .leases
                    .iter()
                    .map(|l| {
                        let customer = customer(&live, l);
                        vec![l.prefix.clone(), customer, format!("{} s", l.left)]
                    })
                    .collect();
                super::routing::table(
                    ui,
                    ("pd_server_leases", id),
                    &[tr("Prefix"), tr("Kund (MAC)"), tr("Giltigt")],
                    rows,
                );
                if live.leases.is_empty() {
                    ui.weak(tr("Inget prefix är utdelat än."));
                }
            }
            if pd::client_of(n).is_some() {
                match &live.prefix {
                    Some(p) => {
                        ui.label(trf(format!("Fått prefix: {p}")));
                        for (port, addr) in &live.lans {
                            ui.label(format!("{port}: {addr}"));
                        }
                    }
                    None => {
                        ui.weak(tr("Inget prefix än."));
                    }
                }
            }
        });
}

/// Kundens MAC-adress, med nästa hopp som leverantören använder.
fn customer(live: &pd::Live, l: &pd::Lease) -> String {
    match live.routes.iter().find(|r| r.0 == l.prefix) {
        Some(r) => format!("{}\n{}", l.mac, r.1),
        None => l.mac.clone(),
    }
}
