//! PPPoE i egenskapspanelen: kundens uppringning, leverantörens konton och
//! sessionens läge i det byggda nätet.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::pppoe::{self, PppoeAccount, PppoeClient, PppoeServer, State};

fn text_row(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    );
    ui.end_row();
}

fn password_row(ui: &mut egui::Ui, value: &mut String) {
    ui.label(tr("Lösenord"));
    ui.add(
        egui::TextEdit::singleline(value)
            .password(true)
            .desired_width(145.0)
            .hint_text("natlabb"),
    );
    ui.end_row();
}

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.pppoe.is_some() || n.ns.pppoe_server.is_some()) {
        return;
    }
    heading(ui, tr("PPPoE"));
    let wan = ifaces.first().cloned().unwrap_or_else(|| "eth0".into());
    let mut dials = n.ns.pppoe.is_some();
    if ui
        .checkbox(&mut dials, tr("Ringer upp (kund)"))
        .on_hover_text(tr(
            "Routern loggar in hos en leverantör och får adress, standardrutt och NAT.",
        ))
        .changed()
    {
        n.ns.pppoe = dials.then(|| PppoeClient {
            iface: wan.clone(),
            ..Default::default()
        });
        n.ns.forwarding |= dials;
    }
    if let Some(c) = &mut n.ns.pppoe {
        egui::Grid::new(("pppoe_grid", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Gränssnitt"));
                dev_combo(ui, ("pppoe_if", id), &mut c.iface, ifaces, 90.0);
                ui.end_row();
                text_row(ui, tr("Användare"), &mut c.username, "anna");
                password_row(ui, &mut c.password);
            });
        let mut nat = !c.no_nat;
        if ui
            .checkbox(&mut nat, tr("NAT ut genom ppp0"))
            .on_hover_text(tr(
                "Trafik från LAN:et maskeras till den adress leverantören gett.",
            ))
            .changed()
        {
            c.no_nat = !nat;
        }
        if !pppoe::password_ok(&c.password) {
            ui.colored_label(
                yellow(ui),
                tr("Lösenordet får inte ha citattecken, bakstreck eller @ först."),
            );
        }
    }
    let mut serves = n.ns.pppoe_server.is_some();
    if ui
        .checkbox(&mut serves, tr("Tar emot (leverantör)"))
        .on_hover_text(tr(
            "pppoe-server på ett gränssnitt mot kunderna, med egna konton.",
        ))
        .changed()
    {
        n.ns.pppoe_server = serves.then(|| PppoeServer {
            iface: wan.clone(),
            accounts: vec![PppoeAccount {
                name: "anna".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        n.ns.forwarding |= serves;
    }
    let Some(s) = &mut n.ns.pppoe_server else { return };
    egui::Grid::new(("pppoes_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Gränssnitt"));
            dev_combo(ui, ("pppoes_if", id), &mut s.iface, ifaces, 90.0);
            ui.end_row();
            text_row(ui, tr("Routerns adress"), &mut s.local, pppoe::DEFAULT_LOCAL);
            text_row(ui, tr("Pool från"), &mut s.pool_start, pppoe::DEFAULT_POOL);
            ui.label(tr("Antal"));
            ui.add(egui::DragValue::new(&mut s.pool_size).range(1..=pppoe::MAX_POOL));
            ui.end_row();
        });
    ui.label(RichText::new(tr("Konton")).strong());
    let mut remove = None;
    for (nr, a) in s.accounts.iter_mut().enumerate() {
        egui::Grid::new(("pppoes_acc", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                text_row(ui, tr("Användare"), &mut a.name, "anna");
                password_row(ui, &mut a.password);
                text_row(ui, tr("Fast adress"), &mut a.address, "ur poolen");
            });
        if ui.small_button(tr("Ta bort kontot")).clicked() {
            remove = Some(nr);
        }
        ui.add_space(4.0);
    }
    if let Some(i) = remove {
        s.accounts.remove(i);
    }
    if ui.button(tr("+ Lägg till konto")).clicked() {
        s.accounts.push(PppoeAccount::default());
    }
}

/// Sessionens läge i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if !pppoe::enabled(n) {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("PPPoE-status")).strong())
        .id_salt(("pppoe_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se sessionen."));
                return;
            }
            let sides = [
                ("client", pppoe::client(n).is_some()),
                ("server", pppoe::server(n).is_some()),
            ];
            for (side, _) in sides.into_iter().filter(|s| s.1) {
                let key = format!("pppoe-{side}:{id:?}");
                actions.push(InspectorAction::Read {
                    key: key.clone(),
                    argv: pppoe::show_argv(&n.name, side),
                    every_ms: 2_000,
                });
                let status = match info.reads.get(&key) {
                    Some(o) if o.error.is_none() => pppoe::parse_status(&o.text),
                    Some(_) => {
                        ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
                        continue;
                    }
                    None => {
                        ui.weak(tr("Läser av..."));
                        continue;
                    }
                };
                if side == "client" {
                    let text = tr(status.state.label());
                    match status.state {
                        State::Connected => ui.label(RichText::new(text).strong()),
                        State::Connecting => ui.weak(text),
                        State::Refused | State::Stopped => ui.colored_label(yellow(ui), text),
                    };
                    for s in &status.sessions {
                        ui.label(trf(format!("{}: {} (motpart {})", s.iface, s.local, s.peer)));
                    }
                    if let Some(u) = status.uptime {
                        ui.label(trf(format!("uppe i {}", pppoe::uptime_text(u))));
                    }
                } else {
                    let what = if status.running { tr("kör") } else { tr("stoppad") };
                    ui.label(trf(format!(
                        "Leverantören {what}, {} sessioner",
                        status.sessions.len()
                    )));
                    for s in &status.sessions {
                        ui.label(format!("{}: {}", s.iface, s.peer));
                    }
                }
                ui.add_space(4.0);
                ui.label(RichText::new(tr("Logg")).strong());
                for line in status.log.iter().rev().take(5).rev() {
                    ui.label(RichText::new(line).monospace().size(11.0));
                }
            }
        });
}
