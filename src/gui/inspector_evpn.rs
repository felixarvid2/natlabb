//! EVPN i egenskapspanelen: loopback, grannar, VNI:er med portar, och det
//! byggda nätets VTEP:ar och MAC-adresser.

use super::*;
use crate::evpn::{self, Vni};
use crate::i18n::{tr, trf};
use crate::model::Node;

/// Sektionen för en router med EVPN påslaget. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let Some(e) = &mut n.ns.routing.evpn else { return };
    ui.label(RichText::new(tr("EVPN")).strong());
    let mut peers = e.peers.join(", ");
    egui::Grid::new(("evpn_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Loopback"));
            ui.add(
                egui::TextEdit::singleline(&mut e.loopback)
                    .desired_width(145.0)
                    .hint_text("10.255.0.11"),
            );
            ui.end_row();
            ui.label(tr("Grannar"));
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut peers)
                        .desired_width(145.0)
                        .hint_text("10.255.0.1, 10.255.0.2"),
                )
                .on_hover_text(tr(
                    "Spine-routrarnas loopbackar på en leaf, leafernas på en spine.",
                ));
            if edit.changed() {
                // Tomma delar tas bort när fältet lämnas.
                e.peers = peers.split(',').map(|p| p.trim().to_string()).collect();
            }
            if edit.lost_focus() {
                e.peers.retain(|p| !p.is_empty());
            }
            ui.end_row();
            ui.label(tr("AS"));
            ui.add(super::routing::auto(&mut e.asn, u32::MAX, "65000"));
            ui.end_row();
        });
    ui.checkbox(&mut e.reflector, tr("Route reflector"))
        .on_hover_text(tr("Spine: skickar klienternas rutter vidare till de andra."));
    let mut remove = None;
    for (nr, v) in e.vnis.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label(tr("VNI"));
            ui.add(egui::DragValue::new(&mut v.vni).range(1..=evpn::MAX_VNI));
            if ui.small_button(tr("Ta bort")).clicked() {
                remove = Some(nr);
            }
        });
        let mut names = ifaces.to_vec();
        names.extend(v.ifaces.iter().filter(|i| !ifaces.contains(i)).cloned());
        ui.horizontal_wrapped(|ui| {
            for name in names {
                let mut on = v.ifaces.contains(&name);
                if ui.checkbox(&mut on, &name).changed() {
                    v.ifaces.retain(|i| i != &name);
                    if on {
                        v.ifaces.push(name.clone());
                    }
                }
            }
        });
        gateway_rows(ui, &mut e.gateways, id, v.vni);
    }
    if !e.gateways.is_empty() {
        egui::Grid::new(("evpn_gw_grid", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Gateway-MAC"));
                ui.add(
                    egui::TextEdit::singleline(&mut e.anycast_mac)
                        .desired_width(145.0)
                        .hint_text(crate::evpn_gw::DEFAULT_MAC),
                );
                ui.end_row();
                ui.label(tr("L3VNI (tenant)"));
                let default = crate::evpn_gw::DEFAULT_VRF;
                let mut vni = crate::evpn_gw::l3vni(e, default).unwrap_or(crate::evpn_gw::DEFAULT_L3VNI);
                if ui
                    .add(egui::DragValue::new(&mut vni).range(1..=evpn::MAX_VNI))
                    .changed()
                {
                    e.l3vnis.retain(|l| l.vrf != default);
                    if vni != crate::evpn_gw::DEFAULT_L3VNI {
                        e.l3vnis.push(crate::evpn_gw::L3Vni {
                            vrf: default.into(),
                            vni,
                        });
                    }
                }
                ui.end_row();
            });
    }
    if let Some(i) = remove {
        e.vnis.remove(i);
    }
    if ui
        .button(tr("+ Lägg till VNI"))
        .on_hover_text(tr("Ett L2-nät över VXLAN. Portarna får inte ha egna adresser."))
        .clicked()
    {
        let vni = e.vnis.iter().map(|v| v.vni).max().map_or(10010, |v| v + 10);
        e.vnis.push(Vni {
            vni: vni.min(evpn::MAX_VNI),
            ifaces: Vec::new(),
        });
    }
}

/// Gatewayadressen för ett VNI. Tom = ingen gateway (ett rent L2-nät).
fn gateway_rows(ui: &mut egui::Ui, list: &mut Vec<crate::evpn_gw::Gateway>, id: NodeId, vni: u32) {
    let at = list.iter().position(|g| g.vni == vni);
    let mut text = at.map_or_else(String::new, |i| list[i].addresses.join(", "));
    ui.horizontal(|ui| {
        ui.label(tr("Gateway"));
        let edit = ui
            .add(
                egui::TextEdit::singleline(&mut text)
                    .id_salt(("evpn_gw", id, vni))
                    .desired_width(145.0)
                    .hint_text("192.168.10.254/24"),
            )
            .on_hover_text(tr(
                "Samma adress i alla leafs. Datorerna använder den som gateway.",
            ));
        if edit.changed() {
            // Tomma delar tas bort när fältet lämnas.
            let parts = text.split(',').map(|a| a.trim().to_string()).collect();
            match list.iter().position(|g| g.vni == vni) {
                Some(i) => list[i].addresses = parts,
                None => list.push(crate::evpn_gw::Gateway {
                    vni,
                    addresses: parts,
                    ..Default::default()
                }),
            }
        }
        if edit.lost_focus() {
            for g in list.iter_mut() {
                g.addresses.retain(|a| !a.is_empty());
            }
            list.retain(|g| !g.addresses.is_empty());
        }
    });
    if let Some(g) = list.iter_mut().find(|g| g.vni == vni) {
        ui.horizontal(|ui| {
            ui.label(tr("VRF"));
            ui.add(
                egui::TextEdit::singleline(&mut g.vrf)
                    .id_salt(("evpn_vrf", id, vni))
                    .desired_width(100.0)
                    .hint_text(crate::evpn_gw::DEFAULT_VRF),
            );
        });
    }
}

/// VNI:erna enligt nodens zebra.
pub(super) fn live(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = evpn::parse_show(text);
    if list.is_empty() {
        ui.weak(tr("Inga VNI:er (en spine har inga)."));
        return;
    }
    for x in list {
        ui.label(RichText::new(trf(format!("VNI {}", x.vni))).strong());
        let vteps = if x.vteps.is_empty() {
            tr("inga än").to_string()
        } else {
            x.vteps.join(", ")
        };
        ui.label(trf(format!("Andra VTEP:ar: {vteps}")));
        egui::Grid::new(("evpn_macs", id, x.vni))
            .num_columns(2)
            .striped(true)
            .spacing([6.0, 4.0])
            .show(ui, |ui| {
                for m in x.macs {
                    ui.label(RichText::new(m.mac).monospace());
                    if m.vtep.is_empty() {
                        ui.label(trf(format!("lokal på {}", m.iface)));
                    } else {
                        ui.label(format!("via {}", m.vtep));
                    }
                    ui.end_row();
                }
            });
    }
}
