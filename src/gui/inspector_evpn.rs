//! EVPN i egenskapspanelen: loopback, grannar, VNI:er med portar, och det
//! byggda nätets VTEP:ar och MAC-adresser.

use super::*;
use crate::evpn::{self, Vni};
use crate::model::Node;

/// Sektionen för en router med EVPN påslaget. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let Some(e) = &mut n.ns.routing.evpn else { return };
    ui.label(RichText::new("EVPN").strong());
    let mut peers = e.peers.join(", ");
    egui::Grid::new(("evpn_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Loopback");
            ui.add(
                egui::TextEdit::singleline(&mut e.loopback)
                    .desired_width(145.0)
                    .hint_text("10.255.0.11"),
            );
            ui.end_row();
            ui.label("Grannar");
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut peers)
                        .desired_width(145.0)
                        .hint_text("10.255.0.1, 10.255.0.2"),
                )
                .on_hover_text("Spine-routrarnas loopbackar på en leaf, leafernas på en spine.");
            if edit.changed() {
                // Tomma delar tas bort när fältet lämnas.
                e.peers = peers.split(',').map(|p| p.trim().to_string()).collect();
            }
            if edit.lost_focus() {
                e.peers.retain(|p| !p.is_empty());
            }
            ui.end_row();
            ui.label("AS");
            ui.add(super::routing::auto(&mut e.asn, u32::MAX, "65000"));
            ui.end_row();
        });
    ui.checkbox(&mut e.reflector, "Route reflector")
        .on_hover_text("Spine: skickar klienternas rutter vidare till de andra.");
    let mut remove = None;
    for (nr, v) in e.vnis.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label("VNI");
            ui.add(egui::DragValue::new(&mut v.vni).range(1..=evpn::MAX_VNI));
            if ui.small_button("Ta bort").clicked() {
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
    }
    if let Some(i) = remove {
        e.vnis.remove(i);
    }
    if ui
        .button("+ Lägg till VNI")
        .on_hover_text("Ett L2-nät över VXLAN. Portarna får inte ha egna adresser.")
        .clicked()
    {
        let vni = e.vnis.iter().map(|v| v.vni).max().map_or(10010, |v| v + 10);
        e.vnis.push(Vni {
            vni: vni.min(evpn::MAX_VNI),
            ifaces: Vec::new(),
        });
    }
}

/// VNI:erna enligt nodens zebra.
pub(super) fn live(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let list = evpn::parse_show(text);
    if list.is_empty() {
        ui.weak("Inga VNI:er (en spine har inga).");
        return;
    }
    for x in list {
        ui.label(RichText::new(format!("VNI {}", x.vni)).strong());
        let vteps = if x.vteps.is_empty() {
            "inga än".to_string()
        } else {
            x.vteps.join(", ")
        };
        ui.label(format!("Andra VTEP:ar: {vteps}"));
        egui::Grid::new(("evpn_macs", id, x.vni))
            .num_columns(2)
            .striped(true)
            .spacing([6.0, 4.0])
            .show(ui, |ui| {
                for m in x.macs {
                    ui.label(RichText::new(m.mac).monospace());
                    if m.vtep.is_empty() {
                        ui.label(format!("lokal på {}", m.iface));
                    } else {
                        ui.label(format!("via {}", m.vtep));
                    }
                    ui.end_row();
                }
            });
    }
}
