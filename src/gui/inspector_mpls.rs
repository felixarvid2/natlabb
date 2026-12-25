//! MPLS i egenskapspanelen: loopback, kärnnätets gränssnitt, PE-grannar och
//! kundernas VRF:er, och det byggda nätets LDP-grannar, LFIB och VPN-rutter.

use super::*;
use crate::model::Node;
use crate::mpls::{self, L3Vrf};

fn field(ui: &mut egui::Ui, value: &mut String, hint: &str) -> egui::Response {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(hint),
    )
}

/// En kommaseparerad lista i ett textfält.
fn list(ui: &mut egui::Ui, value: &mut Vec<String>, hint: &str) -> egui::Response {
    let mut text = value.join(", ");
    let edit = field(ui, &mut text, hint);
    if edit.changed() {
        // Tomma delar tas bort när fältet lämnas.
        *value = text.split(',').map(|x| x.trim().to_string()).collect();
    }
    if edit.lost_focus() {
        value.retain(|x| !x.is_empty());
    }
    edit
}

/// Sektionen för en router med MPLS påslaget. `ifaces` är gränssnitten utanför
/// VRF:erna.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let vrfs: Vec<String> = n.ns.vrfs.iter().map(|v| v.name.clone()).collect();
    let Some(m) = &mut n.ns.routing.mpls else {
        return;
    };
    ui.label(RichText::new("MPLS").strong());
    egui::Grid::new(("mpls_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label("Loopback");
            field(ui, &mut m.loopback, "10.255.0.1");
            ui.end_row();
            ui.label("Lösenord");
            ui.add(
                egui::TextEdit::singleline(&mut m.password)
                    .desired_width(145.0)
                    .password(true)
                    .hint_text("(inget)"),
            )
            .on_hover_text("MD5 för LDP och BGP. Alla MPLS-routrar ska ha samma.");
            ui.end_row();
            ui.label("PE-grannar");
            list(ui, &mut m.peers, "10.255.0.3")
                .on_hover_text("De andra PE-routrarnas loopbackar. Tomt i en P-router.");
            ui.end_row();
            ui.label("AS");
            ui.add(super::routing::auto(&mut m.asn, u32::MAX, "65000"));
            ui.end_row();
        });
    ui.weak("Gränssnitt mot kärnnätet (LDP)");
    let mut names = ifaces.to_vec();
    names.extend(m.ifaces.iter().filter(|i| !ifaces.contains(i)).cloned());
    ui.horizontal_wrapped(|ui| {
        for name in names {
            let mut on = m.ifaces.contains(&name);
            if ui.checkbox(&mut on, &name).changed() {
                if on {
                    m.ifaces.push(name);
                } else {
                    m.ifaces.retain(|i| *i != name);
                }
            }
        }
    });
    let mut listed = vrfs;
    for v in &m.vrfs {
        if !listed.contains(&v.vrf) {
            listed.push(v.vrf.clone());
        }
    }
    if listed.is_empty() {
        ui.weak("En PE behöver en VRF per kund (under VRF).");
    }
    for name in listed {
        let at = m.vrfs.iter().position(|v| v.vrf == name);
        let mut on = at.is_some();
        if ui.checkbox(&mut on, format!("VPN för VRF {name}")).changed() {
            match at {
                Some(k) => {
                    m.vrfs.remove(k);
                }
                None => m.vrfs.push(L3Vrf {
                    vrf: name.clone(),
                    rd: format!("{}:{}", mpls::DEFAULT_ASN, m.vrfs.len() + 1),
                    ..L3Vrf::default()
                }),
            }
            continue;
        }
        let Some(v) = at.map(|k| &mut m.vrfs[k]) else {
            continue;
        };
        egui::Grid::new(("mpls_vrf", id, &name))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("RD");
                field(ui, &mut v.rd, "65000:1");
                ui.end_row();
                ui.label("RT in");
                list(ui, &mut v.import, "som RD");
                ui.end_row();
                ui.label("RT ut");
                list(ui, &mut v.export, "som RD");
                ui.end_row();
            });
    }
}

/// LDP-grannar, LFIB och VPN-rutter.
pub(super) fn live(ui: &mut egui::Ui, id: NodeId, text: &str) {
    let state = mpls::parse_show(text);
    if state.neighbors.is_empty() {
        ui.weak("Inga LDP-grannar än. Det kan ta upp till en minut.");
    } else {
        let rows = state
            .neighbors
            .into_iter()
            .map(|x| vec![x.router_id, x.state, x.uptime])
            .collect();
        super::routing::table(ui, ("ldp", id), &["LDP-granne", "Tillstånd", "Uppe"], rows);
    }
    if !state.lfib.is_empty() {
        ui.label("LFIB");
        let rows = state
            .lfib
            .into_iter()
            .map(|x| {
                let out = if x.out_labels.is_empty() {
                    "tas bort".to_string()
                } else {
                    x.out_labels
                };
                vec![x.in_label.to_string(), out, x.next, x.from]
            })
            .collect();
        super::routing::table(ui, ("lfib", id), &["In", "Ut", "Nästa", "Från"], rows);
    }
    if !state.routes.is_empty() {
        ui.label("VPN-rutter");
        let rows = state
            .routes
            .into_iter()
            .map(|x| {
                let hop = if x.next_hop.is_empty() {
                    "här".to_string()
                } else {
                    x.next_hop
                };
                vec![x.rd, x.prefix, hop]
            })
            .collect();
        super::routing::table(ui, ("vpn", id), &["RD", "Nät", "PE"], rows);
    }
}
