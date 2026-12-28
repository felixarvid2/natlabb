//! Tunnlar i egenskapspanelen: GRE-tunnlarna och vad de gör i det byggda nätet.

use super::*;
use crate::dmvpn::{self, Dmvpn, Role};
use crate::gre::{self, Gre};
use crate::i18n::{tr, trf};
use crate::model::Node;

fn text_row(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str, secret: bool) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .password(secret)
            .desired_width(145.0)
            .hint_text(hint),
    );
    ui.end_row();
}

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    if !gre::capable(n) {
        return;
    }
    if n.kind == NodeKind::Router || n.ns.dmvpn.is_some() {
        dmvpn_settings(ui, n, id, ifaces);
    }
    if !(n.kind == NodeKind::Router || !n.ns.gre.is_empty()) {
        return;
    }
    heading(ui, tr("Tunnlar (GRE)"));
    let mut remove = None;
    for (nr, g) in n.ns.gre.iter_mut().enumerate() {
        egui::Grid::new(("gre_grid", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                text_row(ui, tr("Namn"), &mut g.name, "tunnel0", false);
                ui.label(tr("Källa"));
                dev_combo(ui, ("gre_src", id, nr), &mut g.local, ifaces, 90.0);
                ui.end_row();
                text_row(ui, tr("Till (underlag)"), &mut g.remote, "203.0.113.2", false);
                text_row(ui, tr("Inre adress"), &mut g.address, "10.255.0.1/30", false);
                text_row(ui, tr("Inre IPv6"), &mut g.address6, "fd00:ff::1/64", false);
                ui.label(tr("Nyckel"));
                ui.add(routing::auto(&mut g.key, u32::MAX, "ingen").speed(1.0))
                    .on_hover_text(tr("0 = ingen nyckel. Samma i båda ändar."));
                ui.end_row();
                ui.label("MTU");
                ui.add(routing::auto(&mut g.mtu, 9000, "standard"))
                    .on_hover_text(trf(format!("0 = {}", gre::mtu(g))));
                ui.end_row();
            });
        ui.checkbox(&mut g.ipsec, tr("Kryptera med IPsec"));
        if g.ipsec {
            egui::Grid::new(("gre_psk", id, nr))
                .num_columns(2)
                .show(ui, |ui| {
                    text_row(ui, tr("Nyckel (PSK)"), &mut g.psk, "", true);
                });
            if !crate::ipsec::psk_ok(&g.psk) {
                ui.colored_label(yellow(ui), tr("Ange 8-64 tecken, samma i båda ändar."));
            }
        }
        if ui.small_button(tr("Ta bort tunneln")).clicked() {
            remove = Some(nr);
        }
        ui.add_space(4.0);
    }
    if let Some(i) = remove {
        n.ns.gre.remove(i);
    }
    if ui.button(tr("+ Lägg till tunnel")).clicked() {
        let name = gre::free_name(n);
        n.ns.gre.push(Gre {
            name,
            local: ifaces.first().cloned().unwrap_or_else(|| "eth0".into()),
            ..Gre::default()
        });
        n.ns.forwarding = true;
    }
}

/// DMVPN-sektionen för en nod.
fn dmvpn_settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    heading(ui, "DMVPN");
    let mut on = n.ns.dmvpn.is_some();
    if ui
        .checkbox(&mut on, tr("Med i ett DMVPN-nät"))
        .on_hover_text(tr(
            "Ett nav och flera kontor med mGRE och NHRP. Kontoren hittar varandra direkt.",
        ))
        .changed()
    {
        n.ns.dmvpn = on.then(|| Dmvpn {
            tunnel: "dmvpn0".into(),
            local: ifaces.first().cloned().unwrap_or_else(|| "eth0".into()),
            key: 1,
            ..Dmvpn::default()
        });
        n.ns.forwarding |= on;
    }
    let Some(d) = &mut n.ns.dmvpn else { return };
    egui::Grid::new(("dmvpn_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("Roll"));
            egui::ComboBox::from_id_salt(("dmvpn_role", id))
                .selected_text(tr(d.role.label()))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for r in [Role::Hub, Role::Spoke] {
                        ui.selectable_value(&mut d.role, r, tr(r.label()));
                    }
                });
            ui.end_row();
            text_row(ui, tr("Namn"), &mut d.tunnel, "dmvpn0", false);
            ui.label(tr("Källa"));
            dev_combo(ui, ("dmvpn_src", id), &mut d.local, ifaces, 90.0);
            ui.end_row();
            text_row(ui, tr("Inre adress"), &mut d.address, "10.255.0.2/24", false);
            text_row(ui, tr("Inre IPv6"), &mut d.address6, "fd00:ff::2/64", false);
            if d.role == Role::Spoke {
                text_row(
                    ui,
                    tr("Navet (underlag)"),
                    &mut d.hub_underlay,
                    "203.0.113.2",
                    false,
                );
                text_row(ui, tr("Navet (inre)"), &mut d.hub_address, "10.255.0.1", false);
            }
            ui.label(tr("Nät-id"));
            ui.add(routing::auto(&mut d.network_id, u32::MAX, "standard").speed(1.0))
                .on_hover_text(tr("0 = 1. Samma i hela nätet."));
            ui.end_row();
            ui.label(tr("Nyckel"));
            ui.add(routing::auto(&mut d.key, u32::MAX, "ingen").speed(1.0))
                .on_hover_text(tr("GRE-nyckel, 0 = ingen. Samma i hela nätet."));
            ui.end_row();
            text_row(ui, tr("NHRP-lösenord"), &mut d.password, "", true);
            ui.label(tr("Giltighet (s)"));
            ui.add(routing::auto(&mut d.holdtime, 65535, "standard"))
                .on_hover_text(tr("Hur länge en registrering och en genväg gäller. 0 = 600."));
            ui.end_row();
        });
    if !dmvpn::password_ok(&d.password) {
        ui.colored_label(yellow(ui), tr("Högst 8 tecken."));
    }
    ui.checkbox(&mut d.ipsec, tr("Kryptera med IPsec"));
    if d.ipsec {
        egui::Grid::new(("dmvpn_psk", id)).num_columns(2).show(ui, |ui| {
            text_row(ui, tr("Nyckel (PSK)"), &mut d.psk, "", true);
        });
        if !crate::ipsec::psk_ok(&d.psk) {
            ui.colored_label(yellow(ui), tr("Ange 8-64 tecken, samma i båda ändar."));
        }
    }
}

/// Visar avläsningen `key` (argv körs vid behov), eller varför den inte finns.
fn read(
    ui: &mut egui::Ui,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    key: String,
    argv: Vec<String>,
    empty: &'static str,
) {
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv,
        every_ms: 2_000,
    });
    match info.reads.get(&key) {
        Some(o) if o.error.is_none() => {
            let text = crate::ipsec::clean_output(&o.text);
            if text.is_empty() {
                ui.weak(tr(empty));
            } else {
                ui.label(RichText::new(text).monospace().size(11.0));
            }
        }
        Some(_) => {
            ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
        }
        None => {
            ui.weak(tr("Läser av..."));
        }
    }
}

/// Tunnlarnas läge i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if info.applied && dmvpn::built(topo, n).is_some() {
        egui::CollapsingHeader::new(RichText::new(tr("DMVPN-status")).strong())
            .id_salt(("dmvpn_live", id))
            .default_open(true)
            .show(ui, |ui| {
                ui.label(RichText::new(tr("NHRP-cache och genvägar")).strong());
                read(
                    ui,
                    info,
                    actions,
                    format!("nhrp:{id:?}"),
                    dmvpn::nhrp_argv(&n.name),
                    "nhrpd svarade inte med något.",
                );
                if dmvpn::built(topo, n).is_some_and(|b| b.address6.is_some()) {
                    ui.label(RichText::new("IPv6").strong());
                    read(
                        ui,
                        info,
                        actions,
                        format!("nhrp6:{id:?}"),
                        dmvpn::nhrp6_argv(&n.name),
                        "nhrpd svarade inte med något.",
                    );
                }
                if gre::uses_ipsec(n) {
                    ui.label(RichText::new(tr("IPsec (SA)")).strong());
                    read(
                        ui,
                        info,
                        actions,
                        format!("dmvpn-sas:{id:?}"),
                        gre::sas_argv(&n.name),
                        "Ingen SA än: den förhandlas när trafik går i tunneln.",
                    );
                }
            });
    }
    if gre::built(topo, n).is_empty() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Tunnelstatus")).strong())
        .id_salt(("gre_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se tunnlarna."));
                return;
            }
            read(
                ui,
                info,
                actions,
                format!("gre:{id:?}"),
                gre::show_argv(&n.name),
                "Inga tunnlar finns i kärnan.",
            );
            if gre::uses_ipsec(n) {
                ui.label(RichText::new(tr("IPsec (SA)")).strong());
                read(
                    ui,
                    info,
                    actions,
                    format!("gre-sas:{id:?}"),
                    gre::sas_argv(&n.name),
                    "Ingen SA än: den förhandlas när trafik går i tunneln.",
                );
            }
        });
}
