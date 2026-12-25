//! Internetlänkar (två leverantörer) och regler i egenskapspanelen, och det
//! byggda nätets tillstånd per länk.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::wan::{self, PolicyRule, Uplink, Wan};

fn text(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(145.0)
            .hint_text(trl(hint).into_owned()),
    );
}

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let router = n.kind == NodeKind::Router;
    if !n.creates_netns() || !(router || n.ns.wan.is_some() || !n.ns.policy.is_empty()) {
        return;
    }
    heading(ui, tr("Internetlänkar och regler"));
    links(ui, n, id, ifaces);
    ui.add_space(6.0);
    rules(ui, n, id, ifaces);
}

fn links(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let mut remove = None;
    let mut up = None;
    if let Some(w) = &mut n.ns.wan {
        for (nr, u) in w.uplinks.iter_mut().enumerate() {
            ui.label(RichText::new(trf(format!("Länk {}", nr + 1))).strong());
            egui::Grid::new(("wan_link", id, nr))
                .num_columns(2)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    ui.label(tr("Gränssnitt"));
                    dev_combo(ui, ("wan_if", id, nr), &mut u.iface, ifaces, 90.0);
                    ui.end_row();
                    ui.label(tr("Gateway"));
                    text(ui, &mut u.gateway, "203.0.113.1");
                    ui.end_row();
                    ui.label(tr("Gateway IPv6"));
                    text(ui, &mut u.gateway6, "(valfritt)");
                    ui.end_row();
                    ui.label(tr("Provmål"));
                    text(ui, &mut u.check, "198.51.100.1");
                    ui.end_row();
                    if !u.gateway6.is_empty() {
                        ui.label(tr("Provmål IPv6"));
                        text(ui, &mut u.check6, "(gatewayen)");
                        ui.end_row();
                    }
                    if w.balance {
                        ui.label(tr("Vikt"));
                        ui.add(super::routing::auto(&mut u.weight, 100, "1"));
                        ui.end_row();
                    }
                });
            ui.horizontal(|ui| {
                if nr > 0
                    && ui
                        .small_button(tr("Upp"))
                        .on_hover_text(tr("Föredra den här länken mer."))
                        .clicked()
                {
                    up = Some(nr);
                }
                if ui.small_button(tr("Ta bort länken")).clicked() {
                    remove = Some(nr);
                }
            });
        }
        if let Some(i) = up {
            w.uplinks.swap(i, i - 1);
        }
        if let Some(i) = remove {
            w.uplinks.remove(i);
        }
        ui.checkbox(&mut w.balance, tr("Dela lasten"))
            .on_hover_text(tr("Annars används den första länken som svarar."));
        ui.checkbox(&mut w.nat, tr("NAT ut genom länkarna"));
        egui::Grid::new(("wan_times", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Provtid (s)"));
                ui.add(super::routing::auto(&mut w.interval, 60, "2"));
                ui.end_row();
                ui.label(tr("Missar för nere"));
                ui.add(super::routing::auto(&mut w.fail, 20, "3"));
                ui.end_row();
                ui.label(tr("Svar för uppe"));
                ui.add(super::routing::auto(&mut w.recover, 20, "3"));
                ui.end_row();
            });
    }
    if ui
        .button(tr("+ Lägg till internetlänk"))
        .on_hover_text(tr(
            "Två eller flera leverantörer med hälsokontroll och automatisk växling.",
        ))
        .clicked()
    {
        n.ns.forwarding = true;
        let w = n.ns.wan.get_or_insert_with(Wan::default);
        w.uplinks.push(Uplink {
            iface: ifaces.get(w.uplinks.len() + 1).cloned().unwrap_or_default(),
            ..Uplink::default()
        });
    }
    if n.ns.wan.as_ref().is_some_and(|w| w.uplinks.is_empty()) {
        n.ns.wan = None;
    }
}

fn rules(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let links: Vec<String> = wan::uplinks(n).iter().map(|u| u.iface.clone()).collect();
    let mut remove = None;
    for (nr, r) in n.ns.policy.iter_mut().enumerate() {
        ui.label(RichText::new(trf(format!("Regel {}", nr + 1))).strong());
        egui::Grid::new(("policy", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Källa"));
                text(ui, &mut r.src, "alla");
                ui.end_row();
                ui.label(tr("Mål"));
                text(ui, &mut r.dst, "alla");
                ui.end_row();
                ui.label(tr("Protokoll"));
                let shown = if r.proto.is_empty() { tr("alla") } else { &r.proto };
                egui::ComboBox::from_id_salt(("policy_proto", id, nr))
                    .selected_text(shown.to_string())
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut r.proto, String::new(), tr("alla"));
                        for p in ["tcp", "udp", "icmp"] {
                            ui.selectable_value(&mut r.proto, p.to_string(), p);
                        }
                    });
                ui.end_row();
                if matches!(r.proto.as_str(), "tcp" | "udp") {
                    ui.label(tr("Port"));
                    ui.add(super::routing::auto(&mut r.port, 65535, "alla"));
                    ui.end_row();
                } else {
                    r.port = 0;
                }
                ui.label(tr("In på"));
                dev_combo(ui, ("policy_iif", id, nr), &mut r.iif, ifaces, 90.0);
                ui.end_row();
                ui.label(tr("Ut genom länk"));
                dev_combo(ui, ("policy_link", id, nr), &mut r.uplink, &links, 90.0);
                ui.end_row();
                if r.uplink.is_empty() {
                    ui.label(tr("Eller nästa hopp"));
                    text(ui, &mut r.via, "10.0.0.1");
                    ui.end_row();
                } else {
                    r.via.clear();
                }
            });
        if ui.small_button(tr("Ta bort regeln")).clicked() {
            remove = Some(nr);
        }
    }
    if let Some(i) = remove {
        n.ns.policy.remove(i);
    }
    if ui
        .button(tr("+ Lägg till regel"))
        .on_hover_text(tr("Välj nästa hopp efter källa, mål, port eller gränssnitt."))
        .clicked()
    {
        n.ns.forwarding = true;
        n.ns.policy.push(PolicyRule::default());
    }
}

/// Tillståndet i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if wan::watch_argv(n).is_empty() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Internetlänkarnas tillstånd")).strong())
        .id_salt(("wan_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se vilka länkar som svarar."));
                return;
            }
            let key = format!("wan-status:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: wan::show_argv(&n.name),
                every_ms: 2_000,
            });
            let status = match info.reads.get(&key) {
                Some(o) if o.error.is_none() => wan::parse_status(&o.text),
                Some(_) => {
                    ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
                    return;
                }
                None => {
                    ui.weak(tr("Läser av..."));
                    return;
                }
            };
            if status.uplinks.is_empty() {
                ui.weak(tr("Vakten har inte provat länkarna än."));
            }
            for u in &status.uplinks {
                ui.horizontal(|ui| {
                    if u.up {
                        ui.label(RichText::new(tr("Uppe")).strong());
                    } else {
                        ui.colored_label(yellow(ui), tr("Nere"));
                    }
                    ui.label(&u.iface);
                    match u.up6 {
                        Some(true) => ui.label(tr("IPv6 uppe")),
                        Some(false) => ui.colored_label(yellow(ui), tr("IPv6 nere")),
                        None => ui.label(""),
                    };
                });
            }
            for line in status.log.iter().rev().take(4).rev() {
                ui.weak(line);
            }
        });
}
