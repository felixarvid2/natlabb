//! Internetlänkar (två leverantörer) och regler i egenskapspanelen, och det
//! byggda nätets tillstånd per länk.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::wan::{self, PolicyRule, RuleAction, Uplink, Wan};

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

/// Vanliga DSCP-värden i listan.
const DSCP: [(u8, &str); 8] = [
    (0, "be (0)"),
    (8, "cs1 (8)"),
    (10, "af11 (10)"),
    (18, "af21 (18)"),
    (26, "af31 (26)"),
    (34, "af41 (34)"),
    (40, "cs5 (40)"),
    (46, "ef (46)"),
];

/// Första och sista porten i ett intervall.
fn ports(ui: &mut egui::Ui, first: &mut u16, last: &mut u16) {
    ui.horizontal(|ui| {
        ui.add(super::routing::auto(first, 65535, "alla"));
        if *first == 0 {
            *last = 0;
        } else {
            ui.label(tr("till"));
            ui.add(super::routing::auto(last, 65535, "-"));
        }
    });
}

fn rules(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let links: Vec<String> = wan::uplinks(n).iter().map(|u| u.iface.clone()).collect();
    let mut remove = None;
    let mut up = None;
    for (nr, r) in n.ns.policy.iter_mut().enumerate() {
        ui.label(RichText::new(trf(format!("Regel {}", nr + 1))).strong());
        ui.checkbox(&mut r.enabled, tr("På"))
            .on_hover_text(tr("Avstängda regler byggs inte."));
        egui::Grid::new(("policy", id, nr))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Namn"));
                text(ui, &mut r.name, "(valfritt)");
                ui.end_row();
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
                    ui.label(tr("Målport"));
                    ports(ui, &mut r.port, &mut r.port_to);
                    ui.end_row();
                    ui.label(tr("Källport"));
                    ports(ui, &mut r.sport, &mut r.sport_to);
                    ui.end_row();
                } else {
                    (r.port, r.port_to, r.sport, r.sport_to) = (0, 0, 0, 0);
                }
                ui.label("DSCP");
                let shown = match r.dscp {
                    None => tr("alla").to_string(),
                    Some(d) => DSCP
                        .iter()
                        .find(|x| x.0 == d)
                        .map_or_else(|| d.to_string(), |x| x.1.to_string()),
                };
                egui::ComboBox::from_id_salt(("policy_dscp", id, nr))
                    .selected_text(shown)
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut r.dscp, None, tr("alla"));
                        for (d, label) in DSCP {
                            ui.selectable_value(&mut r.dscp, Some(d), label);
                        }
                    });
                ui.end_row();
                ui.label(tr("In på"));
                dev_combo(ui, ("policy_iif", id, nr), &mut r.iif, ifaces, 90.0);
                ui.end_row();
                ui.label(tr("Gör"));
                egui::ComboBox::from_id_salt(("policy_action", id, nr))
                    .selected_text(tr(r.action.label()))
                    .width(90.0)
                    .show_ui(ui, |ui| {
                        for a in RuleAction::ALL {
                            ui.selectable_value(&mut r.action, a, tr(a.label()));
                        }
                    });
                ui.end_row();
                if r.action != RuleAction::Nexthop {
                    r.uplink.clear();
                    r.via.clear();
                    r.track = false;
                    return;
                }
                ui.label(tr("Ut genom länk"));
                dev_combo(ui, ("policy_link", id, nr), &mut r.uplink, &links, 90.0);
                ui.end_row();
                if r.uplink.is_empty() {
                    ui.label(tr("Eller nästa hopp"));
                    text(ui, &mut r.via, "10.0.0.1");
                    ui.end_row();
                    ui.label(tr("Spåra"));
                    ui.checkbox(&mut r.track, "").on_hover_text(tr(
                        "Prova nästa hopp. Svarar det inte vilar regeln tills det svarar igen.",
                    ));
                    ui.end_row();
                } else {
                    r.via.clear();
                    r.track = false;
                }
            });
        ui.horizontal(|ui| {
            if nr > 0
                && ui
                    .small_button(tr("Upp"))
                    .on_hover_text(tr("Reglerna provas uppifrån."))
                    .clicked()
            {
                up = Some(nr);
            }
            if ui.small_button(tr("Ta bort regeln")).clicked() {
                remove = Some(nr);
            }
        });
    }
    if let Some(i) = up {
        n.ns.policy.swap(i, i - 1);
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

/// Träffarna per regel, och om spårade nästa hopp svarar.
fn live_rules(
    ui: &mut egui::Ui,
    n: &Node,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    if wan::policy::nft_argv(n).is_none() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Reglernas träffar")).strong())
        .id_salt(("policy_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se träffarna."));
                return;
            }
            let key = format!("policy-hits:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: wan::policy::counters_argv(&n.name),
                every_ms: 2_000,
            });
            let Some(o) = info.reads.get(&key) else {
                ui.weak(tr("Läser av..."));
                return;
            };
            if o.error.is_some() {
                ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
                return;
            }
            let resting: Vec<u32> = info
                .reads
                .get(&format!("wan-status:{id:?}"))
                .map(|o| wan::parse_status(&o.text).rules)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| !r.1)
                .map(|r| r.0)
                .collect();
            for (nr, packets, _) in wan::policy::parse_counters(&o.text) {
                let rule = n.ns.policy.get(nr - 1);
                let name = rule.map(|r| r.name.as_str()).unwrap_or_default();
                ui.label(trf(format!("Regel {nr} {name}: {packets} paket")));
                if resting.contains(&(wan::POLICY_TABLE + nr as u32 - 1)) {
                    ui.colored_label(yellow(ui), tr("vilar: nästa hopp svarar inte"));
                }
            }
        });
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
    live_rules(ui, n, id, info, actions);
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
