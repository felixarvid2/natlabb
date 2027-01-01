//! Trådlöst i egenskapspanelen: accesspunktens inställningar, datorns
//! trådlösa länk och läget i det byggda nätet.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::model::Node;
use crate::wifi::{self, ApConfig, Security, Ssid};
use crate::wifi_roam;

/// Accesspunktens inställningar (för en värd).
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    if n.kind != NodeKind::Host || !n.creates_netns() {
        return;
    }
    heading(ui, tr("Trådlöst"));
    let mut on = n.ns.ap.is_some();
    if ui
        .checkbox(&mut on, tr("Accesspunkt"))
        .on_hover_text(tr(
            "Värden sänder ett trådlöst nät som ligger i samma brygga som kablarna.",
        ))
        .changed()
    {
        n.ns.ap = on.then(ApConfig::default);
    }
    let Some(c) = &mut n.ns.ap else { return };
    egui::Grid::new(("wifi_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            network(
                ui,
                ("wifi", id, 0),
                Network {
                    ssid: &mut c.ssid,
                    security: &mut c.security,
                    password: &mut c.password,
                    vlan: &mut c.vlan,
                    hidden: &mut c.hidden,
                    isolate: &mut c.isolate,
                },
            );
            ui.label(tr("Kanal"));
            egui::ComboBox::from_id_salt(("wifi_channel", id))
                .selected_text(channel_label(c.channel))
                .width(90.0)
                .show_ui(ui, |ui| {
                    for ch in wifi::CHANNELS {
                        ui.selectable_value(&mut c.channel, ch, channel_label(ch));
                    }
                });
            ui.end_row();
            ui.label(tr("Roaminggrupp"));
            ui.add(
                egui::TextEdit::singleline(&mut c.group)
                    .desired_width(145.0)
                    .hint_text(tr("ingen")),
            )
            .on_hover_text(tr(
                "Accesspunkter med samma grupp och SSID är ett nät som datorer kan röra sig i.",
            ));
            ui.end_row();
        });
    if crate::wifi_enterprise::needed(c) {
        radius(ui, c, id);
    }
    if !c.group().is_empty() {
        ui.checkbox(&mut c.fast, tr("Snabb övergång (802.11r)"))
            .on_hover_text(tr("Ska vara lika i hela gruppen."));
    }
    let mut remove = None;
    for (i, x) in c.extra.iter_mut().enumerate() {
        ui.add_space(4.0);
        ui.label(RichText::new(trf(format!("Nät {}", i + 2))).strong());
        egui::Grid::new(("wifi_grid", id, i + 1))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                network(
                    ui,
                    ("wifi", id, i + 1),
                    Network {
                        ssid: &mut x.ssid,
                        security: &mut x.security,
                        password: &mut x.password,
                        vlan: &mut x.vlan,
                        hidden: &mut x.hidden,
                        isolate: &mut x.isolate,
                    },
                );
            });
        if ui.small_button(tr("Ta bort nätet")).clicked() {
            remove = Some(i);
        }
    }
    if let Some(i) = remove {
        c.extra.remove(i);
    }
    if c.extra.len() + 1 < wifi::MAX_SSIDS && ui.button(tr("Lägg till SSID")).clicked() {
        let name = (2..)
            .map(|i| format!("{}-{i}", c.ssid))
            .find(|s| c.net(s).is_none())
            .unwrap_or_default();
        c.extra.push(Ssid {
            ssid: name,
            ..Default::default()
        });
    }
    if wifi_roam::duplicate_ssid(c) {
        ui.colored_label(yellow(ui), tr("Två nät har samma SSID."));
    }
    if c.nets()
        .iter()
        .any(|x| x.security.shared_key() && !wifi::password_ok(x.key()))
    {
        ui.colored_label(yellow(ui), tr("Lösenordet ska vara 8 till 63 tecken."));
    }
}

/// RADIUS-servern för näten med Enterprise-skydd.
fn radius(ui: &mut egui::Ui, c: &mut ApConfig, id: NodeId) {
    let r = c.radius.get_or_insert_with(Default::default);
    egui::Grid::new(("wifi_radius", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            for (label, value, hint, help) in [
                (
                    "AP-adress",
                    &mut r.address,
                    "10.0.0.251/24",
                    "Accesspunktens egen adress på bryggan, i samma nät som servern.",
                ),
                (
                    "RADIUS-server",
                    &mut r.server,
                    "10.0.0.10",
                    "Serverns IPv4-adress. Användarna och deras VLAN ställs in på den.",
                ),
            ] {
                ui.label(tr(label));
                ui.add(
                    egui::TextEdit::singleline(value)
                        .desired_width(145.0)
                        .hint_text(hint),
                )
                .on_hover_text(tr(help));
                ui.end_row();
            }
            ui.label(tr("Hemlighet"));
            ui.add(
                egui::TextEdit::singleline(&mut r.secret)
                    .password(true)
                    .desired_width(145.0)
                    .hint_text(crate::radius::DEFAULT_SECRET),
            )
            .on_hover_text(tr("Samma delade hemlighet som på RADIUS-servern."));
            ui.end_row();
        });
    if crate::wifi_enterprise::config(c).is_none() {
        ui.colored_label(yellow(ui), tr("Fyll i båda adresserna."));
    }
}

/// Fälten för ett nät.
struct Network<'a> {
    ssid: &'a mut String,
    security: &'a mut Security,
    password: &'a mut String,
    vlan: &'a mut Option<u16>,
    hidden: &'a mut bool,
    isolate: &'a mut bool,
}

fn network(ui: &mut egui::Ui, salt: (&str, NodeId, usize), x: Network<'_>) {
    ui.label(tr("SSID"));
    ui.add(egui::TextEdit::singleline(x.ssid).desired_width(145.0));
    ui.end_row();
    ui.label(tr("Skydd"));
    egui::ComboBox::from_id_salt((salt, "security"))
        .selected_text(tr(x.security.label()))
        .width(120.0)
        .show_ui(ui, |ui| {
            for s in Security::ALL {
                ui.selectable_value(x.security, s, tr(s.label()));
            }
        });
    ui.end_row();
    if x.security.shared_key() {
        ui.label(tr("Lösenord"));
        ui.add(
            egui::TextEdit::singleline(x.password)
                .password(true)
                .desired_width(145.0)
                .hint_text(wifi::DEFAULT_PASSWORD),
        );
        ui.end_row();
    }
    let mut vlan = x.vlan.map(|v| v.to_string()).unwrap_or_default();
    ui.label(tr("VLAN"));
    if ui
        .add(
            egui::TextEdit::singleline(&mut vlan)
                .desired_width(145.0)
                .hint_text(tr("otaggat")),
        )
        .changed()
    {
        *x.vlan = vlan.trim().parse().ok().filter(|v| (1..=4094).contains(v));
    }
    ui.end_row();
    ui.label(tr("Dolt"));
    ui.checkbox(x.hidden, "")
        .on_hover_text(tr("Nätnamnet skickas inte ut."));
    ui.end_row();
    ui.label(tr("Isolera"));
    ui.checkbox(x.isolate, "")
        .on_hover_text(tr("Datorerna i nätet når inte varandra genom accesspunkten."));
    ui.end_row();
}

fn channel_label(ch: u8) -> String {
    let band = if ch > 14 { "5" } else { "2,4" };
    trf(format!("{ch} ({band} GHz)"))
}

/// Är `node`s ände av länken accesspunktens sida av en trådlös länk? Den har
/// inget eget gränssnitt och inget att ställa in.
pub(super) fn is_shared_end(topo: &Topology, id: LinkId, node: NodeId) -> bool {
    topo.link(id)
        .and_then(|l| l.ends_for(node))
        .is_some_and(|(_, peer)| peer.iface.wifi.is_some())
}

/// Raden för en trådlös dator i accesspunktens panel.
pub(super) fn client_row(
    ui: &mut egui::Ui,
    topo: &Topology,
    ap: NodeId,
    id: LinkId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some((_, peer)) = topo.link(id).and_then(|l| l.ends_for(ap)) else {
        return;
    };
    let Some(n) = topo.node(peer.node) else { return };
    ui.label(RichText::new(trf(format!("{} (trådlös)", n.name))).strong());
    if info.applied {
        let argv = wifi::show_argv(&n.name, &peer.iface.name, false);
        let key = format!("wifi-sta:{:?}", n.id);
        if let Some(s) = read(ui, info, actions, key, argv) {
            // En dator som har flyttat står kvar här men säger var den är.
            let other = s
                .bssid
                .as_ref()
                .and_then(|b| wifi_roam::owner(topo, b))
                .map(|o| o.0)
                .filter(|name| topo.node(ap).is_some_and(|a| a.name != *name));
            match &s.ssid {
                Some(_) if other.is_some() => {
                    let name = other.unwrap_or_default();
                    ui.label(trf(format!("Ansluten till {name}")));
                }
                Some(_) => {
                    let signal = s.signal.map(|s| format!(", {s} dBm")).unwrap_or_default();
                    ui.label(trf(format!("Ansluten{signal}")));
                }
                None => {
                    ui.colored_label(yellow(ui), tr("Inte ansluten"));
                }
            }
        }
    }
    if ui
        .small_button(tr("Visa den trådlösa länken"))
        .on_hover_text(tr("Lösenord och datorns inställningar finns på länken."))
        .clicked()
    {
        actions.push(InspectorAction::SelectLink(id));
    }
    ui.add_space(4.0);
}

/// Valet mellan kabel och trådlöst på en länk till en accesspunkt, och datorns
/// lösenord.
pub(super) fn link_settings(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let Some(l) = topo.link(id) else { return };
    let is_ap = |n: NodeId| topo.node(n).is_some_and(|n| n.ns.ap.is_some());
    let station = |n: NodeId| topo.node(n).is_some_and(wifi::can_be_station);
    let possible = (is_ap(l.a.node) && station(l.b.node)) || (is_ap(l.b.node) && station(l.a.node));
    let mut radio = l.is_radio();
    if !(possible || radio) {
        return;
    }
    if ui
        .checkbox(&mut radio, tr("Trådlös"))
        .on_hover_text(tr(
            "Datorn får ett eget radiokort och loggar in på accesspunkten.",
        ))
        .changed()
    {
        wifi::set_radio(topo, id, radio);
    }
    let networks: Vec<String> = topo
        .link(id)
        .and_then(|l| {
            [l.a.node, l.b.node]
                .into_iter()
                .find_map(|n| topo.node(n)?.ns.ap.as_ref())
        })
        .map(|c| c.nets().iter().map(|x| x.ssid.to_string()).collect())
        .unwrap_or_default();
    // Vilka nät som loggar in med användarnamn.
    let enterprise: Vec<String> = topo
        .link(id)
        .and_then(|l| {
            [l.a.node, l.b.node]
                .into_iter()
                .find_map(|n| topo.node(n)?.ns.ap.as_ref())
        })
        .map(|c| {
            c.nets()
                .iter()
                .filter(|x| x.security.enterprise())
                .flat_map(|x| {
                    let first = (x.index == 0).then(String::new);
                    first.into_iter().chain([x.ssid.to_string()])
                })
                .collect()
        })
        .unwrap_or_default();
    let Some(l) = topo.link_mut(id) else { return };
    for ep in [&mut l.a, &mut l.b] {
        if let Some(login) = &mut ep.iface.wifi {
            if networks.len() > 1 {
                ui.label(tr("Nät (SSID)"));
                let first = networks[0].clone();
                let chosen = if login.ssid.is_empty() {
                    first.clone()
                } else {
                    login.ssid.clone()
                };
                egui::ComboBox::from_id_salt(("wifi_ssid", id))
                    .selected_text(chosen)
                    .width(120.0)
                    .show_ui(ui, |ui| {
                        for name in &networks {
                            let value = if *name == first {
                                String::new()
                            } else {
                                name.clone()
                            };
                            ui.selectable_value(&mut login.ssid, value, name);
                        }
                    });
            }
            let account = enterprise.contains(&login.ssid);
            if account {
                ui.label(tr("Användarnamn"));
                ui.add(egui::TextEdit::singleline(&mut login.user).desired_width(145.0));
                ui.label(tr("Kontots lösenord"));
            } else {
                ui.label(tr("Datorns lösenord"));
            }
            ui.add(
                egui::TextEdit::singleline(&mut login.password)
                    .password(true)
                    .desired_width(145.0)
                    .hint_text(if account {
                        crate::mail::DEFAULT_PASSWORD.to_string()
                    } else {
                        tr("accesspunktens").to_string()
                    }),
            );
        }
    }
}

fn read(
    ui: &mut egui::Ui,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    key: String,
    argv: Vec<String>,
) -> Option<wifi::Status> {
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv,
        every_ms: 2_000,
    });
    match info.reads.get(&key) {
        Some(o) if o.error.is_none() => Some(wifi::parse_status(&o.text)),
        Some(_) => {
            ui.colored_label(yellow(ui), tr("Tillståndet gick inte att läsa."));
            None
        }
        None => {
            ui.weak(tr("Läser av..."));
            None
        }
    }
}

/// Datorns trådlösa gränssnitt och valda nät.
struct Wireless {
    iface: String,
    ssid: String,
}

/// Anslutna datorer hos accesspunkten, eller datorns anslutning.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    let ap = wifi::ap(n);
    let station = topo.nodes.iter().filter(|a| wifi::ap(a).is_some()).find_map(|a| {
        let s = wifi::stations(topo, a.id).into_iter().find(|s| s.node.id == id)?;
        Some((
            a.id,
            Wireless {
                iface: s.iface.to_string(),
                ssid: s.login.ssid.clone(),
            },
        ))
    });
    if ap.is_none() && station.is_none() {
        return;
    }
    egui::CollapsingHeader::new(RichText::new(tr("Trådlöst just nu")).strong())
        .id_salt(("wifi_live", id))
        .default_open(true)
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se det trådlösa."));
                return;
            }
            let log = if let Some(c) = ap {
                let mut log = Vec::new();
                for net in c.nets() {
                    let iface = wifi_roam::bss_iface(net.index);
                    let argv = wifi::show_argv(&n.name, &iface, true);
                    let key = format!("wifi-ap:{id:?}:{}", net.index);
                    let Some(s) = read(ui, info, actions, key, argv) else {
                        continue;
                    };
                    let what = if s.running { tr("sänder") } else { tr("stoppad") };
                    ui.label(trf(format!("{} {what}, {} datorer", net.ssid, s.clients.len())));
                    for c in &s.clients {
                        let state = if c.authorized {
                            tr("ansluten")
                        } else {
                            tr("loggar in")
                        };
                        let signal = c.signal.map(|s| format!(", {s} dBm")).unwrap_or_default();
                        ui.label(format!("{} {state}{signal}", c.mac));
                        if let Some(user) = &c.user {
                            let vlan = c.vlan.map(|v| format!(", VLAN {v}")).unwrap_or_default();
                            ui.label(trf(format!("Inloggad som {user}{vlan}")));
                        }
                    }
                    log = s.log;
                }
                log
            } else {
                let Some((ap, st)) = &station else { return };
                let argv = wifi::show_argv(&n.name, &st.iface, false);
                let key = format!("wifi-sta:{id:?}");
                let Some(s) = read(ui, info, actions, key, argv) else {
                    return;
                };
                let targets = wifi_roam::targets(topo, *ap, &st.ssid);
                let now = s
                    .bssid
                    .as_ref()
                    .and_then(|b| targets.iter().find(|t| t.bssid.eq_ignore_ascii_case(b)));
                match &s.ssid {
                    Some(ssid) => {
                        ui.label(RichText::new(trf(format!("Ansluten till {ssid}"))).strong());
                        let at = now.map_or_else(
                            || {
                                topo.node(*ap)
                                    .map(|a| (a.name.clone(), wifi::ap(a).map_or(0, |c| c.channel)))
                            },
                            |t| Some((t.name.clone(), t.channel)),
                        );
                        if let Some((name, channel)) = at {
                            ui.label(trf(format!("Accesspunkt {name}, kanal {channel}")));
                        }
                        if let Some(signal) = s.signal {
                            ui.label(trf(format!("Signal {signal} dBm")));
                        }
                    }
                    None => {
                        ui.colored_label(yellow(ui), tr("Inte ansluten"));
                    }
                }
                if targets.len() > 1 {
                    for target in &targets {
                        if now.is_some_and(|x| x.ap == target.ap) {
                            continue;
                        }
                        if ui.button(trf(format!("Flytta till {}", target.name))).clicked() {
                            actions.push(InspectorAction::Run {
                                what: trf(format!("Flytten till {}", target.name)),
                                argv: wifi_roam::roam_argv(&n.name, &st.iface, &target.bssid),
                            });
                        }
                    }
                    for line in wifi_roam::move_lines(topo, &n.name, &s.log).iter().rev().take(5) {
                        ui.label(trl(line));
                    }
                }
                s.log
            };
            ui.add_space(4.0);
            ui.label(RichText::new(tr("Logg")).strong());
            for line in log.iter().rev().take(5).rev() {
                ui.label(RichText::new(line).monospace().size(11.0));
            }
        });
}
