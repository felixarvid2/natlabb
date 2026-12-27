//! Inspektorns delar för switchens säkerhets- och mätfunktioner: portspegling
//! och DHCP snooping.

use crate::i18n::{tr, trf};
use eframe::egui::{self, RichText};

use super::inspector::{InspectorAction, InspectorInfo};
use crate::model::{Mirror, MirrorDirection, MirrorSource, Node, NodeId, NodeKind, Snooping};
use crate::{snoop, span};

/// En rullista med switchens portar. `value` behålls även när porten saknas.
fn port_combo(
    ui: &mut egui::Ui,
    salt: impl std::hash::Hash + std::fmt::Debug,
    value: &mut String,
    ports: &[String],
) {
    egui::ComboBox::from_id_salt(salt)
        .width(105.0)
        .selected_text(if value.is_empty() {
            tr("välj port").to_string()
        } else {
            value.clone()
        })
        .show_ui(ui, |ui| {
            for p in ports {
                ui.selectable_value(&mut *value, p.clone(), p);
            }
        });
}

/// Portspeglingens sessioner på en switch, och hur många kopior som skickats.
#[allow(clippy::too_many_arguments)]
pub(super) fn mirror_fields(
    ui: &mut egui::Ui,
    id: NodeId,
    kind: NodeKind,
    mirrors: &mut Vec<Mirror>,
    ports: &[String],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.add_space(6.0);
    ui.label(RichText::new(tr("Portspegling (SPAN)")).strong());
    let mut remove = None;
    for (i, m) in mirrors.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            ui.label(trf(format!("Session {}", i + 1)));
            if ui
                .small_button("×")
                .on_hover_text(tr("Ta bort sessionen"))
                .clicked()
            {
                remove = Some(i);
            }
        });
        egui::Grid::new(("span_grid", id, i))
            .num_columns(2)
            .spacing([4.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Målport"));
                port_combo(ui, ("span_target", id, i), &mut m.target, ports);
                ui.end_row();
            });
        ui.weak(tr("Källportar"));
        let mut gone = None;
        for (j, s) in m.sources.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                port_combo(ui, ("span_source", id, i, j), &mut s.port, ports);
                egui::ComboBox::from_id_salt(("span_dir", id, i, j))
                    .width(55.0)
                    .selected_text(tr(s.direction.label()))
                    .show_ui(ui, |ui| {
                        for d in MirrorDirection::ALL {
                            ui.selectable_value(&mut s.direction, d, tr(d.label()));
                        }
                    });
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort källporten"))
                    .clicked()
                {
                    gone = Some(j);
                }
            });
        }
        if let Some(j) = gone {
            m.sources.remove(j);
        }
        if ui.button(tr("+ Källport")).clicked() {
            m.sources.push(MirrorSource::default());
        }
        if kind == NodeKind::Switch {
            ui.checkbox(&mut m.keep_traffic, tr("Vanlig trafik också"))
                .on_hover_text(tr("Annars bär målporten bara kopiorna."));
        }
        if info.applied && !m.target.is_empty() {
            let [packets, bytes] = span::counter_paths(&m.target);
            let mut read = |path: String| {
                let key = format!("span:{path}");
                actions.push(InspectorAction::Read {
                    key: key.clone(),
                    argv: vec!["cat".into(), path],
                    every_ms: 3_000,
                });
                info.reads
                    .get(&key)
                    .filter(|o| o.error.is_none())
                    .map(|o| o.text.trim().to_string())
            };
            match (read(packets), read(bytes)) {
                (Some(p), Some(b)) => ui.weak(trf(format!("Skickat till målporten: {p} ramar, {b} byte"))),
                _ => ui.weak(tr("Räknarna kan inte läsas än.")),
            };
        }
    }
    if let Some(i) = remove {
        mirrors.remove(i);
    }
    if ui.button(tr("+ Spegling")).clicked() {
        mirrors.push(Mirror::default());
    }
}

/// VLAN-namnen (`vlan N` och `name X` i kommandoraden).
pub(super) fn vlan_name_fields(ui: &mut egui::Ui, n: &mut Node) {
    ui.add_space(6.0);
    ui.label(tr("VLAN-namn"));
    let mut gone = None;
    for (id, name) in &mut n.switch.vlan_names {
        ui.horizontal(|ui| {
            ui.label(format!("VLAN {id}"));
            if ui
                .add(egui::TextEdit::singleline(name).desired_width(90.0))
                .changed()
            {
                name.retain(|c| !c.is_whitespace() && c != '"');
                *name = name.chars().take(32).collect();
            }
            if ui.button(tr("Ta bort")).clicked() {
                gone = Some(*id);
            }
        });
    }
    if let Some(id) = gone {
        n.switch.vlan_names.remove(&id);
    }
    let key = ui.scope_id().with("nytt_vlan_namn");
    let mut next: u16 = ui.data(|d| d.get_temp(key)).unwrap_or(10);
    ui.horizontal(|ui| {
        ui.add(egui::DragValue::new(&mut next).range(1..=4094).prefix("VLAN "));
        if ui.button(tr("+ Namn")).clicked() {
            n.switch
                .vlan_names
                .entry(next)
                .or_insert_with(|| format!("VLAN{next:04}"));
        }
    });
    ui.data_mut(|d| d.insert_temp(key, next));
}

/// Portskyddet på en switch (DHCP snooping, RA Guard och DHCPv6 Guard), med
/// bindningarna och de kastade paketen i ett byggt nät.
pub(super) fn snooping_fields(
    ui: &mut egui::Ui,
    n: &mut Node,
    ports: &[String],
    suggested: &[String],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.add_space(6.0);
    let g = snoop::guard(n);
    let (mut ipv4, mut ra, mut dhcp6) = (g.ipv4, g.ra, g.dhcp6);
    let mut changed = ui
        .checkbox(&mut ipv4, tr("DHCP snooping och ARP-inspektion"))
        .on_hover_text(tr(
            "Obetrodda portar får inte svara som DHCP-server, och deras ARP kontrolleras.",
        ))
        .changed();
    changed |= ui
        .checkbox(&mut ra, tr("RA Guard"))
        .on_hover_text(tr("Obetrodda portar får inte skicka routerannonser (IPv6)."))
        .changed();
    changed |= ui
        .checkbox(&mut dhcp6, tr("DHCPv6 Guard"))
        .on_hover_text(tr("Obetrodda portar får inte svara som DHCPv6-server."))
        .changed();
    if changed {
        let mut s = n.switch.snooping.take().unwrap_or_else(|| Snooping {
            trusted: suggested.to_vec(),
            ..Snooping::default()
        });
        (s.ipv4, s.ra_guard, s.dhcp6_guard) = (ipv4, ra, dhcp6);
        n.switch.snooping = (!s.is_off()).then_some(s);
    }
    let id = n.id;
    let kind = n.kind;
    let argv = snoop::counters_argv(n);
    let Some(s) = &mut n.switch.snooping else {
        return;
    };
    ui.weak(tr("Betrodda portar (mot DHCP-server, relä, upplänk)"));
    for p in ports {
        let mut trusted = s.trusted.contains(p);
        if ui.checkbox(&mut trusted, p).changed() {
            if trusted {
                s.trusted.push(p.clone());
            } else {
                s.trusted.retain(|x| x != p);
            }
        }
    }
    if ui
        .button(tr("Föreslå"))
        .on_hover_text(tr(
            "Portarna mot DHCP-servern eller reläet, annars mot routrarna.",
        ))
        .clicked()
    {
        s.trusted = suggested.to_vec();
    }
    if kind == NodeKind::Switch && s.ipv4 {
        ui.horizontal(|ui| {
            let mut limit = s.rate_limit.is_some();
            ui.checkbox(&mut limit, tr("Takbegränsa"));
            let mut rate = s.rate_limit.unwrap_or(50);
            if limit {
                ui.add(egui::DragValue::new(&mut rate).range(1..=snoop::MAX_RATE))
                    .on_hover_text(tr("ARP- och DHCP-paket per sekund från en obetrodd port."));
            }
            s.rate_limit = limit.then_some(rate);
        });
    }
    if !info.applied {
        return;
    }
    let ipv4 = s.ipv4;
    let mut read = |key: String, argv: Vec<String>| {
        actions.push(InspectorAction::Read {
            key: key.clone(),
            argv,
            every_ms: 3_000,
        });
        info.reads.get(&key)
    };
    if ipv4 {
        let show = read(format!("snoop:{id}"), snoop::show_argv(id));
        ui.weak(tr("Bindningar (lärda av DHCP)"));
        match show {
            Some(o) => {
                let list = snoop::parse_show(&o.text);
                if list.is_empty() {
                    ui.weak(tr("Inga bindningar än."));
                }
                for b in list {
                    ui.label(RichText::new(format!("{}  {}", b.ip, b.port)).monospace())
                        .on_hover_text(b.mac);
                }
                if o.error.is_some() {
                    ui.weak(tr("Snoopingtjänsten kör inte. Bygg om nätet."));
                }
            }
            None => {
                ui.weak(tr("Läser ..."));
            }
        }
    }
    let key = format!("snoop-counters:{id}");
    let counters = read(key, argv);
    if let Some(o) = counters.filter(|o| o.error.is_none()) {
        let counts = if kind == NodeKind::OvsSwitch {
            snoop::parse_ovs_counters(&o.text)
        } else {
            snoop::parse_nft_counters(&o.text)
        };
        ui.weak(tr("Kastade paket"));
        for ((port, what), packets) in counts.into_iter().filter(|c| c.1 > 0) {
            ui.label(RichText::new(format!("{port} {what}: {packets}")).monospace());
        }
    }
}
