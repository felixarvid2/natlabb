//! Multicast i egenskapspanelen: IGMP snooping på switchar och PIM på
//! routrar, med det byggda nätets grupper och grannar.

use super::*;
use crate::i18n::{tr, trf};
use crate::mcast::{self, McastSwitch, StaticGroup};
use crate::model::Node;
use crate::pim::{self, PimIface};

/// Snooping på en switch. `ports` är switchens portar.
pub(super) fn switch_fields(
    ui: &mut egui::Ui,
    n: &mut Node,
    ports: &[String],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    ui.add_space(6.0);
    let id = n.id;
    let linux = n.kind == NodeKind::Switch;
    let mut own = n.switch.multicast.is_some();
    if ui
        .checkbox(&mut own, tr("Multicast (IGMP snooping)"))
        .on_hover_text(tr(
            "Egna inställningar för hur switchen sprider multicast. Utan dem gäller plattformens standard.",
        ))
        .changed()
    {
        n.switch.multicast = own.then(|| McastSwitch {
            querier: linux,
            ..McastSwitch::default()
        });
    }
    let Some(m) = &mut n.switch.multicast else { return };
    ui.checkbox(&mut m.snooping, tr("Snooping på (IGMP och MLD)"));
    ui.add_enabled_ui(linux && m.snooping, |ui| {
        ui.checkbox(&mut m.querier, tr("Querier")).on_hover_text(tr(
            "Switchen skickar IGMP-frågor. Behövs om ingen router med PIM gör det.",
        ));
        ui.checkbox(&mut m.fast_leave, tr("Fast leave")).on_hover_text(tr(
            "Porten tas ur gruppen direkt vid leave. Bara med en mottagare per port.",
        ));
        let mut remove = None;
        for (i, g) in m.groups.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut g.group)
                        .desired_width(100.0)
                        .hint_text("239.1.1.1"),
                );
                egui::ComboBox::from_id_salt(("mcast_port", id, i))
                    .width(70.0)
                    .selected_text(&g.port)
                    .show_ui(ui, |ui| {
                        for p in ports {
                            ui.selectable_value(&mut g.port, p.clone(), p);
                        }
                    });
                if ui.small_button(tr("Ta bort")).clicked() {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            m.groups.remove(i);
        }
        if ui
            .button(tr("+ Fast grupp"))
            .on_hover_text(tr("Porten får alltid gruppen."))
            .clicked()
        {
            m.groups.push(StaticGroup {
                group: crate::stream::DEFAULT_GROUP.into(),
                port: ports.first().cloned().unwrap_or_default(),
            });
        }
    });
    if !linux {
        ui.weak(tr(
            "Open vSwitch har varken egen querier, fast leave eller fasta grupper.",
        ));
    }
    if !info.applied {
        return;
    }
    let mut wanted = vec![mcast::live_argv(n).0, mcast::live_argv(n).1];
    if !linux {
        wanted.push(["ovs-ofctl", "show", &n.name].map(String::from).to_vec());
    }
    for (k, argv) in wanted.iter().enumerate() {
        actions.push(InspectorAction::Read {
            key: format!("mcast{k}:{id}"),
            argv: argv.clone(),
            every_ms: 3_000,
        });
    }
    let live = mcast::read(n, &|argv| {
        let k = wanted.iter().position(|w| w == argv)?;
        info.reads.get(&format!("mcast{k}:{id}")).map(|o| o.text.clone())
    });
    let Some(live) = live else {
        ui.weak(tr("Läser av..."));
        return;
    };
    let on = |v: bool| if v { tr("på") } else { tr("av") };
    ui.label(trf(format!(
        "Snooping {}, querier {} {}",
        on(live.snooping),
        on(live.querier),
        live.versions
    )));
    if !live.routers.is_empty() {
        ui.label(trf(format!("Mot multicastrouter: {}", live.routers.join(", "))));
    }
    if live.groups.is_empty() {
        ui.weak(tr("Inga anmälda grupper."));
    }
    egui::Grid::new(("mcast_groups", id))
        .num_columns(2)
        .striped(true)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            for g in &live.groups {
                ui.label(RichText::new(&g.group).monospace());
                let fixed = if g.fixed { tr(" (fast)") } else { "" };
                ui.label(format!("{}{fixed}", g.port));
                ui.end_row();
            }
        });
}

/// PIM på en router. `ifaces` är nodens gränssnitt.
pub(super) fn pim_settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let Some(p) = &mut n.ns.routing.pim else { return };
    ui.label(RichText::new(tr("PIM (multicast)")).strong());
    egui::Grid::new(("pim_grid", id))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            ui.label(tr("RP-adress"));
            ui.add(
                egui::TextEdit::singleline(&mut p.rp)
                    .desired_width(145.0)
                    .hint_text("10.0.0.1"),
            )
            .on_hover_text(tr("En adress på en av routrarna. Samma i alla."));
            ui.end_row();
            ui.label(tr("Grupper"));
            ui.add(
                egui::TextEdit::singleline(&mut p.range)
                    .desired_width(145.0)
                    .hint_text(pim::DEFAULT_RANGE),
            );
            ui.end_row();
        });
    let mut all = p.ifaces.is_empty();
    if ui.checkbox(&mut all, tr("På alla gränssnitt")).changed() {
        p.ifaces = if all {
            Vec::new()
        } else {
            ifaces
                .iter()
                .map(|i| PimIface {
                    iface: i.clone(),
                    igmp: true,
                })
                .collect()
        };
    }
    if all {
        return;
    }
    egui::Grid::new(("pim_ifaces", id))
        .num_columns(3)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            for name in ifaces {
                let at = p.ifaces.iter().position(|i| &i.iface == name);
                let mut on = at.is_some();
                ui.label(name);
                if ui.checkbox(&mut on, tr("PIM")).changed() {
                    match at {
                        Some(i) => {
                            p.ifaces.remove(i);
                        }
                        None => p.ifaces.push(PimIface {
                            iface: name.clone(),
                            igmp: true,
                        }),
                    }
                }
                if let Some(i) = p.ifaces.iter_mut().find(|i| &i.iface == name) {
                    ui.checkbox(&mut i.igmp, tr("IGMP"))
                        .on_hover_text(tr("Här kan det finnas mottagare."));
                }
                ui.end_row();
            }
        });
}

/// PIM enligt nodens pimd.
pub(super) fn pim_live(ui: &mut egui::Ui, _id: NodeId, text: &str) {
    let live = pim::parse_show(text);
    for (title, lines) in [
        (tr("Grannar"), &live.neighbors),
        (tr("RP"), &live.rp),
        (tr("IGMP-grupper"), &live.groups),
        (tr("Multicastrutter"), &live.mroutes),
    ] {
        ui.label(RichText::new(title).strong());
        if lines.is_empty() {
            ui.weak(tr("Inga."));
        }
        for l in lines {
            ui.label(RichText::new(l).monospace());
        }
    }
}
