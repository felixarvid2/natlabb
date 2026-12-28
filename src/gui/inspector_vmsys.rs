//! Panelen för en VM med ett nätverkssystem (MikroTik, OPNsense, VyOS).

use eframe::egui::{self, Color32, RichText};

use super::inspector::{InspectorAction, InspectorInfo};
use crate::i18n::{tr, trf, trl};
use crate::model::{LinkId, NetSystem, Node, NodeId, Topology};
use crate::vm;

/// Valet av system, överst i panelen för en VM.
pub(super) fn system_choice(ui: &mut egui::Ui, n: &mut Node) {
    let id = n.id;
    let name = |s: Option<NetSystem>| s.map_or(tr("Vanlig VM"), NetSystem::label);
    let mut pick = n.vm.system;
    ui.label(tr("System"));
    egui::ComboBox::from_id_salt(("vm_system", id))
        .width(140.0)
        .selected_text(name(pick))
        .show_ui(ui, |ui| {
            for s in std::iter::once(None).chain(NetSystem::ALL.map(Some)) {
                ui.selectable_value(&mut pick, s, name(s));
            }
        })
        .response
        .on_hover_text(tr(
            "Ett riktigt nätverkssystem i stället för en vanlig maskin. Då blir varje kabel en port",
        ));
    crate::vmsys::set_system(n, pick);
}

/// Adresserna på port `lid` i system-VM:en `node`.
pub(super) fn port(ui: &mut egui::Ui, topo: &mut Topology, lid: LinkId, node: NodeId) {
    let Some(l) = topo.link_mut(lid) else { return };
    let ep = if l.a.node == node { &mut l.a } else { &mut l.b };
    let key = egui::Id::unique(("vmsys_port", lid, node));
    let buf_id = key.with("text");
    let current = ep.iface.addrs.join(", ");
    let (mut text, seen): (String, String) = ui
        .data(|d| d.get_temp(buf_id))
        .unwrap_or_else(|| (current.clone(), current.clone()));
    // Ändrades adressen någon annanstans ifrån visas den nya.
    if seen != current {
        text = current;
    }
    ui.horizontal(|ui| {
        ui.label(tr("Adress"));
        let r = ui.add(
            egui::TextEdit::singleline(&mut text)
                .id(key)
                .desired_width(145.0)
                .hint_text("10.0.0.1/24"),
        );
        if r.changed() {
            ep.iface.addrs = text
                .split([',', ' '])
                .filter(|a| !a.is_empty())
                .map(String::from)
                .collect();
        }
    });
    let now = ep.iface.addrs.join(", ");
    ui.data_mut(|d| d.insert_temp(buf_id, (text, now)));
}

/// Allt om systemet: avbild, inställningar, start och liveinfo.
pub(super) fn section(
    ui: &mut egui::Ui,
    n: &mut Node,
    sys: NetSystem,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
    start_vm: &mut bool,
) {
    let id = n.id;
    let running = info.vm.running.contains(&id);
    let starting = info.vm.starting.contains(&id);
    ui.weak(trl(sys.license()));

    ui.add_space(6.0);
    ui.label(RichText::new(tr("Avbild")).strong());
    match sys.image() {
        Some(i) if n.vm.disk.trim().is_empty() => {
            ui.weak(trl(i.title));
            if vm::is_downloaded(i) {
                ui.label(tr("Nedladdad. Avbilden finns på datorn."));
            } else if let Some((d, t)) = info.vm.downloads.get(i.id) {
                let frac = if *t > 0 { *d as f32 / *t as f32 } else { 0.0 };
                let text = if frac >= 1.0 {
                    tr("Packar upp…").to_string()
                } else {
                    trf(format!("{} / {} MB", d / 1_000_000, t / 1_000_000))
                };
                ui.add(egui::ProgressBar::new(frac).text(text).desired_width(145.0));
            } else if ui
                .button(trf(format!("Ladda ner (~{} MB)", i.size_mb)))
                .on_hover_text(tr(
                    "Hämtar avbilden en gång från tillverkaren och kontrollerar den",
                ))
                .clicked()
            {
                actions.push(InspectorAction::DownloadImage(i.id.to_string()));
            }
        }
        _ => {}
    }
    ui.label(tr("Egen diskfil"));
    ui.add(
        egui::TextEdit::singleline(&mut n.vm.disk)
            .desired_width(145.0)
            .hint_text(tr("/sökväg/till/disk.qcow2")),
    )
    .on_hover_text(tr(
        "Tom = den färdiga avbilden. VyOS kräver en egen qcow2- eller iso-fil",
    ));

    ui.add_space(6.0);
    ui.label(RichText::new(tr("Grundinställning")).strong());
    ui.weak(tr(
        "Värdnamn, portarnas adresser (under Gränssnitt), standardrutt och lösenord skrivs första gången maskinen startar.",
    ));
    ui.label(tr("Gateway"));
    ui.add(
        egui::TextEdit::singleline(&mut n.vm.gateway)
            .desired_width(145.0)
            .hint_text(tr("t.ex. 10.10.110.1")),
    )
    .on_hover_text(tr("Standardrutten i systemet. Tom = ingen"));
    ui.label(trf(format!("Lösenord för {}", sys.user())));
    ui.add(
        egui::TextEdit::singleline(&mut n.vm.password)
            .desired_width(145.0)
            .hint_text(tr("slumpas vid start")),
    )
    .on_hover_text(tr(
        "8-64 bokstäver och siffror. Ändras det efter första start måste disken återställas",
    ));

    ui.add_space(6.0);
    if info.vm.missing_qemu {
        ui.colored_label(
            super::inspector::yellow(ui),
            tr("QEMU saknas på datorn, så VM:ar kan inte startas."),
        );
        if ui.button(tr("Installera QEMU")).clicked() {
            actions.push(InspectorAction::InstallQemu);
        }
    }
    ui.horizontal_wrapped(|ui| {
        if running {
            ui.colored_label(Color32::from_rgb(70, 190, 100), tr("Kör"));
            if ui.button(tr("Stoppa")).clicked() {
                actions.push(InspectorAction::StopVm(id));
            }
            if ui
                .button(tr("Skriv grundinställningen"))
                .on_hover_text(tr("Skriver adresser, rutt och värdnamn ur ritningen igen"))
                .clicked()
            {
                actions.push(InspectorAction::VmWrite(id));
            }
            if ui
                .button(tr("Läs av"))
                .on_hover_text(tr(
                    "Läser version, gränssnitt och rutter (MikroTik) och pingar adresserna",
                ))
                .clicked()
            {
                actions.push(InspectorAction::VmStatus(id));
            }
        } else if starting {
            ui.spinner();
            ui.label(tr("Förbereder…"));
        } else if ui
            .add_enabled(!info.vm.missing_qemu, egui::Button::new(tr("Starta VM")))
            .on_hover_text(tr("Bygger nätet vid behov, förbereder disken och startar VM:en"))
            .clicked()
        {
            *start_vm = true;
        }
        if ui
            .add_enabled(!running, egui::Button::new(tr("Återställ disk")))
            .on_hover_text(tr("Raderar VM:ens ändringar så att den startar som ny"))
            .clicked()
        {
            actions.push(InspectorAction::ResetDisk(id));
        }
    });

    if running && let Some(live) = info.vm.live.get(&id) {
        ui.add_space(6.0);
        ui.label(RichText::new(tr("Avläst")).strong());
        if live.logged_in {
            ui.label(trf(format!("Version: {}", live.version)));
            for (name, up) in &live.interfaces {
                let state = if *up { tr("uppe") } else { tr("nere") };
                ui.label(format!("{name}: {state}"));
            }
            for (a, i) in &live.addresses {
                ui.label(format!("{a} ({i})"));
            }
            for (d, g) in &live.routes {
                ui.label(trf(format!("Rutt {d} via {g}")));
            }
        }
        for (from, addr, ok) in &live.ping {
            let text = if *ok {
                trf(format!("{addr} svarar på ping från {from}"))
            } else {
                trf(format!("{addr} svarar inte på ping från {from}"))
            };
            ui.label(text);
        }
    }

    ui.add_space(6.0);
    egui::CollapsingHeader::new(tr("Fler inställningar"))
        .id_salt(("vmsys_more", id))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Minne"));
                ui.add(
                    egui::DragValue::new(&mut n.vm.memory_mb)
                        .range(sys.min_memory_mb()..=1_048_576)
                        .suffix(tr(" MB")),
                );
            });
            ui.horizontal(|ui| {
                ui.label(tr("Processorer"));
                ui.add(egui::DragValue::new(&mut n.vm.cpus).range(0..=64))
                    .on_hover_text(tr("0 betyder en processor"));
            });
        });
}
