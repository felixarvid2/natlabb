//! MACsec-inställningarna på en kabel.

use super::*;
use crate::macsec::{self, Cipher, Macsec};

pub(super) fn fields(ui: &mut egui::Ui, topo: &mut Topology, id: LinkId) {
    let Some(l) = topo.link(id) else { return };
    let blocked = macsec::unsupported(topo, l);
    let mut m = l.macsec.clone();
    // Kablar som inte kan ha MACsec visar ingenting om det inte redan är på.
    if m.is_none() && blocked.is_some() {
        return;
    }
    heading(ui, tr("MACsec (kryptering)"));
    let mut on = m.is_some();
    ui.checkbox(&mut on, tr("Kryptera med MACsec"));
    match (on, m.is_some()) {
        (true, false) => m = Some(Macsec::default()),
        (false, true) => m = None,
        _ => {}
    }
    if let Some(why) = blocked.filter(|_| on) {
        ui.colored_label(ui.visuals().warn_fg_color, trl(why));
    }
    if let Some(m) = &mut m {
        egui::Grid::new(("macsec_grid", id))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label(tr("Chiffer"));
                egui::ComboBox::from_id_salt(("macsec_cipher", id))
                    .selected_text(m.cipher.label())
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        for c in Cipher::ALL {
                            ui.selectable_value(&mut m.cipher, c, c.label());
                        }
                    });
                ui.end_row();
                ui.label(tr("Nyckel (CAK)"));
                key_edit(ui, &mut m.cak, "labbnyckeln");
                ui.end_row();
                ui.label(tr("Namn (CKN)"));
                ui.add(
                    egui::TextEdit::singleline(&mut m.ckn)
                        .desired_width(130.0)
                        .char_limit(64)
                        .hint_text(macsec::DEFAULT_CKN),
                );
                ui.end_row();
                ui.label(tr("Annan nyckel i B"));
                key_edit(ui, &mut m.cak_b, "samma");
                ui.end_row();
            });
        ui.checkbox(&mut m.encrypt, tr("Kryptera (annars bara signera)"));
        ui.checkbox(&mut m.replay, tr("Replay-skydd"));
        if m.replay {
            ui.horizontal(|ui| {
                ui.label(tr("Fönster (ramar)"));
                ui.add(egui::DragValue::new(&mut m.window).range(0..=100_000));
            });
        }
        ui.weak(if m.cipher.mka() {
            tr("Nycklarna förhandlas med MKA (wpa_supplicant).")
        } else {
            tr("Fasta nycklar ur CAK: de byts inte under körning.")
        });
        ui.weak(tr("Routade portar får MTU 1468, bryggportar behåller 1500."));
    }
    if let Some(l) = topo.link_mut(id)
        && l.macsec != m
    {
        l.macsec = m;
    }
}

fn key_edit(ui: &mut egui::Ui, value: &mut String, hint: &str) {
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(130.0)
            .char_limit(64)
            .password(true)
            .hint_text(trl(hint)),
    );
    if !value.is_empty() && !macsec::cak_ok(value.trim()) {
        ui.end_row();
        ui.label("");
        ui.colored_label(ui.visuals().warn_fg_color, tr("32 eller 64 hexsiffror"));
    }
}
