//! Egenskapspanelen för SSH på routrar och switchar.

use super::*;
use crate::i18n::{tr, trf};
use crate::model::{NodeKind, SshUser};

pub(super) fn section(ui: &mut egui::Ui, topo: &mut Topology, id: NodeId, info: &InspectorInfo<'_>) {
    let Some(node) = topo.node(id) else { return };
    if !crate::ssh::supported(node.kind) {
        return;
    }
    let name = node.name.clone();
    let switch = node.kind != NodeKind::Router;
    let address = crate::ssh::addresses(topo, id).first().copied();
    let mut ssh = node.ssh.clone();
    ui.add_space(4.0);
    ui.checkbox(&mut ssh.enabled, "SSH")
        .on_hover_text(tr("Kommandoraden går att nå med ssh, Netmiko och Ansible."));
    if ssh.enabled {
        let mut remove = None;
        egui::Grid::new(("ssh_users", id))
            .num_columns(3)
            .spacing([6.0, 3.0])
            .show(ui, |ui| {
                for (i, u) in ssh.users.iter_mut().enumerate() {
                    ui.label(&u.name);
                    ui.add(
                        egui::TextEdit::singleline(&mut u.password)
                            .password(true)
                            .hint_text(tr("lösenord"))
                            .desired_width(110.0),
                    );
                    ui.horizontal(|ui| {
                        let mut full = u.privilege >= 15;
                        if ui
                            .checkbox(&mut full, "15")
                            .on_hover_text(tr("Nivå 15: direkt i # och får ändra."))
                            .changed()
                        {
                            u.privilege = if full { 15 } else { 1 };
                        }
                        if ui.small_button(tr("Ta bort")).clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(i) = remove {
            ssh.users.remove(i);
        }
        // Den nya användaren läggs till först när den har namn och lösenord.
        let memory = ui.scope_id().with(("ssh_new", id));
        let (mut user, mut password) = ui
            .data_mut(|d| d.get_temp::<(String, String)>(memory))
            .unwrap_or_default();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut user)
                    .hint_text(tr("användare"))
                    .desired_width(90.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut password)
                    .password(true)
                    .hint_text(tr("lösenord"))
                    .desired_width(90.0),
            );
        });
        let ok = crate::ssh::user_name_ok(&user)
            && crate::ssh::password_ok(&password)
            && ssh.users.len() < crate::ssh::USERS_MAX
            && !ssh.users.iter().any(|u| u.name == user);
        if ui
            .add_enabled(ok, egui::Button::new(tr("Lägg till användare")))
            .clicked()
        {
            ssh.users.push(SshUser {
                name: std::mem::take(&mut user),
                password: std::mem::take(&mut password),
                privilege: 15,
            });
        }
        ui.data_mut(|d| d.insert_temp(memory, (user, password)));
        ui.horizontal(|ui| {
            ui.label("enable secret");
            ui.add(
                egui::TextEdit::singleline(&mut ssh.enable_secret)
                    .password(true)
                    .desired_width(110.0),
            );
        });
        let port = info.ssh_ports.get(&id).copied();
        if ssh.users.is_empty() {
            ui.weak(tr("Lägg till en användare så startar SSH."));
        } else {
            match port {
                Some(p) => ui.weak(trf(format!("Från den här datorn: port {p} på 127.0.0.1."))),
                None => ui.weak(tr("Startar när nätet är byggt (tryck F5 för en öppnad fil).")),
            };
            if switch && address.is_none() {
                ui.weak(tr("Utan SVI nås switchen bara från den här datorn."));
            }
            if ui.button(tr("Kopiera exempel")).clicked() {
                let user = ssh.users[0].name.clone();
                ui.ctx()
                    .copy_text(crate::ssh::examples(&name, &user, address, port));
            }
        }
    }
    if let Some(n) = topo.node_mut(id)
        && n.ssh != ssh
    {
        n.ssh = ssh;
    }
}
