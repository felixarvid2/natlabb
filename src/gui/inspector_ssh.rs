//! Egenskapspanelen för SSH på routrar och switchar.

use std::io::Read as _;

use super::*;
use crate::aaa::{ALL_RADIUS, ALL_TACACS, Aaa, LOCAL, Server};
use crate::i18n::{tr, trf};
use crate::model::{NodeKind, Ssh, SshUser};

/// Största fil som läses som publik nyckel.
const KEY_FILE_MAX: u64 = 16 * 1024;

/// Läser en `.pub`-fil som användaren själv har pekat ut.
fn read_key_file(path: &str) -> Result<String, String> {
    let path = match (path.trim().strip_prefix("~/"), dirs::home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => std::path::PathBuf::from(path.trim()),
    };
    let bad = || tr("Filen går inte att läsa.").to_string();
    if !std::fs::metadata(&path).map_err(|_| bad())?.is_file() {
        return Err(bad());
    }
    let mut text = String::new();
    std::fs::File::open(&path)
        .map_err(|_| bad())?
        .take(KEY_FILE_MAX)
        .read_to_string(&mut text)
        .map_err(|_| bad())?;
    if crate::ssh::pubkey::looks_private(&text) {
        return Err(tr(crate::ssh::pubkey::PRIVATE).to_string());
    }
    Ok(text
        .lines()
        .find(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .unwrap_or_default()
        .to_string())
}

/// Nycklarna per användare, och fälten för en ny.
fn keys(ui: &mut egui::Ui, ssh: &mut Ssh, id: NodeId) {
    let memory = ui.scope_id().with(("ssh_key", id));
    let (mut user, mut line, mut path, mut error) = ui
        .data_mut(|d| d.get_temp::<(String, String, String, String)>(memory))
        .unwrap_or_default();
    egui::CollapsingHeader::new(tr("Publika nycklar"))
        .id_salt(("ssh_keys", id))
        .show(ui, |ui| {
            for u in &mut ssh.users {
                let mut remove = None;
                for (i, k) in u.keys.iter().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(&u.name);
                        ui.label(crate::ssh::pubkey::kind(k));
                        if ui.small_button(tr("Ta bort")).clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(crate::ssh::pubkey::fingerprint(k))
                                .monospace()
                                .small(),
                        )
                        .wrap(),
                    );
                }
                if let Some(i) = remove {
                    u.keys.remove(i);
                }
            }
            ui.add(
                egui::TextEdit::singleline(&mut user)
                    .hint_text(tr("användare"))
                    .desired_width(140.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut line)
                    .hint_text(tr("klistra in publik nyckel"))
                    .desired_width(140.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut path)
                    .hint_text("~/.ssh/id_ed25519.pub")
                    .desired_width(140.0),
            );
            if ui
                .add_enabled(!path.trim().is_empty(), egui::Button::new(tr("Läs .pub-filen")))
                .clicked()
            {
                match read_key_file(&path) {
                    Ok(text) => {
                        line = text;
                        error.clear();
                    }
                    Err(e) => error = e,
                }
            }
            let ready = crate::ssh::user_name_ok(&user) && !line.trim().is_empty();
            if ui
                .add_enabled(ready, egui::Button::new(tr("Lägg till nyckel")))
                .clicked()
            {
                let full = ssh.users.len() >= crate::ssh::USERS_MAX;
                match crate::ssh::pubkey::parse(&line) {
                    Err(e) => error = crate::i18n::trl(&e).into_owned(),
                    Ok(key) => {
                        let found = ssh.users.iter().position(|u| u.name == user);
                        if found.is_none() && !full {
                            ssh.users.push(SshUser {
                                name: user.clone(),
                                privilege: 15,
                                ..SshUser::default()
                            });
                        }
                        match ssh.users.iter_mut().find(|u| u.name == user) {
                            Some(u) if u.keys.len() < crate::ssh::pubkey::KEYS_MAX => {
                                if !u.keys.contains(&key) {
                                    u.keys.push(key);
                                }
                                line.clear();
                                error.clear();
                            }
                            _ => error = tr("Det går inte att lägga till fler.").to_string(),
                        }
                    }
                }
            }
            if !error.is_empty() {
                ui.colored_label(red(ui), &error);
            }
        });
    ui.data_mut(|d| d.insert_temp(memory, (user, line, path, error)));
}

/// De servrar som går att ställa in här; grupper och ordning sätts annars
/// på kommandoraden.
fn aaa_fields(ui: &mut egui::Ui, ssh: &mut Ssh, id: NodeId) {
    egui::CollapsingHeader::new("AAA")
        .id_salt(("ssh_aaa", id))
        .show(ui, |ui| {
            let mut on = ssh.aaa.new_model;
            if ui
                .checkbox(&mut on, tr("Inloggning mot server"))
                .on_hover_text("aaa new-model")
                .changed()
            {
                ssh.aaa = Aaa {
                    new_model: on,
                    ..Aaa::default()
                };
            }
            if !ssh.aaa.new_model {
                return;
            }
            let a = &mut ssh.aaa;
            for (list, kind, radius) in [(&mut a.tacacs, "TACACS+", false), (&mut a.radius, "RADIUS", true)] {
                let mut remove = None;
                for (i, s) in list.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        ui.label(format!("{kind} {}", s.name));
                        if ui.small_button(tr("Ta bort")).clicked() {
                            remove = Some(i);
                        }
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut s.address)
                            .hint_text(tr("serverns adress"))
                            .desired_width(140.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut s.key)
                            .password(true)
                            .hint_text(tr("delad nyckel"))
                            .desired_width(140.0),
                    );
                }
                if let Some(i) = remove {
                    list.remove(i);
                }
                let label = if radius {
                    tr("Lägg till RADIUS")
                } else {
                    tr("Lägg till TACACS+")
                };
                if list.len() < crate::aaa::SERVERS_MAX && ui.button(label).clicked() {
                    let name = (1..)
                        .map(|n| format!("{}{n}", if radius { "radius" } else { "tacacs" }))
                        .find(|n| list.iter().all(|s| s.name != *n))
                        .unwrap_or_default();
                    list.push(Server {
                        name,
                        ..Server::default()
                    });
                }
            }
            let methods = |m: &str| vec![m.to_string(), LOCAL.to_string()];
            let shown = if a.login.is_empty() {
                tr("bara lokala").to_string()
            } else {
                a.login.join(" ")
            };
            ui.label(tr("Inloggning prövas mot"));
            egui::ComboBox::from_id_salt(("ssh_aaa_login", id))
                .selected_text(shown)
                .width(130.0)
                .show_ui(ui, |ui| {
                    if ui
                        .selectable_label(a.login.is_empty(), tr("bara lokala"))
                        .clicked()
                    {
                        a.login.clear();
                        a.exec_authorization.clear();
                        a.command_authorization.clear();
                    }
                    for (m, have) in [
                        (ALL_TACACS, !a.tacacs.is_empty()),
                        (ALL_RADIUS, !a.radius.is_empty()),
                    ] {
                        if have
                            && ui
                                .selectable_label(a.login == methods(m), format!("{m} local"))
                                .clicked()
                        {
                            a.login = methods(m);
                            a.exec_authorization = methods(m);
                        }
                    }
                });
            if !a.tacacs.is_empty() {
                let mut check = !a.command_authorization.is_empty();
                if ui.checkbox(&mut check, tr("Pröva kommandon")).changed() {
                    a.command_authorization = if check { methods(ALL_TACACS) } else { Vec::new() };
                }
                let mut book = !a.command_accounting.is_empty();
                if ui.checkbox(&mut book, tr("Bokför till servern")).changed() {
                    let group = if book { ALL_TACACS } else { "" };
                    a.command_accounting = group.to_string();
                    a.exec_accounting = group.to_string();
                }
            }
        });
}

pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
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
    ui.checkbox(&mut ssh.netconf, "NETCONF")
        .on_hover_text(tr("Port 830, och SSH med subsystemet netconf."));
    ui.checkbox(&mut ssh.restconf, "RESTCONF")
        .on_hover_text(tr("HTTPS på port 443, med JSON."));
    ui.checkbox(&mut ssh.gnmi, "gNMI")
        .on_hover_text(tr("gRPC med TLS på port 9339."));
    if ssh.enabled || ssh.netconf || ssh.restconf || ssh.gnmi {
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
                ..SshUser::default()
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
        keys(ui, &mut ssh, id);
        aaa_fields(ui, &mut ssh, id);
        ui.checkbox(&mut ssh.scp, "scp")
            .on_hover_text(tr("Hämta och slå ihop running-config med scp (nivå 15)."));
        if ui.button(tr("Kommandologg")).clicked() {
            actions.push(InspectorAction::OpenAudit);
        }
        let port = info.ssh_ports.get(&id).copied();
        if ssh.users.is_empty() && !ssh.aaa.remote_login() {
            ui.weak(tr("Lägg till en användare så startar servern."));
        } else {
            let others = [
                ("RESTCONF", ssh.restconf, info.rest_ports.get(&id)),
                ("gNMI", ssh.gnmi, info.gnmi_ports.get(&id)),
            ];
            match port {
                Some(p) => ui.weak(trf(format!("Från den här datorn: port {p} på 127.0.0.1."))),
                None if !ssh.enabled && !ssh.netconf => ui.weak(""),
                None => ui.weak(tr("Startar när nätet är byggt (tryck F5 för en öppnad fil).")),
            };
            for (what, on, port) in others {
                match port {
                    Some(p) if on => ui.weak(trf(format!("{what}: port {p} på 127.0.0.1."))),
                    None if on => ui.weak(trf(format!("{what} startar när nätet är byggt."))),
                    _ => continue,
                };
            }
            if switch && address.is_none() {
                ui.weak(tr("Utan SVI nås switchen bara från den här datorn."));
            }
            if ssh.enabled && ui.button(tr("Kopiera exempel")).clicked() {
                let user = ssh
                    .users
                    .first()
                    .map_or_else(|| "admin".into(), |u| u.name.clone());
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
