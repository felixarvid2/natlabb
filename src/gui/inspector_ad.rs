//! Active Directory i egenskapspanelen: domänkontrollantens fält, filserverns
//! domän, datorns medlemskap och provet "Prova inloggning".

use eframe::egui::{self, Id, RichText};

use super::live::account_fields;
use super::{InspectorAction, InspectorInfo};
use crate::i18n::{tr, trf, trl};
use crate::model::{LdapGroup, Node, NodeId, Service, Share, Topology};

/// Det panelen behöver veta om en domän i ritningen.
#[derive(Clone, Debug, Default)]
pub(super) struct Choice {
    pub realm: String,
    pub address: String,
    pub users: Vec<String>,
    pub groups: Vec<String>,
}

/// Ritningens domäner.
pub(super) fn choices(t: &Topology) -> Vec<Choice> {
    crate::ad::domains(t)
        .into_iter()
        .map(|d| Choice {
            realm: d.realm.clone(),
            address: d.address.map_or_else(String::new, |a| a.to_string()),
            users: crate::ad::users(d.service)
                .iter()
                .map(|u| u.0.to_string())
                .collect(),
            groups: crate::ad::groups(d.service)
                .iter()
                .map(|g| g.0.to_string())
                .collect(),
        })
        .collect()
}

/// Resultatet av senaste inloggningsprovet för en dator. Tråden som provar
/// skriver det.
pub fn login_id(node: &str) -> Id {
    Id::unique(("ad_login", node))
}

fn realm_combo(ui: &mut egui::Ui, salt: (&str, NodeId, usize), value: &mut String, domains: &[Choice]) {
    let none = tr("ingen");
    egui::ComboBox::from_id_salt(salt)
        .width(130.0)
        .selected_text(if value.is_empty() {
            none.to_string()
        } else {
            value.clone()
        })
        .show_ui(ui, |ui| {
            ui.selectable_value(value, String::new(), none);
            for d in domains {
                ui.selectable_value(value, d.realm.clone(), &d.realm);
            }
        });
}

fn member_boxes(ui: &mut egui::Ui, list: &mut Vec<String>, names: &[String]) {
    for name in names {
        let mut on = list.contains(name);
        if ui.checkbox(&mut on, name).changed() {
            if on {
                list.push(name.clone());
            } else {
                list.retain(|m| m != name);
            }
        }
    }
}

/// Grupper eller organisationsenheter med kryssrutor för medlemmarna.
fn sets(
    ui: &mut egui::Ui,
    salt: (&str, NodeId, usize),
    list: &mut Vec<LdapGroup>,
    users: &[String],
    hint: &str,
    add: &str,
) {
    let mut del = None;
    for (gi, g) in list.iter_mut().enumerate() {
        ui.push_id((salt, gi), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut g.name)
                        .desired_width(90.0)
                        .hint_text(hint),
                );
                member_boxes(ui, &mut g.members, users);
                if ui.small_button("×").on_hover_text(tr("Ta bort")).clicked() {
                    del = Some(gi);
                }
            });
        });
    }
    if let Some(gi) = del {
        list.remove(gi);
    }
    if ui.button(add).clicked() {
        list.push(LdapGroup::default());
    }
}

/// Utdelningar med kryssrutor för de användare och grupper som får komma åt.
fn shares(ui: &mut egui::Ui, salt: (&str, NodeId, usize), list: &mut Vec<Share>, names: &[String]) {
    let mut del = None;
    for (si, sh) in list.iter_mut().enumerate() {
        ui.push_id((salt, si), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut sh.name)
                        .desired_width(90.0)
                        .hint_text(tr("namn")),
                );
                ui.checkbox(&mut sh.read_only, tr("bara läsning"));
                member_boxes(ui, &mut sh.users, names);
                if ui
                    .small_button("×")
                    .on_hover_text(tr("Ta bort utdelningen"))
                    .clicked()
                {
                    del = Some(si);
                }
            });
        });
    }
    if let Some(si) = del {
        list.remove(si);
    }
    if ui.button(tr("+ Lägg till utdelning")).clicked() {
        list.push(Share::default());
    }
    ui.weak(tr(
        "Inget kryss betyder att alla i domänen kommer åt utdelningen.",
    ));
}

fn text_row(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str, secret: bool) {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(140.0)
            .password(secret)
            .hint_text(hint),
    );
    ui.end_row();
}

/// Domänkontrollantens fält.
pub(super) fn dc_fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    node: &str,
    id: NodeId,
    i: usize,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let mut c = crate::ad::config(s);
    let before = c.clone();
    egui::Grid::new(("ad_grid", id, i))
        .num_columns(2)
        .spacing([8.0, 4.0])
        .show(ui, |ui| {
            text_row(ui, tr("Domän"), &mut c.realm, crate::ad::DEFAULT_REALM, false);
            let netbios = crate::ad::netbios(s);
            text_row(ui, tr("NetBIOS-namn"), &mut c.netbios, &netbios, false);
            text_row(
                ui,
                tr("Adminlösenord"),
                &mut c.admin_password,
                crate::ad::DEFAULT_PASSWORD,
                true,
            );
        });
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Användare")).strong());
    account_fields(
        ui,
        &mut s.accounts,
        id,
        i,
        true,
        false,
        tr("+ Lägg till användare"),
    );
    ui.weak(trf(format!(
        "Tomt lösenord = {}. Domänen kräver tre slags tecken.",
        crate::ad::DEFAULT_PASSWORD
    )));
    let users: Vec<String> = s
        .accounts
        .iter()
        .map(|a| a.name.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect();
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Grupper")).strong());
    sets(
        ui,
        ("ad_groups", id, i),
        &mut s.groups,
        &users,
        tr("gruppnamn"),
        tr("+ Lägg till grupp"),
    );
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Organisationsenheter")).strong());
    sets(
        ui,
        ("ad_ous", id, i),
        &mut c.ous,
        &users,
        tr("namn"),
        tr("+ Lägg till enhet"),
    );
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Utdelningar")).strong());
    let names: Vec<String> = s
        .groups
        .iter()
        .map(|g| g.name.trim().to_string())
        .filter(|g| !g.is_empty())
        .chain(users.iter().cloned())
        .collect();
    shares(ui, ("ad_shares", id, i), &mut s.shares, &names);
    if c != before {
        s.ad = Some(Box::new(c));
    }

    ui.add_space(4.0);
    ui.label(trf(format!(
        "{} användare, {} grupper",
        crate::ad::users(s).len(),
        crate::ad::groups(s).len()
    )));
    egui::CollapsingHeader::new(tr("Senaste inloggningar"))
        .id_salt(("ad_logins", id, i))
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Nätet är inte byggt."));
                return;
            }
            let key = format!("ad-log:{id:?}:{i}");
            let path = format!("{}/log/samba.log", crate::services::paths(node, i).dir);
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: vec!["tail".into(), "-n".into(), "400".into(), path],
                every_ms: 3_000,
            });
            let Some(out) = info.reads.get(&key).filter(|o| o.error.is_none()) else {
                ui.weak(tr("Ingen logg än."));
                return;
            };
            let logins = crate::ad::recent_logins(&out.text, 8);
            if logins.is_empty() {
                ui.weak(tr("Inga inloggningar än."));
            }
            for a in logins.iter().rev() {
                let what = if a.ok { tr("godkänd") } else { tr("nekad") };
                ui.label(format!("{} {what}", a.user));
            }
        });
}

/// Filserverns fält när den är med i en domän, och valet av domän. Ger `true`
/// om filservern är medlem: då visas inte dess egna användare.
pub(super) fn member_fields(
    ui: &mut egui::Ui,
    s: &mut Service,
    id: NodeId,
    i: usize,
    domains: &[Choice],
) -> bool {
    if domains.is_empty() && s.ad_realm.is_empty() {
        return false;
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(tr("Domän"));
        realm_combo(ui, ("ad_member", id, i), &mut s.ad_realm, domains);
    });
    if s.ad_realm.is_empty() {
        return false;
    }
    let Some(d) = domains.iter().find(|d| d.realm == s.ad_realm) else {
        ui.weak(tr("Det finns ingen domänkontrollant för domänen."));
        return true;
    };
    ui.weak(tr("Användare och grupper kommer från domänen."));
    ui.label(RichText::new(tr("Utdelningar")).strong());
    let names: Vec<String> = d.groups.iter().chain(&d.users).cloned().collect();
    shares(ui, ("ad_member_shares", id, i), &mut s.shares, &names);
    true
}

/// Datorns domän och "Prova inloggning".
pub(super) fn client_section(
    ui: &mut egui::Ui,
    n: &mut Node,
    id: NodeId,
    domains: &[Choice],
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    if (domains.is_empty() && n.ns.ad_realm.is_empty())
        || !n.creates_netns()
        // Domänkontrollanten och filservern har egna fält.
        || n.ns
            .services
            .iter()
            .any(|s| crate::ad::is_ad(s) || s.kind == crate::model::ServiceKind::Fileserver)
    {
        return;
    }
    super::heading(ui, tr("Active Directory"));
    ui.horizontal(|ui| {
        ui.label(tr("Med i domänen"));
        realm_combo(ui, ("ad_client", id, 0), &mut n.ns.ad_realm, domains);
    });
    let Some(d) = domains.iter().find(|d| d.realm == n.ns.ad_realm) else {
        return;
    };
    if !d.address.is_empty() && !n.ns.nameservers.contains(&d.address) {
        ui.weak(tr("Datorn måste ha domänkontrollanten som namnserver."));
        if ui.button(tr("Sätt som namnserver")).clicked() {
            n.ns.nameservers = vec![d.address.clone()];
        }
    }
    ui.weak(trf(format!(
        "I kommandoraden: export KRB5_CONFIG={}/krb5.conf",
        crate::ad::client_dir(&n.name)
    )));
    if !info.applied {
        ui.weak(tr("Bygg nätet för att prova en inloggning."));
        return;
    }
    let user_id = Id::unique(("ad_user", id));
    let pass_id = Id::unique(("ad_password", id));
    let mut user = ui
        .data(|m| m.get_temp::<String>(user_id))
        .unwrap_or_else(|| d.users.first().cloned().unwrap_or_else(|| "administrator".into()));
    let mut password = ui.data(|m| m.get_temp::<String>(pass_id)).unwrap_or_default();
    ui.horizontal(|ui| {
        ui.label(tr("Användare"));
        egui::ComboBox::from_id_salt(("ad_user_combo", id))
            .width(130.0)
            .selected_text(user.clone())
            .show_ui(ui, |ui| {
                for u in d.users.iter().map(String::as_str).chain(["administrator"]) {
                    ui.selectable_value(&mut user, u.to_string(), u);
                }
            });
    });
    ui.horizontal(|ui| {
        ui.label(tr("Lösenord"));
        ui.add(
            egui::TextEdit::singleline(&mut password)
                .desired_width(130.0)
                .password(true)
                .hint_text(tr("ritningens")),
        );
    });
    ui.data_mut(|m| {
        m.insert_temp(user_id, user.clone());
        m.insert_temp(pass_id, password.clone());
    });
    if ui.button(tr("Prova inloggning")).clicked() {
        actions.push(InspectorAction::AdLogin {
            client: n.name.clone(),
            user,
            password,
        });
    }
    if let Some(line) = ui.data(|m| m.get_temp::<String>(login_id(&n.name))) {
        ui.label(trl(&line));
    }
}
