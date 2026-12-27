//! Access-listorna i egenskapspanelen: en rad text per regel (samma ord som i
//! kommandoraden), vilket gränssnitt listan ligger på och träffarna i det
//! byggda nätet.

use super::*;
use crate::acl::v6::{self, Acl6};
use crate::acl::{self, Acl, AclBind, AclEntry, Action};
use crate::i18n::{tr, trf, trl};
use crate::model::Node;

/// Bredden på panelens textrutor.
const WIDTH: f32 = 145.0;
/// En rad är ofta lång: fältet är brett och bryter raden, så att allt syns.
const ROW_WIDTH: f32 = 215.0;

/// Text som ännu inte är tillagd, i egui:s minne.
/// Ett fält för en hel rad i listan, som bryts över flera rader när den inte ryms.
fn row_field(ui: &mut egui::Ui, id: egui::Id, text: &mut String, hint: &str) -> egui::Response {
    let resp = ui.add(
        egui::TextEdit::multiline(text)
            .id(id.with("te"))
            .hint_text(hint)
            .desired_rows(1)
            .desired_width(ROW_WIDTH),
    );
    if text.contains('\n') {
        *text = text.replace('\n', " ");
    }
    resp
}

/// Raden `e` som text. `Some` = en giltig ändring. Det skrivna, och raden det
/// utgår från, ligger kvar under `id` medan texten är ogiltig.
fn row_edit(ui: &mut egui::Ui, id: egui::Id, e: &AclEntry, extended: bool) -> Option<AclEntry> {
    let model = e.body(extended);
    let (mut text, last): (String, String) = ui
        .data_mut(|d| d.get_temp(id))
        .unwrap_or((model.clone(), model.clone()));
    if last != model {
        // Ändrad utifrån (ångra, kommandoraden): börja om från modellen.
        text = model.clone();
    }
    let changed = row_field(ui, id, &mut text, "permit any").changed();
    let new = acl::parse_entry(&text, extended)
        .ok()
        .filter(|x| changed && x.seq == 0)
        .map(|x| AclEntry { seq: e.seq, ..x })
        .filter(|x| x != e);
    let last = new.as_ref().map_or(model, |x| x.body(extended));
    ui.data_mut(|d| d.insert_temp(id, (text, last)));
    new
}

fn draft(ui: &mut egui::Ui, id: egui::Id, hint: &str) -> String {
    let mut text: String = ui.data_mut(|d| d.get_temp(id)).unwrap_or_default();
    ui.add(
        egui::TextEdit::singleline(&mut text)
            .id(id.with("te"))
            .hint_text(hint)
            .desired_width(WIDTH),
    );
    ui.data_mut(|d| d.insert_temp(id, text.clone()));
    text
}

fn clear(ui: &mut egui::Ui, id: egui::Id) {
    ui.data_mut(|d| d.remove_temp::<String>(id));
}

/// Sektionen för en nod. `ifaces` är nodens gränssnitt.
pub(super) fn settings(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    let used = !n.ns.acls.is_empty() || !n.ns.acl_bind.is_empty() || !n.ns.nat_list.is_empty();
    if !acl::applies(n) || !(n.kind == NodeKind::Router || used) {
        return;
    }
    heading(ui, tr("Access-listor"));
    ui.weak(tr(
        "Tillståndslösa, som på en router: svaren måste också tillåtas. Sist finns alltid ett \
         dolt deny any.",
    ));
    let mut remove = None;
    for (nr, list) in n.ns.acls.iter_mut().enumerate() {
        if list_editor(ui, id, list) {
            remove = Some(nr);
        }
    }
    if let Some(nr) = remove {
        n.ns.acls.remove(nr);
    }
    new_list(ui, n, id);
    if !n.ns.acls.is_empty() || !n.ns.acl_bind.is_empty() {
        bindings(
            ui,
            &n.ns.acls.iter().map(|a| a.name.clone()).collect::<Vec<_>>(),
            &mut n.ns.acl_bind,
            (id, "v4"),
            ifaces,
        );
    }
    settings6(ui, n, id, ifaces);
    if n.ns.acls.is_empty() && n.ns.acl_bind.is_empty() {
        return;
    }
    if !n.ns.nat_iface.trim().is_empty() || !n.ns.nat_list.is_empty() {
        ui.add_space(6.0);
        ui.label(tr("NAT översätter det listan tillåter"));
        let names: Vec<String> = n.ns.acls.iter().map(|a| a.name.clone()).collect();
        dev_combo(ui, ("acl_nat", id), &mut n.ns.nat_list, &names, 110.0);
    }
}

/// En lista. Sant = ta bort den.
fn list_editor(ui: &mut egui::Ui, id: NodeId, list: &mut Acl) -> bool {
    let mut remove = false;
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let kind = if list.extended { "extended" } else { "standard" };
        ui.label(RichText::new(format!("{} ({kind})", list.name)).strong());
        remove = ui.small_button(tr("Ta bort")).clicked();
    });
    let extended = list.extended;
    let mut delete = None;
    for (i, e) in list.entries.iter_mut().enumerate() {
        let key = egui::Id::unique(("acl_row", id, &list.name, e.seq));
        ui.horizontal(|ui| {
            ui.label(RichText::new(e.seq.to_string()).weak().small());
            let new = row_edit(ui, key, e, extended);
            if let Some(new) = new {
                *e = new;
            }
            if ui.small_button("x").on_hover_text(tr("Ta bort raden")).clicked() {
                delete = Some(i);
            }
        });
        let typed: Option<(String, String)> = ui.data_mut(|d| d.get_temp(key));
        if let Some((text, _)) = typed
            && let Err(why) = acl::parse_entry(&text, extended)
        {
            ui.colored_label(red(ui), trl(&why));
        }
    }
    if let Some(i) = delete {
        list.entries.remove(i);
    }
    let key = egui::Id::unique(("acl_new_row", id, &list.name));
    let hint = if extended {
        "permit tcp any any eq 80"
    } else {
        "permit 10.0.0.0 0.0.0.255"
    };
    let mut text: String = ui.data_mut(|d| d.get_temp(key)).unwrap_or_default();
    row_field(ui, key, &mut text, hint);
    ui.data_mut(|d| d.insert_temp(key, text.clone()));
    let parsed = (!text.trim().is_empty()).then(|| acl::parse_entry(&text, extended));
    ui.horizontal(|ui| {
        let add = ui
            .add_enabled(
                matches!(parsed, Some(Ok(_))),
                egui::Button::new(tr("Lägg till rad")),
            )
            .clicked();
        if add
            && let Some(Ok(entry)) = &parsed
            && list.insert(entry.clone()).is_ok()
        {
            clear(ui, key);
        }
        if list.entries.len() > 1
            && ui
                .button(tr("Numrera om"))
                .on_hover_text(tr("Radnumren blir 10, 20, 30 ..."))
                .clicked()
        {
            let _ = list.resequence(10, 10);
        }
    });
    if let Some(Err(why)) = &parsed {
        ui.colored_label(red(ui), trl(why));
    }
    remove
}

fn new_list(ui: &mut egui::Ui, n: &mut Node, id: NodeId) {
    ui.add_space(6.0);
    ui.label(tr("Ny lista (nummer eller namn)"));
    let key = egui::Id::unique(("acl_new", id));
    let name = draft(ui, key, "101").trim().to_string();
    let taken = acl::find(n, &name).is_some();
    let number = acl::number_kind(&name);
    ui.horizontal(|ui| {
        for (label, extended) in [("Standard", false), ("Extended", true)] {
            let fits = match &number {
                Some(k) => *k == Ok(extended),
                None => true,
            };
            let ok = acl::name_ok(&name) && !taken && fits;
            if ui.add_enabled(ok, egui::Button::new(label)).clicked() {
                n.ns.acls.push(Acl {
                    name: name.clone(),
                    extended,
                    entries: Vec::new(),
                });
                clear(ui, key);
            }
        }
    });
}

/// IPv6-listorna: raderna som text, en ny rad och en ny lista, och var de ligger.
fn settings6(ui: &mut egui::Ui, n: &mut Node, id: NodeId, ifaces: &[String]) {
    ui.add_space(6.0);
    ui.label(RichText::new(tr("IPv6-listor")).strong());
    let mut remove = None;
    for (nr, list) in n.ns.acls6.iter_mut().enumerate() {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(&list.name).strong());
            if ui.small_button(tr("Ta bort")).clicked() {
                remove = Some(nr);
            }
        });
        let mut delete = None;
        for (i, e) in list.entries.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(RichText::new(e.seq.to_string()).weak().small());
                ui.label(RichText::new(e.body()).monospace().small());
                if ui.small_button("x").on_hover_text(tr("Ta bort raden")).clicked() {
                    delete = Some(i);
                }
            });
        }
        if let Some(i) = delete {
            list.entries.remove(i);
        }
        let key = egui::Id::unique(("acl6_new_row", id, &list.name));
        let mut text: String = ui.data_mut(|d| d.get_temp(key)).unwrap_or_default();
        row_field(ui, key, &mut text, "permit tcp any any eq 80");
        ui.data_mut(|d| d.insert_temp(key, text.clone()));
        let parsed = (!text.trim().is_empty()).then(|| v6::parse_entry(&text));
        let add = ui.add_enabled(
            matches!(parsed, Some(Ok(_))),
            egui::Button::new(tr("Lägg till rad")),
        );
        if add.clicked()
            && let Some(Ok(entry)) = &parsed
            && list.insert(entry.clone()).is_ok()
        {
            clear(ui, key);
        }
        if let Some(Err(why)) = &parsed {
            ui.colored_label(red(ui), trl(why));
        }
    }
    if let Some(nr) = remove {
        n.ns.acls6.remove(nr);
    }
    ui.label(tr("Ny IPv6-lista (namn)"));
    let key = egui::Id::unique(("acl6_new", id));
    let name = draft(ui, key, "WEBB6").trim().to_string();
    let ok = acl::name_ok(&name) && acl::number_kind(&name).is_none() && v6::find(n, &name).is_none();
    if ui.add_enabled(ok, egui::Button::new(tr("Lägg till"))).clicked() {
        n.ns.acls6.push(Acl6 {
            name,
            entries: Vec::new(),
        });
        clear(ui, key);
    }
    if !n.ns.acls6.is_empty() || !n.ns.acl6_bind.is_empty() {
        let names: Vec<String> = n.ns.acls6.iter().map(|a| a.name.clone()).collect();
        bindings(ui, &names, &mut n.ns.acl6_bind, (id, "v6"), ifaces);
    }
}

fn bindings(
    ui: &mut egui::Ui,
    names: &[String],
    binds: &mut Vec<AclBind>,
    id: (NodeId, &str),
    ifaces: &[String],
) {
    ui.add_space(6.0);
    ui.label(RichText::new(tr("På gränssnitten")).strong());
    let mut remove = None;
    for (i, b) in binds.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            dev_combo(ui, ("acl_if", id, i), &mut b.iface, ifaces, 70.0);
            egui::ComboBox::from_id_salt(("acl_dir", id, i))
                .width(40.0)
                .selected_text(b.direction())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut b.out, false, "in");
                    ui.selectable_value(&mut b.out, true, "out");
                });
        });
        ui.horizontal(|ui| {
            dev_combo(ui, ("acl_name", id, i), &mut b.acl, names, 110.0);
            if ui.small_button("x").on_hover_text(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        binds.remove(i);
    }
    if ui
        .add_enabled(
            !names.is_empty() && !ifaces.is_empty(),
            egui::Button::new(tr("Lägg på gränssnitt")),
        )
        .clicked()
    {
        binds.push(AclBind {
            iface: ifaces[0].clone(),
            out: false,
            acl: names[0].clone(),
        });
    }
}

/// Träffarna per rad i det byggda nätet.
pub(super) fn live_section(
    ui: &mut egui::Ui,
    topo: &Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(n) = topo.node(id) else { return };
    if n.ns.acl_bind.is_empty() && n.ns.acl6_bind.is_empty() {
        return;
    }
    let Some(ns) = n.netns() else { return };
    egui::CollapsingHeader::new(RichText::new(tr("Access-listornas träffar")).strong())
        .id_salt(("acl_live", id))
        .show(ui, |ui| {
            if !info.applied {
                ui.weak(tr("Bygg nätet för att se träffarna."));
                return;
            }
            if !n.ns.acl6_bind.is_empty() {
                live6(ui, n, id, ns, info, actions);
            }
            if n.ns.acl_bind.is_empty() {
                return;
            }
            let key = format!("acl:{id:?}");
            actions.push(InspectorAction::Read {
                key: key.clone(),
                argv: acl::counters_argv(ns),
                every_ms: 2_000,
            });
            match info.reads.get(&key) {
                None => {
                    ui.spinner();
                }
                Some(o) if o.error.is_some() => {
                    let e = o.error.as_deref().unwrap_or_default();
                    ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
                }
                Some(o) => {
                    let counters = acl::parse_counters(&o.text);
                    for c in &counters {
                        let Some(a) = acl::find(n, &c.acl) else { continue };
                        let what = c
                            .seq
                            .and_then(|s| a.entries.iter().find(|e| e.seq == s))
                            .filter(|e| e.action != Action::Remark)
                            .map_or_else(|| "deny any".to_string(), |e| e.line(a.extended));
                        ui.label(RichText::new(format!("{}: {what}", c.acl)).monospace().small());
                        ui.weak(trf(format!("{} paket", c.packets)));
                    }
                }
            }
        });
}

fn live6(
    ui: &mut egui::Ui,
    n: &Node,
    id: NodeId,
    ns: &str,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let key = format!("acl6:{id:?}");
    actions.push(InspectorAction::Read {
        key: key.clone(),
        argv: v6::counters_argv(ns),
        every_ms: 2_000,
    });
    let Some(o) = info.reads.get(&key) else {
        ui.spinner();
        return;
    };
    if let Some(e) = o.error.as_deref() {
        ui.colored_label(red(ui), trf(format!("Det gick inte att läsa av: {e}")));
        return;
    }
    for c in &acl::parse_counters(&o.text) {
        let Some(a) = v6::find(n, &c.acl) else { continue };
        let what = c
            .seq
            .and_then(|s| a.entries.iter().find(|e| e.seq == s))
            .map_or_else(|| "deny ipv6 any any".to_string(), v6::Entry6::line);
        ui.label(RichText::new(format!("{}: {what}", c.acl)).monospace().small());
        ui.weak(trf(format!("{} paket", c.packets)));
    }
}
