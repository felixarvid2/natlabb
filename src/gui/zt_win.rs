//! Fönstret Zero trust: program och användare i åtkomstgatewayen, matrisen
//! vem får öppna vad, gatewayens beslut och prov av åtkomst. Fönstret kör inget
//! själv; det får loggen och svaren.

use eframe::egui::{self, Color32, RichText, vec2};

use crate::i18n::{tr, trf, trl};
use crate::model::{NodeId, ServiceKind, Topology};
use crate::zerotrust::{self, Entry, Probe, ZtApp, ZtCert, ZtConfig, ZtUser};

const GREEN: Color32 = Color32::from_rgb(70, 190, 100);
const RED: Color32 = Color32::from_rgb(225, 90, 80);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Matris,
    Program,
    Anvandare,
    Beslut,
}

/// Ett prov användaren bett om.
pub struct ProbeRequest {
    pub user: String,
    pub device: String,
    pub app: String,
}

#[derive(Default)]
pub struct ZtWindow {
    pub open: bool,
    pub tab: Tab,
    /// Vald gateway (nod), annars den första.
    gateway: Option<NodeId>,
    pub log: Option<Vec<Entry>>,
    pub error: Option<String>,
    pub probe: Option<Probe>,
    pub probing: bool,
}

fn comma(list: &[String]) -> String {
    list.join(", ")
}

/// Textruta för en kommaseparerad lista. Texten hålls kvar medan den skrivs.
fn list_edit(ui: &mut egui::Ui, salt: (&str, usize), list: &mut Vec<String>, width: f32) {
    let id = ui.make_persistent_id(salt);
    let mut text = ui
        .data(|d| d.get_temp::<String>(id))
        .unwrap_or_else(|| comma(list));
    // I ett rutnät krymper fältet annars till rubrikens bredd.
    let field = egui::TextEdit::singleline(&mut text)
        .desired_width(width)
        .min_size(egui::vec2(width, 0.0));
    let r = ui.add(field);
    if r.changed() {
        *list = text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
    }
    if r.has_focus() {
        ui.data_mut(|d| d.insert_temp(id, text));
    } else {
        ui.data_mut(|d| d.remove_temp::<String>(id));
    }
}

fn node_name(topo: &Topology, id: NodeId) -> String {
    topo.node(id).map_or_else(|| "-".into(), |n| n.name.clone())
}

fn node_combo(ui: &mut egui::Ui, salt: (&str, usize), value: &mut NodeId, topo: &Topology) {
    egui::ComboBox::from_id_salt(salt)
        .width(110.0)
        .selected_text(node_name(topo, *value))
        .show_ui(ui, |ui| {
            for n in topo.nodes.iter().filter(|n| n.netns().is_some()) {
                ui.selectable_value(value, n.id, &n.name);
            }
        });
}

/// Datorer som går att välja, som kryssrutor.
fn devices_edit(ui: &mut egui::Ui, salt: (&str, usize), list: &mut Vec<NodeId>, topo: &Topology) {
    let text = if list.is_empty() {
        tr("ingen").to_string()
    } else {
        list.iter()
            .map(|d| node_name(topo, *d))
            .collect::<Vec<_>>()
            .join(", ")
    };
    ui.push_id(salt, |ui| {
        ui.menu_button(text, |ui| {
            for n in topo.nodes.iter().filter(|n| n.netns().is_some()) {
                let mut on = list.contains(&n.id);
                if ui.checkbox(&mut on, &n.name).changed() {
                    if on {
                        list.push(n.id);
                    } else {
                        list.retain(|x| *x != n.id);
                    }
                }
            }
        });
    });
}

impl ZtWindow {
    pub fn show(&mut self, ctx: &egui::Context, topo: &mut Topology, built: bool) -> Option<ProbeRequest> {
        if !self.open {
            return None;
        }
        let mut open = true;
        let mut request = None;
        egui::Window::new("Zero trust")
            .open(&mut open)
            .default_width(820.0)
            .default_height(520.0)
            .default_pos(egui::pos2(220.0, 100.0))
            .vscroll(true)
            .show(ctx, |ui| request = self.content(ui, topo, built));
        self.open = open;
        request
    }

    fn content(&mut self, ui: &mut egui::Ui, topo: &mut Topology, built: bool) -> Option<ProbeRequest> {
        let gws: Vec<(NodeId, usize, String)> = zerotrust::gateways(topo)
            .into_iter()
            .map(|(n, i)| (n.id, i, n.name.clone()))
            .collect();
        let Some(first) = gws.first() else {
            ui.label(tr(
                "Ritningen har ingen åtkomstgateway. Lägg till tjänsten Åtkomstgateway på en server, eller öppna mallen zerotrust.",
            ));
            return None;
        };
        let (gw, index, _) = gws
            .iter()
            .find(|g| Some(g.0) == self.gateway)
            .unwrap_or(first)
            .clone();
        ui.horizontal(|ui| {
            if gws.len() > 1 {
                egui::ComboBox::from_id_salt("zt_gw")
                    .selected_text(node_name(topo, gw))
                    .show_ui(ui, |ui| {
                        for (id, _, name) in &gws {
                            ui.selectable_value(&mut self.gateway, Some(*id), name);
                        }
                    });
            }
            for (tab, text) in [
                (Tab::Matris, tr("Vem får vad")),
                (Tab::Program, tr("Program")),
                (Tab::Anvandare, tr("Användare")),
                (Tab::Beslut, tr("Beslut")),
            ] {
                ui.selectable_value(&mut self.tab, tab, text);
            }
        });
        ui.separator();
        if let Some(e) = &self.error {
            ui.colored_label(RED, trl(e));
        }
        let service = topo
            .node(gw)
            .and_then(|n| n.ns.services.get(index))
            .filter(|s| s.kind == ServiceKind::AccessGateway)?;
        let mut c = zerotrust::config_of(service);
        let old = c.clone();
        let request = match self.tab {
            Tab::Matris => self.matrix(ui, topo, gw, index, built),
            Tab::Program => {
                apps_tab(ui, topo, &mut c);
                None
            }
            Tab::Anvandare => {
                users_tab(ui, topo, &mut c);
                None
            }
            Tab::Beslut => {
                self.decisions(ui, built);
                None
            }
        };
        if c != old
            && let Some(s) = topo.node_mut(gw).and_then(|n| n.ns.services.get_mut(index))
        {
            s.zt = Some(Box::new(c));
        }
        request
    }

    fn matrix(
        &mut self,
        ui: &mut egui::Ui,
        topo: &Topology,
        gw: NodeId,
        index: usize,
        built: bool,
    ) -> Option<ProbeRequest> {
        let s = topo.node(gw)?.ns.services.get(index)?;
        let c = zerotrust::config_of(s);
        let apps: Vec<String> = zerotrust::apps(&c).iter().map(|a| a.name.clone()).collect();
        let rows = zerotrust::matrix(topo, s, Some(zerotrust::hour_now()));
        if rows.is_empty() || apps.is_empty() {
            ui.label(tr("Lägg till program och användare med datorer."));
            return None;
        }
        let mut request = None;
        egui::Grid::new("zt_matrix")
            .striped(true)
            .min_col_width(90.0)
            .show(ui, |ui| {
                ui.label(RichText::new(tr("Användare")).strong());
                for a in &apps {
                    ui.label(RichText::new(a).strong());
                }
                ui.end_row();
                for r in &rows {
                    ui.label(format!("{} ({})", r.user, r.device))
                        .on_hover_text(comma(&r.groups));
                    for cell in &r.cells {
                        ui.horizontal(|ui| {
                            let (text, color) = if cell.allowed {
                                (tr("tillåten"), GREEN)
                            } else {
                                (tr("nekad"), RED)
                            };
                            ui.colored_label(color, text).on_hover_text(trl(&cell.reason));
                            if ui
                                .add_enabled(built && !self.probing, egui::Button::new(tr("Prova")).small())
                                .on_hover_text(tr("Hämta sidan med datorns certifikat i det byggda nätet"))
                                .clicked()
                            {
                                request = Some(ProbeRequest {
                                    user: r.user.clone(),
                                    device: r.device.clone(),
                                    app: cell.app.clone(),
                                });
                            }
                        });
                    }
                    ui.end_row();
                }
            });
        ui.weak(tr("Håll musen över ett svar för att se varför."));
        if self.probing {
            ui.label(tr("Provar..."));
        }
        if let Some(p) = &self.probe {
            ui.add_space(6.0);
            let color = if p.allowed == p.expected {
                ui.visuals().text_color()
            } else {
                RED
            };
            ui.colored_label(color, trl(&p.line()));
        }
        request
    }

    fn decisions(&mut self, ui: &mut egui::Ui, built: bool) {
        if !built {
            ui.label(tr("Bygg nätet för att se gatewayens beslut."));
            return;
        }
        let Some(log) = &self.log else {
            ui.label(tr("Läser av..."));
            return;
        };
        for (app, ok, no) in zerotrust::stats(log) {
            ui.label(trf(format!("{app}: {ok} tillåtna, {no} nekade")));
        }
        ui.separator();
        if log.is_empty() {
            ui.weak(tr("Inga anrop än."));
        }
        egui::Grid::new("zt_log")
            .striped(true)
            .spacing(vec2(12.0, 2.0))
            .show(ui, |ui| {
                for e in log.iter().rev().take(100) {
                    ui.monospace(e.tid.get(11..19).unwrap_or(&e.tid));
                    ui.label(if e.anvandare.is_empty() {
                        &e.kalla
                    } else {
                        &e.anvandare
                    });
                    ui.label(&e.enhet);
                    ui.label(&e.app);
                    let color = if e.resultat == "tillåten" { GREEN } else { RED };
                    ui.colored_label(color, trl(&e.resultat));
                    ui.label(trl(&e.skal));
                    ui.end_row();
                }
            });
    }
}

fn apps_tab(ui: &mut egui::Ui, topo: &Topology, c: &mut ZtConfig) {
    let mut remove = None;
    for (i, a) in c.apps.iter_mut().enumerate() {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(tr("Namn"));
                ui.add(egui::TextEdit::singleline(&mut a.name).desired_width(100.0));
                ui.label("DNS");
                ui.add(egui::TextEdit::singleline(&mut a.dns).desired_width(180.0));
                ui.label("Backend");
                node_combo(ui, ("zt_backend", i), &mut a.backend, topo);
                ui.label(tr("Port"));
                ui.add(egui::DragValue::new(&mut a.port).range(0..=65535))
                    .on_hover_text(tr("0 = standardporten"));
                if ui.button(tr("Ta bort")).clicked() {
                    remove = Some(i);
                }
            });
            ui.horizontal(|ui| {
                ui.label(tr("Grupper"));
                list_edit(ui, ("zt_groups", i), &mut a.groups, 160.0);
                ui.label(tr("Från nät"));
                list_edit(ui, ("zt_sources", i), &mut a.sources, 140.0);
                ui.label(tr("Timmar"));
                ui.add(egui::DragValue::new(&mut a.from_hour).range(0..=24));
                ui.add(egui::DragValue::new(&mut a.to_hour).range(0..=24))
                    .on_hover_text(tr("0 och 0 = alltid"));
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut a.https, tr("HTTPS mot backenden"));
                ui.checkbox(&mut a.managed_only, tr("Bara hanterade datorer"));
                ui.checkbox(&mut a.protect, tr("Skydda bakom gatewayen"))
                    .on_hover_text(tr("Backenden tar bara emot porten från gatewayen (nftables)."));
            });
            if a.groups.is_empty() {
                ui.colored_label(RED, tr("Ingen grupp: ingen kommer in."));
            }
            if !a.protect {
                ui.horizontal(|ui| {
                    ui.colored_label(RED, tr("Programmet kan nås direkt, utan gatewayen."));
                    if ui.button(tr("Skydda")).clicked() {
                        a.protect = true;
                    }
                });
            }
        });
    }
    if let Some(i) = remove {
        c.apps.remove(i);
    }
    let backend = topo
        .nodes
        .iter()
        .find(|n| n.ns.services.iter().any(|s| s.kind == ServiceKind::Web));
    if ui
        .add_enabled(
            c.apps.len() < zerotrust::MAX_APPS,
            egui::Button::new(tr("Lägg till program")),
        )
        .clicked()
    {
        c.apps.push(ZtApp {
            name: format!("App{}", c.apps.len() + 1),
            dns: format!("app{}.foretag.test", c.apps.len() + 1),
            backend: backend.map_or(0, |n| n.id),
            protect: true,
            ..ZtApp::default()
        });
    }
}

fn users_tab(ui: &mut egui::Ui, topo: &Topology, c: &mut ZtConfig) {
    let mut remove = None;
    egui::Grid::new("zt_users").striped(true).show(ui, |ui| {
        for t in [tr("Användare"), tr("Grupper"), tr("Datorer"), tr("Certifikat")] {
            ui.label(RichText::new(t).strong());
        }
        ui.end_row();
        for (i, u) in c.users.iter_mut().enumerate() {
            let name = egui::TextEdit::singleline(&mut u.name)
                .desired_width(90.0)
                .min_size(egui::vec2(90.0, 0.0));
            ui.add(name);
            list_edit(ui, ("zt_ug", i), &mut u.groups, 160.0);
            devices_edit(ui, ("zt_dev", i), &mut u.devices, topo);
            egui::ComboBox::from_id_salt(("zt_cert", i))
                .width(90.0)
                .selected_text(tr(u.cert.label()))
                .show_ui(ui, |ui| {
                    for x in ZtCert::ALL {
                        ui.selectable_value(&mut u.cert, x, tr(x.label()));
                    }
                });
            if ui.button(tr("Ta bort")).clicked() {
                remove = Some(i);
            }
            ui.end_row();
        }
    });
    if let Some(i) = remove {
        c.users.remove(i);
    }
    if ui
        .add_enabled(
            c.users.len() < zerotrust::MAX_USERS,
            egui::Button::new(tr("Lägg till användare")),
        )
        .clicked()
    {
        c.users.push(ZtUser {
            name: format!("anv{}", c.users.len() + 1),
            ..ZtUser::default()
        });
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(tr("Hanterade datorer"));
        devices_edit(ui, ("zt_managed", 0), &mut c.managed, topo);
    });
    ui.checkbox(&mut c.short_lived, tr("Kortlivade certifikat (8 timmar)"));
    ui.weak(tr(
        "Spärrning och grupper gäller direkt när du tillämpar ändringen. Datorn byggs inte om.",
    ));
}
