//! Egenskapspanelen för en Kubernetes-nod: rollen, klustrets inställningar,
//! apparna och läget i det byggda klustret.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::k8s::{self, App, Expose, Role};

pub(super) fn section(
    ui: &mut egui::Ui,
    topo: &mut Topology,
    id: NodeId,
    info: &InspectorInfo<'_>,
    actions: &mut Vec<InspectorAction>,
) {
    let Some(node) = topo.node(id) else { return };
    let Some(k) = k8s::of(node) else { return };
    let name = k.cluster_name().to_string();
    let node_name = k8s::node_name(&node.name);
    ui.add_space(6.0);
    egui::CollapsingHeader::new(RichText::new("Kubernetes").strong())
        .id_salt(("k8s", id))
        .default_open(true)
        .show(ui, |ui| {
            node_fields(ui, topo, id);
            live(ui, info, &name, &node_name);
            if ui.button(tr("Öppna Kubernetes-fönstret")).clicked() {
                actions.push(InspectorAction::OpenKubernetes);
            }
            cluster_fields(ui, topo, &name);
            apps(ui, topo, &name);
        });
}

fn node_fields(ui: &mut egui::Ui, topo: &mut Topology, id: NodeId) {
    let Some(n) = topo.node_mut(id) else { return };
    ui.colored_label(
        ui.visuals().warn_fg_color,
        tr("Noden kör med full tillgång till datorn."),
    )
    .on_hover_text(tr(k8s::PRIVILEGED_WARNING));
    egui::ComboBox::from_id_salt(("k8s_engine", id))
        .selected_text(n.container.engine.label())
        .width(130.0)
        .show_ui(ui, |ui| {
            for e in crate::model::Engine::ALL {
                ui.selectable_value(&mut n.container.engine, e, e.label());
            }
        });
    let Some(k) = n.container.k8s.as_mut() else { return };
    ui.horizontal(|ui| {
        ui.selectable_value(&mut k.role, Role::Server, tr("Server"));
        ui.selectable_value(&mut k.role, Role::Agent, tr("Agent"));
    });
    ui.label(tr("Kluster"));
    ui.add(
        egui::TextEdit::singleline(&mut k.cluster)
            .desired_width(135.0)
            .hint_text(k8s::DEFAULT_CLUSTER),
    );
}

fn live(ui: &mut egui::Ui, info: &InspectorInfo<'_>, cluster: &str, node: &str) {
    if !info.applied {
        return;
    }
    match info.k8s.get(cluster) {
        None => {
            ui.weak(tr("Läser klustret…"));
        }
        Some(Err(e)) => {
            ui.weak(trl(e));
        }
        Some(Ok(s)) => {
            match s.nodes.iter().find(|n| n.name == node) {
                Some(n) if n.ready => ui.label(trf(format!("Redo, {} poddar", s.pods_on(node)))),
                Some(_) => ui.label(tr("Noden svarar inte")),
                None => ui.weak(tr("Noden har inte anslutit än.")),
            };
            for p in s
                .pods
                .iter()
                .filter(|p| p.node == node && p.namespace == "default")
            {
                ui.label(format!("{} {}", p.name, p.ip))
                    .on_hover_text(trl(&p.status));
            }
            for p in &s.problems {
                ui.colored_label(ui.visuals().warn_fg_color, trl(p));
            }
        }
    }
}

fn cluster_fields(ui: &mut egui::Ui, topo: &mut Topology, name: &str) {
    egui::CollapsingHeader::new(tr("Klustrets inställningar"))
        .id_salt(("k8s_cluster", name))
        .show(ui, |ui| {
            let mut c = k8s::cluster(topo, name);
            let before = c.clone();
            for (label, value, hint) in [
                (tr("Poddnät"), &mut c.pod_cidr, k8s::DEFAULT_POD_CIDR),
                (tr("Tjänstenät"), &mut c.service_cidr, k8s::DEFAULT_SERVICE_CIDR),
            ] {
                ui.label(label);
                ui.add(egui::TextEdit::singleline(value).desired_width(135.0).hint_text(hint));
            }
            ui.label(tr("Token"));
            ui.add(
                egui::TextEdit::singleline(&mut c.token)
                    .desired_width(135.0)
                    .password(true),
            )
            .on_hover_text(tr("Hemligheten noderna ansluter med. Tom = egen för datorn och klustret."));
            ui.label(tr("Flytta poddar efter (s)"));
            ui.add(egui::DragValue::new(&mut c.failover_seconds).range(0..=3600))
                .on_hover_text(tr(
                    "Så länge väntar Kubernetes innan poddarna på en nod som slutat svara startas på en annan. 0 = 300 s.",
                ));
            ui.weak(trf(format!("Version {}", k8s::VERSIONS[0].name)));
            if c != before {
                *k8s::cluster_mut(topo, name) = c;
            }
        });
}

fn apps(ui: &mut egui::Ui, topo: &mut Topology, name: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Appar")).strong());
    let mut c = k8s::cluster(topo, name);
    let before = c.clone();
    let mut del = None;
    for (i, a) in c.apps.iter_mut().enumerate() {
        ui.separator();
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut a.name).desired_width(105.0));
            if ui.small_button("×").on_hover_text(tr("Ta bort appen")).clicked() {
                del = Some(i);
            }
        });
        ui.add(egui::TextEdit::singleline(&mut a.image).desired_width(140.0))
            .on_hover_text(tr(
                "Avbild, t.ex. nginx:alpine. Hämtas på datorn när nätet byggs.",
            ));
        ui.horizontal(|ui| {
            ui.label(tr("Repliker"));
            ui.add(egui::DragValue::new(&mut a.replicas).range(0..=k8s::MAX_REPLICAS));
        });
        ui.horizontal(|ui| {
            ui.label(tr("Port"));
            ui.add(egui::DragValue::new(&mut a.port).range(1..=65535));
        });
        let mut open = a.expose == Expose::NodePort;
        if ui.checkbox(&mut open, tr("Öppen utåt (NodePort)")).changed() {
            a.expose = if open { Expose::NodePort } else { Expose::None };
        }
        if open {
            ui.horizontal(|ui| {
                ui.label("NodePort");
                ui.add(egui::DragValue::new(&mut a.node_port).range(0..=32767))
                    .on_hover_text(tr("30000 till 32767. 0 = 30080 och uppåt."));
            });
        }
    }
    if let Some(i) = del {
        c.apps.remove(i);
    }
    ui.menu_button(tr("+ Lägg till app"), |ui| {
        for (app, image, port) in k8s::APP_CATALOG {
            if ui.button(format!("{app} ({image})")).clicked() {
                let unique = (1..)
                    .map(|i| {
                        if i == 1 {
                            app.to_string()
                        } else {
                            format!("{app}{i}")
                        }
                    })
                    .find(|n| !c.apps.iter().any(|a| &a.name == n))
                    .unwrap_or_default();
                c.apps.push(App {
                    name: unique,
                    image: (*image).to_string(),
                    replicas: 2,
                    port: *port,
                    expose: Expose::NodePort,
                    node_port: 0,
                });
                ui.close();
            }
        }
    });
    if c != before {
        *k8s::cluster_mut(topo, name) = c;
    }
}
