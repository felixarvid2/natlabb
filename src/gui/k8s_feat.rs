//! Kubernetes i huvudfönstret: läser klustrets noder, poddar och tjänster medan
//! nätet är byggt, och visar dem i ett eget fönster.
//!
//! Läsningen går genom hjälpprocessen på en bakgrundstråd (ungefär var tionde
//! sekund), eftersom `kubectl` tar tid.

use super::*;
use crate::i18n::{tr, trf, trl};
use crate::k8s::{self, Status};

const EVERY: Duration = Duration::from_secs(8);

type Reply = (String, Result<Status, String>);

#[derive(Default)]
pub(super) struct K8sState {
    pub open: bool,
    /// Senaste läsningen per kluster.
    pub status: HashMap<String, Result<Status, String>>,
    rx: Option<Receiver<Vec<Reply>>>,
    asked: Option<Instant>,
    /// Appen provet går från och till, per kluster.
    probe_pick: HashMap<String, (String, String)>,
    probe_rx: Option<(String, Receiver<String>)>,
    /// Senaste provets svar per kluster.
    probe_result: HashMap<String, String>,
}

impl K8sState {
    /// Antal poddar som kör på varje nod (nodens namn i ritningen).
    pub(super) fn pods(&self, t: &Topology) -> HashMap<NodeId, usize> {
        t.nodes
            .iter()
            .filter_map(|n| {
                let k = k8s::of(n)?;
                let s = self.status.get(k.cluster_name())?.as_ref().ok()?;
                Some((n.id, s.pods_on(&k8s::node_name(&n.name))))
            })
            .collect()
    }
}

impl App {
    pub(super) fn k8s_tick(&mut self, ctx: &egui::Context) {
        if let Some((cluster, rx)) = &self.k8s.probe_rx {
            if let Ok(message) = rx.try_recv() {
                self.k8s.probe_result.insert(cluster.clone(), message);
                self.k8s.probe_rx = None;
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        if let Some(rx) = &self.k8s.rx {
            if let Ok(replies) = rx.try_recv() {
                self.k8s.status = replies.into_iter().collect();
                self.k8s.rx = None;
            }
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        let Some(applied) = self
            .applied
            .as_ref()
            .filter(|t| !k8s::cluster_names(t).is_empty())
        else {
            self.k8s.status.clear();
            return;
        };
        if self.backend == Backend::DryRun {
            return;
        }
        ctx.request_repaint_after(EVERY);
        if self.k8s.rx.is_some() || self.k8s.asked.is_some_and(|t| t.elapsed() < EVERY) {
            return;
        }
        let Some(exec) = self.live_exec() else { return };
        let t = applied.clone();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let run = |argv: Vec<String>| exec.run_blocking(argv, Duration::from_secs(30));
            let out: Vec<Reply> = k8s::cluster_names(&t)
                .into_iter()
                .map(|c| {
                    let s = k8s::read_status(&t, &c, &run);
                    (c, s)
                })
                .collect();
            let _ = tx.send(out);
        });
        self.k8s.rx = Some(rx);
        self.k8s.asked = Some(Instant::now());
    }

    /// Vem som får nå varje app, och knappen som provar det på riktigt.
    fn k8s_access_view(&mut self, ui: &mut egui::Ui, cluster: &k8s::Cluster) {
        if cluster.apps.len() < 2 && !cluster.has_extras() {
            return;
        }
        let name = cluster.name.clone();
        ui.add_space(4.0);
        egui::Grid::new(("k8s_access", &name))
            .striped(true)
            .show(ui, |ui| {
                for h in [tr("App"), tr("Får nås av"), tr("Ingress"), tr("Volym")] {
                    ui.strong(h);
                }
                ui.end_row();
                for a in &cluster.apps {
                    ui.label(&a.name);
                    ui.label(k8s::access_text(a));
                    ui.label(if a.host.is_empty() {
                        String::new()
                    } else {
                        format!("{}{}", a.host, if a.path.is_empty() { "/" } else { &a.path })
                    });
                    ui.label(
                        a.volume
                            .as_ref()
                            .map_or(String::new(), |v| format!("{} ({} MB)", v.path, v.size_mb)),
                    );
                    ui.end_row();
                }
            });
        if cluster.apps.len() < 2 {
            return;
        }
        let names: Vec<&String> = cluster.apps.iter().map(|a| &a.name).collect();
        let (mut from, mut to) = self
            .k8s
            .probe_pick
            .get(&name)
            .cloned()
            .unwrap_or_else(|| (names[0].clone(), names[1].clone()));
        ui.horizontal(|ui| {
            for (label, value) in [(tr("Från"), &mut from), (tr("Till"), &mut to)] {
                ui.label(label);
                egui::ComboBox::from_id_salt(("k8s_probe", &name, label))
                    .selected_text(value.clone())
                    .width(110.0)
                    .show_ui(ui, |ui| {
                        for n in &names {
                            ui.selectable_value(value, (*n).clone(), *n);
                        }
                    });
            }
            let ready = self.applied.is_some() && self.k8s.probe_rx.is_none();
            if ui
                .add_enabled(ready, egui::Button::new(tr("Prova")))
                .on_hover_text(tr(
                    "Ett riktigt försök från en podd till en annan i det byggda nätet.",
                ))
                .clicked()
                && let (Some(exec), Some(t)) = (self.live_exec(), self.applied.clone())
            {
                let (tx, rx) = channel();
                let (c, f, g) = (name.clone(), from.clone(), to.clone());
                std::thread::spawn(move || {
                    let run = |argv: Vec<String>| exec.run_blocking(argv, Duration::from_secs(40));
                    let _ = tx.send(match k8s::probe(&t, &c, &f, &g, &run) {
                        Ok(p) => p.message,
                        Err(e) => e,
                    });
                });
                self.k8s.probe_result.remove(&name);
                self.k8s.probe_rx = Some((name.clone(), rx));
            }
        });
        if let Some(r) = self.k8s.probe_result.get(&name) {
            ui.label(trl(r));
        }
        self.k8s.probe_pick.insert(name, (from, to));
    }

    /// AI-förfrågan `Kubernetes`: status för klustren i det byggda nätet, eller
    /// ett prov från en app till en annan.
    pub(super) fn k8s_ai_status(
        &mut self,
        cluster: Option<String>,
        probe: Option<(String, String)>,
        p: crate::control::Pending,
    ) {
        let reply = |ok: bool, message: String, data: serde_json::Value| crate::control::Response {
            ok,
            message,
            data,
        };
        let (Some(exec), Some(t)) = (self.live_exec(), self.applied.clone()) else {
            p.reply(reply(
                false,
                tr("Klustret kan bara läsas i ett byggt nät med hjälpprocessen ansluten.").into(),
                serde_json::Value::Null,
            ));
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let run = |argv: Vec<String>| exec.run_blocking(argv, Duration::from_secs(30));
            let (ok, message, data) = match probe {
                Some((from, to)) => k8s::probe_report(&t, cluster.as_deref(), &from, &to, &run),
                None => k8s::report(&t, cluster.as_deref(), &run),
            };
            let _ = tx.send(reply(ok, message, data));
        });
        self.feat.diag.push((rx, p));
    }

    /// Fönstret "Kubernetes": noderna, poddarna och poddnätet mellan noderna.
    pub(super) fn k8s_window(&mut self, ctx: &egui::Context) {
        if !self.k8s.open {
            return;
        }
        let mut open = true;
        let clusters = k8s::cluster_names(&self.topo);
        egui::Window::new("Kubernetes")
            .open(&mut open)
            .default_width(560.0)
            .default_pos(egui::pos2(240.0, 100.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().max_height(440.0).show(ui, |ui| {
                    if clusters.is_empty() {
                        ui.label(tr("Det finns inga Kubernetes-noder i ritningen."));
                    }
                    for c in &clusters {
                        self.k8s_cluster_view(ui, c);
                    }
                });
            });
        self.k8s.open = open;
    }

    /// Knappar som visar paketflödet från en dator till varje öppen app.
    fn k8s_flow_buttons(&mut self, ui: &mut egui::Ui, cluster: &k8s::Cluster) {
        let pc = self.topo.nodes.iter().find(|n| n.kind == NodeKind::Pc);
        let server = k8s::server(&self.topo, &cluster.name).and_then(|n| k8s::node_addr(&self.topo, n));
        let (Some(pc), Some((_, ip, _))) = (pc, server) else {
            return;
        };
        let (pc, pc_name) = (pc.id, pc.name.clone());
        for (i, app) in cluster.apps.iter().enumerate() {
            let Some(port) = k8s::node_port(cluster, i) else {
                continue;
            };
            let text = trf(format!("Visa paketflödet från {pc_name} till {}", app.name));
            if ui.button(text).clicked() {
                self.pf.win.open = true;
                self.start_flow_simulate(pc, format!("{ip}:{port}"), false);
            }
        }
    }

    /// Ett klusters noder, poddar och tjänster.
    fn k8s_cluster_view(&mut self, ui: &mut egui::Ui, name: &str) {
        let cluster = k8s::cluster(&self.topo, name);
        self.k8s_flow_buttons(ui, &cluster);
        ui.label(RichText::new(trf(format!("Kluster {name}"))).strong().size(16.0));
        ui.label(trf(format!(
            "Poddnätet {} går mellan noderna i VXLAN (flannel, UDP {}).",
            cluster.pod_cidr(),
            k8s::VXLAN_PORT
        )));
        self.k8s_access_view(ui, &cluster);
        let status = match self.k8s.status.get(name) {
            None => {
                ui.weak(tr("Ingen status än. Bygg nätet och vänta någon minut."));
                return;
            }
            Some(Err(e)) => {
                ui.weak(trl(e));
                return;
            }
            Some(Ok(s)) => s,
        };
        if status.quorum.servers > 1 {
            ui.label(RichText::new(status.quorum.text()).strong());
        }
        egui::Grid::new(("k8s_nodes", name)).striped(true).show(ui, |ui| {
            for h in [tr("Nod"), tr("Roll"), tr("Adress"), tr("Poddnät"), tr("Läge")] {
                ui.strong(h);
            }
            ui.end_row();
            for n in &status.nodes {
                ui.label(&n.name);
                ui.label(&n.role);
                ui.label(&n.ip);
                ui.label(&n.pod_cidr);
                ui.label(if n.ready { tr("Redo") } else { tr("Svarar inte") });
                ui.end_row();
            }
        });
        ui.add_space(4.0);
        egui::Grid::new(("k8s_pods", name)).striped(true).show(ui, |ui| {
            for h in [tr("Podd"), tr("Nod"), tr("Adress"), tr("Läge"), tr("Omstarter")] {
                ui.strong(h);
            }
            ui.end_row();
            for p in status.pods.iter().filter(|p| p.namespace != "kube-system") {
                ui.label(&p.name);
                ui.label(&p.node);
                ui.label(&p.ip);
                ui.label(trl(&p.status));
                ui.label(p.restarts.to_string());
                ui.end_row();
            }
        });
        for s in status
            .services
            .iter()
            .filter(|s| s.namespace == "default" && s.node_port > 0)
        {
            ui.label(trf(format!(
                "Tjänsten {} nås på alla noders adress, port {}.",
                s.name, s.node_port
            )));
        }
        if !status.problems.is_empty() {
            ui.label(RichText::new(tr("Problem")).strong());
            for p in &status.problems {
                ui.label(trl(p));
            }
        }
        ui.add_space(8.0);
    }
}
