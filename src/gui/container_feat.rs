//! Containrar i huvudfönstret: fönstret "Containrar", loggfönster, start och stopp, konsol.
//!
//! Alla Docker- och Podman-kommandon körs som root genom hjälpprocessen (så att Podmans samling
//! per användare inte döljer containrar). De tar sekunder och körs därför på bakgrundstrådar;
//! svaren kommer tillbaka över kanaler och läggs in i tillståndet av `ct_tick`.

use super::*;
use crate::container::{self, ContainerInfo};
use crate::i18n::{tr, trf, trl};
use crate::model::{ContainerConfig, Engine};

type Listing = Result<Vec<ContainerInfo>, String>;
type OpResult = Result<String, String>;

/// Ett loggfönster för en container.
struct LogWin {
    id: u64,
    node: NodeId,
    title: String,
    text: String,
    error: Option<String>,
    rx: Option<Receiver<OpResult>>,
    open: bool,
}

/// En start eller ett stopp som pågår.
struct Op {
    what: String,
    rx: Receiver<OpResult>,
}

#[derive(Default)]
pub(super) struct CtState {
    pub open: bool,
    engine: Engine,
    lists: HashMap<Engine, Listing>,
    loading: HashMap<Engine, Receiver<Listing>>,
    logs: Vec<LogWin>,
    ops: Vec<Op>,
    next_id: u64,
    /// Antal containrar som lagts till, för att sprida ut noderna.
    added: usize,
}

/// Förklaring och tips när en motor inte svarar.
fn hint(engine: Engine, err: &str) -> String {
    let e = err.to_lowercase();
    let missing = e.contains("no such file")
        || e.contains("not found")
        || e.contains("hittades inte")
        || e.contains("inte tillåtet")
        || e.contains("kunde inte starta");
    if missing {
        tr("Installera docker.io eller podman.").into()
    } else if engine == Engine::Docker {
        tr("Starta tjänsten: sudo systemctl start docker").into()
    } else {
        tr("Kontrollera att podman fungerar: sudo podman ps").into()
    }
}

fn failure(o: &crate::exec::Output) -> String {
    let e = o.stderr.trim();
    if e.is_empty() {
        "kommandot misslyckades".into()
    } else {
        e.to_string()
    }
}

impl App {
    /// Hämtar listan över containrar för en motor (som root, på en tråd).
    pub(super) fn ct_refresh(&mut self, engine: Engine) {
        if self.ct.loading.contains_key(&engine) {
            return;
        }
        let Some(exec) = self.live_exec() else {
            self.ct.lists.insert(
                engine,
                Err(tr("Inte ansluten. Tryck på Anslut i verktygsfältet och försök igen.").into()),
            );
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let o = exec.run_blocking(container::ps_argv(engine), Duration::from_secs(20));
            let r = if o.ok() {
                Ok(container::parse_ps(engine, &o.stdout))
            } else {
                Err(failure(&o))
            };
            let _ = tx.send(r);
        });
        self.ct.loading.insert(engine, rx);
    }

    /// Kör ett engine-kommando (start/stopp) i bakgrunden och visar utfallet när det är klart.
    fn ct_op(&mut self, what: String, argv: Vec<String>) {
        let Some(exec) = self.live_exec() else {
            self.message(
                tr("Inte ansluten"),
                tr("Tryck på Anslut i verktygsfältet och försök igen."),
            );
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let o = exec.run_blocking(argv, Duration::from_secs(30));
            let _ = tx.send(if o.ok() {
                Ok(String::new())
            } else {
                Err(failure(&o))
            });
        });
        self.ct.ops.push(Op { what, rx });
    }

    pub(super) fn ct_start(&mut self, id: NodeId) {
        if let Some(n) = self.topo.node(id) {
            let (name, argv) = (n.container_name().to_string(), container::start_argv(n));
            self.ct_op(trf(format!("Start av {name}")), argv);
        }
    }

    pub(super) fn ct_stop(&mut self, id: NodeId) {
        if let Some(n) = self.topo.node(id) {
            let (name, argv) = (n.container_name().to_string(), container::stop_argv(n));
            self.ct_op(trf(format!("Stopp av {name}")), argv);
        }
    }

    /// Ett skal i containern i ett terminalfönster (som root, som övriga terminaler).
    pub(super) fn ct_console(&mut self, id: NodeId) {
        let Some(argv) = self.topo.node(id).map(container::console_argv) else {
            return;
        };
        let mut inner: Vec<String> = Vec::new();
        if !is_root() {
            inner.push("sudo".into());
        }
        inner.extend(argv);
        self.spawn_terminal(inner);
    }

    fn ct_fetch_logs(&mut self, win: usize) {
        let Some(exec) = self.live_exec() else {
            if let Some(w) = self.ct.logs.get_mut(win) {
                w.error = Some(tr("Inte ansluten. Tryck på Anslut i verktygsfältet.").into());
            }
            return;
        };
        let Some(w) = self.ct.logs.get_mut(win) else {
            return;
        };
        let Some(argv) = self.topo.node(w.node).map(container::logs_argv) else {
            return;
        };
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let o = exec.run_blocking(argv, Duration::from_secs(20));
            // Containerns stderr hamnar i stderr, så båda strömmarna hör till loggen.
            let r = if o.ok() {
                Ok(format!("{}{}", o.stdout, o.stderr))
            } else {
                Err(failure(&o))
            };
            let _ = tx.send(r);
        });
        w.rx = Some(rx);
    }

    /// Öppnar (eller hämtar på nytt) loggfönstret för en container.
    pub(super) fn ct_logs(&mut self, id: NodeId) {
        let Some(name) = self.topo.node(id).map(|n| n.container_name().to_string()) else {
            return;
        };
        let idx = match self.ct.logs.iter().position(|w| w.node == id) {
            Some(i) => {
                self.ct.logs[i].open = true;
                i
            }
            None => {
                self.ct.next_id += 1;
                self.ct.logs.push(LogWin {
                    id: self.ct.next_id,
                    node: id,
                    title: trf(format!("Loggar: {name}")),
                    text: String::new(),
                    error: None,
                    rx: None,
                    open: true,
                });
                self.ct.logs.len() - 1
            }
        };
        self.ct_fetch_logs(idx);
    }

    /// AI-förfrågan `ListContainers`: samma lista som fönstret visar, hämtad som root.
    pub(super) fn ct_ai_list(&mut self, engine: Option<Engine>, p: crate::control::Pending) {
        let reply = |ok: bool, message: String, data: serde_json::Value| crate::control::Response {
            ok,
            message,
            data,
        };
        let Some(exec) = self.live_exec() else {
            p.reply(reply(
                false,
                tr("Inte ansluten. Anslut hjälpprocessen först.").into(),
                serde_json::Value::Null,
            ));
            return;
        };
        let engines: Vec<Engine> = engine.map_or_else(|| Engine::ALL.to_vec(), |e| vec![e]);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut all: Vec<ContainerInfo> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            for e in &engines {
                let o = exec.run_blocking(container::ps_argv(*e), Duration::from_secs(20));
                if o.ok() {
                    all.extend(container::parse_ps(*e, &o.stdout));
                } else {
                    errors.push(format!("{}: {}", e.label(), failure(&o)));
                }
            }
            let r = if all.is_empty() && !errors.is_empty() {
                reply(false, errors.join("; "), serde_json::Value::Null)
            } else {
                let mut m = trf(format!("{} containrar.", all.len()));
                if !errors.is_empty() {
                    m.push_str(&trf(format!(" Fel: {}", errors.join("; "))));
                }
                reply(true, m, container::list_json(&all))
            };
            let _ = tx.send(r);
        });
        self.feat.diag.push((rx, p));
    }

    /// Lägger en container-nod i ritningen, mitt i den synliga delen av ritytan.
    fn ct_add_node(&mut self, cfg: ContainerConfig) {
        let id = self.topo.add_node(NodeKind::Container, [0.0, 0.0]);
        let z = self.canvas.zoom.max(0.01);
        let c = self.canvas_rect.size() / 2.0;
        let step = (self.ct.added % 6) as f32;
        self.ct.added += 1;
        let pos = [
            (c.x - self.canvas.offset.x) / z + step * 30.0,
            (c.y - self.canvas.offset.y) / z + step * 30.0,
        ];
        let existing = cfg.existing;
        let label = if existing {
            cfg.name.clone()
        } else {
            cfg.image.clone()
        };
        if let Some(n) = self.topo.node_mut(id) {
            n.pos = pos;
            n.container = cfg;
        }
        self.canvas.selection = Selection::Node(id);
        self.last_edit = None;
        self.toast(trf(format!(
            "La till {label}. Dra en kabel till en switch{}.",
            if existing { "" } else { tr(" och bygg nätet") }
        )));
    }

    /// Bakgrundssvar: listor, start/stopp och loggar.
    pub(super) fn ct_tick(&mut self, ctx: &egui::Context) {
        let mut busy = !self.ct.ops.is_empty() || !self.ct.loading.is_empty();
        let engines: Vec<Engine> = self.ct.loading.keys().copied().collect();
        for e in engines {
            let Some(rx) = self.ct.loading.get(&e) else {
                continue;
            };
            match rx.try_recv() {
                Ok(r) => {
                    self.ct.loading.remove(&e);
                    self.ct.lists.insert(e, r);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
                Err(_) => {
                    self.ct.loading.remove(&e);
                }
            }
        }
        let mut done: Vec<(String, OpResult)> = Vec::new();
        self.ct.ops.retain(|op| match op.rx.try_recv() {
            Ok(r) => {
                done.push((op.what.clone(), r));
                false
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for (what, r) in done {
            match r {
                Ok(_) => self.toast(trf(format!("{what} klart."))),
                Err(e) => self.message(&trf(format!("{what} misslyckades")), e),
            }
        }
        for w in &mut self.ct.logs {
            if let Some(rx) = &w.rx {
                busy = true;
                match rx.try_recv() {
                    Ok(Ok(t)) => {
                        w.text = t;
                        w.error = None;
                        w.rx = None;
                    }
                    Ok(Err(e)) => {
                        w.error = Some(e);
                        w.rx = None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                    Err(_) => w.rx = None,
                }
            }
        }
        self.ct.logs.retain(|w| w.open);
        if busy {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
    }

    pub(super) fn ct_windows(&mut self, ctx: &egui::Context) {
        self.ct_tick(ctx);
        self.ct_log_windows(ctx);
        if !self.ct.open {
            return;
        }
        let mut open = self.ct.open;
        let mut refresh = false;
        let mut add: Option<ContainerConfig> = None;
        let engine = self.ct.engine;
        let in_lab: Vec<(Engine, String)> = self
            .topo
            .nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Container)
            .map(|n| (n.container.engine, n.container_name().to_string()))
            .collect();
        let mut new_engine = engine;
        egui::Window::new(tr("Containrar"))
            .open(&mut open)
            .collapsible(false)
            .default_width(640.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .max_height(ctx.content_rect().height() - 120.0)
                    .show(ui, |ui| {
                        ui.weak(
                            tr("Docker- och Podman-containrar kopplas in i nätet som egna enheter. \
                             Listorna hämtas som root."),
                        );
                        ui.horizontal(|ui| {
                            for e in Engine::ALL {
                                ui.selectable_value(&mut new_engine, e, tr(e.label()));
                            }
                            ui.add_space(8.0);
                            let loading = self.ct.loading.contains_key(&engine);
                            if ui.add_enabled(!loading, egui::Button::new(tr("Uppdatera"))).clicked() {
                                refresh = true;
                            }
                            if loading {
                                ui.spinner();
                            }
                        });
                        ui.add_space(4.0);
                        match self.ct.lists.get(&engine) {
                            None => {
                                ui.weak(tr("Hämtar..."));
                            }
                            Some(Err(e)) => {
                                ui.colored_label(red(ui.visuals().dark_mode), trf(format!("{} svarar inte: {e}", tr(engine.label()))));
                                ui.label(hint(engine, e));
                            }
                            Some(Ok(list)) if list.is_empty() => {
                                ui.weak(trf(format!("Inga containrar hos {}.", engine.label())));
                            }
                            Some(Ok(list)) => {
                                egui::Grid::new(("ct_list", engine))
                                    .num_columns(5)
                                    .striped(true)
                                    .spacing([12.0, 4.0])
                                    .show(ui, |ui| {
                                        for h in [tr("Namn"), tr("Avbild"), tr("Läge"), tr("Ursprung"), ""] {
                                            ui.label(RichText::new(h).weak().small());
                                        }
                                        ui.end_row();
                                        for c in list {
                                            ui.label(RichText::new(&c.name).strong());
                                            ui.label(&c.image);
                                            let (txt, col) = if c.running() {
                                                (tr("körs"), Color32::from_rgb(80, 200, 110))
                                            } else {
                                                (c.state.as_str(), Color32::GRAY)
                                            };
                                            ui.colored_label(col, txt);
                                            ui.label(if c.natlabb.is_some() {
                                                tr("skapad av Nätlabb")
                                            } else {
                                                ""
                                            });
                                            let here = in_lab.iter().any(|(e, n)| *e == engine && *n == c.name);
                                            if here {
                                                ui.weak(tr("finns i labbet"));
                                            } else if ui
                                                .button(tr("Lägg till i labbet"))
                                                .on_hover_text(
                                                    tr("Kopplas bara in och ut. Nätlabb tar aldrig bort containern."),
                                                )
                                                .clicked()
                                            {
                                                add = Some(ContainerConfig {
                                                    grafana: false,
                                                    engine,
                                                    image: c.image.clone(),
                                                    command: Vec::new(),
                                                    name: c.name.clone(),
                                                    existing: true,
                                                    k8s: None,
                                                });
                                            }
                                            ui.end_row();
                                        }
                                    });
                            }
                        }
                        ui.add_space(10.0);
                        ui.label(RichText::new(tr("Ny container från avbild")).strong());
                        ui.separator();
                        ui.weak(
                            tr("Nätlabb startar containern med --network none när du bygger och tar bort den \
                             när du river nätet. Avbilden hämtas om den saknas."),
                        );
                        egui::Grid::new("ct_catalog")
                            .num_columns(3)
                            .spacing([12.0, 4.0])
                            .show(ui, |ui| {
                                for (image, desc) in container::CATALOG {
                                    ui.label(RichText::new(*image).monospace());
                                    ui.label(tr(desc));
                                    if ui.button(tr("Lägg till")).clicked() {
                                        add = Some(ContainerConfig {
                                grafana: false,
                                            engine,
                                            image: (*image).to_string(),
                                            command: Vec::new(),
                                            name: String::new(),
                                            existing: false,
                                            k8s: None,
                                        });
                                    }
                                    ui.end_row();
                                }
                            });
                    });
            });
        self.ct.open = open;
        self.ct.engine = new_engine;
        if refresh {
            self.ct_refresh(engine);
        }
        if let Some(cfg) = add {
            self.ct_add_node(cfg);
        }
    }

    fn ct_log_windows(&mut self, ctx: &egui::Context) {
        let mut refetch: Option<usize> = None;
        for (i, w) in self.ct.logs.iter_mut().enumerate() {
            let mut open = w.open;
            egui::Window::new(trl(&w.title).into_owned())
                .default_pos(egui::pos2(240.0, 100.0))
                .open(&mut open)
                .default_size([640.0, 380.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(w.rx.is_none(), egui::Button::new(tr("Uppdatera")))
                            .clicked()
                        {
                            refetch = Some(i);
                        }
                        ui.weak(tr("De senaste 200 raderna"));
                        if w.rx.is_some() {
                            ui.spinner();
                        }
                    });
                    if let Some(e) = &w.error {
                        ui.colored_label(red(ui.visuals().dark_mode), trl(e));
                    }
                    egui::ScrollArea::both()
                        .id_salt(("ct_log_scroll", w.id))
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            if w.text.is_empty() && w.rx.is_none() && w.error.is_none() {
                                ui.weak(tr("Loggen är tom."));
                            }
                            ui.add(egui::Label::new(RichText::new(&w.text).monospace()).extend());
                        });
                });
            w.open = open;
        }
        if let Some(i) = refetch {
            self.ct_fetch_logs(i);
        }
    }

    /// Menyvalet "Containrar..." och en första listning.
    pub(super) fn ct_open_window(&mut self) {
        self.ct.open = true;
        for e in Engine::ALL {
            self.ct_refresh(e);
        }
    }
}

fn red(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(240, 100, 100)
    } else {
        Color32::from_rgb(190, 30, 30)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Topology;

    /// Hjälp för skärmbilder: `NATLABB_OUT=/katalog cargo test --lib skriv_containerlabb -- --ignored`
    /// skriver `ct.json` med en switch, en dator och två containrar (en befintlig).
    #[test]
    #[ignore]
    fn skriv_containerlabb() {
        let Ok(out) = std::env::var("NATLABB_OUT") else {
            return;
        };
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [-220.0, 140.0]);
        let web = t.add_node(NodeKind::Container, [-200.0, -140.0]);
        let old = t.add_node(NodeKind::Container, [220.0, 120.0]);
        let (l1, l2, l3) = (t.add_link(sw, pc), t.add_link(sw, web), t.add_link(sw, old));
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.30.0.1/24".into()];
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.30.0.2/24".into()];
        t.link_mut(l3).unwrap().b.iface.addrs = vec!["10.30.0.3/24".into()];
        t.node_mut(web).unwrap().name = "web".into();
        t.node_mut(web).unwrap().container.image = "nginx:alpine".into();
        let n = t.node_mut(old).unwrap();
        n.name = "demo-web".into();
        n.container = ContainerConfig {
            grafana: false,
            engine: Engine::Podman,
            image: "alpine".into(),
            command: Vec::new(),
            name: "demo-web".into(),
            existing: true,
            k8s: None,
        };
        t.save(&std::path::PathBuf::from(out).join("ct.json")).unwrap();
    }
}
