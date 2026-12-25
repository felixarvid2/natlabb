//! Fönstret "Datorer", valet i inspektorn och märkningen på ritytan för labb
//! som ligger på flera datorer (se `crate::machines`).

use crate::i18n::{tr, trf, trl};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

use eframe::egui::{self, Color32, FontId, Painter, Rect, pos2, vec2};

use crate::exec::Executor;
use crate::machines::{self, LOCAL, Machine};
use crate::model::{Node, NodeId, Topology};

#[derive(Default)]
pub struct MachinesWindow {
    pub open: bool,
    /// Senaste anslutningsprovet per dator: `Ok` eller felet.
    tests: HashMap<u32, Result<(), String>>,
    running: Vec<(u32, Receiver<Result<(), String>>)>,
}

impl MachinesWindow {
    /// `in_use`: datorer som det byggda nätet ligger på. Deras adress och
    /// ssh-mål går inte att ändra förrän nätet är rivet.
    pub fn show(&mut self, ctx: &egui::Context, topo: &mut Topology, in_use: &HashSet<u32>) {
        self.running.retain(|(m, rx)| match rx.try_recv() {
            Ok(r) => {
                self.tests.insert(*m, r);
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => false,
        });
        if !self.open {
            return;
        }
        if !self.running.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        let mut open = true;
        egui::Window::new(tr("Datorer"))
            .open(&mut open)
            .default_width(460.0)
            .default_pos(egui::pos2(260.0, 100.0))
            .show(ctx, |ui| self.contents(ui, topo, in_use));
        self.open = open;
    }

    fn contents(&mut self, ui: &mut egui::Ui, topo: &mut Topology, in_use: &HashSet<u32>) {
        ui.label(tr(
            "Ett stort labb kan delas på flera datorer. Varje enhet väljer sin dator i panelen till \
             höger, och en kabel mellan två datorer blir en VXLAN-tunnel (UDP-port 14789).",
        ));
        ui.label(tr(
            "Den andra datorn nås med din egen ssh-nyckel och sudo utan lösenord, och behöver samma \
             version av Nätlabb.",
        ));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(tr("Den här datorns adress"));
            ui.add(
                egui::TextEdit::singleline(&mut topo.local_address)
                    .hint_text("192.168.1.10")
                    .desired_width(130.0),
            );
        });
        ui.separator();
        let mut remove = None;
        let mut test = None;
        for m in &mut topo.machines {
            let used = in_use.contains(&m.id);
            ui.group(|ui| {
                egui::Grid::new(("dator", m.id)).num_columns(2).show(ui, |ui| {
                    ui.label(tr("Namn"));
                    ui.add(egui::TextEdit::singleline(&mut m.name).desired_width(140.0));
                    ui.end_row();
                    ui.label(tr("Adress"));
                    ui.add_enabled(
                        !used,
                        egui::TextEdit::singleline(&mut m.address)
                            .hint_text("192.168.1.11")
                            .desired_width(140.0),
                    );
                    ui.end_row();
                    ui.label(tr("ssh-mål"));
                    ui.add_enabled(
                        !used,
                        egui::TextEdit::singleline(&mut m.ssh)
                            .hint_text(tr("användare@dator"))
                            .desired_width(140.0),
                    );
                    ui.end_row();
                });
                if !m.ssh.is_empty()
                    && let Err(e) = machines::valid_target(&m.ssh)
                {
                    ui.colored_label(ui.visuals().error_fg_color, trl(&e));
                }
                if used {
                    ui.weak(tr(
                        "Nätet är byggt på datorn: riv det för att ändra adress eller ssh-mål.",
                    ));
                }
                ui.horizontal(|ui| {
                    let busy = self.running.iter().any(|(id, _)| *id == m.id);
                    let ok = !busy && machines::valid_target(&m.ssh).is_ok();
                    if ui
                        .add_enabled(ok, egui::Button::new(tr("Testa anslutningen")))
                        .clicked()
                    {
                        test = Some(m.clone());
                    }
                    if ui.add_enabled(!used, egui::Button::new(tr("Ta bort"))).clicked() {
                        remove = Some(m.id);
                    }
                    if busy {
                        ui.spinner();
                    }
                });
                match self.tests.get(&m.id) {
                    Some(Ok(())) => {
                        ui.label(tr("Svarar, med samma version."));
                    }
                    Some(Err(e)) => {
                        ui.colored_label(ui.visuals().error_fg_color, trl(&e));
                    }
                    None => {}
                }
            });
        }
        if let Some(m) = test {
            self.test(m);
        }
        if let Some(id) = remove {
            topo.machines.retain(|m| m.id != id);
            for n in &mut topo.nodes {
                if n.machine == Some(id) {
                    n.machine = None;
                }
            }
        }
        if ui.button(tr("Lägg till dator")).clicked() {
            add(topo);
        }
    }

    fn test(&mut self, m: Machine) {
        let (tx, rx) = channel();
        self.tests.remove(&m.id);
        self.running.push((m.id, rx));
        std::thread::spawn(move || {
            let r = machines::ssh_command(&m.ssh)
                .and_then(|c| Executor::start_remote(c).map_err(|e| e.to_string()))
                .map(|_| ())
                .map_err(|e| machines::explain(&e));
            let _ = tx.send(r);
        });
    }
}

/// En ny dator med första lediga nummer.
pub fn add(topo: &mut Topology) {
    let id = topo.machines.iter().map(|m| m.id).max().unwrap_or(LOCAL) + 1;
    topo.machines.push(Machine {
        id,
        name: format!("dator{}", id + 1),
        ..Default::default()
    });
}

/// Valet "Dator" för en enhet. Visas bara i labb som har andra datorer.
pub fn node_choice(ui: &mut egui::Ui, topo: &mut Topology, id: NodeId) {
    if topo.machines.is_empty() {
        return;
    }
    let machines: Vec<(u32, String)> = topo
        .machines
        .iter()
        .map(|m| (m.id, machines::name_of(topo, m.id)))
        .collect();
    let Some(n) = topo.node_mut(id) else {
        return;
    };
    ui.horizontal(|ui| {
        ui.label(tr("Dator"));
        let current = n
            .machine
            .and_then(|m| machines.iter().find(|x| x.0 == m))
            .map_or(tr("Den här datorn"), |x| x.1.as_str());
        egui::ComboBox::from_id_salt(("maskin", id))
            .width(140.0)
            .selected_text(current)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut n.machine, None, tr("Den här datorn"));
                for (m, name) in &machines {
                    ui.selectable_value(&mut n.machine, Some(*m), name);
                }
            });
    });
}

/// Datorns färg på ritytan.
fn color(m: u32) -> Color32 {
    const COLORS: [Color32; 5] = [
        Color32::from_rgb(0, 130, 140),
        Color32::from_rgb(150, 80, 170),
        Color32::from_rgb(170, 110, 0),
        Color32::from_rgb(60, 110, 200),
        Color32::from_rgb(120, 130, 40),
    ];
    COLORS[(m as usize + COLORS.len() - 1) % COLORS.len()]
}

const LOST: Color32 = Color32::from_rgb(190, 40, 40);

fn pill(painter: &Painter, at: egui::Pos2, text: String, size: f32, fill: Color32) -> Rect {
    let g = painter.layout_no_wrap(text, FontId::proportional(size), Color32::WHITE);
    let r = Rect::from_min_size(at, g.size()).expand2(vec2(4.0, 1.0));
    painter.rect_filled(r, 4, fill);
    painter.galley(at, g, Color32::WHITE);
    r
}

/// Märket vid en enhet på en annan dator. `r` är enhetens ruta.
pub fn paint_tag(painter: &Painter, r: Rect, zoom: f32, topo: &Topology, n: &Node, lost: &HashSet<u32>) {
    let Some(m) = n.machine else { return };
    if zoom < 0.45 {
        painter.circle_filled(
            r.right_top(),
            4.0,
            if lost.contains(&m) { LOST } else { color(m) },
        );
        return;
    }
    let mut name = machines::name_of(topo, m);
    if lost.contains(&m) {
        name.push_str(" (nås inte)");
    }
    let fill = if lost.contains(&m) { LOST } else { color(m) };
    pill(
        painter,
        r.right_top() + vec2(-8.0 * zoom, -8.0),
        name,
        (10.5 * zoom).clamp(9.0, 13.0),
        fill,
    );
}

/// Förklaringen i ritytans övre vänstra hörn.
pub fn paint_legend(painter: &Painter, rect: Rect, topo: &Topology, lost: &HashSet<u32>) {
    if !machines::used(topo) {
        return;
    }
    let mut y = rect.min.y + 8.0;
    for m in machines::used_ids(topo).into_iter().filter(|m| *m != LOCAL) {
        let mut text = trf(format!("Märkt: enheten ligger på {}", machines::name_of(topo, m)));
        if lost.contains(&m) {
            text.push_str(" (går inte att nå)");
        }
        let fill = if lost.contains(&m) { LOST } else { color(m) };
        let r = pill(painter, pos2(rect.min.x + 12.0, y), text, 11.5, fill);
        y = r.max.y + 4.0;
    }
}
