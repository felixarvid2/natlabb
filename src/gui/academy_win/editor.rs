//! Uppdragsredigeraren: ett eget fönster för att göra uppdrag och prov, prova att de går att
//! lösa och spara dem som en delbar fil. Lösenord i startnätet varnas för och kan bytas ut.

use crate::i18n::{tr, trf, trl};
use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};

use super::{AcademyAction, GREEN};
use crate::assistant::mask;
use crate::model::{NodeKind, ServiceKind, Topology};
use crate::uppdrag::{self, Check, Exercise, Graded, Proto, Task};

const KINDS: [&str; 10] = [
    "Når",
    "Når inte",
    "Namn slås upp",
    "Har adress",
    "Accessport i VLAN",
    "Trunk för VLAN",
    "Har rutt",
    "Tjänst körs",
    "Antal enheter",
    "Inga fel i ritningen",
];

/// Fälten för ett nytt mål.
#[derive(Default)]
struct Form {
    kind: usize,
    a: String,
    b: String,
    c: String,
    port: String,
    udp: bool,
    device: usize,
    service: usize,
    count: u32,
}

impl Form {
    fn check(&self) -> Result<Check, String> {
        let a = self.a.trim().to_string();
        let b = self.b.trim().to_string();
        let c = self.c.trim().to_string();
        let number = |s: &str, what: &str| {
            s.parse::<u16>()
                .map_err(|_| trf(format!("{what} ska vara ett tal.")))
        };
        Ok(match self.kind {
            0 | 1 => Check::Nar {
                fran: a,
                till: b,
                port: match self.port.trim() {
                    "" => None,
                    p => Some(number(p, tr("Porten"))?),
                },
                proto: if self.udp { Proto::Udp } else { Proto::Tcp },
                byte: None,
                ska: self.kind == 0,
            },
            2 => Check::Namn {
                fran: a,
                namn: b,
                ip: c,
            },
            3 => Check::Adress {
                enhet: a,
                granssnitt: b,
                nat: c,
            },
            4 => Check::Vlan {
                enhet: a,
                port: b,
                vlan: number(&c, tr("VLAN"))?,
            },
            5 => Check::Trunk {
                enhet: a,
                port: b,
                vlan: c
                    .split(',')
                    .map(|v| number(v.trim(), tr("VLAN")))
                    .collect::<Result<_, _>>()?,
            },
            6 => Check::Rutt {
                enhet: a,
                mal: b,
                via: c,
            },
            7 => Check::Tjanst {
                enhet: a,
                tjanst: ServiceKind::ALL[self.service.min(ServiceKind::ALL.len() - 1)],
            },
            8 => Check::Enhet {
                slag: NodeKind::ALL[self.device.min(NodeKind::ALL.len() - 1)],
                antal: self.count.max(1),
            },
            _ => Check::UtanFel,
        })
    }
}

pub(super) struct Editor {
    pub(super) open: bool,
    exercise: Exercise,
    index: usize,
    /// Ledtrådarna för den valda uppgiften, en per rad.
    hints: String,
    form: Form,
    path: String,
    message: String,
    graded: Vec<Graded>,
    /// Varningen om lösenord har visats och användaren vill spara ändå.
    keep_passwords: bool,
}

impl Default for Editor {
    fn default() -> Self {
        let mut exercise = Exercise::new(tr("Mitt uppdrag"));
        exercise.tasks.push(new_task(1, &Topology::default()));
        Editor {
            open: false,
            exercise,
            index: 0,
            hints: String::new(),
            form: Form::default(),
            path: String::new(),
            message: String::new(),
            graded: Vec::new(),
            keep_passwords: false,
        }
    }
}

fn new_task(n: usize, start: &Topology) -> Task {
    Task {
        title: trf(format!("Uppgift {n}")),
        instructions: String::new(),
        start: start.clone(),
        goals: Vec::new(),
        hints: Vec::new(),
        points: 10,
    }
}

impl Editor {
    fn select(&mut self, i: usize) {
        self.index = i.min(self.exercise.tasks.len() - 1);
        self.hints = self.exercise.tasks[self.index].hints.join("\n");
        self.graded.clear();
    }

    fn passwords(&self) -> usize {
        self.exercise
            .tasks
            .iter()
            .map(|t| mask::own_passwords(&t.start))
            .sum()
    }

    fn save(&mut self) {
        let mut path = PathBuf::from(self.path.trim());
        if path.as_os_str().is_empty() {
            self.message = tr("Ange en sökväg.").into();
            return;
        }
        if path.extension().is_none() {
            path.set_extension(uppdrag::EXTENSION);
        }
        let n = self.passwords();
        if n > 0 && !self.keep_passwords {
            self.message = trf(format!(
                "Startnätet har {n} egna lösenord eller nycklar som skulle följa med filen. Byt ut \
                 dem, eller kryssa i att de får följa med."
            ));
            return;
        }
        self.message = match self.exercise.save(&path) {
            Ok(()) => trf(format!("Sparat: {}", path.display())),
            Err(e) => trf(format!("Kunde inte spara: {e:#}")),
        };
    }

    fn open_file(&mut self) {
        match Exercise::load(&PathBuf::from(self.path.trim())) {
            Ok(e) => {
                self.exercise = e;
                self.select(0);
                self.message = tr("Öppnad.").into();
            }
            Err(e) => self.message = format!("{e:#}"),
        }
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, topo: &Topology) -> Option<AcademyAction> {
        if !self.open {
            return None;
        }
        let mut open = self.open;
        let mut action = None;
        let max_h = (ctx.content_rect().height() - 140.0).max(200.0);
        egui::Window::new(tr("Uppdragsredigeraren"))
            .default_pos(egui::pos2(240.0, 100.0))
            .open(&mut open)
            .default_size([560.0, 560.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("editor")
                    .auto_shrink([false, false])
                    .max_height(max_h)
                    .show(ui, |ui| action = self.body(ui, topo));
            });
        self.open = open;
        action
    }

    fn body(&mut self, ui: &mut egui::Ui, topo: &Topology) -> Option<AcademyAction> {
        let mut action = None;
        let e = &mut self.exercise;
        ui.horizontal(|ui| {
            ui.label(tr("Titel"));
            ui.add(egui::TextEdit::singleline(&mut e.title).desired_width(380.0));
        });
        ui.label(tr("Beskrivning"));
        ui.add(
            egui::TextEdit::multiline(&mut e.description)
                .desired_rows(2)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            ui.checkbox(&mut e.exam, tr("Prov (inga ledtrådar eller hjälp)"));
            let mut m = e.minutes.unwrap_or(0);
            ui.label(tr("Tid i minuter (0 = ingen)"));
            ui.add(egui::DragValue::new(&mut m).range(0..=uppdrag::MAX_MINUTES));
            e.minutes = (m > 0).then_some(m);
        });
        ui.separator();
        let mut select = None;
        let (mut add, mut remove, mut up) = (false, false, false);
        ui.horizontal_wrapped(|ui| {
            for (i, t) in e.tasks.iter().enumerate() {
                if ui
                    .selectable_label(i == self.index, format!("{}. {}", i + 1, t.title))
                    .clicked()
                {
                    select = Some(i);
                }
            }
        });
        ui.horizontal(|ui| {
            add = e.tasks.len() < uppdrag::MAX_TASKS && ui.button(tr("Ny uppgift")).clicked();
            up = self.index > 0 && ui.button(tr("Flytta upp")).clicked();
            remove = e.tasks.len() > 1 && ui.button(tr("Ta bort uppgiften")).clicked();
        });
        if add {
            e.tasks.push(new_task(e.tasks.len() + 1, topo));
            select = Some(e.tasks.len() - 1);
        }
        if up {
            e.tasks.swap(self.index, self.index - 1);
            select = Some(self.index - 1);
        }
        if remove {
            e.tasks.remove(self.index);
            select = Some(self.index.saturating_sub(1));
        }
        if let Some(i) = select {
            self.select(i);
        }
        let task = &mut self.exercise.tasks[self.index];
        ui.horizontal(|ui| {
            ui.label(tr("Uppgiftens titel"));
            ui.add(egui::TextEdit::singleline(&mut task.title).desired_width(240.0));
            ui.label(tr("Poäng"));
            ui.add(egui::DragValue::new(&mut task.points).range(0..=uppdrag::MAX_POINTS));
        });
        ui.label(tr("Instruktion"));
        ui.add(
            egui::TextEdit::multiline(&mut task.instructions)
                .desired_rows(3)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal(|ui| {
            ui.label(trf(format!(
                "Startnät: {} enheter, {} kablar",
                task.start.nodes.len(),
                task.start.links.len()
            )));
            if ui.button(tr("Använd ritningen som startnät")).clicked() {
                task.start = topo.clone();
                self.graded.clear();
            }
            if ui.button(tr("Visa i ritningen")).clicked() {
                action = Some(AcademyAction::LoadLesson(task.start_topology(), String::new()));
            }
        });
        if !task.start.notes.trim().is_empty() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr("Startnätets anteckningar följer med filen.")).color(Color32::YELLOW),
                );
                if ui.button(tr("Ta bort dem")).clicked() {
                    task.start.notes.clear();
                }
            });
        }
        ui.separator();
        ui.label(RichText::new(tr("Mål för uppgiften")).strong());
        let mut drop = None;
        for (i, g) in task.goals.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button(tr("Ta bort")).clicked() {
                    drop = Some(i);
                }
                match self.graded.get(i) {
                    Some(x) if x.ok => {
                        ui.label(RichText::new(trf(format!("Klart: {}", x.text))).color(GREEN))
                    }
                    Some(x) => ui
                        .label(trf(format!("Kvar: {}", x.text)))
                        .on_hover_text(trl(&x.why)),
                    None => ui.label(trl(&g.text())),
                };
            });
        }
        if let Some(i) = drop {
            task.goals.remove(i);
            self.graded.clear();
        }
        let names: Vec<String> = task
            .start
            .nodes
            .iter()
            .chain(&topo.nodes)
            .map(|n| n.name.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        goal_form(ui, &mut self.form, &names);
        if ui.button(tr("Lägg till målet")).clicked() {
            match self.form.check() {
                Ok(c) if task.goals.len() < uppdrag::MAX_GOALS => {
                    task.goals.push(c);
                    self.graded.clear();
                    self.message.clear();
                }
                Ok(_) => self.message = trf(format!("Högst {} mål.", uppdrag::MAX_GOALS)),
                Err(e) => self.message = e,
            }
        }
        ui.label(tr("Ledtrådar, en per rad, från vag till tydlig"));
        if ui
            .add(
                egui::TextEdit::multiline(&mut self.hints)
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            )
            .changed()
        {
            task.hints = self
                .hints
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
        }
        ui.separator();
        ui.horizontal(|ui| {
            if ui
                .button(tr("Rätta ritningen mot målen"))
                .on_hover_text(tr("Lös uppgiften i ritningen och se att den går att lösa."))
                .clicked()
            {
                self.graded = uppdrag::grade(task, topo, &Default::default());
                self.message = if uppdrag::passed(&self.graded) {
                    tr("Ritningen uppfyller alla mål.").into()
                } else {
                    tr("Ritningen uppfyller inte alla mål.").into()
                };
            }
        });
        let n = self.passwords();
        if n > 0 {
            ui.label(
                RichText::new(trf(format!(
                    "{n} egna lösenord eller nycklar finns i startnäten."
                )))
                .color(Color32::YELLOW),
            );
            ui.horizontal(|ui| {
                if ui.button(tr("Byt ut dem mot natlabb")).clicked() {
                    for t in &mut self.exercise.tasks {
                        mask::replace_passwords(&mut t.start);
                    }
                }
                ui.checkbox(&mut self.keep_passwords, tr("De får följa med"));
            });
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.path)
                    .desired_width(300.0)
                    .hint_text(tr("Sökväg till filen")),
            );
            if ui.button(tr("Spara")).clicked() {
                self.save();
            }
            if ui.button(tr("Öppna")).clicked() {
                self.open_file();
            }
        });
        if !self.message.is_empty() {
            ui.label(trl(&self.message));
        }
        action
    }
}

fn goal_form(ui: &mut egui::Ui, f: &mut Form, names: &[String]) {
    ui.horizontal(|ui| {
        egui::ComboBox::from_id_salt("goal_kind")
            .width(160.0)
            .selected_text(tr(KINDS[f.kind.min(KINDS.len() - 1)]))
            .show_ui(ui, |ui| {
                for (i, k) in KINDS.iter().enumerate() {
                    if ui.selectable_value(&mut f.kind, i, tr(k)).changed() {
                        f.b.clear();
                        f.c.clear();
                    }
                }
            });
        if f.kind <= 7 {
            egui::ComboBox::from_id_salt("goal_a")
                .width(120.0)
                .selected_text(if f.a.is_empty() { tr("enhet") } else { &f.a })
                .show_ui(ui, |ui| {
                    for n in names {
                        ui.selectable_value(&mut f.a, n.clone(), n);
                    }
                });
        }
    });
    let labels: &[&str] = match f.kind {
        0 | 1 => &[tr("Till (enhet eller adress)")],
        2 => &[tr("Namn"), tr("Ska ge adressen")],
        3 => &[tr("Gränssnitt"), tr("Nät (10.0.0.0/24)")],
        4 => &[tr("Port"), tr("VLAN")],
        5 => &[tr("Port"), tr("VLAN (10,20)")],
        6 => &[tr("Till nätet"), tr("Via")],
        _ => &[],
    };
    for (i, label) in labels.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(*label);
            let field = if i == 0 { &mut f.b } else { &mut f.c };
            ui.add(egui::TextEdit::singleline(field).desired_width(140.0));
        });
    }
    if f.kind <= 1 {
        ui.horizontal(|ui| {
            ui.label(tr("Port (tom = ping)"));
            ui.add(egui::TextEdit::singleline(&mut f.port).desired_width(60.0));
            ui.radio_value(&mut f.udp, false, tr("TCP"));
            ui.radio_value(&mut f.udp, true, tr("UDP"));
        });
    }
    if f.kind == 7 {
        egui::ComboBox::from_id_salt("goal_service")
            .width(160.0)
            .selected_text(tr(ServiceKind::ALL[f.service.min(14)].label()))
            .show_ui(ui, |ui| {
                for (i, k) in ServiceKind::ALL.iter().enumerate() {
                    ui.selectable_value(&mut f.service, i, tr(k.label()));
                }
            });
    }
    if f.kind == 8 {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("goal_device")
                .width(160.0)
                .selected_text(tr(NodeKind::ALL[f.device.min(8)].label()))
                .show_ui(ui, |ui| {
                    for (i, k) in NodeKind::ALL.iter().enumerate() {
                        ui.selectable_value(&mut f.device, i, tr(k.label()));
                    }
                });
            ui.label(tr("Minst"));
            ui.add(egui::DragValue::new(&mut f.count).range(1..=uppdrag::MAX_NODES as u32));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Service, ServiceKind};

    #[test]
    fn formularet_ger_mal_och_fonstret_ritas() {
        let mut ed = Editor {
            open: true,
            ..Editor::default()
        };
        let ctx = egui::Context::default();
        let t = (crate::templates::all()[0].build)();
        for kind in 0..KINDS.len() {
            ed.form = Form {
                kind,
                a: "pc1".into(),
                b: "eth0".into(),
                c: "10".into(),
                ..Form::default()
            };
            let c = ed.form.check().unwrap();
            ed.exercise.tasks[0].goals.push(c);
            ctx.begin_pass(egui::RawInput::default());
            ed.ui(&ctx, &t);
            ctx.end_pass().textures_delta.clear();
        }
        ed.form = Form {
            kind: 4,
            c: "x".into(),
            ..Form::default()
        };
        assert!(ed.form.check().is_err());
    }

    #[test]
    fn losenord_stoppar_sparandet_tills_de_bytts() {
        let mut ed = Editor::default();
        let mut t = (crate::templates::all()[0].build)();
        t.nodes[0].ns.services.push(Service {
            kind: ServiceKind::Database,
            db_password: "hemligt123".into(),
            ..Service::default()
        });
        ed.exercise.tasks[0].start = t.clone();
        ed.exercise.tasks[0].goals.push(Check::UtanFel);
        let path = std::env::temp_dir().join(format!("natlabb-editor-{}", std::process::id()));
        ed.path = path.display().to_string();
        let file = path.with_extension(uppdrag::EXTENSION);
        ed.save();
        assert!(!file.exists(), "{}", ed.message);
        mask::replace_passwords(&mut ed.exercise.tasks[0].start);
        ed.save();
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::remove_file(&file).unwrap();
        assert!(!text.contains("hemligt123"));
    }
}
