//! Uppdragsredigeraren: ett eget fönster för att göra uppdrag och prov, prova att de går att
//! lösa och spara dem som en delbar fil. Lösenord i startnätet varnas för och kan bytas ut.

use crate::i18n::{tr, trf, trl};
use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};

use super::{AcademyAction, GREEN};
use crate::assistant::mask;
use crate::klassrum::{self, exempel, forslag};
use crate::model::{NodeKind, ServiceKind, Topology};
use crate::uppdrag::{self, Aids, Check, Exercise, Graded, Proto, Protokoll, Question, Task};

const KINDS: [&str; 14] = [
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
    "Går genom",
    "Routinggrannar",
    "DHCP-lån i intervall",
    "HTTPS med giltigt certifikat",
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
            10 => Check::Vag {
                fran: a,
                till: b,
                genom: c,
            },
            11 => Check::Granne {
                enhet: a,
                protokoll: if self.udp { Protokoll::Bgp } else { Protokoll::Ospf },
                granne: b,
            },
            12 => {
                let (forsta, sista) = c
                    .split_once('-')
                    .ok_or_else(|| tr("Ange intervallet som första-sista adressen.").to_string())?;
                Check::Lan {
                    enhet: a,
                    granssnitt: b,
                    forsta: forsta.trim().into(),
                    sista: sista.trim().into(),
                }
            }
            13 => Check::Https { fran: a, namn: b },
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
    /// Ledtrådarnas poängavdrag, skilda med komma.
    costs: String,
    /// Förslag ur facit och vilka som är valda.
    suggestions: Vec<(Check, bool)>,
    student_path: String,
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
            costs: String::new(),
            suggestions: Vec::new(),
            student_path: String::new(),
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
        ..Task::default()
    }
}

impl Editor {
    fn select(&mut self, i: usize) {
        self.index = i.min(self.exercise.tasks.len() - 1);
        self.hints = self.exercise.tasks[self.index].hints.join("\n");
        self.costs = self.exercise.tasks[self.index]
            .hint_costs
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        self.suggestions.clear();
        self.graded.clear();
    }

    fn set_costs(&mut self) {
        let costs: Vec<u32> = self
            .costs
            .split(',')
            .map(|c| c.trim().parse().unwrap_or(0))
            .collect();
        let t = &mut self.exercise.tasks[self.index];
        if costs.iter().all(|c| *c == 0) {
            t.hint_costs.clear();
        } else {
            t.hint_costs = (0..t.hints.len())
                .map(|i| costs.get(i).copied().unwrap_or(0))
                .collect();
        }
    }

    fn save_student(&mut self) {
        let mut path = PathBuf::from(self.student_path.trim());
        if path.as_os_str().is_empty() {
            self.message = tr("Ange en sökväg.").into();
            return;
        }
        if path.extension().is_none() {
            path.set_extension(uppdrag::EXTENSION);
        }
        let n = self.passwords();
        if n > 0 && !self.keep_passwords {
            self.message = tr("Byt ut lösenorden först, eller kryssa i att de får följa med.").into();
            return;
        }
        self.message = match self
            .exercise
            .student_version()
            .to_json()
            .and_then(|t| klassrum::write_new(&path, &t))
        {
            Ok(()) => trf(format!("Elevfilen är sparad: {}", path.display())),
            Err(e) => trf(format!("Kunde inte spara: {e:#}")),
        };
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
        if self.exercise.id.is_empty() {
            self.exercise.id = crate::svcdata::new_id();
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
        let mut select_example = false;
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
            ui.label(tr("Börja från exempel"));
            for (_, example) in exempel::all() {
                if ui.button(trl(&example.title)).clicked() {
                    *e = example;
                    select_example = true;
                }
            }
        });
        ui.horizontal(|ui| {
            ui.radio_value(&mut e.exam, false, tr("Övning")).on_hover_text(tr(
                "Rättas på elevens dator. Svaren kan läsas ur filen av den som vill.",
            ));
            ui.radio_value(&mut e.exam, true, tr("Prov")).on_hover_text(tr(
                "Elevfilen har bara uppgiften. Målen och svaren stannar hos dig, och du rättar.",
            ));
            let mut m = e.minutes.unwrap_or(0);
            ui.label(tr("Tid i minuter (0 = ingen)"));
            ui.add(egui::DragValue::new(&mut m).range(0..=uppdrag::MAX_MINUTES));
            e.minutes = (m > 0).then_some(m);
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut e.hide_result, tr("Visa resultatet först efter inlämningen"));
            let mut n = e.attempts.unwrap_or(0);
            ui.label(tr("Försök (0 = obegränsat)"));
            ui.add(egui::DragValue::new(&mut n).range(0..=uppdrag::MAX_ATTEMPTS));
            e.attempts = (n > 0).then_some(n);
        });
        ui.horizontal(|ui| {
            ui.label(tr("Tillåtna hjälpmedel"));
            let mut a = e.allowed();
            let before = a;
            ui.checkbox(&mut a.troubleshoot, tr("Felsökning"));
            ui.checkbox(&mut a.packetflow, tr("Paketvägen"));
            ui.add_enabled(!e.exam, egui::Checkbox::new(&mut a.ai, tr("AI")))
                .on_disabled_hover_text(tr("AI:n är alltid avstängd i ett prov."));
            if a != before {
                e.aids = Some(a);
            }
        });
        if e.exam && e.aids.is_some_and(|a| a.ai) {
            e.aids = e.aids.map(|a| Aids { ai: false, ..a });
        }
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
        if select_example {
            self.index = 0;
            self.path.clear();
            select = Some(0);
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
        ui.horizontal(|ui| {
            ui.label(tr(if task.facit.is_some() {
                "Facit finns."
            } else {
                "Inget facit."
            }));
            if ui
                .button(tr("Använd ritningen som facit"))
                .on_hover_text(tr("Rita det rätta nätet. Facit följer aldrig med elevfilen."))
                .clicked()
            {
                task.facit = Some(topo.clone());
                self.suggestions.clear();
            }
            if let Some(f) = &task.facit {
                if ui.button(tr("Visa facit")).clicked() {
                    action = Some(AcademyAction::ShowDrawing(f.clone()));
                }
                if ui.button(tr("Skapa mål ur facit")).clicked() {
                    self.suggestions = forslag::suggest(&task.start, f)
                        .into_iter()
                        .filter(|c| !task.goals.contains(c))
                        .map(|c| (c, false))
                        .collect();
                    if self.suggestions.is_empty() {
                        self.message = tr("Inga förslag: facit skiljer sig inte från startnätet.").into();
                    }
                }
            }
        });
        if !self.suggestions.is_empty() {
            ui.label(tr("Välj vilka mål som ska vara med:"));
            for (c, on) in &mut self.suggestions {
                ui.checkbox(on, trl(&c.text()).into_owned());
            }
            if ui.button(tr("Lägg till valda")).clicked() {
                for (c, on) in std::mem::take(&mut self.suggestions) {
                    if on && task.goals.len() < uppdrag::MAX_GOALS {
                        task.goals.push(c);
                    }
                }
                self.graded.clear();
            }
        }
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
        let mut per_goal = !task.goal_points.is_empty();
        if ui.checkbox(&mut per_goal, tr("Poäng per mål")).changed() {
            task.goal_points = if per_goal {
                vec![1; task.goals.len()]
            } else {
                Vec::new()
            };
        }
        let mut drop = None;
        for (i, g) in task.goals.iter().enumerate() {
            ui.horizontal(|ui| {
                if ui.small_button(tr("Ta bort")).clicked() {
                    drop = Some(i);
                }
                if let Some(p) = task.goal_points.get_mut(i) {
                    ui.add(
                        egui::DragValue::new(p)
                            .range(0..=uppdrag::MAX_POINTS)
                            .suffix(" p"),
                    );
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
            if i < task.goal_points.len() {
                task.goal_points.remove(i);
            }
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
                    if !task.goal_points.is_empty() {
                        task.goal_points.push(1);
                    }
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
        ui.horizontal(|ui| {
            ui.label(tr("Poängavdrag per ledtråd (t.ex. 1, 2)"));
            ui.add(egui::TextEdit::singleline(&mut self.costs).desired_width(120.0));
        });
        question_form(ui, task);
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
                        if let Some(f) = &mut t.facit {
                            mask::replace_passwords(f);
                        }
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
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.student_path)
                    .desired_width(300.0)
                    .hint_text(tr("Sökväg till elevfilen")),
            );
            if ui
                .button(tr("Spara elevfil"))
                .on_hover_text(tr(
                    "Filen att dela ut: utan facit, och i ett prov utan mål och svar.",
                ))
                .clicked()
            {
                self.save_student();
            }
        });
        if !self.message.is_empty() {
            ui.label(trl(&self.message));
        }
        self.set_costs();
        action
    }
}

/// Frågorna till uppgiften.
fn question_form(ui: &mut egui::Ui, task: &mut Task) {
    ui.label(RichText::new(tr("Frågor (svar, flera godtagbara skiljs med |)")).strong());
    let mut drop = None;
    for (i, q) in task.questions.iter_mut().enumerate() {
        ui.push_id(i, |ui| {
            ui.horizontal(|ui| {
                if ui.small_button(tr("Ta bort")).clicked() {
                    drop = Some(i);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut q.text)
                        .desired_width(300.0)
                        .hint_text(tr("Frågan")),
                );
                ui.add(
                    egui::DragValue::new(&mut q.points)
                        .range(0..=uppdrag::MAX_POINTS)
                        .suffix(" p"),
                );
            });
            ui.horizontal(|ui| {
                let mut options = q.options.join("; ");
                ui.label(tr("Alternativ (skilj med ;)"));
                if ui
                    .add(egui::TextEdit::singleline(&mut options).desired_width(200.0))
                    .changed()
                {
                    q.options = options
                        .split(';')
                        .map(str::trim_start)
                        .filter(|o| !o.is_empty())
                        .map(String::from)
                        .take(uppdrag::MAX_OPTIONS)
                        .collect();
                }
                let mut answer = q.answer.clone().unwrap_or_default();
                ui.label(tr("Rätt svar"));
                if ui
                    .add(egui::TextEdit::singleline(&mut answer).desired_width(140.0))
                    .changed()
                {
                    q.answer = Some(answer);
                }
            });
        });
    }
    if let Some(i) = drop {
        task.questions.remove(i);
    }
    if task.questions.len() < uppdrag::MAX_QUESTIONS && ui.button(tr("Ny fråga")).clicked() {
        task.questions.push(Question {
            points: 1,
            ..Question::default()
        });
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
        if f.kind <= 7 || f.kind >= 10 {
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
        10 => &[tr("Till (enhet eller adress)"), tr("Genom (enhet)")],
        11 => &[tr("Grannen (enhet)")],
        12 => &[tr("Gränssnitt"), tr("Adresser (första-sista)")],
        13 => &[tr("Serverns namn eller adress")],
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
    if f.kind == 11 {
        ui.horizontal(|ui| {
            ui.radio_value(&mut f.udp, false, "OSPF");
            ui.radio_value(&mut f.udp, true, "BGP");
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
                c: if kind == 12 { "10.0.0.1-10.0.0.9" } else { "10" }.into(),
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
        let text = std::fs::read_to_string(&file).expect(&ed.message);
        std::fs::remove_file(&file).unwrap();
        assert!(!text.contains("hemligt123"));
    }
}
