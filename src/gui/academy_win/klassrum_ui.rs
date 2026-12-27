//! Fönstret "Klassrum", lärarens sida: rätta en mapp med inlämningar, titta på dem, lämna
//! kommentarer och justeringar och exportera resultatet. Uppdragen görs i redigeraren
//! (`editor`) och rättningen ligger i `crate::klassrum`.

use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};

use super::{AcademyAction, GREEN};
use crate::i18n::{tr, trf, trl};
use crate::klassrum::{self, Assessments, Overview};
use crate::model::Topology;
use crate::snapshot;
use crate::uppdrag::Exercise;

#[derive(Default)]
pub(super) struct Klassrum {
    pub(super) open: bool,
    teacher_path: String,
    dir: String,
    export: String,
    message: String,
    /// Uppdraget och översikten, efter Läs in.
    loaded: Option<(Exercise, Overview)>,
    assessments: Assessments,
    selected: usize,
    task: usize,
    diff: String,
}

impl Klassrum {
    fn load(&mut self) {
        let dir = PathBuf::from(self.dir.trim());
        let result = Exercise::load(&PathBuf::from(self.teacher_path.trim())).and_then(|e| {
            let o = klassrum::overview(&e, &dir)?;
            Ok((e, o, Assessments::load(&dir)?))
        });
        match result {
            Ok((e, o, a)) => {
                self.message = trf(format!("{} inlämningar lästa.", o.students.len()));
                self.loaded = Some((e, o));
                self.assessments = a;
                self.selected = 0;
                self.task = 0;
                self.diff.clear();
            }
            Err(e) => self.message = format!("{e:#}"),
        }
    }

    /// Skriver bedömningarna och räknar om.
    fn save_assessments(&mut self) {
        let dir = PathBuf::from(self.dir.trim());
        if let Err(e) = self.assessments.save(&dir) {
            self.message = format!("{e:#}");
            return;
        }
        if let Some((e, o)) = &mut self.loaded {
            match klassrum::overview(e, &dir) {
                Ok(n) => {
                    *o = n;
                    self.message = tr("Sparat.").into();
                }
                Err(err) => self.message = format!("{err:#}"),
            }
        }
    }

    fn export(&mut self, html: bool) {
        let Some((_, o)) = &self.loaded else { return };
        let mut path = PathBuf::from(self.export.trim());
        if path.as_os_str().is_empty() {
            self.message = tr("Ange en sökväg.").into();
            return;
        }
        path.set_extension(if html { "html" } else { "csv" });
        let text = if html {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            klassrum::html(o, &crate::exam::local_time(now))
        } else {
            klassrum::csv(o)
        };
        self.message = match klassrum::write_new(&path, &text) {
            Ok(()) => trf(format!("Sparat: {}", path.display())),
            Err(e) => trf(format!("Kunde inte spara: {e:#}")),
        };
    }

    /// Jämför elevens ritning för uppgiften med facit.
    fn compare(&mut self) {
        let Some((e, o)) = &self.loaded else { return };
        let Some(s) = o.students.get(self.selected) else {
            return;
        };
        let (Some(task), Some(answer)) = (e.tasks.get(self.task), s.submission.tasks.get(self.task)) else {
            return;
        };
        let Some(facit) = &task.facit else {
            self.diff = tr("Uppdraget har inget facit att jämföra med.").into();
            return;
        };
        let snap = |name: &str, t: &Topology| snapshot::Snapshot {
            version: 1,
            name: name.into(),
            time: 0,
            topology: t.clone(),
            live: None,
        };
        let diff = snapshot::compare(&snap(tr("facit"), facit), &snap(tr("eleven"), &answer.drawing));
        self.diff = diff.text();
    }

    pub(super) fn ui(&mut self, ctx: &egui::Context, editor: &mut super::Editor) -> Option<AcademyAction> {
        if !self.open {
            return None;
        }
        let mut open = self.open;
        let mut action = None;
        let max_h = (ctx.content_rect().height() - 140.0).max(200.0);
        egui::Window::new(tr("Klassrum"))
            .default_pos(egui::pos2(200.0, 90.0))
            .open(&mut open)
            .default_size([640.0, 560.0])
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("klassrum")
                    .auto_shrink([false, false])
                    .max_height(max_h)
                    .show(ui, |ui| action = self.body(ui, editor));
            });
        self.open = open;
        action
    }

    fn body(&mut self, ui: &mut egui::Ui, editor: &mut super::Editor) -> Option<AcademyAction> {
        let mut action = None;
        ui.heading(tr("1. Gör uppdraget"));
        ui.label(tr(
            "Rita startnätet och facit, välj mål och poäng, och spara en lärarfil och en elevfil.",
        ));
        if ui.button(tr("Uppdragsredigeraren…")).clicked() {
            editor.open = true;
        }
        ui.separator();
        ui.heading(tr("2. Rätta inlämningarna"));
        ui.label(tr(
            "Samla elevernas filer (.natsvar) i en mapp. Inget skickas över nätet. Filerna har inga \
             signaturer, och resultat från det byggda nätet kommer från elevernas datorer.",
        ));
        egui::Grid::new("klass_paths").num_columns(2).show(ui, |ui| {
            ui.label(tr("Lärarfilen"));
            ui.add(egui::TextEdit::singleline(&mut self.teacher_path).desired_width(380.0));
            ui.end_row();
            ui.label(tr("Mappen"));
            ui.add(egui::TextEdit::singleline(&mut self.dir).desired_width(380.0));
            ui.end_row();
        });
        if ui.button(tr("Läs in")).clicked() {
            self.load();
        }
        if !self.message.is_empty() {
            ui.label(trl(&self.message));
        }
        let Some((e, o)) = &self.loaded else {
            return action;
        };
        for (file, why) in &o.errors {
            ui.label(RichText::new(format!("{file}: {}", trl(why))).color(Color32::LIGHT_RED));
        }
        let mut pick = None;
        egui::Grid::new("klass_table").striped(true).show(ui, |ui| {
            for h in [
                tr("Elev"),
                tr("Poäng"),
                tr("Tid"),
                tr("Försök"),
                tr("Mål"),
                tr("Varningar"),
            ] {
                ui.label(RichText::new(h).strong());
            }
            ui.end_row();
            for (i, s) in o.students.iter().enumerate() {
                if ui.selectable_label(i == self.selected, &s.student).clicked() {
                    pick = Some(i);
                }
                ui.label(format!("{}/{}", s.total, s.max));
                ui.label(crate::exam::clock(s.seconds));
                ui.label(s.attempt.to_string());
                ui.label(format!(
                    "{}/{}",
                    s.passed.iter().filter(|x| **x).count(),
                    s.passed.len()
                ));
                let warnings: Vec<_> = s.warnings.iter().map(|w| trl(w).into_owned()).collect();
                ui.label(RichText::new(if warnings.is_empty() { "" } else { "!" }).color(Color32::YELLOW))
                    .on_hover_text(warnings.join("\n"));
                ui.end_row();
            }
        });
        if let Some(i) = pick {
            self.selected = i;
            self.task = 0;
            self.diff.clear();
        }
        if !o.mistakes.is_empty() {
            ui.label(RichText::new(tr("Vanligaste felen")).strong());
            for m in o.mistakes.iter().take(8) {
                ui.label(trf(format!("{} missade: {}", m.failed, m.goal)));
            }
        }
        let mut compare = false;
        let mut save = false;
        if let Some(s) = o.students.get(self.selected) {
            ui.separator();
            ui.label(RichText::new(&s.student).strong());
            for w in &s.warnings {
                ui.label(RichText::new(trl(w)).color(Color32::YELLOW));
            }
            for (goal, ok) in o.goals.iter().zip(&s.passed) {
                let color = if *ok { GREEN } else { Color32::LIGHT_RED };
                let mark = if *ok { tr("ja") } else { tr("nej") };
                ui.label(RichText::new(format!("{mark}: {}", trl(goal))).color(color));
            }
            let a = self.assessments.students.entry(s.file.clone()).or_default();
            ui.horizontal(|ui| {
                ui.label(tr("Justering av poängen"));
                ui.add(
                    egui::DragValue::new(&mut a.adjust).range(-klassrum::MAX_ADJUST..=klassrum::MAX_ADJUST),
                );
            });
            ui.label(tr("Kommentar"));
            ui.add(
                egui::TextEdit::multiline(&mut a.comment)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .char_limit(klassrum::MAX_COMMENT),
            );
            ui.horizontal(|ui| {
                save = ui.button(tr("Spara bedömningen")).clicked();
                if e.tasks.len() > 1 {
                    ui.label(tr("Uppgift"));
                    ui.add(
                        egui::DragValue::new(&mut self.task)
                            .range(0..=e.tasks.len() - 1)
                            .custom_formatter(|n, _| (n as usize + 1).to_string()),
                    );
                }
                if let Some(answer) = s.submission.tasks.get(self.task)
                    && ui.button(tr("Öppna elevens ritning")).clicked()
                {
                    action = Some(AcademyAction::ShowDrawing(answer.drawing.clone()));
                }
                if let Some(f) = e.tasks.get(self.task).and_then(|t| t.facit.as_ref())
                    && ui.button(tr("Öppna facit")).clicked()
                {
                    action = Some(AcademyAction::ShowDrawing(f.clone()));
                }
                compare = ui.button(tr("Jämför med facit")).clicked();
            });
            if !self.diff.is_empty() {
                ui.label(trl(&self.diff));
            }
        }
        ui.separator();
        let (mut csv, mut html) = (false, false);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.export)
                    .desired_width(320.0)
                    .hint_text(tr("Fil att exportera till")),
            );
            csv = ui.button(tr("Exportera CSV")).clicked();
            html = ui
                .button(tr("Exportera HTML"))
                .on_hover_text(tr("Skriv ut sidan från webbläsaren för att få en PDF."))
                .clicked();
        });
        if compare {
            self.compare();
        }
        if save {
            self.save_assessments();
        }
        if csv || html {
            self.export(html);
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::klassrum::{Assessment, Assignment, Submission, TaskAnswer};

    #[test]
    fn oversikten_ritas_och_bedomningen_sparas() {
        let e = crate::klassrum::exempel::all().remove(0).1;
        let dir = std::env::temp_dir().join(format!("natlabb-klassui-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir(&dir).unwrap();
        let teacher = dir.join("larare.natuppdrag");
        e.save(&teacher).unwrap();
        Submission {
            version: klassrum::VERSION,
            assignment: Assignment {
                id: e.id.clone(),
                sha256: klassrum::assignment_hash(&e),
                title: e.title.clone(),
            },
            student: "Kim".into(),
            started: 1,
            finished: 2,
            attempt: 1,
            tasks: vec![TaskAnswer {
                drawing: e.tasks[0].start.clone(),
                ..TaskAnswer::default()
            }],
            sha256: String::new(),
        }
        .save(&dir.join("kim.natsvar"))
        .unwrap();
        let mut k = Klassrum {
            open: true,
            teacher_path: teacher.display().to_string(),
            dir: dir.display().to_string(),
            export: dir.join("resultat").display().to_string(),
            ..Klassrum::default()
        };
        k.load();
        k.compare();
        assert!(k.diff.contains("pc1"), "{}", k.diff);
        let ctx = egui::Context::default();
        ctx.begin_pass(egui::RawInput::default());
        k.ui(&ctx, &mut Default::default());
        ctx.end_pass().textures_delta.clear();
        k.assessments.students.insert(
            "kim.natsvar".into(),
            Assessment {
                adjust: 3,
                comment: "Bra".into(),
            },
        );
        k.save_assessments();
        assert_eq!(k.loaded.as_ref().unwrap().1.students[0].adjust, 3);
        k.export(false);
        k.export(true);
        assert!(dir.join("resultat.csv").exists() && dir.join("resultat.html").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
