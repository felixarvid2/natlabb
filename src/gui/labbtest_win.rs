//! Fönstret Labbtester: listan med tester och utfall, lägga till och ändra, och förslag.
//! Körningen sköts av `labbtest_feat`.

use eframe::egui::{self, Color32, RichText};

use crate::gui::check_form::CheckForm;
use crate::i18n::{tr, trf, trl};
use crate::labbtest::state::{Changes, Saved};
use crate::labbtest::{self, LabTest, Outcome, Status, output};
use crate::model::Topology;
use crate::uppdrag::Check;

pub(crate) enum LabAction {
    RunAll,
    Run(u32),
    /// Visa vägen: avsändaren och målet (med port om testet har en).
    ShowPath {
        from: String,
        to: String,
    },
}

#[derive(Default)]
pub(crate) struct LabWindow {
    pub open: bool,
    form: CheckForm,
    name: String,
    /// Testet som ändras.
    editing: Option<u32>,
    message: String,
    suggestions: Vec<(Check, bool)>,
}

/// Det fönstret visar men inte ändrar.
pub(crate) struct LabView<'a> {
    pub saved: &'a Saved,
    pub changes: &'a Changes,
    pub running: bool,
    /// Vad körningen provar mot.
    pub against: &'a str,
}

/// Vägen att visa för ett test, om det har en avsändare och ett mål.
pub(crate) fn path_of(c: &Check) -> Option<(String, String)> {
    match c {
        Check::Nar {
            fran,
            till,
            port,
            proto,
            ..
        } => {
            let target = till.clone();
            let to = match port {
                Some(p) => format!("{target} {}/{p}", proto.label().to_lowercase()),
                None => target,
            };
            Some((fran.clone(), to))
        }
        Check::Vag { fran, till, .. } => Some((fran.clone(), till.clone())),
        _ => None,
    }
}

/// Utfallet som tecken, ord och färg: det syns även utan färg.
fn mark(ui: &mut egui::Ui, status: Option<Status>) {
    let dark = ui.visuals().dark_mode;
    let (sign, word, color) = match status {
        Some(s) => {
            let (sign, color) = match s {
                Status::Godkant if dark => ("+", Color32::from_rgb(110, 210, 120)),
                Status::Godkant => ("+", Color32::from_rgb(20, 120, 40)),
                Status::Underkant if dark => ("X", Color32::from_rgb(255, 120, 110)),
                Status::Underkant => ("X", Color32::from_rgb(180, 30, 30)),
                Status::Oprovat if dark => ("?", Color32::from_rgb(235, 190, 80)),
                Status::Oprovat => ("?", Color32::from_rgb(140, 95, 0)),
            };
            (sign, tr(s.label()), color)
        }
        None => ("-", tr("inte kört"), ui.visuals().weak_text_color()),
    };
    ui.label(RichText::new(format!("{sign} {word}")).color(color).strong());
}

impl LabWindow {
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        topo: &mut Topology,
        view: &LabView,
        after: &mut bool,
    ) -> Vec<LabAction> {
        let mut actions = Vec::new();
        if !self.open {
            return actions;
        }
        let mut open = true;
        let max_h = (ctx.content_rect().height() - 140.0).max(200.0);
        egui::Window::new(tr("Labbtester"))
            .default_pos(egui::pos2(240.0, 90.0))
            .default_size([620.0, 520.0])
            .open(&mut open)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("labbtester")
                    .auto_shrink([false, false])
                    .max_height(max_h)
                    .show(ui, |ui| self.body(ui, topo, view, after, &mut actions));
            });
        self.open = open;
        actions
    }

    fn body(
        &mut self,
        ui: &mut egui::Ui,
        topo: &mut Topology,
        view: &LabView,
        after: &mut bool,
        actions: &mut Vec<LabAction>,
    ) {
        ui.label(tr(
            "Skriv vad som ska gälla i labbet och prova allt med ett klick.",
        ));
        ui.horizontal_wrapped(|ui| {
            let can = !view.running && !topo.tests.is_empty();
            if ui.add_enabled(can, egui::Button::new(tr("Kör alla"))).clicked() {
                actions.push(LabAction::RunAll);
            }
            if ui
                .button(tr("Föreslå tester"))
                .on_hover_text(tr("Tester som beskriver hur det är nu i ritningen."))
                .clicked()
            {
                self.suggestions = labbtest::suggest(topo).into_iter().map(|c| (c, true)).collect();
                self.message = if self.suggestions.is_empty() {
                    tr("Inga förslag: ge datorerna adresser först.").into()
                } else {
                    String::new()
                };
            }
            ui.checkbox(after, tr("Kör efter varje bygge"));
            if view.running {
                ui.spinner();
                ui.label(tr("Kör testerna"));
            }
        });
        ui.label(RichText::new(trl(view.against)).weak());
        self.suggestion_list(ui, topo);
        let results: Vec<&Outcome> = topo
            .tests
            .iter()
            .filter_map(|t| result_of(view.saved, t))
            .collect();
        if !results.is_empty() {
            let owned: Vec<Outcome> = results.into_iter().cloned().collect();
            ui.label(RichText::new(output::summary(&owned)).strong());
        }
        for (label, list) in [
            (tr("Gick sönder sedan sist"), &view.changes.broke),
            (tr("Fungerar igen"), &view.changes.fixed),
        ] {
            if !list.is_empty() {
                let names: Vec<String> = list.iter().map(|t| trl(t).into_owned()).collect();
                ui.label(RichText::new(format!("{label}: {}", names.join(" "))).strong());
            }
        }
        ui.separator();
        if topo.tests.is_empty() {
            ui.label(tr(
                "Inga tester än. Lägg till ett nedan eller låt programmet föreslå.",
            ));
        }
        self.list(ui, topo, view, actions);
        ui.separator();
        self.editor(ui, topo);
    }

    fn suggestion_list(&mut self, ui: &mut egui::Ui, topo: &mut Topology) {
        if self.suggestions.is_empty() {
            return;
        }
        ui.group(|ui| {
            ui.label(tr("Kryssa i dem som ska läggas till:"));
            for (c, on) in &mut self.suggestions {
                ui.checkbox(on, trl(&c.text()).into_owned());
            }
            ui.horizontal(|ui| {
                if ui.button(tr("Lägg till valda")).clicked() {
                    for (c, on) in std::mem::take(&mut self.suggestions) {
                        if on && let Err(e) = labbtest::add(topo, "", c) {
                            self.message = e;
                        }
                    }
                }
                if ui.button(tr("Avbryt")).clicked() {
                    self.suggestions.clear();
                }
            });
        });
    }

    fn list(&mut self, ui: &mut egui::Ui, topo: &mut Topology, view: &LabView, actions: &mut Vec<LabAction>) {
        let mut remove = None;
        for test in &mut topo.tests {
            let result = result_of(view.saved, test);
            ui.push_id(test.id, |ui| {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut test.enabled, "")
                        .on_hover_text(tr("Med när alla körs"));
                    mark(ui, result.map(|r| r.status));
                    let title = trl(&test.title()).into_owned();
                    let text = if test.enabled {
                        RichText::new(title)
                    } else {
                        RichText::new(trf(format!("{title} (avstängt)"))).weak()
                    };
                    ui.add(egui::Label::new(text).wrap());
                });
                ui.indent("rad", |ui| {
                    if !test.name.is_empty() {
                        ui.label(RichText::new(trl(&test.check.text())).weak());
                    }
                    if let Some(r) = result {
                        for (what, part) in r.details() {
                            let mut line = format!("{}: {}", tr(what), tr(part.status.label()));
                            if !part.why.is_empty() {
                                line.push_str(&format!(". {}", trl(&part.why)));
                            }
                            ui.add(egui::Label::new(line).wrap());
                        }
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!view.running, egui::Button::new(tr("Kör")).small())
                            .clicked()
                        {
                            actions.push(LabAction::Run(test.id));
                        }
                        if ui.small_button(tr("Ändra")).clicked() {
                            self.editing = Some(test.id);
                            self.name = test.name.clone();
                            self.form = CheckForm::from_check(&test.check);
                            self.message.clear();
                        }
                        if ui.small_button(tr("Ta bort")).clicked() {
                            remove = Some(test.id);
                        }
                        let failed = result.is_some_and(|r| r.status == Status::Underkant);
                        if failed
                            && let Some((from, to)) = path_of(&test.check)
                            && ui
                                .small_button(tr("Visa vägen"))
                                .on_hover_text(tr("Följ paketet och se var det stannar."))
                                .clicked()
                        {
                            actions.push(LabAction::ShowPath { from, to });
                        }
                    });
                });
            });
        }
        if let Some(id) = remove {
            topo.tests.retain(|t| t.id != id);
            if self.editing == Some(id) {
                self.editing = None;
            }
        }
    }

    fn editor(&mut self, ui: &mut egui::Ui, topo: &mut Topology) {
        let editing = self.editing.filter(|id| topo.tests.iter().any(|t| t.id == *id));
        ui.label(
            RichText::new(match editing {
                Some(_) => tr("Ändra testet"),
                None => tr("Nytt test"),
            })
            .strong(),
        );
        ui.horizontal(|ui| {
            ui.label(tr("Namn (kan vara tomt)"));
            ui.add(
                egui::TextEdit::singleline(&mut self.name)
                    .desired_width(240.0)
                    .char_limit(labbtest::MAX_NAME),
            );
        });
        let names: Vec<String> = topo.nodes.iter().map(|n| n.name.clone()).collect();
        self.form.ui(ui, &names);
        ui.horizontal(|ui| {
            let label = match editing {
                Some(_) => tr("Spara ändringen"),
                None => tr("Lägg till testet"),
            };
            if ui.button(label).clicked() {
                match self.save(topo, editing) {
                    Ok(()) => {
                        self.message.clear();
                        self.name.clear();
                        self.editing = None;
                    }
                    Err(e) => self.message = e,
                }
            }
            if editing.is_some() && ui.button(tr("Avbryt")).clicked() {
                self.editing = None;
                self.name.clear();
                self.form = CheckForm::default();
            }
        });
        if !self.message.is_empty() {
            ui.label(trl(&self.message));
        }
    }

    fn save(&mut self, topo: &mut Topology, editing: Option<u32>) -> Result<(), String> {
        let check = self.form.check()?;
        let Some(id) = editing else {
            return labbtest::add(topo, &self.name, check).map(|_| ());
        };
        let Some(test) = topo.tests.iter_mut().find(|t| t.id == id) else {
            return Ok(());
        };
        let new = LabTest {
            id,
            name: self.name.trim().to_string(),
            check,
            enabled: test.enabled,
        };
        labbtest::valid(&new)?;
        *test = new;
        Ok(())
    }
}

/// Testets senaste utfall, om testet inte har ändrats sedan dess.
pub(crate) fn result_of<'a>(saved: &'a Saved, test: &LabTest) -> Option<&'a Outcome> {
    saved
        .results
        .iter()
        .find(|r| r.id == test.id && r.text == test.check.text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fonstret_ritas_och_formularet_andrar_testet() {
        let mut t = (crate::templates::all()
            .into_iter()
            .find(|x| x.id == "brandvagg")
            .unwrap()
            .build)();
        let n = t.tests.len();
        let mut win = LabWindow {
            open: true,
            ..Default::default()
        };
        let results = labbtest::run(&t, None, &labbtest::Net::Off, Default::default());
        let mut saved = Saved::default();
        saved.record(&results, false, 1);
        let changes = Changes {
            broke: vec!["x".into()],
            fixed: vec!["y".into()],
        };
        let ctx = egui::Context::default();
        win.suggestions = vec![(Check::UtanFel, true)];
        ctx.begin_pass(egui::RawInput::default());
        let view = LabView {
            saved: &saved,
            changes: &changes,
            running: false,
            against: "",
        };
        assert!(win.show(&ctx, &mut t, &view, &mut false).is_empty());
        ctx.end_pass().textures_delta.clear();

        win.form = CheckForm::from_check(&Check::reach("pc1", "web1"));
        win.name = "webben".into();
        win.save(&mut t, None).unwrap();
        assert_eq!(t.tests.len(), n + 1);
        let id = t.tests[n].id;
        win.name = "annat".into();
        win.save(&mut t, Some(id)).unwrap();
        assert_eq!(t.tests[n].name, "annat");
        assert_eq!(
            path_of(&t.tests[0].check),
            Some(("pc1".into(), "web1 tcp/80".into()))
        );
    }
}
