//! Arkiv: Exportera rapport.

use super::*;

impl App {
    pub(super) fn open_report_export(&mut self) {
        // Rapporten innehåller felsökningen, alltså facit under ett prov.
        if self.acad.win.exam_active() {
            self.toast(tr("Avsluta eller avbryt provet först."));
            return;
        }
        let base = self
            .path
            .as_deref()
            .and_then(Path::file_stem)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "natverk".into());
        self.report_path = Some(
            persistence::lab_dir()
                .join(format!("{base}.html"))
                .display()
                .to_string(),
        );
    }

    pub(super) fn report_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut path) = self.report_path.take() else {
            return;
        };
        let (mut go, mut cancel) = (false, false);
        egui::Window::new(tr("Exportera rapport"))
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.label(tr(
                    "En HTML-fil med ritning, adressplan, rutter, regler, tjänster och felsökning. \
                     Öppna den i webbläsaren och skriv ut till PDF. Lösenord och nycklar tas inte med.",
                ));
                ui.label(tr("Sökväg"));
                ui.add(egui::TextEdit::singleline(&mut path).desired_width(f32::INFINITY));
                ui.checkbox(&mut self.report_extra.nets, tr("Ta med adressplanen per nät"));
                ui.checkbox(
                    &mut self.report_extra.weak_points,
                    tr("Ta med de enda felpunkterna"),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    go = ui.button(tr("Exportera")).clicked();
                    cancel = ui.button(tr("Avbryt")).clicked();
                });
            });
        if cancel {
            return;
        }
        if !go || path.trim().is_empty() {
            self.report_path = Some(path);
            return;
        }
        let out = persistence::expand_home(&path);
        if let Some(dir) = out.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        match crate::report::write_with(&self.topo, &out, self.path.as_deref(), None, self.report_extra) {
            Ok(()) => self.toast(trf(format!("Sparade {}.", out.display()))),
            Err(e) => self.message(
                tr("Kunde inte spara rapporten"),
                format!("{}\n\n{e:#}", out.display()),
            ),
        }
    }
}
