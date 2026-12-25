//! Arkiv: importera containerlab och exportera till containerlab och Ansible.

use super::*;
use crate::{ansible, cisco_import, clab};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Import,
    Clab,
    Ansible,
    Cisco,
}

#[derive(Default)]
pub(super) struct InteropState {
    /// Öppen dialog: vad och vilken sökväg.
    dialog: Option<(Kind, String)>,
    /// Inläst men ännu inte tagen i bruk.
    pending: Option<clab::Import>,
}

fn list(skipped: &[String]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    // Rapporten från en Cisco-import har egna rubriker.
    let own = skipped[0].starts_with("Enheter: ");
    let mut s = String::from(if own { "\n\n" } else { "\n\nFöljde inte med:\n" });
    for l in skipped.iter().take(25) {
        s.push_str(l);
        s.push('\n');
    }
    if skipped.len() > 25 {
        s.push_str(&format!("och {} till.", skipped.len() - 25));
    }
    s
}

impl App {
    pub(super) fn open_interop(&mut self, kind: Kind) {
        if self.acad.win.exam_active() {
            self.toast("Avsluta eller avbryt provet först.");
            return;
        }
        let base = self
            .path
            .as_deref()
            .and_then(Path::file_stem)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "natverk".into());
        let dir = persistence::lab_dir();
        let path = match kind {
            Kind::Import => format!("{}/", dir.display()),
            Kind::Cisco => String::new(),
            Kind::Clab => dir.join(format!("{base}.clab.yml")).display().to_string(),
            Kind::Ansible => dir.join(format!("{base}-ansible")).display().to_string(),
        };
        self.interop.dialog = Some((kind, path));
    }

    pub(super) fn interop_dialog(&mut self, ctx: &egui::Context) {
        let Some((kind, mut path)) = self.interop.dialog.take() else {
            return;
        };
        let (title, help, button) = match kind {
            Kind::Cisco => (
                "Importera Cisco-konfiguration",
                "En sökväg per rad till filer med show running-config (IOS eller IOS-XE), och gärna \
                 show cdp neighbors detail eller show lldp neighbors detail. En mapp tar med sina \
                 .txt-, .cfg-, .conf- och .log-filer. Lösenord och nycklar tas aldrig med.",
                "Importera",
            ),
            Kind::Import => (
                "Importera containerlab",
                "En .clab.yml-fil. Inget i filen körs: adresser och rutter läses ur ip-kommandona, \
                 och det som inte förstås listas.",
                "Importera",
            ),
            Kind::Clab => (
                "Exportera containerlab",
                "Adresser, VLAN och rutter som exec-rader. Tjänster och lösenord tas inte med.",
                "Exportera",
            ),
            Kind::Ansible => (
                "Exportera Ansible",
                "Inventory, playbook och en exempelfil för lösenorden, i en katalog.",
                "Exportera",
            ),
        };
        let (mut go, mut cancel) = (false, false);
        egui::Window::new(title)
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.label(help);
                ui.label("Sökväg");
                let field = if kind == Kind::Cisco {
                    egui::TextEdit::multiline(&mut path).desired_rows(4)
                } else {
                    egui::TextEdit::singleline(&mut path)
                };
                ui.add(field.desired_width(f32::INFINITY));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    go = ui.button(button).clicked();
                    cancel = ui.button("Avbryt").clicked();
                });
            });
        if cancel {
            return;
        }
        if !go || path.trim().is_empty() {
            self.interop.dialog = Some((kind, path));
            return;
        }
        let p = persistence::expand_home(&path);
        let result = match kind {
            Kind::Cisco => {
                let paths: Vec<PathBuf> = path
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(persistence::expand_home)
                    .collect();
                cisco_import::load(&paths).map(|i| self.queue_cisco(i))
            }
            Kind::Import => clab::load(&p).map(|i| {
                self.interop.pending = Some(i);
                self.request(After::Import);
            }),
            Kind::Clab => {
                let e = clab::export(&self.topo);
                let same = self.path.as_deref() == Some(p.as_path());
                if same {
                    Err(anyhow::anyhow!("Exporten får inte skriva över labbfilen."))
                } else {
                    if let Some(dir) = p.parent() {
                        let _ = std::fs::create_dir_all(dir);
                    }
                    std::fs::write(&p, &e.text)
                        .map(|()| {
                            self.message(
                                "Exporterat",
                                format!("Sparade {}.{}", p.display(), list(&e.skipped)),
                            )
                        })
                        .map_err(Into::into)
                }
            }
            Kind::Ansible => {
                let b = ansible::export(&self.topo);
                ansible::write(&b, &p).map(|()| {
                    self.message(
                        "Exporterat",
                        format!(
                            "Sparade playbook och inventory i {}.{}",
                            p.display(),
                            list(&b.skipped)
                        ),
                    )
                })
            }
        };
        if let Err(e) = result {
            self.message(title, format!("{e:#}"));
        }
    }

    /// Lägger en Cisco-import i kö: frågar om att spara och visar rapporten.
    pub(super) fn queue_cisco(&mut self, i: cisco_import::Import) {
        self.interop.pending = Some(clab::Import {
            topo: i.topo,
            skipped: i.report.lines(),
        });
        self.request(After::Import);
    }

    /// Byter till den importerade ritningen.
    pub(super) fn take_import(&mut self) {
        let Some(i) = self.interop.pending.take() else {
            return;
        };
        // Filen kommer utifrån: inget byggs förrän användaren har tittat på det.
        if self.mode == Mode::Direct {
            self.mode = Mode::Manual;
            self.pending_since = None;
        }
        self.replace_confirm(i.topo, None);
        self.dirty = true;
        // Hela rapporten i loggen: rutan visar bara början.
        for line in &i.skipped {
            self.bottom.push_log(format!("Import: {line}"), LogStatus::Info);
        }
        self.message(
            "Importerat",
            format!(
                "Granska ritningen och bygg sedan med Bygg. Direktbygget är avslaget. Hela rapporten \
                 står i loggen längst ner.{}",
                list(&i.skipped)
            ),
        );
    }
}
