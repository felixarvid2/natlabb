//! Arkiv: importera containerlab, GNS3, EVE-NG och inställningar, och exportera till
//! containerlab, Ansible och Terraform.

use super::*;
use crate::import::{self, Vendor};
use crate::{ansible, clab};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Import,
    Clab,
    Ansible,
    Terraform,
    Config,
    /// GNS3 eller EVE-NG.
    Project,
}

#[derive(Default)]
pub(super) struct InteropState {
    /// Öppen dialog: vad och vilken sökväg.
    dialog: Option<(Kind, String)>,
    /// Inläst men ännu inte tagen i bruk.
    pending: Option<clab::Import>,
    /// Klistrad inställning i importfönstret.
    pasted: String,
    /// Valt format, annars känns det igen.
    vendor: Option<Vendor>,
    /// Sökvägarna som [`InteropState::found`] gäller.
    seen: String,
    /// Filerna och deras format, för att visa dem.
    found: Vec<(String, Vendor)>,
}

fn list(skipped: &[String]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    // Rapporten från en import av inställningar har egna rubriker.
    let own = skipped[0].starts_with("Enheter: ");
    let mut s = String::from(if own {
        "\n\n"
    } else {
        tr("\n\nFöljde inte med:\n")
    });
    for l in skipped.iter().take(25) {
        s.push_str(l);
        s.push('\n');
    }
    if skipped.len() > 25 {
        s.push_str(&trf(format!("och {} till.", skipped.len() - 25)));
    }
    s
}

/// En sökväg per rad.
fn import_paths(text: &str) -> Vec<PathBuf> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(persistence::expand_home)
        .collect()
}

impl App {
    pub(super) fn open_interop(&mut self, kind: Kind) {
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
        let dir = persistence::lab_dir();
        let path = match kind {
            Kind::Import => format!("{}/", dir.display()),
            Kind::Config => String::new(),
            Kind::Project => format!("{}/", dir.display()),
            Kind::Clab => dir.join(format!("{base}.clab.yml")).display().to_string(),
            Kind::Ansible => dir.join(format!("{base}-ansible")).display().to_string(),
            Kind::Terraform => dir.join(format!("{base}-terraform")).display().to_string(),
        };
        self.interop.pasted.clear();
        self.interop.vendor = None;
        self.interop.seen.clear();
        self.interop.found.clear();
        self.interop.dialog = Some((kind, path));
    }

    /// Fälten för klistrad text och format, med formatet per fil.
    fn config_fields(&mut self, ui: &mut egui::Ui, paths: &str) {
        ui.label(tr("Eller klistra in en inställning"));
        egui::ScrollArea::vertical()
            .id_salt("import-text")
            .max_height(140.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.interop.pasted)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY),
                );
            });
        ui.horizontal(|ui| {
            ui.label(tr("Format"));
            let chosen = &mut self.interop.vendor;
            let name = |v: Option<Vendor>| v.map_or(tr("Känn igen"), Vendor::label);
            egui::ComboBox::from_id_salt("import-format")
                .selected_text(name(*chosen))
                .show_ui(ui, |ui| {
                    for v in [None].into_iter().chain(Vendor::ALL.map(Some)) {
                        ui.selectable_value(chosen, v, name(v));
                    }
                });
        });
        if self.interop.seen != paths {
            self.interop.seen = paths.to_string();
            self.interop.found = import::read_files(&import_paths(paths))
                .map(|files| {
                    files
                        .iter()
                        .map(|(name, text)| (name.clone(), import::detect(text)))
                        .collect()
                })
                .unwrap_or_default();
        }
        let pasted = (!self.interop.pasted.trim().is_empty()).then(|| {
            (
                tr("Klistrad text").to_string(),
                import::detect(&self.interop.pasted),
            )
        });
        for (name, found) in self.interop.found.iter().take(12).chain(pasted.iter()) {
            let format = self.interop.vendor.unwrap_or(*found).label();
            ui.label(format!("{name}: {format}"));
        }
        if self.interop.found.len() > 12 {
            ui.label(trf(format!("och {} till.", self.interop.found.len() - 12)));
        }
    }

    /// Läser filerna och den klistrade texten och gör ritningen.
    fn import_config(&mut self, paths: &str) -> anyhow::Result<()> {
        let paths = import_paths(paths);
        let mut files = if paths.is_empty() {
            Vec::new()
        } else {
            import::read_files(&paths)?
        };
        if !self.interop.pasted.trim().is_empty() {
            files.push(("klistrat".into(), self.interop.pasted.clone()));
        }
        let i = import::import_as(&files, self.interop.vendor)?;
        self.queue_import(i);
        Ok(())
    }

    pub(super) fn interop_dialog(&mut self, ctx: &egui::Context) {
        let Some((kind, mut path)) = self.interop.dialog.take() else {
            return;
        };
        let (title, help, button) = match kind {
            Kind::Config => (
                tr("Importera konfiguration"),
                tr(
                    "En sökväg per rad till filer med show running-config (Cisco), show configuration \
                 (Junos) eller /export (RouterOS), och gärna show cdp eller lldp neighbors detail. En \
                 mapp tar med sina .txt-, .cfg-, .conf-, .log-, .rsc- och .set-filer. Lösenord och \
                 nycklar tas aldrig med.",
                ),
                tr("Importera"),
            ),
            Kind::Project => (
                tr("Importera GNS3 eller EVE-NG"),
                tr(
                    "En sökväg per rad: ett GNS3-projekt (.gns3 eller .gns3project), EVE-NG:s \
                 .unl-filer eller en exporterad zip. Inget i filerna körs eller hämtas, och det \
                 som inte gick att ta med listas.",
                ),
                tr("Importera"),
            ),
            Kind::Import => (
                tr("Importera containerlab"),
                tr(
                    "En .clab.yml-fil. Inget i filen körs: adresser och rutter läses ur ip-kommandona, \
                 och det som inte förstås listas.",
                ),
                tr("Importera"),
            ),
            Kind::Clab => (
                tr("Exportera containerlab"),
                tr("Adresser, VLAN och rutter som exec-rader. Tjänster och lösenord tas inte med."),
                tr("Exportera"),
            ),
            Kind::Ansible => (
                tr("Exportera Ansible"),
                tr("Inventory, playbook och en exempelfil för lösenorden, i en katalog."),
                tr("Exportera"),
            ),
            Kind::Terraform => (
                tr("Exportera Terraform"),
                tr(
                    "En main.tf för enheterna med restconf på, och deras certifikat, i en katalog. \
                     Lösenordet anges som variabel.",
                ),
                tr("Exportera"),
            ),
        };
        let (mut go, mut cancel) = (false, false);
        egui::Window::new(title)
            .collapsible(false)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_min_width(460.0);
                ui.label(help);
                ui.label(tr("Sökväg"));
                let field = if matches!(kind, Kind::Config | Kind::Project) {
                    egui::TextEdit::multiline(&mut path).desired_rows(4)
                } else {
                    egui::TextEdit::singleline(&mut path)
                };
                ui.add(field.desired_width(f32::INFINITY));
                if kind == Kind::Config {
                    self.config_fields(ui, &path);
                }
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    go = ui.button(button).clicked();
                    cancel = ui.button(tr("Avbryt")).clicked();
                });
            });
        if cancel {
            return;
        }
        let nothing =
            path.trim().is_empty() && (kind != Kind::Config || self.interop.pasted.trim().is_empty());
        if !go || nothing {
            self.interop.dialog = Some((kind, path));
            return;
        }
        let p = persistence::expand_home(&path);
        let result = match kind {
            Kind::Config => {
                let r = self.import_config(&path);
                // Fönstret står kvar med texten om något var fel.
                if r.is_err() {
                    self.interop.dialog = Some((kind, path.clone()));
                }
                r
            }
            Kind::Project => {
                let r = import::load_project(&import_paths(&path)).map(|i| self.queue_import(i));
                if r.is_err() {
                    self.interop.dialog = Some((kind, path.clone()));
                }
                r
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
                                tr("Exporterat"),
                                trf(format!("Sparade {}.{}", p.display(), list(&e.skipped))),
                            )
                        })
                        .map_err(Into::into)
                }
            }
            Kind::Ansible => {
                let b = ansible::export(&self.topo);
                ansible::write(&b, &p).map(|()| {
                    self.message(
                        tr("Exporterat"),
                        trf(format!(
                            "Sparade playbook och inventory i {}.{}",
                            p.display(),
                            list(&b.skipped)
                        )),
                    )
                })
            }
            Kind::Terraform => self.export_terraform(&p),
        };
        if let Err(e) = result {
            // Dialogen kan stå kvar: samma rubrik på två fönster ger samma id i egui.
            let title = if self.interop.dialog.is_some() {
                tr("Importen misslyckades")
            } else {
                title
            };
            self.message(title, format!("{e:#}"));
        }
    }

    fn export_terraform(&mut self, dir: &Path) -> anyhow::Result<()> {
        let e = crate::prognat::terraform::export(&self.topo);
        let state = self
            .ssh
            .keys
            .clone()
            .ok_or_else(|| anyhow::anyhow!(tr("hittar ingen tillståndskatalog")))?;
        crate::prognat::terraform::write(&e, dir, &state, &self.journal_key()).map_err(anyhow::Error::msg)?;
        self.message(
            tr("Exporterat"),
            trf(format!(
                "Sparade main.tf i {}.{}",
                dir.display(),
                list(&e.skipped)
            )),
        );
        Ok(())
    }

    /// NetBox hämtning tas i bruk på samma sätt som en import.
    pub(super) fn queue_netbox(&mut self, i: import::Import) {
        self.queue_import(i);
    }

    /// Lägger en import i kö: frågar om att spara och visar rapporten.
    fn queue_import(&mut self, i: import::Import) {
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
            self.bottom
                .push_log(trf(format!("Import: {line}")), LogStatus::Info);
        }
        self.message(
            tr("Importerat"),
            trf(format!(
                "Granska ritningen och bygg sedan med Bygg. Direktbygget är avslaget. Hela rapporten \
                 står i loggen längst ner.{}",
                list(&i.skipped)
            )),
        );
    }
}
