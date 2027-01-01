//! Fönstrets sida av skyddade labbfiler (se `crate::skydd`): fråga om lösenordet
//! vid öppning, "Skydda med lösenord…", "Spara utan hemligheter…", det byggda
//! nätets sparade tillstånd och upplysningen om lösenord i klartext.
//!
//! Lösenorden finns bara i minnet och nollställs när labbet stängs.

use zeroize::{Zeroize, Zeroizing};

use super::*;
use crate::skydd::{self, Password};

const HINT: &str = "Lösenorden står i klartext i filen. Skydda den med Arkiv, Skydda med lösenord.";

/// Dialogerna. Texten i fälten nollställs när dialogen stängs.
enum Dialog {
    /// Lösenordet till en skyddad labbfil.
    Unlock {
        path: PathBuf,
        text: Zeroizing<String>,
        error: Option<String>,
    },
    /// Lösenordet till det sparade byggda nätet.
    UnlockState {
        text: Zeroizing<String>,
        error: Option<String>,
    },
    /// Sätt, byt eller ta bort lösenordet.
    Set {
        first: Zeroizing<String>,
        again: Zeroizing<String>,
        error: Option<String>,
    },
}

#[derive(Default)]
pub(super) struct SkyddState {
    /// Lösenordet till det öppna labbet. `None`: det sparas i klartext.
    pub(super) pw: Option<Password>,
    /// Lösenordet som det byggda nätets sparade tillstånd krypteras med.
    applied_pw: Option<Password>,
    /// Det sparade tillståndet är krypterat och inte inläst än.
    pub(super) locked_state: Option<PathBuf>,
    dialog: Option<Dialog>,
    /// Upplysningen om klartext visas.
    hint: bool,
}

impl SkyddState {
    pub(super) fn new(locked_state: Option<PathBuf>) -> SkyddState {
        SkyddState {
            locked_state,
            ..Default::default()
        }
    }

    pub(super) fn is_asking(&self) -> bool {
        self.dialog.is_some()
    }
}

/// Det sparade nätet, om filen är krypterad.
pub(super) fn locked_state(path: Option<PathBuf>) -> Option<PathBuf> {
    path.filter(|p| skydd::file_is_protected(p))
}

/// Skriver det sparade nätet: krypterat för ett skyddat labb, alltid bara för ägaren.
pub(super) fn write_state(path: &Path, t: &Topology, pw: Option<&Password>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut text = Zeroizing::new(t.to_json()?);
    if let Some(pw) = pw {
        *text = skydd::seal(text.as_bytes(), pw)?;
    }
    skydd::write_file(path, text.as_bytes(), true)?;
    // Även en fil från en äldre version.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

impl App {
    /// Lösenordet för det byggda nätets tillstånd, när det ska sparas.
    pub(super) fn state_password(&mut self) -> Option<Password> {
        let s = &mut self.skydd;
        match &self.applied {
            None => s.applied_pw = None,
            Some(a) if a.nodes.is_empty() => s.applied_pw = None,
            Some(a) => {
                if s.pw.is_some() {
                    s.applied_pw = s.pw.clone();
                } else if direct::same_net(a, &self.topo) {
                    s.applied_pw = None;
                }
                // Annars kan det byggda vara ett tidigare, skyddat labb: kvar.
            }
        }
        s.applied_pw.clone()
    }

    /// Finns ett krypterat sparat nät som inte är inläst? Då får inget byggas
    /// eller rivas, och frågan om lösenordet visas.
    pub(super) fn state_is_locked(&mut self) -> bool {
        if self.skydd.locked_state.is_none() {
            return false;
        }
        if self.skydd.dialog.is_none() {
            self.skydd.dialog = Some(Dialog::UnlockState {
                text: Default::default(),
                error: None,
            });
        }
        self.pending_since = None;
        true
    }

    /// Visar frågan om lösenordet för en skyddad labbfil.
    pub(super) fn ask_unlock(&mut self, path: PathBuf) {
        self.skydd.dialog = Some(Dialog::Unlock {
            path,
            text: Default::default(),
            error: None,
        });
    }

    /// Öppnar den skyddade filen. Vid fel lösenord ändras ingenting.
    pub(super) fn unlock_file(&mut self, path: PathBuf, password: &str) -> Result<(), String> {
        let t = Password::new(password)
            .and_then(|pw| skydd::unlock(&path, &pw))
            .map_err(|e| trl(&format!("{e:#}")).into_owned())?;
        self.replace_confirm(t, Some(path));
        Ok(())
    }

    /// Läser in det krypterade sparade nätet.
    pub(super) fn unlock_state(&mut self, password: &str) -> Result<(), String> {
        let Some(path) = self.skydd.locked_state.clone() else {
            return Ok(());
        };
        let read = || -> anyhow::Result<(Topology, Password)> {
            let pw = Password::new(password)?;
            let plain = skydd::open(&skydd::read_limited(&path)?, &pw)?;
            let t = Topology::from_json(std::str::from_utf8(&plain)?)?;
            Ok((t, pw))
        };
        let (t, pw) = read().map_err(|e| trl(&format!("{e:#}")).into_owned())?;
        self.skydd.locked_state = None;
        self.skydd.applied_pw = Some(pw.clone());
        let gone = persistence::state_gone(&path);
        // En tom, orörd ritning utan fil är det byggda nätet, som vid start.
        if self.mode == Mode::Direct && self.path.is_none() && !self.dirty && self.topo.nodes.is_empty() {
            self.replace_topo(t.clone());
            self.skydd.pw = Some(pw);
        }
        if !gone {
            self.applied = Some(t);
        }
        if self.mode == Mode::Direct
            && !direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo)
        {
            self.pending_since = Some(Instant::now());
        }
        Ok(())
    }

    /// Ger upp det krypterade tillståndet (glömt lösenord).
    fn forget_state(&mut self) {
        if let Some(p) = self.skydd.locked_state.take() {
            let _ = std::fs::remove_file(p);
        }
        self.skydd.applied_pw = None;
    }

    pub(super) fn open_protect_dialog(&mut self) {
        self.skydd.dialog = Some(Dialog::Set {
            first: Default::default(),
            again: Default::default(),
            error: None,
        });
    }

    /// Sätter, byter eller tar bort lösenordet. Har labbet en fil sparas den
    /// direkt, och bilderna bredvid får samma skydd.
    pub(super) fn set_protection(&mut self, new: Option<Password>) {
        let old = std::mem::replace(&mut self.skydd.pw, new.clone());
        let Some(path) = self.path.clone() else {
            self.dirty = true;
            self.toast(tr("Filen krypteras när du sparar."));
            return;
        };
        if !self.save_to(path.clone()) {
            self.skydd.pw = old;
            return;
        }
        match crate::snapshot::reprotect(&path, old.as_ref(), new.as_ref()) {
            Ok(failed) if !failed.is_empty() => {
                self.message(tr("En ögonblicksbild ändrades inte"), failed.join("\n"))
            }
            Err(e) => self.message(tr("En ögonblicksbild ändrades inte"), format!("{e:#}")),
            Ok(_) => {}
        }
        // Det byggda nätets tillstånd följer med.
        if self.applied.is_some() && self.skydd.locked_state.is_none() {
            if new.is_none() {
                self.skydd.applied_pw = None;
            }
            self.save_state();
        }
        self.skydd.hint = false;
        self.toast(match (&old, &new) {
            (_, None) => tr("Skyddet är borttaget."),
            (None, _) => tr("Labbet är skyddat med lösenord."),
            _ => tr("Lösenordet är bytt."),
        });
    }

    /// Efter en sparning: upplys en gång per fil om lösenord i klartext.
    pub(super) fn after_save(&mut self, path: &Path) {
        if self.skydd.pw.is_none()
            && skydd::has_secrets(&self.topo)
            && !self.prefs.plain_noted.iter().any(|p| p == path)
        {
            self.prefs.plain_noted.push(path.to_path_buf());
            self.skydd.hint = true;
        }
    }

    pub(super) fn open_stripped_dialog(&mut self) {
        let dir = persistence::lab_dir();
        let stem = self
            .path
            .as_deref()
            .and_then(Path::file_stem)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "natverk".into());
        let parent = self.path.as_deref().and_then(Path::parent).unwrap_or(&dir);
        let path = parent
            .join(format!("{stem}-utan-hemligheter.json"))
            .display()
            .to_string();
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Stripped,
            path,
            files: persistence::list_files(&dir, "json"),
            dir,
            then: None,
        });
    }

    /// Skriver en kopia utan hemligheter; det öppna labbet ändras inte.
    pub(super) fn save_stripped(&mut self, path: PathBuf) {
        let path = if path.extension().is_none() {
            path.with_extension("json")
        } else {
            path
        };
        let same = |a: &Path, b: &Path| {
            a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
        };
        if self.path.as_deref().is_some_and(|p| same(p, &path)) {
            self.message(
                tr("Kunde inte spara"),
                tr("Välj en annan fil än det öppna labbet."),
            );
            return;
        }
        let result = skydd::without_secrets(&self.topo).and_then(|(t, need)| {
            skydd::write_file(&path, t.to_json()?.as_bytes(), false)?;
            Ok(need)
        });
        match result {
            Ok(need) => {
                let mut text = trf(format!("Sparade {} utan hemligheter.", path.display()));
                if !need.is_empty() {
                    text.push_str("\n\n");
                    text.push_str(&trf(format!("Behöver nya lösenord: {}", need.join(", "))));
                }
                self.message(tr("Sparad utan hemligheter"), text);
            }
            Err(e) => self.message(tr("Kunde inte spara"), trl(&format!("{e:#}")).into_owned()),
        }
    }

    /// Dialogerna och upplysningen.
    pub(super) fn skydd_ui(&mut self, ctx: &egui::Context) {
        if self.skydd.hint {
            egui::Window::new(tr("Lösenord i klartext"))
                .title_bar(false)
                .resizable(false)
                .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -36.0))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(tr(HINT));
                        if ui.button(tr("Stäng")).clicked() {
                            self.skydd.hint = false;
                        }
                    });
                });
        }
        let Some(dialog) = self.skydd.dialog.take() else {
            return;
        };
        match dialog {
            Dialog::Unlock {
                path,
                mut text,
                mut error,
            } => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let (go, cancel) = password_window(ctx, tr("Skyddad labbfil"), |ui| {
                    ui.label(trf(format!("{name} är skyddad med lösenord.")));
                    let enter = password_field(ui, tr("Lösenord"), "skydd_open", &mut text, true);
                    show_error(ui, error.as_deref());
                    ui.horizontal(|ui| {
                        let ok = ui.button(tr("Öppna")).clicked() || enter;
                        (ok, ui.button(tr("Avbryt")).clicked())
                    })
                    .inner
                });
                if cancel {
                    return forget_fields(ctx);
                }
                if go {
                    match self.unlock_file(path.clone(), &text) {
                        Ok(()) => return forget_fields(ctx),
                        Err(e) => {
                            error = Some(e);
                            text.zeroize();
                        }
                    }
                }
                self.skydd.dialog = Some(Dialog::Unlock { path, text, error });
            }
            Dialog::UnlockState { mut text, mut error } => {
                let mut forget = false;
                let (go, cancel) = password_window(ctx, tr("Skyddat byggt nät"), |ui| {
                    ui.label(tr(
                        "Det byggda nätet kommer från ett skyddat labb. Skriv lösenordet för att läsa in det.",
                    ));
                    let enter = password_field(ui, tr("Lösenord"), "skydd_state", &mut text, true);
                    show_error(ui, error.as_deref());
                    ui.horizontal(|ui| {
                        let ok = ui.button(tr("Öppna")).clicked() || enter;
                        let later = ui.button(tr("Senare")).clicked();
                        forget = ui
                            .button(tr("Glöm det sparade nätet"))
                            .on_hover_text(tr(
                                "Nätet på datorn finns kvar. Läs in det från datorn för att kunna riva det.",
                            ))
                            .clicked();
                        (ok, later)
                    })
                    .inner
                });
                if forget {
                    self.forget_state();
                    return forget_fields(ctx);
                }
                if cancel {
                    return forget_fields(ctx);
                }
                if go {
                    match self.unlock_state(&text) {
                        Ok(()) => return forget_fields(ctx),
                        Err(e) => {
                            error = Some(e);
                            text.zeroize();
                        }
                    }
                }
                self.skydd.dialog = Some(Dialog::UnlockState { text, error });
            }
            Dialog::Set {
                mut first,
                mut again,
                mut error,
            } => {
                let protected = self.skydd.pw.is_some();
                let mut remove = false;
                let (go, cancel) = password_window(ctx, tr("Skydda med lösenord"), |ui| {
                    ui.label(tr(
                        "Hela labbet krypteras. Glömmer du lösenordet går filen inte att öppna.",
                    ));
                    if self.path.is_some() {
                        ui.label(tr("Filen sparas direkt."));
                    }
                    password_field(ui, tr("Nytt lösenord"), "skydd_first", &mut first, true);
                    let enter = password_field(ui, tr("Skriv det igen"), "skydd_again", &mut again, false);
                    show_error(ui, error.as_deref());
                    ui.horizontal(|ui| {
                        let label = if protected {
                            tr("Byt lösenord")
                        } else {
                            tr("Skydda")
                        };
                        let ok = ui.button(label).clicked() || enter;
                        if protected {
                            remove = ui.button(tr("Ta bort skyddet")).clicked();
                        }
                        (ok, ui.button(tr("Avbryt")).clicked())
                    })
                    .inner
                });
                if cancel {
                    return forget_fields(ctx);
                }
                if remove {
                    self.set_protection(None);
                    return forget_fields(ctx);
                }
                if go {
                    if *first != *again {
                        error = Some(tr("Lösenorden är inte lika.").into());
                    } else {
                        match Password::new(first.as_str()) {
                            Ok(pw) => {
                                self.set_protection(Some(pw));
                                return forget_fields(ctx);
                            }
                            Err(e) => error = Some(trl(&format!("{e}")).into_owned()),
                        }
                    }
                }
                self.skydd.dialog = Some(Dialog::Set { first, again, error });
            }
        }
    }
}

const FIELDS: [&str; 4] = ["skydd_open", "skydd_state", "skydd_first", "skydd_again"];

/// Fältens ångra-historik i egui ska inte hålla kvar lösenord.
fn forget_fields(ctx: &egui::Context) {
    ctx.data_mut(|d| {
        for id in FIELDS {
            d.remove::<egui::text_edit::TextEditState>(egui::Id::unique(id));
        }
    });
}

fn password_window(
    ctx: &egui::Context,
    title: &str,
    add: impl FnOnce(&mut egui::Ui) -> (bool, bool),
) -> (bool, bool) {
    let (go, cancel) = egui::Window::new(title)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_max_width(420.0);
            add(ui)
        })
        .and_then(|r| r.inner)
        .unwrap_or_default();
    // Esc stänger, som Avbryt.
    (go, cancel || ctx.input(|i| i.key_pressed(Key::Escape)))
}

/// Ett dolt fält; `true` när användaren tryckte Enter i det.
fn password_field(
    ui: &mut egui::Ui,
    label: &str,
    id: &str,
    text: &mut Zeroizing<String>,
    focus: bool,
) -> bool {
    ui.label(label);
    let r = ui.add(
        egui::TextEdit::singleline(&mut **text)
            .id(egui::Id::unique(id))
            .password(true)
            .desired_width(260.0),
    );
    // Enter lämnar fältet: läs av det innan fokus hämtas tillbaka.
    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
    if focus && !enter && ui.memory(|m| m.focused().is_none()) {
        r.request_focus();
    }
    enter
}

fn show_error(ui: &mut egui::Ui, error: Option<&str>) {
    if let Some(e) = error {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    ui.add_space(6.0);
}

#[cfg(test)]
#[path = "skydd_tests.rs"]
mod tests;
