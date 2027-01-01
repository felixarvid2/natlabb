//! Det som sparas mellan körningar: inställningarna (`Prefs`, eframe-lagringens nyckel),
//! sparade nätets tillstånd (`applied.json`), labbkatalogen och fillistor.

use super::*;

pub(super) const PREFS_KEY: &str = "natlabb_prefs";

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Prefs {
    #[serde(default)]
    pub(super) mode: Mode,
    pub(super) last_file: Option<PathBuf>,
    pub(super) dark: bool,
    #[serde(default)]
    pub(super) last_script_dir: Option<PathBuf>,
    #[serde(default = "yes")]
    pub(super) check_updates: bool,
    #[serde(default)]
    pub(super) last_update_check: i64,
    #[serde(default)]
    pub(super) skipped_version: Option<String>,
    #[serde(default)]
    pub(super) welcome_seen: bool,
    #[serde(default = "yes")]
    pub(super) auto_address: bool,
    #[serde(default)]
    pub(super) ai_enabled: bool,
    #[serde(default)]
    pub(super) ai_auto_apply: bool,
    /// Klara uppgifter i Nätlabb Academy.
    /// Valt färgtema. `None` = enligt `dark` (äldre inställningar).
    #[serde(default)]
    pub(super) theme: Option<Theme>,
    #[serde(default)]
    pub(super) progress: crate::academy::Progress,
    /// Visa inte förhandsgranskningen för vanliga (riskfria) byggen av ett nytt labb.
    #[serde(default)]
    pub(super) skip_plain_preview: bool,
    /// Behåll det som byggts om något går fel (annars ångras det).
    #[serde(default)]
    pub(super) keep_on_error: bool,
    /// Kör labbtesterna efter varje bygge.
    #[serde(default)]
    pub(super) tests_after_build: bool,
    /// AI-assistentens panel: öppen, bredden och vad den får göra.
    #[serde(default)]
    pub(super) ai_panel: bool,
    #[serde(default = "panel_width")]
    pub(super) ai_panel_width: f32,
    #[serde(default)]
    pub(super) assistant_mode: EditMode,
    /// Handledarläget i assistenten.
    #[serde(default)]
    pub(super) assistant_tutor: bool,
    /// Senast valda i kommandopaletten.
    #[serde(default)]
    pub(super) recent: Vec<String>,
    /// Filer där upplysningen om lösenord i klartext redan har visats.
    #[serde(default)]
    pub(super) plain_noted: Vec<PathBuf>,
}

pub(super) fn panel_width() -> f32 {
    360.0
}

pub(super) fn yes() -> bool {
    true
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            mode: Mode::Direct,
            last_file: None,
            dark: true,
            last_script_dir: None,
            check_updates: true,
            last_update_check: 0,
            skipped_version: None,
            welcome_seen: false,
            auto_address: true,
            ai_enabled: false,
            ai_auto_apply: false,
            theme: None,
            progress: Default::default(),
            skip_plain_preview: false,
            keep_on_error: false,
            tests_after_build: false,
            ai_panel: false,
            ai_panel_width: panel_width(),
            assistant_mode: EditMode::default(),
            assistant_tutor: false,
            recent: Vec::new(),
            plain_noted: Vec::new(),
        }
    }
}

pub(super) fn state_path(backend: Backend) -> Option<PathBuf> {
    // Ingen simulering får skapa, ersätta eller ta bort det sparade nätet.
    if backend == Backend::DryRun {
        return None;
    }
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .map(|d| d.join("natlabb").join("applied.json"))
}

/// Vilken start av datorn som nätet byggdes under, bredvid `applied.json`.
fn boot_path(state: &Path) -> PathBuf {
    state.with_extension("boot")
}

fn boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
}

/// Det sparade nätet, och om det försvann när datorn startades om. Namnrymder
/// och kablar överlever ingen omstart, så då är inget byggt längre.
pub(super) fn load_state(p: &Path) -> Option<(Topology, bool)> {
    let t = Topology::from_json(&std::fs::read_to_string(p).ok()?).ok()?;
    Some((t, state_gone(p)))
}

/// Försvann nätet i en omstart sedan tillståndet sparades?
pub(super) fn state_gone(p: &Path) -> bool {
    let built = std::fs::read_to_string(boot_path(p)).ok();
    matches!((built, boot_id()), (Some(a), Some(b)) if a.trim() != b)
}

pub(super) fn lab_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("natlabb")
}

pub(super) fn list_files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().is_some_and(|x| x == ext)
                        && p.file_name().is_some_and(|n| n != "applied.json")
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

pub(super) fn expand_home(s: &str) -> PathBuf {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(h) = dirs::home_dir()
    {
        return h.join(rest);
    }
    PathBuf::from(s)
}

impl App {
    pub(super) fn save_state(&mut self) {
        let Some(p) = state_path(self.backend) else { return };
        // Det krypterade tillståndet är inte inläst: rör det inte.
        if self.skydd.locked_state.is_some() {
            return;
        }
        let pw = self.state_password();
        match &self.applied {
            Some(t) => {
                if let Some(dir) = p.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Err(e) = skydd_feat::write_state(&p, t, pw.as_ref()) {
                    let text = format!("{e:#}");
                    self.message(tr("Kunde inte spara det byggda nätet"), text);
                } else if let Some(id) = boot_id() {
                    let _ = std::fs::write(boot_path(&p), id);
                }
            }
            None => {
                let _ = std::fs::remove_file(&p);
                let _ = std::fs::remove_file(boot_path(&p));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_never_uses_saved_network() {
        assert_eq!(state_path(Backend::DryRun), None);
    }

    #[test]
    fn sparat_nat_ar_borta_efter_en_omstart() {
        let dir = std::env::temp_dir().join(format!("natlabb-boot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("applied.json");
        assert!(load_state(&p).is_none());
        std::fs::write(&p, Topology::default().to_json().unwrap()).unwrap();
        // Filer från äldre versioner säger inget om starten.
        assert!(!load_state(&p).unwrap().1);
        std::fs::write(boot_path(&p), boot_id().unwrap()).unwrap();
        assert!(!load_state(&p).unwrap().1);
        std::fs::write(boot_path(&p), "en-annan-start").unwrap();
        assert!(load_state(&p).unwrap().1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_prefs_without_progress_still_load() {
        let old = r#"{"last_file":null,"dark":true}"#;
        let p: Prefs = serde_json::from_str(old).unwrap();
        assert!(p.progress.done.is_empty());
        let mut p = p;
        p.progress.done.insert("t1".into());
        let back: Prefs = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert!(back.progress.is_done("t1"));
    }
}
