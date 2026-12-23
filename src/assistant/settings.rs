//! Valet av motor, tjänst och modell (`~/.config/natlabb/assistant.json`),
//! gemensamt för panelen och `natlabb ai`. Nycklarna ligger för sig.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{endpoint, keys, providers};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    /// Systemets agent (goose över ACP).
    System,
    /// Den lokala modellen (llama-server).
    Local,
    /// En tjänst med egen nyckel, eller en egen adress.
    Api,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Settings {
    /// Inget = inget val gjort än.
    pub engine: Option<EngineKind>,
    /// Tjänstens id (`providers`).
    pub provider: String,
    pub model: String,
    /// Den egna adressen.
    pub base: String,
}

pub fn path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("natlabb")
        .join("assistant.json")
}

impl Settings {
    pub fn load() -> Settings {
        Self::load_from(&path())
    }

    pub fn load_from(path: &Path) -> Settings {
        std::fs::read(path)
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = path();
        let text = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        keys::write_private(&path, &text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Motorn som gäller: valet, annars systemagenten om den är installerad.
    pub fn effective(&self) -> Option<EngineKind> {
        self.engine
            .or_else(|| endpoint::present().then_some(EngineKind::System))
    }

    /// Tjänsten för den direkta motorn (lokal eller API).
    pub fn provider(&self) -> Result<providers::Provider, String> {
        let port = endpoint::local_port();
        let p = match self.effective() {
            Some(EngineKind::Local) => Some(providers::local_model(port.unwrap_or(8080))),
            Some(EngineKind::Api) => providers::find(&self.provider, &self.base, port),
            _ => None,
        };
        let p = p.ok_or("Ingen AI-tjänst är vald. Välj en under inställningarna.")?;
        p.check()?;
        Ok(p)
    }

    /// Vad som står i panelen: motor och modell.
    pub fn summary(&self) -> String {
        match self.effective() {
            None => "Ingen AI vald".into(),
            Some(EngineKind::System) => "Systemagenten".into(),
            Some(EngineKind::Local) if self.model.is_empty() => "Lokal modell".into(),
            Some(EngineKind::Local) => format!("Lokal modell: {}", self.model),
            Some(EngineKind::Api) => {
                let name = self.provider().map(|p| p.name).unwrap_or_else(|_| "API".into());
                if self.model.is_empty() {
                    name
                } else {
                    format!("{name}: {}", self.model)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gammal_eller_trasig_fil_gar_bra() {
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, Settings::default());
        assert_eq!(Settings::load_from(Path::new("/finns/inte")), Settings::default());
        let s: Settings =
            serde_json::from_str(r#"{"engine":"api","provider":"egen","base":"http://10.0.0.1/v1"}"#)
                .unwrap();
        assert_eq!(s.engine, Some(EngineKind::Api));
        assert_eq!(s.provider().unwrap().base, "http://10.0.0.1/v1");
    }
}
