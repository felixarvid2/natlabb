//! NetBox: hämta adressplanen till ritningen och lämna labbets adressplan
//! dit. Allt körs som den vanliga användaren, aldrig genom root-hjälparen.
//! Adress och token anges av användaren. Token sparas bara i samma privata fil
//! som assistentens nycklar, under den adress den hör till, så att den aldrig
//! skickas någon annanstans.

pub mod cli;
pub mod client;
pub mod hamta;
pub mod lamna;
pub mod read;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::assistant::keys::{self, Keys};
use crate::control::Response;
use crate::model::Topology;
pub use client::{Base, Client};

/// Det användaren har valt. Ingen token här.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Settings {
    #[serde(default)]
    pub url: String,
    /// Användaren har valt att `http://` (token i klartext) är tillåtet.
    #[serde(default)]
    pub allow_http: bool,
}

/// Var inställningar och token ligger. Testerna använder egna filer.
#[derive(Clone, Debug)]
pub struct Store {
    pub settings: PathBuf,
    pub keys: PathBuf,
}

impl Default for Store {
    fn default() -> Store {
        Store {
            settings: keys::data_dir().join("netbox.json"),
            keys: keys::path(),
        }
    }
}

fn key_id(base: &Base) -> String {
    format!("netbox:{}", base.canonical())
}

impl Store {
    pub fn load(&self) -> Settings {
        std::fs::read(&self.settings)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, s: &Settings) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(s).map_err(|e| e.to_string())?;
        keys::write_private(&self.settings, &text).map_err(|e| format!("{}: {e}", self.settings.display()))
    }

    /// Token sparad för just den adressen.
    pub fn token(&self, base: &Base) -> Result<Option<String>, String> {
        Ok(Keys::load_from(&self.keys)?.stored(&key_id(base)))
    }

    pub fn save_token(&self, base: &Base, token: &str) -> Result<(), String> {
        let mut k = Keys::load_from(&self.keys)?;
        k.insert(&key_id(base), token)?;
        k.save_to(&self.keys)
    }

    pub fn remove_token(&self, base: &Base) -> Result<(), String> {
        let mut k = Keys::load_from(&self.keys)?;
        k.remove(&key_id(base));
        k.save_to(&self.keys)
    }

    /// Ansluter med angiven token, eller den sparade för adressen.
    pub fn connect(&self, url: &str, token: Option<&str>, allow_http: bool) -> Result<Client, String> {
        let base = Base::parse(url)?;
        let token = match token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => t.to_string(),
            None => self
                .token(&base)?
                .ok_or_else(|| format!("Det finns ingen sparad token för {}.", base.canonical()))?,
        };
        Ok(Client::connect(base, &token, allow_http)?)
    }
}

/// En token ur en fil (högst 4 KiB).
pub fn token_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut text = String::new();
    file.take(4096)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.trim().to_string())
}

/// Torrkörningen av att lämna, som rader.
pub fn export_preview(client: &Client, t: &Topology, o: &lamna::Options) -> Result<Vec<String>, String> {
    Ok(lamna::plan(client, t, o)?.lines())
}

/// Svaret på `Request::Netbox`: bara läsning, med den adress och token som
/// användaren har sparat.
pub fn ai_reply(
    store: &Store,
    t: &Topology,
    action: &str,
    site: Option<&str>,
    prefix: Option<&str>,
) -> Response {
    let answer = || -> Result<Vec<String>, String> {
        let saved = store.load();
        if saved.url.is_empty() {
            return Err("Användaren har inte sparat någon NetBox-adress. Be hen öppna Arkiv, NetBox och testa anslutningen.".into());
        }
        let client = store.connect(&saved.url, None, saved.allow_http)?;
        match action {
            "fetch" => fetch_preview(&client, t, &read::Scope::new(site, prefix)?),
            "export_preview" => export_preview(
                &client,
                t,
                &lamna::Options {
                    site: site.unwrap_or_default().to_string(),
                    ..Default::default()
                },
            ),
            _ => Err("action ska vara \"fetch\" eller \"export_preview\".".into()),
        }
    };
    match answer() {
        Ok(lines) => Response {
            ok: true,
            data: serde_json::json!(lines),
            message: lines.join("\n"),
        },
        Err(e) => Response {
            ok: false,
            message: e,
            data: serde_json::Value::Null,
        },
    }
}

/// Vad NetBox har och vad som skulle ändras i ritningen, som rader.
pub fn fetch_preview(client: &Client, t: &Topology, scope: &read::Scope) -> Result<Vec<String>, String> {
    let f = read::fetch(client, scope)?;
    let (changes, notes) = hamta::changes(t, &f);
    let mut out = vec![format!("I NetBox: {}.", f.summary())];
    out.extend(f.prefixes.iter().map(|p| format!("  Prefix {}", p.prefix)));
    out.extend(f.vlans.iter().map(|v| format!("  VLAN {} {}", v.vid, v.name)));
    out.extend(f.devices.iter().map(|d| format!("  Enhet {}", d.name)));
    if changes.is_empty() {
        out.push("Inga adresser skiljer sig på enheter med samma namn i ritningen.".into());
    } else {
        out.push("Ändringar i ritningen (inget är ändrat):".into());
        out.extend(changes.iter().map(|c| format!("  {}", c.line())));
    }
    out.extend(notes.iter().map(|n| format!("Obs: {n}")));
    Ok(out)
}
