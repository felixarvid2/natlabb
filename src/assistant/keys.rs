//! API-nycklarna: `~/.local/share/natlabb/keys.json`, bara läsbar för
//! användaren (0600 i en katalog med 0700). Miljövariablerna fungerar som
//! reserv. Nyckeln visas aldrig igen och skrivs aldrig i logg eller fel.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::providers::Provider;

#[derive(Default, Clone)]
pub struct Keys(BTreeMap<String, String>);

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// Var en nyckel kommer ifrån (aldrig själva nyckeln).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File,
    Env(String),
    None,
}

pub fn path() -> PathBuf {
    data_dir().join("keys.json")
}

pub(crate) fn data_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from(".local/share"))
        .join("natlabb")
}

/// Skriver en privat fil atomärt i en katalog som bara ägaren når.
pub(crate) fn write_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("ingen katalog"))?;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let done = file
        .write_all(content)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

impl Keys {
    pub fn load() -> Result<Keys, String> {
        Self::load_from(&path())
    }

    pub fn load_from(path: &Path) -> Result<Keys, String> {
        match std::fs::read(path) {
            Ok(text) => serde_json::from_slice(&text)
                .map(Keys)
                // Felet får inte citera innehållet.
                .map_err(|e| format!("{}: kan inte läsas (rad {})", path.display(), e.line())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Keys::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.0).map_err(|e| e.to_string())?;
        write_private(path, &text).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn insert(&mut self, provider: &str, key: &str) -> Result<(), String> {
        let key = key.trim();
        if key.is_empty() || key.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("det där ser inte ut som en nyckel".into());
        }
        self.0.insert(provider.into(), key.into());
        Ok(())
    }

    pub fn remove(&mut self, provider: &str) {
        self.0.remove(provider);
    }

    /// Det som står i filen under `id` (NetBox token, se `crate::netbox`).
    pub(crate) fn stored(&self, id: &str) -> Option<String> {
        self.0.get(id).cloned()
    }

    /// Nyckeln för tjänsten: filen först, sedan miljön.
    pub fn get(&self, p: &Provider) -> Option<String> {
        self.0.get(&p.id).cloned().or_else(|| {
            p.env.iter().find_map(|v| {
                std::env::var(v)
                    .ok()
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty())
            })
        })
    }

    pub fn source(&self, p: &Provider) -> Source {
        if self.0.contains_key(&p.id) {
            return Source::File;
        }
        p.env
            .iter()
            .find(|v| std::env::var(v).is_ok_and(|k| !k.trim().is_empty()))
            .map_or(Source::None, |v| Source::Env(v.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filen_ar_privat() {
        let dir = std::env::temp_dir().join(format!("natlabb-keys-{}", std::process::id()));
        let path = dir.join("a/keys.json");
        let mut k = Keys::default();
        k.insert("deepseek", "  hemlig-nyckel \n").unwrap();
        assert!(k.insert("x", "två ord").is_err());
        assert!(k.insert("x", "").is_err());
        k.save_to(&path).unwrap();
        k.save_to(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        let back = Keys::load_from(&path).unwrap();
        assert_eq!(back.0["deepseek"], "hemlig-nyckel");
        assert!(!format!("{back:?}").contains("hemlig-nyckel"));
        std::fs::write(&path, "{\"deepseek\": hemlig-nyckel").unwrap();
        assert!(!Keys::load_from(&path).unwrap_err().contains("hemlig"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
