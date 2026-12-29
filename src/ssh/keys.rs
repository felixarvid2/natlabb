//! Värdnycklarna: en ed25519-nyckel per labb och enhet i Nätlabbs
//! tillståndskatalog (0600), aldrig i labbfilen. Samma nyckel varje bygge, så
//! att klienten inte varnar.

use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, PrivateKey};

use crate::model::NodeId;

/// `<tillståndskatalogen>/natlabb/ssh`.
pub fn state_dir() -> Option<PathBuf> {
    Some(
        dirs::state_dir()
            .or_else(dirs::data_local_dir)?
            .join("natlabb")
            .join("ssh"),
    )
}

/// Skriver `text` i en ny fil som bara ägaren får läsa.
pub(super) fn write_private(path: &Path, text: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?
        .write_all(text)?;
    std::fs::rename(&tmp, path)
}

/// Labbets katalog. `lab` är labbets nyckel (`journal::lab_key`).
fn lab_dir(dir: &Path, lab: &str) -> PathBuf {
    let safe: String = lab
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    dir.join(safe)
}

/// Labbet har sparats som en ny fil: nycklarna följer med, om den nya inte
/// redan har egna.
pub fn renamed(dir: &Path, old: &str, new: &str) {
    let (from, to) = (lab_dir(dir, old), lab_dir(dir, new));
    if to.exists() {
        return;
    }
    for f in std::fs::read_dir(from).into_iter().flatten().flatten() {
        if f.path().extension().is_some_and(|e| e == "ed25519")
            && let Ok(text) = std::fs::read(f.path())
        {
            let _ = write_private(&to.join(f.file_name()), &text);
        }
    }
}

/// Enhetens nyckel; skapas första gången. Den hör till noden och inte till
/// namnet, så att ett namnbyte inte ser ut som en främmande dator.
pub fn host_key(dir: &Path, lab: &str, device: NodeId) -> anyhow::Result<PrivateKey> {
    let path = lab_dir(dir, lab).join(format!("{device}.ed25519"));
    match std::fs::read_to_string(&path) {
        Ok(text) => return PrivateKey::from_openssh(text).context("värdnyckeln går inte att läsa"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("värdnyckeln går inte att läsa"),
    }
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let text = key
        .to_openssh(LineEnding::LF)
        .context("kunde inte skriva nyckeln")?;
    write_private(&path, text.as_bytes()).with_context(|| format!("kunde inte spara {}", path.display()))?;
    Ok(key)
}
