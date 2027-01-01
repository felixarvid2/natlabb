//! Publika nycklar för SSH-användare: strikt tolkade OpenSSH-rader,
//! normaliserade till `typ base64 [kommentar]`. Bara ed25519, ecdsa och RSA
//! med minst 2048 bitar (signaturen måste vara SHA-2, se servern).

use russh::keys::ssh_key::{Algorithm, HashAlg, PublicKey};

/// Flest nycklar per användare.
pub const KEYS_MAX: usize = 4;
/// Längsta rad.
pub const LINE_MAX: usize = 4096;
const COMMENT_MAX: usize = 64;

const TYPES: [&str; 5] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

pub const PRIVATE: &str =
    "Det där är en privat nyckel. Klistra in den publika (.pub-filen) och behåll den privata för dig själv.";

/// Ser texten ut som en privat nyckel?
pub fn looks_private(text: &str) -> bool {
    text.contains("PRIVATE KEY") || text.trim_start().starts_with("PuTTY-User-Key-File")
}

fn strength(key: &PublicKey) -> Result<(), String> {
    match key.algorithm() {
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. } => Ok(()),
        Algorithm::Rsa { .. } => {
            let bits = key.key_data().rsa().map_or(0, |r| r.key_size());
            if !(2048..=16384).contains(&bits) {
                return Err("En RSA-nyckel ska vara minst 2048 bitar.".into());
            }
            Ok(())
        }
        _ => Err("Bara ed25519, ecdsa och rsa godtas.".into()),
    }
}

/// Tolkar en rad och ger den normaliserad.
pub fn parse(line: &str) -> Result<String, String> {
    if looks_private(line) {
        return Err(PRIVATE.into());
    }
    let line = line.trim();
    if line.len() > LINE_MAX {
        return Err("Nyckeln är för lång.".into());
    }
    let mut words = line.split_whitespace();
    let (Some(kind), Some(data)) = (words.next(), words.next()) else {
        return Err("En publik nyckel skrivs: typ base64 [kommentar].".into());
    };
    // Inga val före typen (`command=...` med flera) godtas.
    if !TYPES.contains(&kind) {
        return Err("Bara ed25519, ecdsa och rsa godtas.".into());
    }
    let bad = || "Nyckeln går inte att tolka.".to_string();
    let key = PublicKey::from_openssh(&format!("{kind} {data}")).map_err(|_| bad())?;
    if key.algorithm().as_str() != kind && !(kind == "ssh-rsa" && key.algorithm().is_rsa()) {
        return Err(bad());
    }
    strength(&key)?;
    let mut out = key.to_openssh().map_err(|_| bad())?;
    // Kommentaren är opålitlig text: bara synliga tecken ur en liten mängd.
    let comment: String = words
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || " @._+-".contains(*c))
        .take(COMMENT_MAX)
        .collect();
    let comment = comment.trim();
    if !comment.is_empty() {
        out.push(' ');
        out.push_str(comment);
    }
    Ok(out)
}

/// Står raden redan normaliserad och godkänd?
pub fn ok(line: &str) -> bool {
    parse(line).is_ok_and(|n| n == line)
}

/// `SHA256:...`, eller `?` för en rad som inte går att tolka.
pub fn fingerprint(line: &str) -> String {
    PublicKey::from_openssh(line).map_or_else(|_| "?".into(), |k| k.fingerprint(HashAlg::Sha256).to_string())
}

/// Nyckelns typ (första ordet).
pub fn kind(line: &str) -> &str {
    line.split_whitespace()
        .next()
        .filter(|k| TYPES.contains(k))
        .unwrap_or("?")
}

/// Samma nyckel, vad kommentaren än säger.
pub fn same(line: &str, key: &PublicKey) -> bool {
    PublicKey::from_openssh(line).is_ok_and(|k| k.key_data() == key.key_data())
}
