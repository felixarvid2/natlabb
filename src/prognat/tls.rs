//! TLS för RESTCONF och gNMI. Varje enhet får ett eget, egensignerat
//! certifikat för 127.0.0.1 och sina adresser. Labbets CA går inte att
//! använda: dess privata nyckel sparas aldrig (se `crate::webcert`).
//!
//! Certifikatet och nyckeln ligger i tillståndskatalogen (0700/0600) och
//! återanvänds, så att det som exporterats till Terraform fortsätter gälla.

use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls;

use crate::i18n::trf;
use crate::ssh::server::DeviceCfg;

/// Flest adresser i ett certifikat.
const ADDRESSES_MAX: usize = 16;

/// Namnen i certifikatet.
fn subject_alt_names(name: &str, addresses: &[Ipv4Addr]) -> String {
    let mut out = vec!["IP:127.0.0.1".to_string(), "DNS:localhost".to_string()];
    let dns = name.len() <= 63 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if dns && !name.starts_with('-') && !name.is_empty() {
        out.push(format!("DNS:{name}"));
    }
    out.extend(addresses.iter().take(ADDRESSES_MAX).map(|a| format!("IP:{a}")));
    out.join(",")
}

/// Sökvägarna till certifikatet och nyckeln. Skapas om de saknas eller om
/// enheten har fått en adress som certifikatet inte har.
pub fn certificate(
    state: &Path,
    lab: &str,
    node: u32,
    name: &str,
    addresses: &[Ipv4Addr],
) -> Result<(PathBuf, PathBuf), String> {
    let lab_ok = !lab.is_empty() && !lab.contains('/') && !lab.starts_with('.');
    let dir = state.join("tls").join(if lab_ok { lab } else { "labb" });
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let cert = dir.join(format!("{node}.pem"));
    let key = dir.join(format!("{node}.key"));
    let names = dir.join(format!("{node}.san"));
    let want = subject_alt_names(name, addresses);
    let have = std::fs::read_to_string(&names).unwrap_or_default();
    let covered = want.split(',').all(|w| have.split(',').any(|h| h == w));
    if covered && cert.is_file() && key.is_file() {
        return Ok((cert, key));
    }
    let _ = std::fs::remove_file(&key);
    let out = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=natlabb",
            "-addext",
        ])
        .arg(format!("subjectAltName={want}"))
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| trf(format!("openssl gick inte att starta: {e}")))?;
    if !out.status.success() {
        return Err(trf(format!(
            "openssl kunde inte skapa certifikatet: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
        .and_then(|()| std::fs::write(&names, want))
        .map_err(|e| e.to_string())?;
    Ok((cert, key))
}

/// Serverns inställningar för enheten.
pub fn server_config(state: &Path, lab: &str, cfg: &DeviceCfg) -> Result<Arc<rustls::ServerConfig>, String> {
    let (cert, key) = certificate(state, lab, cfg.node, &cfg.name, &cfg.addresses)?;
    let fail = |e: &dyn std::fmt::Display| trf(format!("TLS för {}: {e}", cfg.name));
    let chain = CertificateDer::pem_file_iter(&cert)
        .map_err(|e| fail(&e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| fail(&e))?;
    let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| fail(&e))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(|b| b.with_no_client_auth().with_single_cert(chain, key))
        .map(Arc::new)
        .map_err(|e| fail(&e))
}
