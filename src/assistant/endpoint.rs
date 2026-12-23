//! Det LFS-bygget har installerat: var systemagenten (`goose serve`) lyssnar,
//! hemligheten för att nå den, sekretessreglerna och porten för den lokala
//! modellen. Allt läses ur /etc/ai/agent.toml (`$AI_AGENT_CONFIG`), samma
//! fil som programmet `ai` och de andra programmen i bygget använder.

use std::io::ErrorKind;
use std::path::PathBuf;

use super::redact::Redactor;

const DEFAULT_CONFIG: &str = "/etc/ai/agent.toml";
const CLIENT_SECRET: &str = "/etc/ai/client/goose-secret";

pub struct Endpoint {
    pub url: String,
    pub secret: String,
}

fn config_path() -> PathBuf {
    std::env::var_os("AI_AGENT_CONFIG")
        .filter(|p| !p.is_empty())
        .map_or_else(|| DEFAULT_CONFIG.into(), PathBuf::from)
}

/// Finns systemagentens inställningar? Då är den förvald.
pub fn present() -> bool {
    config_path().exists()
}

fn config() -> Result<toml::Table, String> {
    let path = config_path();
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.parse()
        .map_err(|e: toml::de::Error| format!("{}: {}", path.display(), e.message()))
}

/// `ws://host:port/acp` ur `[goose]`, och hemligheten ur `$AI_ACP_SECRET`
/// eller filen som gruppen ai-users får läsa.
pub fn endpoint() -> Result<Endpoint, String> {
    let (host, port) = goose_address(&config()?)?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(Endpoint {
        url: format!("ws://{host}:{port}/acp"),
        secret: secret()?,
    })
}

/// Porten för den lokala modellen (`[local] port`), om filen finns.
pub fn local_port() -> Option<u16> {
    if !present() {
        return None;
    }
    let port = config()
        .ok()?
        .get("local")
        .and_then(|l| l.get("port"))
        .and_then(toml::Value::as_integer);
    match port {
        Some(p) => u16::try_from(p).ok().filter(|p| *p != 0),
        None => Some(8080),
    }
}

fn goose_address(config: &toml::Table) -> Result<(String, i64), String> {
    let goose = config.get("goose").and_then(|g| g.as_table());
    let host = match goose.and_then(|g| g.get("host")) {
        None => "127.0.0.1".to_string(),
        Some(v) => v.as_str().ok_or("[goose] host måste vara text")?.to_string(),
    };
    // Hemligheten skickas okrypterad, så bara till den här datorn.
    if !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost") {
        return Err("systemagenten lyssnar inte på den här datorn ([goose] host)".into());
    }
    let port = match goose.and_then(|g| g.get("port")) {
        None => 3284,
        Some(v) => v
            .as_integer()
            .filter(|p| (1..=65535).contains(p))
            .ok_or("[goose] port måste vara ett tal 1-65535")?,
    };
    Ok((host, port))
}

fn secret() -> Result<String, String> {
    if let Ok(s) = std::env::var("AI_ACP_SECRET")
        && !s.trim().is_empty()
    {
        return Ok(s.trim().to_string());
    }
    std::fs::read_to_string(CLIENT_SECRET)
        .map(|s| s.trim().to_string())
        .map_err(|e| match e.kind() {
            ErrorKind::PermissionDenied => {
                "Du är inte med i gruppen ai-users. Kör: sudo usermod -aG ai-users $USER, och logga sedan ut och in."
                    .into()
            }
            ErrorKind::NotFound => {
                format!("Systemagenten är inte installerad: {CLIENT_SECRET} saknas.")
            }
            _ => format!("{CLIENT_SECRET}: {e}"),
        })
}

/// Sekretessreglerna, lästa för varje fråga eftersom de kan ha ändrats.
/// Ett fel betyder att ingenting får skickas.
pub fn redactor() -> Result<Redactor, String> {
    from_privacy(&config()?)
}

fn from_privacy(config: &toml::Table) -> Result<Redactor, String> {
    let list = |key: &str| -> Result<Vec<String>, String> {
        match config.get("privacy").and_then(|p| p.get(key)) {
            None => Ok(Vec::new()),
            Some(v) => v
                .as_array()
                .and_then(|a| a.iter().map(|s| s.as_str().map(str::to_string)).collect())
                .ok_or_else(|| format!("[privacy] {key} måste vara en lista med text")),
        }
    };
    Redactor::new(&list("redact_keys")?, &list("redact_patterns")?)
        .map_err(|p| format!("[privacy] redact_patterns har en regel som inte går att läsa: {p}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(text: &str) -> toml::Table {
        text.parse().unwrap()
    }

    #[test]
    fn adressen() {
        assert_eq!(goose_address(&table("")).unwrap(), ("127.0.0.1".into(), 3284));
        assert_eq!(
            goose_address(&table("[goose]\nhost = \"::1\"\nport = 3299\n")).unwrap(),
            ("::1".into(), 3299)
        );
        assert!(goose_address(&table("[goose]\nport = \"x\"\n")).is_err());
        assert!(goose_address(&table("[goose]\nport = 70000\n")).is_err());
        assert!(goose_address(&table("[goose]\nhost = \"10.0.0.1\"\n")).is_err());
    }

    #[test]
    fn sekretessregler() {
        let r = from_privacy(&table(
            "[privacy]\nredact_keys = []\nredact_patterns = ['\\b(19|20)?\\d{6}[-+]\\d{4}\\b']\n",
        ));
        assert_eq!(r.unwrap().redact("pnr 19900101-1234."), "pnr [REDACTED].");
        assert!(from_privacy(&table("[privacy]\nredact_patterns = ['(?<=x)y']\n")).is_err());
        assert!(from_privacy(&table("[privacy]\nredact_keys = 'x'\n")).is_err());
    }
}
