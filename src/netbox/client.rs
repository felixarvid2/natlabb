//! REST-klienten mot NetBox. Token skickas bara till adressen användaren
//! angav: omdirigeringar följs inte, och en `next`-länk till en annan värd
//! nekas. Token skrivs aldrig i ett fel.

use std::time::Duration;

use serde_json::Value;

/// Största svaret som läses, per anrop.
const MAX_BODY: u64 = 16 << 20;
/// Så många sidor och rader hämtas högst för en fråga.
const MAX_PAGES: usize = 400;
pub const MAX_ROWS: usize = 20_000;
pub const PAGE: usize = 500;

/// Adressen till NetBox, uppdelad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Base {
    pub https: bool,
    /// Utan hakparenteser, med små bokstäver.
    pub host: String,
    pub port: u16,
    /// Undersökvägen när NetBox inte ligger i roten, t.ex. `/netbox`.
    pub path: String,
}

/// Delar `värd[:port]`, med hakparenteser för IPv6.
fn authority(a: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        h.parse::<std::net::Ipv6Addr>().ok()?;
        match after.strip_prefix(':') {
            Some(p) => (h, Some(p)),
            None if after.is_empty() => (h, None),
            None => return None,
        }
    } else {
        match a.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (a, None),
        }
    };
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':'));
    if !ok {
        return None;
    }
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
        None => None,
    };
    Some((host.to_ascii_lowercase(), port))
}

impl Base {
    /// `https://netbox.exempel.se[:port][/sökväg]`. Ett `/api` på slutet tas bort.
    pub fn parse(text: &str) -> Result<Base, String> {
        let text = text.trim();
        let (scheme, rest) = text
            .split_once("://")
            .ok_or("Adressen ska börja med https:// (eller http://).")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return Err("Adressen ska börja med https:// (eller http://).".into()),
        };
        if rest.contains(['@', '?', '#']) || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Adressen får inte innehålla användarnamn, frågetecken, # eller mellanslag.".into());
        }
        let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = authority(auth).ok_or("Värdnamnet i adressen går inte att läsa.")?;
        let mut path = path.trim_end_matches('/').to_string();
        if path == "api" || path.ends_with("/api") {
            path.truncate(path.len() - 3);
            path = path.trim_end_matches('/').to_string();
        }
        if path.split('/').any(|s| s == "..") {
            return Err("Sökvägen i adressen får inte innehålla \"..\".".into());
        }
        Ok(Base {
            https,
            host,
            port: port.unwrap_or(if https { 443 } else { 80 }),
            path: if path.is_empty() { path } else { format!("/{path}") },
        })
    }

    fn host_text(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `https://värd[:port]`.
    pub fn origin(&self) -> String {
        let default = if self.https { 443 } else { 80 };
        let port = if self.port == default {
            String::new()
        } else {
            format!(":{}", self.port)
        };
        format!(
            "{}://{}{port}",
            if self.https { "https" } else { "http" },
            self.host_text()
        )
    }

    /// Hela adressen i fast form. Token sparas under den.
    pub fn canonical(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    /// Den egna datorn eller ett hem- eller kontorsnät: då går anropen inte
    /// genom en proxy.
    fn near(&self) -> bool {
        crate::assistant::providers::is_near(&self.host)
    }
}

/// Sökvägen och frågan i en `next`-länk, om den går till samma värd.
fn next_page(base: &Base, next: &str) -> Result<String, String> {
    let bad = || "NetBox gav en länk till nästa sida som inte går att följa.".to_string();
    let rest = next.split_once("://").map(|(_, r)| r).ok_or_else(bad)?;
    let at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(at);
    let (host, _) = authority(auth).ok_or_else(bad)?;
    if host != base.host {
        return Err(format!(
            "NetBox hänvisar till en annan värd ({host}) för nästa sida. Token skickas inte dit. \
             Rätta ALLOWED_HOSTS eller proxyn framför NetBox, eller ange den adressen."
        ));
    }
    // Schema och port tas från användarens adress, inte från länken.
    if !path.starts_with(&format!("{}/api/", base.path)) || path.contains('#') {
        return Err(bad());
    }
    Ok(path.to_string())
}

/// Koda ett värde i en frågesträng.
pub fn encode(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Post,
    Patch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    /// HTTP-status, 0 när inget svar kom.
    pub status: u16,
    pub text: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<Failure> for String {
    fn from(f: Failure) -> String {
        f.text
    }
}

fn failure(text: impl Into<String>) -> Failure {
    Failure {
        status: 0,
        text: text.into(),
    }
}

pub struct Client {
    base: Base,
    token: String,
    agent: ureq::Agent,
    version: (u32, u32),
    version_text: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Client({})", self.base.canonical())
    }
}

/// `4.2.9` eller `4.2.9-Docker-3.2.0`.
fn version_of(text: &str) -> Option<(u32, u32)> {
    let mut parts = text.split(['.', '-']);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

fn agent(base: &Base) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        // Datorns certifikat (och SSL_CERT_FILE), inte en inbyggd lista.
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let mut config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        // Token får inte följa med till en annan adress.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(60)));
    // Utan TLS skulle en proxy se token.
    if !base.https || base.near() {
        config = config.proxy(None);
    }
    config.build().into()
}

/// Det som NetBox sa om varför, utan token och styrtecken.
fn said(body: &[u8], token: &str) -> String {
    let text = match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                let v = match v {
                    Value::String(s) => s.clone(),
                    Value::Array(a) => a
                        .iter()
                        .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                        .collect::<Vec<_>>()
                        .join(" "),
                    other => other.to_string(),
                };
                if k == "detail" { v } else { format!("{k}: {v}") }
            })
            .collect::<Vec<_>>()
            .join("; "),
        Ok(other) => other.to_string(),
        Err(_) => {
            let t = String::from_utf8_lossy(body);
            // En webbsida säger inget att läsa.
            if t.trim_start().starts_with('<') {
                String::new()
            } else {
                t.trim().to_string()
            }
        }
    };
    let text = if token.is_empty() {
        text
    } else {
        text.replace(token, "[token]")
    };
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn refusal(status: u16, body: &[u8], token: &str, location: &str) -> Failure {
    let why = match status {
        400 => "NetBox godtog inte uppgifterna",
        401 => "Token godtogs inte",
        403 => "Token godtogs inte eller saknar behörighet",
        404 => "Sidan finns inte; kontrollera adressen (och att den går till NetBox)",
        405 => "Adressen tar inte emot det här anropet",
        429 => "NetBox säger att det är för många anrop; försök om en stund",
        300..=399 => "Adressen skickar vidare till en annan; skriv den rätta adressen",
        500..=599 => "NetBox har problem just nu",
        _ => "NetBox sa nej",
    };
    let mut detail = said(body, token);
    if (300..400).contains(&status) && !location.is_empty() {
        detail = location
            .replace(token, "[token]")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
    }
    Failure {
        status,
        text: if detail.is_empty() {
            format!("{why} ({status}).")
        } else {
            format!("{why} ({status}): {detail}")
        },
    }
}

impl Client {
    /// Kontrollerar adressen och token och läser av versionen. `http://` kräver
    /// att användaren valt det (`allow_http`).
    pub fn connect(base: Base, token: &str, allow_http: bool) -> Result<Client, Failure> {
        if !base.https && !allow_http {
            return Err(failure(
                "Adressen börjar med http://, så token går i klartext över nätet. \
                 Välj det uttryckligen, eller använd https://.",
            ));
        }
        let token = token.trim().to_string();
        if token.is_empty() || token.chars().any(|c| !c.is_ascii_graphic()) {
            return Err(failure("Token saknas eller innehåller konstiga tecken."));
        }
        let mut client = Client {
            agent: agent(&base),
            base,
            token,
            version: (0, 0),
            version_text: String::new(),
        };
        let status = client.get("/api/status/")?;
        let text = status["netbox-version"]
            .as_str()
            .ok_or_else(|| failure("Svaret ser inte ut att komma från NetBox. Kontrollera adressen."))?;
        let text: String = text.chars().filter(|c| !c.is_control()).take(40).collect();
        client.version = match version_of(&text) {
            Some(v @ (3, 7..)) | Some(v @ (4, _)) => v,
            _ => {
                return Err(failure(format!(
                    "Okänd version av NetBox ({text}). Nätlabb kan 3.7 och 4.x."
                )));
            }
        };
        client.version_text = text;
        // `status` kan vara öppen för alla: prova att token godtas.
        client.get("/api/dcim/sites/?limit=1")?;
        Ok(client)
    }

    pub fn base(&self) -> &Base {
        &self.base
    }

    pub fn version(&self) -> &str {
        &self.version_text
    }

    /// Från 4.2 hör ett prefix till `scope_type`/`scope_id`, före det till `site`.
    pub fn scoped(&self) -> bool {
        self.version >= (4, 2)
    }

    fn authorization(&self) -> String {
        // Token av version 2 (NetBox 4.5 och senare) börjar med `nbt_`.
        if self.token.starts_with("nbt_") {
            format!("Bearer {}", self.token)
        } else {
            format!("Token {}", self.token)
        }
    }

    fn transport(&self, e: &ureq::Error) -> Failure {
        let text = e.to_string().replace(&self.token, "[token]");
        let low = text.to_lowercase();
        let origin = self.base.origin();
        failure(
            if low.contains("certificate") || low.contains("tls") || low.contains("handshake") {
                format!(
                    "Säker anslutning (TLS) till {origin} gick inte: {text}. Ett eget certifikat \
                     måste finnas i datorns certifikatlager (eller i SSL_CERT_FILE)."
                )
            } else if matches!(e, ureq::Error::Timeout(_)) {
                format!("{origin} svarade inte i tid.")
            } else {
                format!("Kunde inte nå {origin} ({text}). Kontrollera nätet och adressen.")
            },
        )
    }

    fn finish(
        &self,
        response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<Value, Failure> {
        let mut response = response.map_err(|e| self.transport(&e))?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => failure("Svaret från NetBox är för stort."),
                e => self.transport(&e),
            })?;
        if !(200..300).contains(&status) {
            return Err(refusal(status, &body, &self.token, &location));
        }
        serde_json::from_slice(&body).map_err(|_| Failure {
            status,
            text: "Svaret är inte JSON. Kontrollera att adressen går till NetBox.".into(),
        })
    }

    /// Ett GET av `/api/...` under adressen.
    pub fn get(&self, path: &str) -> Result<Value, Failure> {
        self.get_at(&format!("{}{path}", self.base.path))
    }

    fn get_at(&self, full_path: &str) -> Result<Value, Failure> {
        let response = self
            .agent
            .get(format!("{}{full_path}", self.base.origin()))
            .header("Authorization", self.authorization())
            .header("Accept", "application/json")
            .call();
        self.finish(response)
    }

    /// Alla rader i en lista, sida för sida.
    pub fn list(&self, path: &str) -> Result<Vec<Value>, Failure> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut next = format!("{}{path}{sep}limit={PAGE}", self.base.path);
        let mut rows = Vec::new();
        for _ in 0..MAX_PAGES {
            let mut page = self.get_at(&next)?;
            let Some(results) = page["results"].as_array_mut() else {
                return Err(failure("Svaret har inte NetBox form (ingen \"results\"-lista)."));
            };
            rows.append(results);
            if rows.len() > MAX_ROWS {
                return Err(failure(format!(
                    "Mer än {MAX_ROWS} rader i NetBox. Välj en mindre site eller ett mindre prefix."
                )));
            }
            match page["next"].as_str() {
                Some(link) => next = next_page(&self.base, link).map_err(failure)?,
                None => return Ok(rows),
            }
        }
        Err(failure("NetBox svarade med för många sidor."))
    }

    pub fn send(&self, method: Method, path: &str, body: &Value) -> Result<Value, Failure> {
        let url = format!("{}{}{path}", self.base.origin(), self.base.path);
        let request = match method {
            Method::Post => self.agent.post(url),
            Method::Patch => self.agent.patch(url),
        };
        let response = request
            .header("Authorization", self.authorization())
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .send(body.to_string());
        self.finish(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresser() {
        let b = Base::parse(" https://NetBox.Exempel.se/ ").unwrap();
        assert_eq!(b.canonical(), "https://netbox.exempel.se");
        let b = Base::parse("http://10.0.0.5:8000/netbox/api/").unwrap();
        assert_eq!(b.canonical(), "http://10.0.0.5:8000/netbox");
        assert!(!b.https && b.near());
        let b = Base::parse("https://[fd00::1]:443").unwrap();
        assert_eq!(b.canonical(), "https://[fd00::1]");
        for bad in [
            "netbox.exempel.se",
            "ftp://x",
            "https://",
            "https://user:pw@x",
            "https://x/?a=1",
            "https://x y",
            "https://x:0",
            "https://x/a/../b",
        ] {
            assert!(Base::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nasta_sida() {
        let b = Base::parse("https://nb.exempel.se/nb").unwrap();
        // Fel schema och port från en proxy: användarens adress gäller.
        assert_eq!(
            next_page(&b, "http://NB.exempel.se:8001/nb/api/dcim/sites/?offset=2").unwrap(),
            "/nb/api/dcim/sites/?offset=2"
        );
        for bad in [
            "https://ond.exempel.se/nb/api/dcim/sites/",
            "https://nb.exempel.se@ond.exempel.se/nb/api/x",
            "https://nb.exempel.se.ond.se/nb/api/x",
            "https://nb.exempel.se/annat/",
            "/nb/api/x",
        ] {
            assert!(next_page(&b, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn versioner() {
        assert_eq!(version_of("4.2.9-Docker-3.2.0"), Some((4, 2)));
        assert_eq!(version_of("3.7.8"), Some((3, 7)));
        assert_eq!(version_of("fel"), None);
    }

    #[test]
    fn http_kraver_val_och_token_visas_inte() {
        let b = Base::parse("http://127.0.0.1:9").unwrap();
        let e = Client::connect(b.clone(), "hemligtoken", false).unwrap_err();
        assert!(e.text.contains("klartext") && !e.text.contains("hemligtoken"));
        let e = Client::connect(b, "hemligtoken", true).unwrap_err();
        assert!(!e.text.contains("hemligtoken"), "{e}");
    }

    #[test]
    fn svaret_far_inte_skriva_ut_token() {
        let f = refusal(403, br#"{"detail":"Bad token abc123"}"#, "abc123", "");
        assert!(!f.text.contains("abc123"), "{f}");
    }
}
