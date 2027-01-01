//! Skyddade labbfiler: hela labbet krypteras med ett lösenord (Argon2id och
//! XChaCha20-Poly1305), och allt som skrivs med hemligheter får rättigheten 0600.
//!
//! Filen är ett litet JSON-hölje. Nyckeln `nodes` är en text i stället för en
//! lista, så att äldre Nätlabb nekar filen med den texten i felet, i stället för
//! att öppna ett tomt labb och skriva över det. Höljets huvud är autentiserat,
//! och salt och nonce är nya vid varje sparning.
//!
//! Vilka filer som är upplåsta hålls i minnet per sökväg, så att allt som läser
//! och skriver labbfiler (`Topology::load` och `save`) fungerar likadant.
//! Lösenordet skrivs aldrig till disk, logg, argv eller miljön.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use anyhow::{Context, Result, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::assistant::mask;
use crate::model::Topology;

pub mod cli;

/// Nyckeln som gör en fil till ett hölje.
const MARK: &str = "natlabb_krypterad";
const FORMAT: u32 = 1;
const KDF: &str = "argon2id";
const CIPHER: &str = "xchacha20poly1305";
/// Står i `nodes`, och därmed i felet från en äldre Nätlabb.
const OLD_READER: &str =
    "Filen är skyddad med lösenord. Öppna den med Nätlabb 0.15 eller nyare (Arkiv, Öppna).";

/// Kostnaden när vi skriver: 64 MiB, tre varv, en tråd.
const M_COST: u32 = 64 * 1024;
const T_COST: u32 = 3;
const P_COST: u32 = 1;
/// Taken för en fil vi läser: den får inte kunna äta minne eller tid.
const MAX_M_COST: u32 = 256 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 4;
/// Största labbfil som läses, skyddad eller inte.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Ett lösenord i minnet. Nollställs när det släpps och skrivs aldrig ut.
#[derive(Clone)]
pub struct Password(Zeroizing<String>);

impl Password {
    pub fn new(s: impl Into<String>) -> Result<Password> {
        let s = Zeroizing::new(s.into());
        if s.is_empty() {
            bail!("Lösenordet får inte vara tomt.");
        }
        if s.len() > 1024 {
            bail!("Lösenordet är för långt.");
        }
        Ok(Password(s))
    }

    fn bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn same(&self, other: &str) -> bool {
        *self.0 == other
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Filen är skyddad och vi har inget lösenord.
    Locked,
    /// Fel lösenord, eller ändrad fil: det går inte att skilja på.
    Wrong,
    /// Skyddat med ett format vi inte kan.
    Unknown,
    /// Orimliga värden för nyckelhärledningen.
    Costly,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Locked => "Filen är skyddad med lösenord. Ange --losenordsfil FIL (eller - för stdin).",
            Error::Wrong => "Fel lösenord eller skadad fil.",
            Error::Unknown => "Filen är skyddad på ett sätt som den här versionen inte kan läsa.",
            Error::Costly => "Filens skydd kräver orimligt mycket minne eller tid, så den öppnas inte.",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    natlabb_krypterad: u32,
    nodes: String,
    kdf: Kdf,
    cipher: String,
    nonce: String,
    data: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kdf {
    namn: String,
    m: u32,
    t: u32,
    p: u32,
    salt: String,
}

impl Envelope {
    /// Huvudet så som det autentiseras: allt utom själva innehållet.
    fn aad(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            self.natlabb_krypterad,
            &self.nodes,
            &self.kdf,
            &self.cipher,
            &self.nonce,
        ))
        .unwrap_or_default()
    }
}

fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[usize::from(x >> 4)] as char);
        s.push(D[usize::from(x & 15)] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| Some(digit(c[0])? << 4 | digit(c[1])?))
        .collect()
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("datorn gav inga slumptal"))?;
    Ok(b)
}

fn derive(pw: &Password, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    // Taken prövas innan något minne begärs.
    if kdf.m > MAX_M_COST || !(1..=MAX_T_COST).contains(&kdf.t) || !(1..=MAX_P_COST).contains(&kdf.p) {
        return Err(Error::Costly.into());
    }
    let salt = unhex(&kdf.salt)
        .filter(|s| (8..=64).contains(&s.len()))
        .ok_or(Error::Wrong)?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|_| Error::Wrong)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pw.bytes(), &salt, key.as_mut_slice())
        .map_err(|e| anyhow::anyhow!("nyckeln kunde inte räknas ut: {e}"))?;
    Ok(key)
}

/// Krypterar `plain` till ett hölje, med nytt salt och ny nonce.
pub fn seal(plain: &[u8], pw: &Password) -> Result<String> {
    if plain.len() as u64 > MAX_FILE / 2 - 4096 {
        bail!("Labbet är för stort för att skyddas.");
    }
    let nonce: [u8; 24] = random()?;
    let mut env = Envelope {
        natlabb_krypterad: FORMAT,
        nodes: OLD_READER.into(),
        kdf: Kdf {
            namn: KDF.into(),
            m: M_COST,
            t: T_COST,
            p: P_COST,
            salt: hex(&random::<16>()?),
        },
        cipher: CIPHER.into(),
        nonce: hex(&nonce),
        data: String::new(),
    };
    let key = derive(pw, &env.kdf)?;
    let aad = env.aad();
    let data = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| anyhow::anyhow!("fel nyckellängd"))?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("krypteringen misslyckades"))?;
    env.data = hex(&data);
    Ok(serde_json::to_string_pretty(&env)? + "\n")
}

/// Innehållet i ett hölje. Skräp ger fel, aldrig panik.
pub fn open(envelope: &[u8], pw: &Password) -> Result<Zeroizing<Vec<u8>>> {
    #[derive(Deserialize)]
    struct Version {
        natlabb_krypterad: u64,
    }
    let v: Version = serde_json::from_slice(envelope).map_err(|_| Error::Wrong)?;
    if v.natlabb_krypterad != u64::from(FORMAT) {
        return Err(Error::Unknown.into());
    }
    let env: Envelope = serde_json::from_slice(envelope).map_err(|_| Error::Wrong)?;
    if env.kdf.namn != KDF || env.cipher != CIPHER {
        return Err(Error::Unknown.into());
    }
    let nonce: [u8; 24] = unhex(&env.nonce)
        .and_then(|n| n.try_into().ok())
        .ok_or(Error::Wrong)?;
    let data = unhex(&env.data).ok_or(Error::Wrong)?;
    let key = derive(pw, &env.kdf)?;
    let aad = env.aad();
    let plain = XChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| Error::Wrong)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &data,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Wrong)?;
    Ok(Zeroizing::new(plain))
}

/// Är det här ett hölje? Även ett avhugget eller ändrat räknas, så att det
/// aldrig skrivs över med klartext av misstag.
pub fn is_envelope(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(200)];
    let start = head.iter().position(|c| !c.is_ascii_whitespace());
    let rest = start.map_or(&head[..0], |i| &head[i..]);
    if let Some(inner) = rest.strip_prefix(b"{") {
        let skip = inner.iter().position(|c| !c.is_ascii_whitespace());
        let key = skip.map_or(&inner[..0], |i| &inner[i..]);
        if key.starts_with(format!("\"{MARK}\"").as_bytes()) {
            return true;
        }
    }
    // Omskrivet av något annat verktyg, med nycklarna i annan ordning.
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        natlabb_krypterad: Option<serde::de::IgnoredAny>,
    }
    bytes.windows(MARK.len()).any(|w| w == MARK.as_bytes())
        && serde_json::from_slice::<Probe>(bytes).is_ok_and(|p| p.natlabb_krypterad.is_some())
}

/// Läser en fil med ett tak för storleken.
pub fn read_limited(path: &Path) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut out)?;
    if out.len() as u64 > MAX_FILE {
        bail!("{} är för stor.", path.display());
    }
    Ok(out)
}

/// Är filen på disk skyddad? En fil som saknas eller inte går att läsa är det inte.
pub fn file_is_protected(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file()) && read_limited(path).is_ok_and(|b| is_envelope(&b))
}

// ---------------------------------------------------------------- lösenorden i minnet

static KEYS: LazyLock<Mutex<HashMap<PathBuf, Password>>> = LazyLock::new(Default::default);

type Source = Box<dyn FnMut(&Path) -> Result<Password> + Send>;

/// Varifrån kommandoraden får lösenord (frågan i terminalen eller en fil).
static SOURCE: Mutex<Option<Source>> = Mutex::new(None);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn key_of(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        match (std::fs::canonicalize(dir), path.file_name()) {
            (Ok(d), Some(n)) => d.join(n),
            _ => path.to_path_buf(),
        }
    })
}

pub fn remember(path: &Path, pw: &Password) {
    lock(&KEYS).insert(key_of(path), pw.clone());
}

pub fn forget(path: &Path) {
    lock(&KEYS).remove(&key_of(path));
}

pub fn key_for(path: &Path) -> Option<Password> {
    lock(&KEYS).get(&key_of(path)).cloned()
}

pub fn set_source(f: impl FnMut(&Path) -> Result<Password> + Send + 'static) {
    *lock(&SOURCE) = Some(Box::new(f));
}

/// Lösenordet ur källan, om det finns någon.
fn ask(path: &Path) -> Result<Password> {
    match lock(&SOURCE).as_mut() {
        Some(f) => f(path),
        None => Err(Error::Locked.into()),
    }
}

/// Öppnar ett hölje som hör till labbfilen `lab` (labbet självt eller en bild
/// bredvid): det sparade lösenordet först, annars källan.
pub fn open_for(lab: &Path, envelope: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(pw) = key_for(lab) {
        match open(envelope, &pw) {
            Err(e) if e.downcast_ref() == Some(&Error::Wrong) && lock(&SOURCE).is_some() => {}
            r => return r,
        }
    }
    let pw = ask(lab)?;
    let plain = open(envelope, &pw)?;
    remember(lab, &pw);
    Ok(plain)
}

// ---------------------------------------------------------------- labbfilen

fn parse(plain: &[u8]) -> Result<Topology> {
    let s = std::str::from_utf8(plain).context("filen är inte text")?;
    Topology::from_json(s)
}

/// Läser en labbfil, skyddad eller inte.
pub fn load(path: &Path) -> Result<Topology> {
    let bytes = read_limited(path)?;
    if is_envelope(&bytes) {
        parse(&open_for(path, &bytes)?)
    } else {
        // Skyddet är borttaget sedan sist: lösenordet gäller inte längre.
        forget(path);
        parse(&bytes)
    }
}

/// Läser en skyddad labbfil med just det här lösenordet, och minns det.
pub fn unlock(path: &Path, pw: &Password) -> Result<Topology> {
    let t = parse(&open(&read_limited(path)?, pw)?)?;
    remember(path, pw);
    Ok(t)
}

/// Har ritningen egna lösenord eller nycklar?
pub fn has_secrets(t: &Topology) -> bool {
    mask::own_passwords(t) > 0
}

/// Ritningen som den ska stå i en fil: klartext eller hölje.
fn encode(t: &Topology, pw: Option<&Password>) -> Result<String> {
    let json = Zeroizing::new(t.to_json()?);
    match pw {
        Some(pw) => seal(json.as_bytes(), pw),
        None => Ok(json.to_string()),
    }
}

/// Skriver labbfilen, krypterad med `pw` eller i klartext.
pub fn save(path: &Path, t: &Topology, pw: Option<&Password>) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }
    let text = encode(t, pw)?;
    write_file(path, text.as_bytes(), pw.is_some() || has_secrets(t))?;
    match pw {
        Some(pw) => remember(path, pw),
        None => forget(path),
    }
    Ok(())
}

/// [`Topology::save`]: som filen redan är. En skyddad fil utan känt lösenord
/// skrivs aldrig över med klartext.
pub fn save_as_is(path: &Path, t: &Topology) -> Result<()> {
    let pw = key_for(path);
    if pw.is_none() && file_is_protected(path) {
        bail!(
            "{} är skyddad med lösenord och skrivs inte över med klartext.",
            path.display()
        );
    }
    save(path, t, pw.as_ref())
}

/// Skriver en ny labbfil, aldrig över en befintlig.
pub fn create(path: &Path, t: &Topology) -> Result<()> {
    create_new(path, t.to_json()?.as_bytes(), has_secrets(t))
        .with_context(|| format!("kunde inte skapa {}", path.display()))
}

/// Som [`create`], men en ritning ur en skyddad fil får samma skydd i den nya.
pub fn create_like(source: &Path, path: &Path, t: &Topology) -> Result<()> {
    let Some(pw) = key_for(source) else {
        return create(path, t);
    };
    create_new(path, encode(t, Some(&pw))?.as_bytes(), true)
        .with_context(|| format!("kunde inte skapa {}", path.display()))?;
    remember(path, &pw);
    Ok(())
}

// ---------------------------------------------------------------- filer

/// Körs vi med sudo får en ny fil den som körde sudo som ägare, så att en fil
/// med 0600 går att läsa efteråt.
fn give_to_sudo_user(f: &std::fs::File) {
    // SAFETY: geteuid har inga förutsättningar.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
    if let Some(uid) = id("SUDO_UID") {
        let _ = std::os::unix::fs::fchown(f, Some(uid), id("SUDO_GID"));
    }
}

fn open_new(path: &Path, secret: bool) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if secret { 0o600 } else { 0o666 })
        .open(path)
}

/// Skriver en ny fil (finns den redan är det ett fel); 0600 om den har hemligheter.
pub fn create_new(path: &Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    let mut f = open_new(path, secret)?;
    give_to_sudo_user(&f);
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    if r.is_err() {
        let _ = std::fs::remove_file(path);
    }
    r
}

/// Skriver filen så att ett avbrott aldrig förstör den: en tillfällig fil i samma
/// katalog, fsync och rename. En befintlig fil behåller ägare och rättigheter; en
/// ny får 0600 om den har hemligheter. En symbolisk länk följs.
pub fn write_file(path: &Path, bytes: &[u8], secret: bool) -> std::io::Result<()> {
    let target = match std::fs::canonicalize(path) {
        Ok(p) => p,
        // Länken pekar på något som inte finns än.
        Err(_) => match std::fs::read_link(path) {
            Ok(to) => path.parent().map_or(to.clone(), |d| d.join(&to)),
            Err(_) => path.to_path_buf(),
        },
    };
    let old = std::fs::metadata(&target).ok();
    if let Some(m) = &old {
        // Rör och enheter (t.ex. /dev/stdout) går inte att byta ut.
        if !m.is_file() {
            return std::fs::write(&target, bytes);
        }
        // En skrivskyddad fil nekas som förut.
        std::fs::OpenOptions::new().write(true).open(&target)?;
    }
    let dir = match target.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?
        .to_string_lossy()
        .into_owned();
    let id = random::<6>().map_err(std::io::Error::other)?;
    let short: String = name.chars().take(40).collect();
    let tmp = dir.join(format!(".{short}.{}.tmp", hex(&id)));
    let write = || -> std::io::Result<()> {
        let mut f = open_new(&tmp, secret || old.is_some())?;
        f.write_all(bytes)?;
        match &old {
            Some(m) => {
                let _ = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()));
                f.set_permissions(m.permissions())?;
            }
            None => give_to_sudo_user(&f),
        }
        f.sync_all()?;
        std::fs::rename(&tmp, &target)
    };
    let r = write();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    } else if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    r
}

// ---------------------------------------------------------------- utan hemligheter

/// Fält som namnger saker. Att stryka i dem skulle förstöra ritningen.
const NAMES: [&str; 12] = [
    "name",
    "user",
    "username",
    "identity",
    "iface",
    "kind",
    "engine",
    "appliance",
    "mode",
    "ssid",
    "database",
    "db_user",
];

fn scrub(v: &mut serde_json::Value, key: &str, secrets: &[String]) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            // Nycklar och certifikat inklistrade i fri text.
            if s.contains("-----BEGIN") {
                s.clear();
            } else if !NAMES.contains(&key) {
                for x in secrets {
                    if s.contains(x.as_str()) {
                        *s = s.replace(x.as_str(), "");
                    }
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| scrub(x, key, secrets)),
        Value::Object(o) => o.iter_mut().for_each(|(k, x)| scrub(x, k, secrets)),
        _ => {}
    }
}

/// En kopia utan hemligheter, och de enheter som behöver nya lösenord.
pub fn without_secrets(t: &Topology) -> Result<(Topology, Vec<String>)> {
    let need = mask::with_passwords(t);
    // Längst först, så att en hemlighet inte lämnar en rest av en annan.
    let mut secrets = mask::secrets(t);
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    let mut out = t.clone();
    mask::clear(&mut out);
    let mut v = serde_json::to_value(&out)?;
    scrub(&mut v, "", &secrets);
    let out = serde_json::from_value(v)
        .context("ett lösenord är likadant som ett fast värde i ritningen; byt det först")?;
    Ok((out, need))
}

// ---------------------------------------------------------------- tester

#[cfg(test)]
mod tests;
