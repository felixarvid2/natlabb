//! Söker efter nya versioner bland releaserna på GitHub och installerar
//! `.deb`-paketet. Använder `curl` och `sha256sum`, som finns på Ubuntu,
//! så att programmet inte behöver ett eget TLS-bibliotek.
//!
//! Ett paket installeras bara om allt det här stämmer: nedladdningsadressen
//! ligger under `https://github.com/<REPO>/releases/download/`, releasen har en
//! `.sha256` som stämmer med filen, och paketets egna fält (`dpkg-deb -f`) har
//! rätt namn, version och arkitektur. Saknas kontrollsumman nekas installationen.
//! Finns `gh` kontrolleras också GitHubs proveniensintyg (`gh attestation
//! verify`); det är bara en upplysning om inte `NATLABB_REQUIRE_ATTESTATION=1`.

/// Repot vars releaser jämförs med.
pub const REPO: &str = "felixarvid2/natlabb";

/// Versionen som körs.
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    pub url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// Taggen, t.ex. `v0.2.0`.
    pub tag: String,
    /// Versionen utan `v`, t.ex. `0.2.0`.
    pub version: String,
    /// Releasens sida på GitHub.
    pub html_url: String,
    /// Releasens text (markdown).
    pub notes: String,
    /// `.deb`-filen för den här datorns arkitektur, om den finns.
    pub deb: Option<Asset>,
    /// Kontrollsumman `<deb>.sha256`, om den finns.
    pub sha256: Option<Asset>,
}

/// Adressprefixet alla nedladdningar måste börja med.
pub fn download_prefix() -> String {
    format!("https://github.com/{REPO}/releases/download/")
}

fn url_ok(url: &str) -> bool {
    url.strip_prefix(&download_prefix()).is_some_and(|rest| {
        !rest.is_empty()
            && !rest.contains("..")
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '~' | '%' | '/'))
    })
}

/// `natlabb_<version>_<arkitektur>.deb`, utan sökvägstecken.
fn deb_name_ok(name: &str) -> bool {
    name.strip_prefix("natlabb_")
        .and_then(|r| r.strip_suffix(".deb"))
        .and_then(|r| r.rsplit_once('_'))
        .is_some_and(|(v, a)| {
            v.starts_with(|c: char| c.is_ascii_digit())
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '~' | '-'))
                && !a.is_empty()
                && a.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

impl Release {
    /// Skälet till att Nätlabb inte installerar den här releasen själv, eller `None`.
    pub fn install_blocker(&self) -> Option<String> {
        let Some(deb) = &self.deb else {
            return Some(format!("Releasen har inget paket för {}.", deb_arch()));
        };
        let Some(sum) = &self.sha256 else {
            return Some(
                "Releasen saknar kontrollsumma (.sha256) för paketet, så Nätlabb installerar den inte själv."
                    .into(),
            );
        };
        if !deb_name_ok(&deb.name) {
            return Some(format!(
                "Paketets filnamn \"{}\" är ovanligt, så det installeras inte.",
                deb.name
            ));
        }
        for a in [deb, sum] {
            if !url_ok(&a.url) {
                return Some(format!(
                    "Nedladdningsadressen {} ligger inte under {}, så den används inte.",
                    a.url,
                    download_prefix()
                ));
            }
        }
        None
    }
}

/// Ett nedladdat paket som klarat alla kontroller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub path: std::path::PathBuf,
    /// Versionen enligt paketets egna fält (`dpkg-deb -f`).
    pub version: String,
    /// Adressen paketet hämtades från.
    pub url: String,
    /// SHA-256 (gemener) som kontrollerats mot releasens `.sha256`.
    pub sha256: String,
    /// `None` om `gh` inte kontrollerade proveniensen, annars skälet eller `Some("")` när den stämde.
    pub attestation: Attestation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    /// `gh attestation verify` godkände paketet.
    Verified,
    /// Inte kontrollerad (skälet på svenska).
    NotChecked(String),
}

impl Verified {
    /// Raden som visas medan paketet installeras.
    pub fn installing_text(&self) -> String {
        format!(
            "Installerar natlabb {} från {} (kontrollsumma SHA-256 verifierad{})",
            self.version,
            self.url,
            self.attestation_suffix()
        )
    }

    /// Raden som visas när det är installerat.
    pub fn installed_text(&self) -> String {
        format!(
            "Installerade natlabb {} från {} (kontrollsumma SHA-256 verifierad{})",
            self.version,
            self.url,
            self.attestation_suffix()
        )
    }

    fn attestation_suffix(&self) -> &'static str {
        match self.attestation {
            Attestation::Verified => ", proveniens verifierad med gh",
            Attestation::NotChecked(_) => "",
        }
    }
}

/// Debianarkitekturen för den här datorn.
pub fn deb_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".into(),
        "aarch64" => "arm64".into(),
        other => other.into(),
    }
}

/// Hämtar senaste releasen från GitHub. Miljövariabeln `NATLABB_FAKE_LATEST`
/// (för test) byter bara versionsnumret.
pub fn fetch_latest() -> anyhow::Result<Release> {
    let fake = std::env::var("NATLABB_FAKE_LATEST")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let real = fetch_real();
    match (fake, real) {
        (Some(v), r) => {
            let v = v.trim().trim_start_matches('v').to_string();
            let mut rel = r.unwrap_or_else(|_| Release {
                tag: String::new(),
                version: String::new(),
                html_url: format!("https://github.com/{REPO}/releases"),
                notes: "Testversion (NATLABB_FAKE_LATEST).".into(),
                deb: None,
                sha256: None,
            });
            rel.tag = format!("v{v}");
            rel.version = v;
            Ok(rel)
        }
        (None, r) => r,
    }
}

fn fetch_real() -> anyhow::Result<Release> {
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let out = std::process::Command::new("curl")
        .args([
            "-sSL",
            "--max-time",
            "10",
            "-w",
            "\n%{http_code}",
            "-H",
            "Accept: application/vnd.github+json",
            "-A",
        ])
        .arg(format!("natlabb/{CURRENT}"))
        .arg(&url)
        .output()
        .map_err(|e| anyhow::anyhow!("kunde inte köra curl: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("kunde inte nå GitHub: {}", err.trim());
    }
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code) = text.rsplit_once('\n').unwrap_or((&text, ""));
    match code.trim() {
        "200" => parse_release(body, &deb_arch()),
        "404" => anyhow::bail!("Inga releaser hittades"),
        c => anyhow::bail!("GitHub svarade med status {c}"),
    }
}

/// Tolkar svaret från GitHubs API och väljer `.deb` för `arch`.
pub fn parse_release(json: &str, arch: &str) -> anyhow::Result<Release> {
    let v: serde_json::Value = serde_json::from_str(json)?;
    let tag = v["tag_name"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("svaret saknar tag_name"))?
        .to_string();
    let assets: Vec<Asset> = v["assets"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    Some(Asset {
                        name: x["name"].as_str()?.to_string(),
                        url: x["browser_download_url"].as_str()?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let suffix = format!("_{arch}.deb");
    let deb = assets.iter().find(|a| a.name.ends_with(&suffix)).cloned();
    let sha256 = deb.as_ref().and_then(|d| {
        let want = format!("{}.sha256", d.name);
        assets.iter().find(|a| a.name == want).cloned()
    });
    Ok(Release {
        version: tag.trim_start_matches('v').to_string(),
        tag,
        html_url: v["html_url"].as_str().unwrap_or("").to_string(),
        notes: v["body"].as_str().unwrap_or("").to_string(),
        deb,
        sha256,
    })
}

fn version_parts(v: &str) -> Vec<u64> {
    let v = v.trim().trim_start_matches('v');
    let v = v.split(['-', '+']).next().unwrap_or("");
    v.split('.').map(|p| p.trim().parse().unwrap_or(0)).collect()
}

/// Är `latest` (t.ex. `v0.2.0` eller `0.2.0`) nyare än `current`?
pub fn is_newer(latest: &str, current: &str) -> bool {
    let (a, b) = (version_parts(latest), version_parts(current));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

fn curl_to(url: &str, file: &std::path::Path) -> anyhow::Result<()> {
    // Ta bort en gammal fil först så att curl aldrig skriver genom en länk.
    let _ = std::fs::remove_file(file);
    let out = std::process::Command::new("curl")
        .args([
            "-fL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "--max-filesize",
            "400000000",
            "-o",
        ])
        .arg(file)
        .arg(url)
        .output()
        .map_err(|e| anyhow::anyhow!("kunde inte köra curl: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(file);
        anyhow::bail!(
            "nedladdningen misslyckades: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// SHA-256 (64 gemener) av en fil, via `sha256sum`.
pub fn sha256_of(file: &std::path::Path) -> anyhow::Result<String> {
    let out = std::process::Command::new("sha256sum")
        .arg("--")
        .arg(file)
        .output()
        .map_err(|e| anyhow::anyhow!("kunde inte köra sha256sum: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let sum = text.split_whitespace().next().unwrap_or("").to_lowercase();
    if !out.status.success() || !is_sha256(&sum) {
        anyhow::bail!("sha256sum gav inget giltigt svar");
    }
    Ok(sum)
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Tolkar innehållet i `<deb>.sha256` (`<hex>  <filnamn>` eller bara `<hex>`).
pub fn parse_sha256_file(text: &str, deb_name: &str) -> anyhow::Result<String> {
    let mut words = text.split_whitespace();
    let hex = words.next().unwrap_or("").to_lowercase();
    if !is_sha256(&hex) {
        anyhow::bail!("kontrollsumman i .sha256-filen är inte ett giltigt SHA-256-värde");
    }
    if let Some(name) = words.next() {
        let name = name.trim_start_matches('*');
        let base = name.rsplit('/').next().unwrap_or(name);
        if base != deb_name {
            anyhow::bail!("kontrollsumman gäller {base}, inte {deb_name}");
        }
    }
    Ok(hex)
}

/// Fältet `field` ur paketets kontrollfil (`dpkg-deb -f FIL FÄLT`).
fn dpkg_field(file: &std::path::Path, field: &str) -> anyhow::Result<String> {
    let out = std::process::Command::new("dpkg-deb")
        .arg("-f")
        .arg("--")
        .arg(file)
        .arg(field)
        .output()
        .map_err(|e| anyhow::anyhow!("kunde inte köra dpkg-deb (behövs för att kontrollera paketet): {e}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "dpkg-deb kunde inte läsa paketet: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Frågar `gh` om GitHubs proveniensintyg för paketet. Fel om `NATLABB_REQUIRE_ATTESTATION=1`
/// och kontrollen inte gick igenom; annars bara en upplysning.
fn attest(file: &std::path::Path) -> anyhow::Result<Attestation> {
    let require = std::env::var("NATLABB_REQUIRE_ATTESTATION").is_ok_and(|v| v.trim() == "1");
    let gh =
        std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("gh").is_file()));
    let not = |why: String| -> anyhow::Result<Attestation> {
        if require {
            anyhow::bail!(
                "proveniensintyget kunde inte verifieras ({why}) och NATLABB_REQUIRE_ATTESTATION=1"
            );
        }
        Ok(Attestation::NotChecked(why))
    };
    if !gh {
        return not("gh finns inte".into());
    }
    let mut child = std::process::Command::new("gh")
        .args(["attestation", "verify"])
        .arg(file)
        .args(["--repo", REPO])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("kunde inte köra gh: {e}"))?;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        match child.try_wait()? {
            Some(st) if st.success() => return Ok(Attestation::Verified),
            Some(_) => {
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    use std::io::Read;
                    let _ = e.read_to_string(&mut err);
                }
                let first = err
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("gh avslutades med fel");
                return not(first.trim().chars().take(160).collect());
            }
            None if std::time::Instant::now() > end => {
                let _ = child.kill();
                let _ = child.wait();
                return not("gh svarade inte inom 60 sekunder".into());
            }
            None => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

/// Det `download` behöver av omvärlden; byts ut i testerna.
pub trait Net {
    fn fetch(&self, url: &str, file: &std::path::Path) -> anyhow::Result<()>;
    fn sha256(&self, file: &std::path::Path) -> anyhow::Result<String>;
    fn package_field(&self, file: &std::path::Path, field: &str) -> anyhow::Result<String>;
    fn attest(&self, file: &std::path::Path) -> anyhow::Result<Attestation>;
}

struct RealNet;

impl Net for RealNet {
    fn fetch(&self, url: &str, file: &std::path::Path) -> anyhow::Result<()> {
        curl_to(url, file)
    }
    fn sha256(&self, file: &std::path::Path) -> anyhow::Result<String> {
        sha256_of(file)
    }
    fn package_field(&self, file: &std::path::Path, field: &str) -> anyhow::Result<String> {
        dpkg_field(file, field)
    }
    fn attest(&self, file: &std::path::Path) -> anyhow::Result<Attestation> {
        attest(file)
    }
}

/// Laddar ner releasens `.deb` till `dir` och kontrollerar den. Fel (och filen
/// raderas) om kontrollsumman saknas eller inte stämmer, om paketets namn,
/// version eller arkitektur inte stämmer med releasen, eller om adressen inte
/// är en GitHub-release för det här projektet.
pub fn download_verified(rel: &Release, dir: &std::path::Path) -> anyhow::Result<Verified> {
    download_with(rel, dir, &RealNet)
}

/// Som `download_verified`, men ger bara filens sökväg.
pub fn download(rel: &Release, dir: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    Ok(download_verified(rel, dir)?.path)
}

pub fn download_with(rel: &Release, dir: &std::path::Path, net: &dyn Net) -> anyhow::Result<Verified> {
    if let Some(why) = rel.install_blocker() {
        anyhow::bail!("{why}");
    }
    let (deb, sum) = match (&rel.deb, &rel.sha256) {
        (Some(d), Some(s)) => (d, s),
        _ => anyhow::bail!("releasen saknar paket eller kontrollsumma"),
    };
    std::fs::create_dir_all(dir)?;
    let dir = dir.canonicalize()?;
    let file = dir.join(&deb.name);
    let sfile = dir.join(format!("{}.sha256", deb.name));
    let result = (|| {
        net.fetch(&sum.url, &sfile)?;
        let want = parse_sha256_file(&std::fs::read_to_string(&sfile)?, &deb.name)?;
        net.fetch(&deb.url, &file)?;
        let got = net.sha256(&file)?;
        if want != got {
            anyhow::bail!("kontrollsumman stämmer inte; paketet raderades");
        }
        let (pkg, ver, arch) = (
            net.package_field(&file, "Package")?,
            net.package_field(&file, "Version")?,
            net.package_field(&file, "Architecture")?,
        );
        if pkg != "natlabb" {
            anyhow::bail!("paketet heter \"{pkg}\", inte natlabb; det raderades");
        }
        if ver != rel.version {
            anyhow::bail!(
                "paketets version är {ver} men releasen är {} ({}); paketet raderades",
                rel.version,
                rel.tag
            );
        }
        if arch != deb_arch() && arch != "all" {
            anyhow::bail!("paketet är byggt för {arch}, inte {}; det raderades", deb_arch());
        }
        let attestation = net.attest(&file)?;
        Ok(Verified {
            path: file.clone(),
            version: ver,
            url: deb.url.clone(),
            sha256: got,
            attestation,
        })
    })();
    let _ = std::fs::remove_file(&sfile);
    if result.is_err() {
        let _ = std::fs::remove_file(&file);
    }
    result
}

/// Kommandot (körs som root) som installerar en nedladdad `.deb`.
pub fn install_argv(deb: &std::path::Path) -> Vec<String> {
    let mut p = deb.display().to_string();
    if !p.starts_with('/') && !p.starts_with("./") {
        p = format!("./{p}");
    }
    ["apt-get", "install", "-y", "--allow-downgrades"]
        .iter()
        .map(|s| s.to_string())
        .chain([p])
        .collect()
}

/// Kör programmet från ett installerat paket (`/usr/bin/natlabb`)? Bara då
/// erbjuds installation; annars en länk till releasen.
pub fn installed_from_package() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let s = exe.display().to_string();
    let s = s.strip_suffix(" (deleted)").unwrap_or(&s);
    std::fs::canonicalize(s)
        .map(|p| p == std::path::Path::new("/usr/bin/natlabb"))
        .unwrap_or(s == "/usr/bin/natlabb")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "tag_name": "v0.2.0",
      "html_url": "https://github.com/felixarvid2/natlabb/releases/tag/v0.2.0",
      "body": "Nyheter\n- något",
      "assets": [
        {"name": "natlabb_0.2.0_arm64.deb", "browser_download_url": "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/natlabb_0.2.0_arm64.deb"},
        {"name": "natlabb_0.2.0_amd64.deb", "browser_download_url": "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/natlabb_0.2.0_amd64.deb"},
        {"name": "natlabb_0.2.0_amd64.deb.sha256", "browser_download_url": "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/natlabb_0.2.0_amd64.deb.sha256"}
      ]
    }"#;

    #[test]
    fn newer_table() {
        for (l, c, want) in [
            ("0.10.0", "0.9.9", true),
            ("v0.2.0", "0.1.0", true),
            ("0.1.0", "0.1.0", false),
            ("0.1.0", "0.2.0", false),
            ("1.0", "0.9.9", true),
            ("0.2.0-rc1", "0.1.0", true),
            ("0.1.0-rc1", "0.1.0", false),
            ("0.1.1", "0.1", true),
        ] {
            assert_eq!(is_newer(l, c), want, "{l} vs {c}");
        }
    }

    #[test]
    fn picks_asset_for_arch() {
        let r = parse_release(SAMPLE, "amd64").unwrap();
        assert_eq!(r.version, "0.2.0");
        assert_eq!(r.tag, "v0.2.0");
        assert!(r.deb.as_ref().unwrap().url.ends_with("/natlabb_0.2.0_amd64.deb"));
        assert!(
            r.sha256
                .as_ref()
                .unwrap()
                .url
                .ends_with("/natlabb_0.2.0_amd64.deb.sha256")
        );
        assert_eq!(r.install_blocker(), None);
        assert!(r.notes.starts_with("Nyheter"));
        let r = parse_release(SAMPLE, "arm64").unwrap();
        assert!(r.deb.as_ref().unwrap().url.ends_with("arm64.deb"));
        assert!(r.sha256.is_none());
        assert!(r.install_blocker().unwrap().contains("saknar kontrollsumma"));
        assert!(parse_release(SAMPLE, "riscv64").unwrap().deb.is_none());
        assert!(parse_release("{}", "amd64").is_err());
    }

    #[test]
    fn install_command() {
        let a = install_argv(std::path::Path::new("/home/u/.cache/natlabb/n.deb"));
        assert_eq!(
            a,
            [
                "apt-get",
                "install",
                "-y",
                "--allow-downgrades",
                "/home/u/.cache/natlabb/n.deb"
            ]
        );
        assert_eq!(
            install_argv(std::path::Path::new("n.deb")).last().unwrap(),
            "./n.deb"
        );
    }

    // ---- säkerhetskontroller

    use std::cell::RefCell;

    /// En låtsasvärld: filer och fält styrs av testet.
    struct FakeNet {
        deb_bytes: String,
        sum_text: String,
        sha_of_deb: String,
        pkg: &'static str,
        version: &'static str,
        arch: String,
        att: Attestation,
        fetched: RefCell<Vec<String>>,
    }

    const HEX_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    impl FakeNet {
        fn good() -> FakeNet {
            FakeNet {
                deb_bytes: "deb".into(),
                sum_text: format!("{HEX_A}  natlabb_0.2.0_amd64.deb\n"),
                sha_of_deb: HEX_A.into(),
                pkg: "natlabb",
                version: "0.2.0",
                arch: deb_arch(),
                att: Attestation::NotChecked("gh finns inte".into()),
                fetched: RefCell::new(Vec::new()),
            }
        }
    }

    impl Net for FakeNet {
        fn fetch(&self, url: &str, file: &std::path::Path) -> anyhow::Result<()> {
            self.fetched.borrow_mut().push(url.to_string());
            let text = if url.ends_with(".sha256") {
                &self.sum_text
            } else {
                &self.deb_bytes
            };
            std::fs::write(file, text)?;
            Ok(())
        }
        fn sha256(&self, _: &std::path::Path) -> anyhow::Result<String> {
            Ok(self.sha_of_deb.clone())
        }
        fn package_field(&self, _: &std::path::Path, f: &str) -> anyhow::Result<String> {
            Ok(match f {
                "Package" => self.pkg.into(),
                "Version" => self.version.into(),
                _ => self.arch.clone(),
            })
        }
        fn attest(&self, _: &std::path::Path) -> anyhow::Result<Attestation> {
            Ok(self.att.clone())
        }
    }

    fn rel() -> Release {
        parse_release(SAMPLE, "amd64").unwrap()
    }

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("natlabb-upd-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn good_download_is_verified_and_described() {
        let d = tmp("good");
        let net = FakeNet::good();
        let v = download_with(&rel(), &d, &net).unwrap();
        assert!(v.path.is_file() && v.path.ends_with("natlabb_0.2.0_amd64.deb"));
        assert_eq!(v.sha256, HEX_A);
        assert_eq!(
            v.installing_text(),
            "Installerar natlabb 0.2.0 från https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/natlabb_0.2.0_amd64.deb (kontrollsumma SHA-256 verifierad)"
        );
        assert!(
            v.installed_text()
                .starts_with("Installerade natlabb 0.2.0 från https://github.com/")
        );
        // Sumfilen städas bort, paketet ligger kvar.
        assert!(!d.join("natlabb_0.2.0_amd64.deb.sha256").exists());
        let mut v2 = v.clone();
        v2.attestation = Attestation::Verified;
        assert!(
            v2.installing_text()
                .ends_with("verifierad, proveniens verifierad med gh)")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_checksum_refuses_install() {
        let mut r = rel();
        r.sha256 = None;
        assert!(r.install_blocker().unwrap().contains("kontrollsumma"));
        let d = tmp("nosum");
        let net = FakeNet::good();
        let e = download_with(&r, &d, &net).unwrap_err().to_string();
        assert!(e.contains("kontrollsumma"), "{e}");
        assert!(
            net.fetched.borrow().is_empty(),
            "inget ska laddas ner utan kontrollsumma"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn wrong_checksum_deletes_the_file() {
        let d = tmp("badsum");
        let mut net = FakeNet::good();
        net.sha_of_deb = HEX_B.into();
        let e = download_with(&rel(), &d, &net).unwrap_err().to_string();
        assert!(e.contains("kontrollsumman stämmer inte"), "{e}");
        assert!(!d.canonicalize().unwrap().join("natlabb_0.2.0_amd64.deb").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn malformed_checksum_files_are_refused() {
        for bad in [
            "",
            "tom",
            "zz",
            &"a".repeat(63),
            &format!("{HEX_A} annan.deb"),
            &format!("{HEX_A}x"),
        ] {
            assert!(
                parse_sha256_file(bad, "natlabb_0.2.0_amd64.deb").is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(parse_sha256_file(&format!("{HEX_A}\n"), "x.deb").unwrap(), HEX_A);
        assert_eq!(
            parse_sha256_file(
                &format!("{} *dist/natlabb_0.2.0_amd64.deb", HEX_A.to_uppercase()),
                "natlabb_0.2.0_amd64.deb"
            )
            .unwrap(),
            HEX_A
        );
        // En tom summa i filen får aldrig räknas som lika med något.
        let d = tmp("emptysum");
        let mut net = FakeNet::good();
        net.sum_text = String::new();
        net.sha_of_deb = String::new();
        assert!(download_with(&rel(), &d, &net).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn version_package_and_arch_must_match_the_release() {
        for (pkg, ver, arch, want) in [
            ("natlabb", "0.1.0", deb_arch(), "paketets version är 0.1.0"),
            ("natlabb", "0.2.0-1", deb_arch(), "paketets version är 0.2.0-1"),
            ("annat", "0.2.0", deb_arch(), "heter \"annat\""),
            ("natlabb", "0.2.0", "s390x".to_string(), "byggt för s390x"),
        ] {
            let d = tmp("ver");
            let mut net = FakeNet::good();
            net.pkg = pkg;
            net.version = ver;
            net.arch = arch;
            let e = download_with(&rel(), &d, &net).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
            assert!(!d.canonicalize().unwrap().join("natlabb_0.2.0_amd64.deb").exists());
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn only_github_release_urls_are_accepted() {
        let good = "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/natlabb_0.2.0_amd64.deb";
        assert!(url_ok(good));
        for bad in [
            "http://github.com/felixarvid2/natlabb/releases/download/v0.2.0/a.deb",
            "https://github.com.evil.com/felixarvid2/natlabb/releases/download/v0.2.0/a.deb",
            "https://github.com/felixarvid2/natlabb/releases/download/../../x/a.deb",
            "https://github.com/annan/natlabb/releases/download/v0.2.0/a.deb",
            "https://github.com/felixarvid2/natlabb/releases/download/",
            "https://objects.githubusercontent.com/x/a.deb",
            "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/a.deb?x=1",
            "https://github.com/felixarvid2/natlabb/releases/download/v0.2.0/a b.deb",
            "file:///tmp/a.deb",
            "https://x/amd64.deb",
        ] {
            assert!(!url_ok(bad), "{bad}");
            let mut r = rel();
            r.deb.as_mut().unwrap().url = bad.to_string();
            assert!(r.install_blocker().is_some(), "{bad}");
            let d = tmp("url");
            let net = FakeNet::good();
            assert!(download_with(&r, &d, &net).is_err());
            assert!(net.fetched.borrow().is_empty(), "{bad}");
            let _ = std::fs::remove_dir_all(&d);
        }
        // Även kontrollsummans adress.
        let mut r = rel();
        r.sha256.as_mut().unwrap().url = "https://example.com/x.sha256".into();
        assert!(r.install_blocker().is_some());
    }

    #[test]
    fn odd_package_names_are_refused() {
        for name in [
            "../natlabb_0.2.0_amd64.deb",
            "natlabb.deb",
            "natlabb_0.2.0_amd64.deb;x",
            "x_0.2.0_amd64.deb",
            "natlabb__.deb",
        ] {
            assert!(!deb_name_ok(name), "{name}");
        }
        assert!(deb_name_ok("natlabb_0.2.0_amd64.deb"));
        assert!(deb_name_ok("natlabb_0.10.1~rc1_arm64.deb"));
    }

    #[test]
    fn real_sha256_and_parse_agree() {
        let d = tmp("real");
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("x.bin");
        std::fs::write(&f, "hej\n").unwrap();
        // sha256 av "hej\n"
        let got = sha256_of(&f).unwrap();
        assert_eq!(got.len(), 64);
        assert_eq!(parse_sha256_file(&format!("{got}  x.bin"), "x.bin").unwrap(), got);
        assert!(sha256_of(&d.join("saknas")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn dpkg_deb_fields_are_read_from_a_real_package() {
        if std::process::Command::new("dpkg-deb")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let d = tmp("dpkg");
        let root = d.join("pkg");
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
        // dpkg-deb kräver 0755–0775 även när testprocessen har umask 0077.
        std::fs::set_permissions(root.join("DEBIAN"), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            root.join("DEBIAN/control"),
            "Package: natlabb\nVersion: 9.8.7\nArchitecture: amd64\nMaintainer: t <t@example.com>\nDescription: test\n",
        )
        .unwrap();
        let deb = d.join("natlabb_9.8.7_amd64.deb");
        let st = std::process::Command::new("dpkg-deb")
            .args(["--build"])
            .arg(&root)
            .arg(&deb)
            .output()
            .unwrap();
        assert!(st.status.success(), "{}", String::from_utf8_lossy(&st.stderr));
        assert_eq!(dpkg_field(&deb, "Version").unwrap(), "9.8.7");
        assert_eq!(dpkg_field(&deb, "Package").unwrap(), "natlabb");
        assert_eq!(dpkg_field(&deb, "Architecture").unwrap(), "amd64");
        assert!(dpkg_field(&d.join("saknas.deb"), "Version").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
