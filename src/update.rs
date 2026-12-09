//! Söker efter nya versioner bland releaserna på GitHub och installerar
//! `.deb`-paketet. Använder `curl` och `sha256sum`, som finns på Ubuntu,
//! så att programmet inte behöver ett eget TLS-bibliotek.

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
    let out = std::process::Command::new("curl")
        .args(["-fL", "--max-time", "300", "-o"])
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

/// Laddar ner releasens `.deb` till `dir` och kontrollerar summan.
pub fn download(rel: &Release, dir: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    let deb = rel
        .deb
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("releasen har inget paket för {} ({})", deb_arch(), rel.tag))?;
    std::fs::create_dir_all(dir)?;
    let dir = dir.canonicalize()?;
    let name = std::path::Path::new(&deb.name)
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("ogiltigt filnamn"))?;
    let file = dir.join(name);
    curl_to(&deb.url, &file)?;
    if let Some(sum) = &rel.sha256 {
        let sfile = dir.join(format!("{}.sha256", name.to_string_lossy()));
        curl_to(&sum.url, &sfile)?;
        let want = std::fs::read_to_string(&sfile)?;
        let want = want.split_whitespace().next().unwrap_or("").to_lowercase();
        let _ = std::fs::remove_file(&sfile);
        let out = std::process::Command::new("sha256sum").arg(&file).output()?;
        let got = String::from_utf8_lossy(&out.stdout);
        let got = got.split_whitespace().next().unwrap_or("").to_lowercase();
        if want.is_empty() || want != got {
            let _ = std::fs::remove_file(&file);
            anyhow::bail!("kontrollsumman stämmer inte; paketet raderades");
        }
    }
    Ok(file)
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
        {"name": "natlabb_0.2.0_arm64.deb", "browser_download_url": "https://x/arm64.deb"},
        {"name": "natlabb_0.2.0_amd64.deb", "browser_download_url": "https://x/amd64.deb"},
        {"name": "natlabb_0.2.0_amd64.deb.sha256", "browser_download_url": "https://x/amd64.sha"}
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
        assert_eq!(r.deb.as_ref().unwrap().url, "https://x/amd64.deb");
        assert_eq!(r.sha256.as_ref().unwrap().url, "https://x/amd64.sha");
        assert!(r.notes.starts_with("Nyheter"));
        let r = parse_release(SAMPLE, "arm64").unwrap();
        assert_eq!(r.deb.unwrap().url, "https://x/arm64.deb");
        assert!(r.sha256.is_none());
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
}
