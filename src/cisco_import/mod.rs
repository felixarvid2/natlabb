//! Import av `show running-config` från Cisco (IOS och IOS-XE) till en ritning.
//!
//! En eller flera filer, med en eller flera enheter i varje, och gärna
//! utskrifterna av `show cdp neighbors detail` eller `show lldp neighbors
//! detail`. Filerna är opålitliga: de har gränser för storlek och antal, inget
//! i dem körs, och lösenord, hashar, communities och nycklar tas aldrig med.
//! Rapporten säger vad som inte följde med och vad som är antaget.

mod build;
mod parse;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::model::Topology;

/// Större filer läses inte.
pub const MAX_BYTES: usize = 1 << 20;
const MAX_TOTAL: usize = 4 << 20;
pub const MAX_FILES: usize = 100;
const MAX_REPORT: usize = 1000;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Report {
    pub devices: Vec<String>,
    /// Det som inte följde med, rad för rad.
    pub skipped: Vec<String>,
    /// Hemligheter som kastades, efter sort.
    pub secrets: Vec<String>,
    /// Det som är gissat eller ändrat.
    pub assumed: Vec<String>,
    /// Rader utan betydelse i Nätlabb.
    pub ignored: usize,
}

impl Report {
    fn skip(&mut self, line: String) {
        if self.skipped.len() < MAX_REPORT {
            self.skipped.push(line);
        }
    }

    /// Hela rapporten som rader.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![format!(
            "Enheter: {}. {} rader utan betydelse i Nätlabb listas inte.",
            self.devices.join(", "),
            self.ignored
        )];
        for (title, list) in [
            ("Lösenord och nycklar togs inte med:", &self.secrets),
            ("Antaget:", &self.assumed),
            ("Togs inte med:", &self.skipped),
        ] {
            if !list.is_empty() {
                out.push(title.to_string());
                out.extend(list.iter().map(|l| format!("  {l}")));
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default)]
pub struct Import {
    pub topo: Topology,
    pub report: Report,
}

/// Gör en ritning av filernas innehåll: (namn, text).
pub fn import(files: &[(String, String)]) -> Result<Import> {
    if files.is_empty() {
        bail!("Ingen fil att läsa.");
    }
    if files.len() > MAX_FILES {
        bail!("För många filer (högst {MAX_FILES}).");
    }
    if files.iter().any(|(_, t)| t.len() > MAX_BYTES)
        || files.iter().map(|(_, t)| t.len()).sum::<usize>() > MAX_TOTAL
    {
        bail!("Filerna är för stora (högst 1 MiB styck och 4 MiB tillsammans).");
    }
    let mut parsed = parse::Parsed::default();
    for (name, text) in files {
        let name: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
        parse::file(&mut parsed, &name, text);
    }
    if parsed.devices.is_empty() {
        bail!("Det finns ingen Cisco-inställning här: ingen rad med hostname.");
    }
    let mut report = Report::default();
    for ((device, kind), n) in &parsed.secrets {
        report.secrets.push(format!(
            "{device}: {kind}, {n} {}",
            if *n == 1 { "rad" } else { "rader" }
        ));
    }
    Ok(build::build(&parsed, report, files.len() > 1))
}

fn read(path: &Path) -> Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).with_context(|| format!("kunde inte öppna {}", path.display()))?;
    if !f.metadata()?.is_file() {
        bail!("{} är inte en vanlig fil.", path.display());
    }
    let mut bytes = Vec::new();
    f.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        bail!("{} är större än 1 MiB.", path.display());
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Läser filerna. En mapp tar med sina `.txt`-, `.cfg`-, `.conf`- och
/// `.log`-filer.
pub fn load(paths: &[PathBuf]) -> Result<Import> {
    let mut all = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| {
                    f.is_file()
                        && f.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            ["txt", "cfg", "conf", "log"].contains(&e.to_ascii_lowercase().as_str())
                        })
                })
                .collect();
            found.sort();
            all.extend(found);
        } else {
            all.push(p.clone());
        }
        if all.len() > MAX_FILES {
            bail!("För många filer (högst {MAX_FILES}).");
        }
    }
    let files: Vec<(String, String)> = all
        .iter()
        .map(|p| {
            let name = p.file_stem().map(|s| s.to_string_lossy().into_owned());
            Ok((name.unwrap_or_default(), read(p)?))
        })
        .collect::<Result<_>>()?;
    import(&files)
}
