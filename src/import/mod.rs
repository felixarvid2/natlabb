//! Import av inställningar från Cisco (`show running-config`, IOS och
//! IOS-XE), Juniper (Junos) och MikroTik (RouterOS `/export`) till en ritning.
//!
//! En eller flera filer, med en eller flera enheter i varje, och gärna
//! utskrifterna av `show cdp neighbors detail` eller `show lldp neighbors
//! detail`. Varje fils format känns igen för sig. Tolkarna ger en gemensam
//! beskrivning (`device`) som `build` gör ritningen av. Filerna är opålitliga:
//! de har gränser för storlek och antal, inget i dem körs, och lösenord,
//! hashar, communities och nycklar tas aldrig med. Rapporten säger vad som
//! inte följde med och vad som är antaget.

mod archive;
mod build;
pub(crate) mod device;
mod eve;
mod gns3;
mod junos;
mod junos_map;
pub(crate) mod parse;
mod project;
mod routeros;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_other;
#[cfg(test)]
mod tests_project;

/// Vems inställning en fil är.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vendor {
    Cisco,
    Junos,
    RouterOs,
}

impl Vendor {
    pub const ALL: [Vendor; 3] = [Vendor::Cisco, Vendor::Junos, Vendor::RouterOs];

    pub fn label(self) -> &'static str {
        match self {
            Vendor::Cisco => "Cisco",
            Vendor::Junos => "Junos",
            Vendor::RouterOs => "RouterOS",
        }
    }

    /// `cisco`, `junos` eller `routeros`. `auto` och annat ger `None`.
    pub fn from_name(s: &str) -> Option<Vendor> {
        Vendor::ALL
            .into_iter()
            .find(|v| v.label().eq_ignore_ascii_case(s.trim()))
    }
}

/// Gissar formatet av innehållet.
pub fn detect(text: &str) -> Vendor {
    let lines = || text.lines().take(5000);
    let any = |f: &dyn Fn(&str) -> bool| lines().any(f);
    if any(&|l| l.starts_with('#') && l.contains("by RouterOS")) {
        return Vendor::RouterOs;
    }
    if any(&|l| l.starts_with("hostname ")) {
        return Vendor::Cisco;
    }
    const SET: [&str; 7] = [
        "set system ",
        "set interfaces ",
        "set routing-options ",
        "set protocols ",
        "set vlans ",
        "set security ",
        "set version ",
    ];
    if any(&|l| {
        let t = l.trim();
        SET.iter().any(|s| t.starts_with(s))
            || matches!(
                l.trim_end(),
                "system {" | "interfaces {" | "protocols {" | "groups {"
            )
    }) {
        return Vendor::Junos;
    }
    if any(&|l| {
        ["/interface", "/ip ", "/ip/", "/ipv6", "/system", "/routing"]
            .iter()
            .any(|s| l.starts_with(s))
    }) {
        return Vendor::RouterOs;
    }
    Vendor::Cisco
}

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
    /// (fil, format) när något inte är Cisco.
    pub formats: Vec<(String, Vendor)>,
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
        if !self.formats.is_empty() {
            let list: Vec<String> = self
                .formats
                .iter()
                .map(|(f, v)| format!("{f}: {}", v.label()))
                .collect();
            out.push(format!("Format: {}.", list.join(", ")));
        }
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

/// Gör en ritning av filernas innehåll: (namn, text). Formatet känns igen.
pub fn import(files: &[(String, String)]) -> Result<Import> {
    import_as(files, None)
}

/// Som [`import`], med formatet valt för alla filer (`None` = känn igen).
pub fn import_as(files: &[(String, String)], vendor: Option<Vendor>) -> Result<Import> {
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
    let mut others: Vec<device::Device> = Vec::new();
    let mut formats = Vec::new();
    for (name, text) in files {
        let name: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
        let kind = vendor.unwrap_or_else(|| detect(text));
        formats.push((name.clone(), kind));
        let found = match kind {
            Vendor::Cisco => {
                parse::file(&mut parsed, &name, text);
                continue;
            }
            Vendor::Junos => vec![junos_map::parse(&name, text)],
            Vendor::RouterOs => routeros::parse(&name, text),
        };
        for (d, secrets) in found {
            let owner = if d.src.name.is_empty() {
                name.clone()
            } else {
                d.src.name.clone()
            };
            for (kind, n) in secrets {
                *parsed.secrets.entry((owner.clone(), kind)).or_default() += n;
            }
            if d.src.name.is_empty() {
                continue;
            }
            if others.len() + parsed.devices.len() >= parse::MAX_DEVICES {
                parsed.skipped.push(format!(
                    "{name}: enheten {owner} togs inte med (högst {} enheter)",
                    parse::MAX_DEVICES
                ));
                continue;
            }
            others.push(d);
        }
    }
    let cisco_only = formats.iter().all(|f| f.1 == Vendor::Cisco);
    if parsed.devices.is_empty() && others.is_empty() {
        if cisco_only {
            bail!("Det finns ingen Cisco-inställning här: ingen rad med hostname.");
        }
        bail!("Det finns ingen inställning här att importera.");
    }
    let mut report = Report::default();
    for ((device, kind), n) in &parsed.secrets {
        report.secrets.push(format!(
            "{device}: {kind}, {n} {}",
            if *n == 1 { "rad" } else { "rader" }
        ));
    }
    let title = if cisco_only {
        "Import från Cisco"
    } else if formats.iter().all(|f| f.1 == Vendor::Junos) {
        "Import från Junos"
    } else if formats.iter().all(|f| f.1 == Vendor::RouterOs) {
        "Import från RouterOS"
    } else {
        "Import av konfiguration"
    };
    if !cisco_only {
        report.formats = formats;
    }
    Ok(build::build(&parsed, others, report, files.len() > 1, title))
}

/// Gör en ritning av enheter som redan är tolkade till den gemensamma
/// beskrivningen (NetBox, se `crate::netbox`), med kända grannar.
pub(crate) fn from_devices(
    devices: Vec<device::Device>,
    neighbors: Vec<parse::Neighbor>,
    report: Report,
    title: &str,
) -> Import {
    let parsed = parse::Parsed {
        neighbors,
        ..Default::default()
    };
    build::build(&parsed, devices, report, false, title)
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

/// Är det ett GNS3- eller EVE-NG-projekt (efter filnamnet)?
pub fn is_project(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| ["gns3", "gns3project", "unl", "zip"].contains(&e.to_ascii_lowercase().as_str()))
}

/// Läser ett GNS3-projekt (`.gns3` eller `.gns3project`), en eller flera `.unl`-filer eller
/// en exporterad zip från EVE-NG. Filerna är opålitliga: de läses i minnet, inget i dem körs
/// och inget hämtas.
pub fn load_project(paths: &[PathBuf]) -> Result<Import> {
    use archive::Files;
    if paths.is_empty() {
        bail!("Ingen fil att läsa.");
    }
    if paths.len() > MAX_FILES {
        bail!("För många filer (högst {MAX_FILES}).");
    }
    let mut eve: Option<project::Project> = None;
    let mut gns3: Option<project::Project> = None;
    let add = |into: &mut Option<project::Project>, p: project::Project| match into {
        Some(all) => all.append(p),
        None => *into = Some(p),
    };
    for path in paths {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "gns3" => {
                let json = archive::read_file(path, archive::MAX_ENTRY)?;
                let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
                let mut files = archive::Dir::open(dir.unwrap_or(Path::new(".")));
                add(&mut gns3, gns3::read(&json, &mut files, "")?);
            }
            "unl" => add(
                &mut eve,
                eve::read(&archive::read_file(path, archive::MAX_ENTRY)?)?,
            ),
            "gns3project" | "zip" => {
                let mut zip = archive::Zip::open(path)?;
                let mut names = zip.names().to_vec();
                names.sort();
                let ends = |n: &str, e: &str| n.to_ascii_lowercase().ends_with(e);
                if let Some(name) = names
                    .iter()
                    .find(|n| ends(n, "project.gns3"))
                    .or_else(|| names.iter().find(|n| ends(n, ".gns3")))
                {
                    let json = zip.read(name)?.unwrap_or_default();
                    let base = name.rfind('/').map_or("", |i| &name[..=i]);
                    add(&mut gns3, gns3::read(&json, &mut zip, base)?);
                } else {
                    let labs: Vec<&String> = names.iter().filter(|n| ends(n, ".unl")).collect();
                    if labs.is_empty() {
                        bail!("Arkivet har varken ett GNS3-projekt eller någon .unl-fil.");
                    }
                    if labs.len() > MAX_FILES {
                        bail!("För många filer (högst {MAX_FILES}).");
                    }
                    for name in labs {
                        let bytes = zip.read(name)?.unwrap_or_default();
                        add(&mut eve, eve::read(&bytes)?);
                    }
                }
            }
            _ => bail!("{} är inget GNS3- eller EVE-NG-projekt.", path.display()),
        }
    }
    match (gns3, eve) {
        (Some(g), None) => project::convert(g, "Import från GNS3"),
        (None, Some(e)) => project::convert(e, "Import från EVE-NG"),
        (Some(mut g), Some(e)) => {
            g.append(e);
            project::convert(g, "Import från GNS3 och EVE-NG")
        }
        (None, None) => bail!("Ingen fil att läsa."),
    }
}

/// Läser filerna. En mapp tar med sina `.txt`-, `.cfg`-, `.conf`-, `.log`-,
/// `.rsc`- och `.set`-filer.
pub fn load(paths: &[PathBuf]) -> Result<Import> {
    import(&read_files(paths)?)
}

/// Filernas innehåll som (namn, text), utan att tolkas.
pub fn read_files(paths: &[PathBuf]) -> Result<Vec<(String, String)>> {
    let mut all = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| {
                    f.is_file()
                        && f.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            ["txt", "cfg", "conf", "log", "rsc", "set"]
                                .contains(&e.to_ascii_lowercase().as_str())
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
    Ok(files)
}
