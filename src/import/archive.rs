//! Filerna i ett projekt: en mapp på disk eller ett zip-arkiv. Arkivet läses bara i minnet,
//! inga sökvägar ur det skrivs någonstans, och det finns gränser för antal filer, storlek och
//! uppackningsgrad.

use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// Största arkivet som öppnas.
const MAX_ARCHIVE: u64 = 256 << 20;
const MAX_ENTRIES: usize = 5000;
/// Största enskilda filen som packas upp.
pub(super) const MAX_ENTRY: usize = 4 << 20;
/// Allt som packas upp tillsammans.
const MAX_UNPACKED: usize = 32 << 20;
/// Hur mycket större en fil får vara uppackad (en vanlig textfil ligger långt under).
const MAX_RATIO: u64 = 200;

pub(super) trait Files {
    /// Filernas namn, med `/` mellan mapparna.
    fn names(&self) -> &[String];
    /// Innehållet, eller `None` om filen inte finns.
    fn read(&mut self, name: &str) -> Result<Option<Vec<u8>>>;
}

/// Läser en vanlig fil, högst `max` byte.
pub(super) fn read_file(path: &Path, max: usize) -> Result<Vec<u8>> {
    let f = std::fs::File::open(path).with_context(|| format!("kunde inte öppna {}", path.display()))?;
    if !f.metadata()?.is_file() {
        bail!("{} är inte en vanlig fil.", path.display());
    }
    let mut bytes = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        bail!("{} är för stor.", path.display());
    }
    Ok(bytes)
}

pub(super) struct Zip<R> {
    zip: zip::ZipArchive<R>,
    names: Vec<String>,
    unpacked: usize,
}

impl Zip<std::fs::File> {
    pub fn open(path: &Path) -> Result<Self> {
        let f = std::fs::File::open(path).with_context(|| format!("kunde inte öppna {}", path.display()))?;
        let meta = f.metadata()?;
        if !meta.is_file() {
            bail!("{} är inte en vanlig fil.", path.display());
        }
        if meta.len() > MAX_ARCHIVE {
            bail!("{} är för stor (högst 256 MiB).", path.display());
        }
        Zip::new(f)
    }
}

impl<R: Read + Seek> Zip<R> {
    pub fn new(reader: R) -> Result<Self> {
        let zip =
            zip::ZipArchive::new(reader).map_err(|_| anyhow::anyhow!("Det är inget läsbart zip-arkiv."))?;
        if zip.len() > MAX_ENTRIES {
            bail!("Arkivet har för många filer (högst {MAX_ENTRIES}).");
        }
        let names = zip
            .file_names()
            .filter_map(Result::ok)
            .map(String::from)
            .collect();
        Ok(Zip {
            zip,
            names,
            unpacked: 0,
        })
    }
}

impl<R: Read + Seek> Files for Zip<R> {
    fn names(&self) -> &[String] {
        &self.names
    }

    fn read(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        if !self.names.iter().any(|n| n == name) {
            return Ok(None);
        }
        let broken = || anyhow::anyhow!("Arkivet är trasigt eller lösenordsskyddat.");
        let entry = self.zip.by_name(name).map_err(|_| broken())?;
        if !entry.is_file() {
            return Ok(None);
        }
        let (size, packed) = (entry.size(), entry.compressed_size());
        if size > 64 * 1024 && size / packed.max(1) > MAX_RATIO {
            bail!("En fil i arkivet är orimligt hårt packad.");
        }
        let mut bytes = Vec::new();
        // Storleken i arkivets huvud går inte att lita på.
        entry
            .take(MAX_ENTRY as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| broken())?;
        self.unpacked += bytes.len();
        if bytes.len() > MAX_ENTRY || self.unpacked > MAX_UNPACKED {
            bail!("Arkivet innehåller för mycket att packa upp.");
        }
        Ok(Some(bytes))
    }
}

/// Projektmappen bredvid en `.gns3`-fil. Bara vanliga filer under `project-files`.
pub(super) struct Dir {
    root: PathBuf,
    names: Vec<String>,
    unpacked: usize,
}

impl Dir {
    pub fn open(root: &Path) -> Dir {
        let mut names = Vec::new();
        // project-files/<slag>/<enhet>/[configs/]<fil>
        let mut todo = vec![("project-files".to_string(), 0)];
        while let Some((rel, depth)) = todo.pop() {
            let Ok(list) = std::fs::read_dir(root.join(&rel)) else {
                continue;
            };
            for e in list.take(MAX_ENTRIES).flatten() {
                let Ok(kind) = e.file_type() else { continue };
                let child = format!("{rel}/{}", e.file_name().to_string_lossy());
                // Symboliska länkar följs aldrig.
                if kind.is_dir() && depth < 3 && todo.len() + names.len() < MAX_ENTRIES {
                    todo.push((child, depth + 1));
                } else if kind.is_file() && names.len() < MAX_ENTRIES {
                    names.push(child);
                }
            }
        }
        names.sort();
        Dir {
            root: root.to_path_buf(),
            names,
            unpacked: 0,
        }
    }
}

impl Files for Dir {
    fn names(&self) -> &[String] {
        &self.names
    }

    fn read(&mut self, name: &str) -> Result<Option<Vec<u8>>> {
        if !self.names.iter().any(|n| n == name) {
            return Ok(None);
        }
        let bytes = read_file(&self.root.join(name), MAX_ENTRY)?;
        self.unpacked += bytes.len();
        if self.unpacked > MAX_UNPACKED {
            bail!("Projektmappen innehåller för mycket att läsa.");
        }
        Ok(Some(bytes))
    }
}
