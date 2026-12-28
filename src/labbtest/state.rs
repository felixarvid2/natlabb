//! Senaste utfallet per labb, i Nätlabbs tillståndskatalog (inte i labbfilen), och vad som har
//! gått sönder eller börjat fungera sedan förra körningen.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{Outcome, Status};
use crate::model::Topology;

const MAX_FILE: u64 = 4 << 20;

/// Det senast kända utfallet för ett test (ett oprovat test ändrar det inte).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Known {
    text: String,
    status: Status,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Saved {
    /// När testerna senast kördes (sekunder sedan 1970).
    #[serde(default)]
    pub time: u64,
    /// Senaste utfallet för varje test.
    #[serde(default)]
    pub results: Vec<Outcome>,
    /// Ritningen och det byggda nätet jämförs var för sig.
    #[serde(default)]
    net: BTreeMap<u32, Known>,
    #[serde(default)]
    drawing: BTreeMap<u32, Known>,
}

/// Vad som ändrats sedan förra körningen, med testernas rubriker.
#[derive(Serialize, Clone, Debug, Default, PartialEq)]
pub struct Changes {
    pub broke: Vec<String>,
    pub fixed: Vec<String>,
}

impl Saved {
    /// Lägger in en körning. `net` = det byggda nätet provades (eller skulle ha provats).
    pub fn record(&mut self, results: &[Outcome], net: bool, time: u64) -> Changes {
        let mut changes = Changes::default();
        let known = if net { &mut self.net } else { &mut self.drawing };
        for r in results {
            if r.status == Status::Oprovat {
                continue;
            }
            // Ett ändrat test jämförs inte med hur det såg ut förut.
            match known.get(&r.id).filter(|k| k.text == r.text).map(|k| k.status) {
                Some(Status::Godkant) if r.status == Status::Underkant => {
                    changes.broke.push(r.title().to_string());
                }
                Some(Status::Underkant) if r.status == Status::Godkant => {
                    changes.fixed.push(r.title().to_string());
                }
                _ => {}
            }
            known.insert(
                r.id,
                Known {
                    text: r.text.clone(),
                    status: r.status,
                },
            );
        }
        for r in results {
            self.results.retain(|x| x.id != r.id);
            self.results.push(r.clone());
        }
        self.results.sort_by_key(|r| r.id);
        self.results.truncate(super::MAX_TESTS);
        self.time = time;
        changes
    }

    /// Glömmer tester som inte längre finns.
    pub fn keep(&mut self, ids: &[u32]) {
        self.results.retain(|r| ids.contains(&r.id));
        self.net.retain(|i, _| ids.contains(i));
        self.drawing.retain(|i, _| ids.contains(i));
    }
}

/// Filen för labbfilen `lab`.
pub fn path_of(lab: &Path) -> PathBuf {
    let key = crate::journal::lab_key(lab);
    crate::journal::journal_dir().join(format!("{key}.tester.json"))
}

/// Lägger in en körning i labbfilens sparade utfall och ger vad som ändrats. Går filen inte att
/// skriva gör det inget: testerna har körts ändå.
pub fn record_file(lab: &Path, t: &Topology, results: &[Outcome], net: bool) -> Changes {
    let path = path_of(lab);
    let mut saved = load(&path);
    saved.keep(&t.tests.iter().map(|x| x.id).collect::<Vec<_>>());
    let changes = saved.record(results, net, crate::journal::now());
    let _ = save(&path, &saved);
    changes
}

/// Det sparade utfallet. En saknad, för stor eller trasig fil ger ett tomt.
pub fn load(path: &Path) -> Saved {
    let read = || -> Option<Saved> {
        let mut text = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(MAX_FILE)
            .read_to_string(&mut text)
            .ok()?;
        serde_json::from_str(&text).ok()
    };
    read().unwrap_or_default()
}

pub fn save(path: &Path, saved: &Saved) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(serde_json::to_string(saved)?.as_bytes())?;
    std::fs::rename(&tmp, path)
}
