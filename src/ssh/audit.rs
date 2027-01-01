//! Loggen över vem som körde vad på SSH-sessionernas kommandorad. Lösenord och
//! nycklar maskeras innan något sparas eller skickas.

use std::collections::VecDeque;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Flest poster i minnet.
pub const ENTRIES_MAX: usize = 2000;
/// Så stor får filen bli innan den byts (en gammal sparas).
const FILE_MAX: u64 = 1024 * 1024;
const TEXT_MAX: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Record {
    /// Sekunder sedan 1970.
    pub time: u64,
    pub device: String,
    pub user: String,
    pub peer: String,
    /// Kommandot, maskerat.
    pub command: String,
    pub outcome: Outcome,
    /// Varför det nekades eller gick fel.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    Failed,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Ok => "tillåtet",
            Outcome::Denied => "nekat",
            Outcome::Failed => "misslyckades",
        }
    }
}

/// `ÅÅÅÅ-MM-DD TT:MM:SS` i UTC.
pub fn time_text(secs: u64) -> String {
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Gregorianska kalendern (Howard Hinnants metod).
    let z = days as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

impl Record {
    /// En rad för `show accounting`.
    pub fn line(&self) -> String {
        let mut out = format!(
            "{} {} {}@{} [{}] {}",
            time_text(self.time),
            self.device,
            self.user,
            self.peer,
            crate::i18n::tr(self.outcome.label()),
            self.command
        );
        if !self.detail.is_empty() {
            out.push_str(" : ");
            out.push_str(&self.detail);
        }
        out
    }

    pub fn matches(&self, search: &str) -> bool {
        let search = search.trim().to_lowercase();
        search.is_empty() || self.line().to_lowercase().contains(&search)
    }
}

/// Ord vars efterföljande ord är hemliga.
const SECRET_WORDS: [&str; 10] = [
    "password",
    "secret",
    "community",
    "key",
    "md5",
    "authentication-key",
    "shared-key",
    "wpa-psk",
    "psk",
    "authentication",
];

/// Kommandot med det hemliga utbytt mot `***`. `canonical` är raden med orden
/// utskrivna; `None` när den inte gick att tolka, och då behålls bara ett
/// känt första ord: en felstavad rad kan ha ett lösenord var som helst.
pub fn mask(canonical: Option<&str>, raw: &str) -> String {
    let Some(line) = canonical else {
        let first = raw.split_whitespace().next().unwrap_or_default().to_lowercase();
        let known = crate::ios::table::COMMANDS
            .iter()
            .filter_map(|c| c.syntax.split_whitespace().next())
            .find(|w| !first.is_empty() && w.starts_with(&first));
        return match known {
            Some(w) => format!("{w} ***"),
            None => "***".to_string(),
        };
    };
    let words: Vec<&str> = line.split_whitespace().collect();
    // Metodlistor, visningar och nyckelkommandon utan hemlighet.
    let open = match words.as_slice() {
        ["show" | "aaa", ..] => true,
        ["crypto", "key", ..] => true,
        ["no", "aaa", ..] => true,
        ["authentication", second, ..] => *second != "key",
        _ => false,
    };
    let mut out = words.join(" ");
    if !open
        && let Some(i) = words.iter().position(|w| SECRET_WORDS.contains(w))
        && i + 1 < words.len()
    {
        out = format!("{} ***", words[..=i].join(" "));
    }
    crate::aaa::tacacs::cut(&out, TEXT_MAX).to_string()
}

/// Loggfilen för ett labb under SSH-tillståndskatalogen.
pub fn file(state: &std::path::Path, lab: &str) -> PathBuf {
    state.join("kommandon").join(format!("{lab}.jsonl"))
}

/// Loggen för ett labb: i minnet och i en fil som bara ägaren läser.
#[derive(Default)]
pub struct Log {
    entries: VecDeque<Record>,
    file: Option<PathBuf>,
}

impl Log {
    /// Läser tillbaka det som finns i `file`.
    pub fn open(file: Option<PathBuf>) -> Log {
        let mut log = Log {
            entries: VecDeque::new(),
            file,
        };
        if let Some(f) = &log.file {
            for path in [f.with_extension("old"), f.clone()] {
                let small = std::fs::metadata(&path).is_ok_and(|m| m.len() <= 2 * FILE_MAX);
                let Some(text) = small.then(|| std::fs::read_to_string(&path).ok()).flatten() else {
                    continue;
                };
                for r in text
                    .lines()
                    .filter_map(|l| serde_json::from_str::<Record>(l).ok())
                {
                    log.entries.push_back(r);
                    if log.entries.len() > ENTRIES_MAX {
                        log.entries.pop_front();
                    }
                }
            }
        }
        log
    }

    pub fn entries(&self) -> &VecDeque<Record> {
        &self.entries
    }

    pub fn add(&mut self, r: Record) {
        self.write(&r);
        self.entries.push_back(r);
        if self.entries.len() > ENTRIES_MAX {
            self.entries.pop_front();
        }
    }

    fn write(&self, r: &Record) {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let Some(file) = &self.file else { return };
        if let Some(dir) = file.parent() {
            let _ = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
        }
        if std::fs::metadata(file).is_ok_and(|m| m.len() > FILE_MAX) {
            let _ = std::fs::rename(file, file.with_extension("old"));
        }
        let open = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(file);
        if let (Ok(mut f), Ok(mut line)) = (open, serde_json::to_string(r)) {
            line.push('\n');
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// De senaste raderna om enheten, äldst först.
    pub fn recent(&self, device: &str, count: usize) -> Vec<String> {
        let mut out: Vec<String> = self
            .entries
            .iter()
            .rev()
            .filter(|r| r.device == device)
            .take(count)
            .map(Record::line)
            .collect();
        out.reverse();
        out
    }
}
