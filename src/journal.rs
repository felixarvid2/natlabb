//! Journal över vad Nätlabb har gjort: varje kommando i varje körning (bygge,
//! uppdatering, nedrivning, återställning) med resultat, sparat som JSON-rader
//! i användarens tillståndskatalog (`~/.local/state/natlabb/journal/LABB.jsonl`).
//!
//! Journalen skrivs av programmet som användaren kör (det grafiska
//! programmet eller `natlabb`), inte av rothjälpen. Den används till tre saker:
//!
//! - visa vad som gjordes, vad som misslyckades och vad som ångrades;
//! - `natlabb apply --resume`: fortsätta från kommandot som misslyckades;
//! - veta vilka namnrymder Nätlabb själv skapat (`Journal::owned`), så att
//!   nedrivningen kan lämna andras saker i fred.
//!
//! Filen är bara tillägg (en rad per händelse) och tål att programmet dör mitt i.
//! Sökvägen kan flyttas med miljövariabeln `NATLABB_STATE_DIR` (används av testerna).

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::plan::{Effect, Resource};

/// Vad ett journalfört kommando slutade med.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Ok,
    /// Misslyckades, med felutdata.
    Failed(String),
    /// Kördes inte (t.ex. nekat eller hoppade över vid nedrivning), med skäl.
    Skipped(String),
    /// Ångrat av en återställning.
    Undone,
    /// Ångra-kommandot misslyckades.
    UndoFailed(String),
}

/// Vilken del av en körning en rad hör till.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Planens egna kommandon.
    Apply,
    /// Ångra-kommandon (återställning).
    Undo,
    /// Kommandon som återskapar det gamla tillståndet efter en misslyckad uppdatering.
    Restore,
    Teardown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunKind {
    Apply,
    /// Uppdatering av ett byggt nät (`diff_plan`).
    Diff,
    Resume,
    Teardown,
}

impl RunKind {
    pub fn label(self) -> &'static str {
        match self {
            RunKind::Apply => "bygge",
            RunKind::Diff => "uppdatering",
            RunKind::Resume => "nytt försök",
            RunKind::Teardown => "nedrivning",
        }
    }
}

/// Första raden i en körning.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHeader {
    pub id: u64,
    pub lab: String,
    pub kind: RunKind,
    /// Sekunder sedan 1970.
    pub started: u64,
    /// Fingeravtryck av planen (se `plan_hash`), så att `--resume` ser om ritningen ändrats.
    pub plan_hash: u64,
    /// Antal kommandon i planen.
    pub total: usize,
}

/// Ett kommando i journalen.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub run: u64,
    pub phase: Phase,
    /// Plats i planen (steg, kommando); för `Undo` platsen för kommandot som ångras.
    pub step: usize,
    pub cmd: usize,
    pub argv: Vec<String>,
    pub res: Option<Resource>,
    /// Fler resurser kommandot skapade (andra änden av ett veth-par).
    #[serde(default)]
    pub also: Vec<Resource>,
    pub effect: Effect,
    pub status: Status,
    pub time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEnd {
    pub run: u64,
    pub ok: bool,
    pub time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum Line {
    Run(RunHeader),
    Entry(Entry),
    End(RunEnd),
}

/// En inläst körning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub header: RunHeader,
    pub entries: Vec<Entry>,
    /// `None` om körningen aldrig avslutades (programmet dog).
    pub ended: Option<RunEnd>,
}

impl Run {
    /// Kommandot som misslyckades (planens egna, inte ångra-kommandon).
    pub fn failed(&self) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.phase == Phase::Apply && matches!(e.status, Status::Failed(_)))
    }

    pub fn failed_at(&self) -> Option<(usize, usize)> {
        self.failed().map(|e| (e.step, e.cmd))
    }

    /// Lyckades hela körningen?
    pub fn ok(&self) -> bool {
        self.ended.as_ref().is_some_and(|e| e.ok)
    }

    /// Antal ångrade kommandon.
    pub fn undone(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.phase == Phase::Undo && e.status == Status::Undone)
            .count()
    }

    /// En rad för en lista: "2026-12-09 12:00:00  bygge  FEL vid steg 3, kommando 2 (4 ångrade)".
    pub fn summary(&self) -> String {
        let when = fmt_time(self.header.started);
        let what = self.header.kind.label();
        let done = self
            .entries
            .iter()
            .filter(|e| e.phase == Phase::Apply && e.status == Status::Ok)
            .count();
        let verdict = match (self.failed(), &self.ended) {
            (Some(f), _) => format!(
                "misslyckades vid steg {}, kommando {} ({} utförda, {} ångrade)",
                f.step + 1,
                f.cmd + 1,
                done,
                self.undone()
            ),
            (None, Some(e)) if e.ok => format!("lyckades ({done} kommandon)"),
            (None, Some(_)) => format!("avbröts ({done} kommandon)"),
            (None, None) => format!("avslutades aldrig ({done} kommandon)"),
        };
        format!("{when}  {what}  {verdict}")
    }
}

/// Katalogen journalerna ligger i.
pub fn journal_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("NATLABB_STATE_DIR") {
        return PathBuf::from(d);
    }
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .unwrap_or_else(std::env::temp_dir)
        .join("natlabb")
        .join("journal")
}

/// Journalnamn för en topologifil: filnamnet utan ändelse plus en kort
/// kontrollsumma av hela sökvägen, så att två filer med samma namn skiljs åt.
pub fn lab_key(file: &Path) -> String {
    let abs = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let stem = abs
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "labb".into());
    let clean: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    format!("{clean}-{:08x}", fnv(abs.to_string_lossy().as_bytes()) as u32)
}

fn fnv(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Fingeravtryck av en plans kommandon (för att se att en ny körning gäller samma plan).
pub fn plan_hash(plan: &crate::plan::Plan) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for c in plan.cmds() {
        for a in &c.argv {
            h ^= fnv(a.as_bytes());
            h = h.wrapping_mul(0x100000001b3);
        }
        h = h.wrapping_mul(31).wrapping_add(7);
    }
    h
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `2026-12-09 12:00:00` (UTC) för sekunder sedan 1970.
pub fn fmt_time(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil från dagar (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Journalen för ett labb. `path` är `None` för en journal som bara finns i minnet (tester).
#[derive(Debug)]
pub struct Journal {
    pub lab: String,
    path: Option<PathBuf>,
    /// Aktuell körning.
    pub current: Option<RunHeader>,
    /// Raderna i den aktuella körningen (också i minnet).
    pub entries: Vec<Entry>,
    next_id: u64,
}

impl Journal {
    /// Journalen för `lab` i standardkatalogen.
    pub fn open(lab: &str) -> Journal {
        Journal::open_in(&journal_dir(), lab)
    }

    pub fn open_in(dir: &Path, lab: &str) -> Journal {
        let path = dir.join(format!("{lab}.jsonl"));
        let mut j = Journal {
            lab: lab.to_string(),
            path: Some(path),
            current: None,
            entries: Vec::new(),
            next_id: 1,
        };
        j.next_id = j.runs().iter().map(|r| r.header.id).max().unwrap_or(0) + 1;
        j
    }

    /// En journal som inte skrivs till disk.
    pub fn in_memory(lab: &str) -> Journal {
        Journal {
            lab: lab.to_string(),
            path: None,
            current: None,
            entries: Vec::new(),
            next_id: 1,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn write(&self, line: &Line) {
        let Some(p) = &self.path else { return };
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let Ok(mut s) = serde_json::to_string(line) else {
            return;
        };
        s.push('\n');
        // Bara ägaren får läsa: argumenten kan innehålla labbets lösenord.
        use std::os::unix::fs::OpenOptionsExt;
        let mut opts = std::fs::OpenOptions::new();
        if let Ok(mut f) = opts.create(true).append(true).mode(0o600).open(p) {
            let _ = f.write_all(s.as_bytes());
        }
    }

    /// Börjar en ny körning och ger dess id.
    pub fn begin_run(&mut self, kind: RunKind, plan_hash: u64, total: usize) -> u64 {
        let h = RunHeader {
            id: self.next_id,
            lab: self.lab.clone(),
            kind,
            started: now(),
            plan_hash,
            total,
        };
        self.next_id += 1;
        self.entries.clear();
        self.write(&Line::Run(h.clone()));
        let id = h.id;
        self.current = Some(h);
        id
    }

    pub fn record(&mut self, mut e: Entry) {
        e.argv = crate::plan::journal_argv(&e.argv);
        self.write(&Line::Entry(e.clone()));
        self.entries.push(e);
    }

    pub fn end_run(&mut self, ok: bool) {
        if let Some(h) = self.current.take() {
            self.write(&Line::End(RunEnd {
                run: h.id,
                ok,
                time: now(),
            }));
        }
    }

    /// Alla körningar i filen, äldst först.
    pub fn runs(&self) -> Vec<Run> {
        let Some(p) = &self.path else { return Vec::new() };
        let Ok(text) = std::fs::read_to_string(p) else {
            return Vec::new();
        };
        let mut runs: Vec<Run> = Vec::new();
        for l in text.lines() {
            // En halvskriven sista rad (programmet dog) hoppas över.
            let Ok(line) = serde_json::from_str::<Line>(l) else {
                continue;
            };
            match line {
                Line::Run(h) => runs.push(Run {
                    header: h,
                    entries: Vec::new(),
                    ended: None,
                }),
                Line::Entry(e) => {
                    if let Some(r) = runs.iter_mut().rev().find(|r| r.header.id == e.run) {
                        r.entries.push(e);
                    }
                }
                Line::End(e) => {
                    if let Some(r) = runs.iter_mut().rev().find(|r| r.header.id == e.run) {
                        r.ended = Some(e);
                    }
                }
            }
        }
        runs
    }

    /// De `n` senaste körningarna, nyast först.
    pub fn last_runs(&self, n: usize) -> Vec<Run> {
        let mut v = self.runs();
        v.reverse();
        v.truncate(n);
        v
    }

    pub fn last_run(&self) -> Option<Run> {
        self.runs().pop()
    }

    pub fn read_run(&self, id: u64) -> Option<Run> {
        self.runs().into_iter().find(|r| r.header.id == id)
    }

    /// Resurserna Nätlabb skapat och inte tagit bort sedan, enligt journalen.
    pub fn owned(&self) -> HashSet<Resource> {
        // Resurs -> andra resurser samma kommando skapade (veth-änden i en namnrymd).
        let mut set: std::collections::HashMap<Resource, Vec<Resource>> = Default::default();
        for r in self.runs() {
            for e in &r.entries {
                let Some(res) = &e.res else { continue };
                match (e.phase, &e.status, e.effect) {
                    (Phase::Apply | Phase::Restore, Status::Ok, Effect::Create) => {
                        set.insert(res.clone(), e.also.clone());
                    }
                    (Phase::Undo, Status::Undone, _)
                    | (Phase::Apply | Phase::Teardown, Status::Ok, Effect::Delete) => {
                        set.remove(res);
                        // Att ta bort en namnrymd tar med sig det som låg i den.
                        if res.kind == crate::plan::ResKind::Namespace {
                            let ns = Some(res.name.as_str());
                            set.retain(|r, also| {
                                r.ns.as_deref() != ns && !also.iter().any(|a| a.ns.as_deref() == ns)
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        set.into_keys().collect()
    }

    /// Tar bort journalfilen.
    pub fn clear(&self) {
        if let Some(p) = &self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ResKind;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("natlabb-journal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn entry(run: u64, phase: Phase, cmd: usize, status: Status, effect: Effect, ns: &str) -> Entry {
        Entry {
            run,
            phase,
            step: 0,
            cmd,
            argv: vec!["ip".into(), "netns".into(), "add".into(), ns.into()],
            res: Some(Resource::new(ResKind::Namespace, ns, None)),
            also: Vec::new(),
            effect,
            status,
            time: 1,
        }
    }

    #[test]
    fn writes_and_reads_runs() {
        let dir = tmp("rw");
        let mut j = Journal::open_in(&dir, "lab");
        let id = j.begin_run(RunKind::Apply, 7, 3);
        j.record(entry(id, Phase::Apply, 0, Status::Ok, Effect::Create, "a"));
        j.record(entry(
            id,
            Phase::Apply,
            1,
            Status::Failed("fel".into()),
            Effect::Create,
            "b",
        ));
        j.record(entry(id, Phase::Undo, 0, Status::Undone, Effect::Create, "a"));
        j.end_run(false);
        let id2 = j.begin_run(RunKind::Teardown, 0, 0);
        assert_eq!(id2, id + 1);
        j.end_run(true);

        let j2 = Journal::open_in(&dir, "lab");
        let runs = j2.runs();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].failed_at(), Some((0, 1)));
        assert_eq!(runs[0].undone(), 1);
        assert!(!runs[0].ok() && runs[1].ok());
        assert!(runs[0].summary().contains("misslyckades vid steg 1, kommando 2"));
        assert_eq!(j2.last_runs(1)[0].header.kind, RunKind::Teardown);
        assert_eq!(j2.read_run(1).unwrap().entries.len(), 3);
        // Ett nytt id fortsätter där filen slutade.
        assert_eq!(Journal::open_in(&dir, "lab").next_id, 3);
        // Det som skapades och ångrades är inte längre vårt.
        assert!(j2.owned().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owned_follows_create_and_delete() {
        let mut j = Journal::in_memory("x");
        assert!(j.runs().is_empty());
        let dir = tmp("own");
        j = Journal::open_in(&dir, "x");
        let id = j.begin_run(RunKind::Apply, 0, 2);
        j.record(entry(id, Phase::Apply, 0, Status::Ok, Effect::Create, "a"));
        j.record(entry(
            id,
            Phase::Apply,
            1,
            Status::Failed("x".into()),
            Effect::Create,
            "b",
        ));
        j.end_run(false);
        let own = j.owned();
        assert!(own.contains(&Resource::new(ResKind::Namespace, "a", None)));
        assert!(!own.contains(&Resource::new(ResKind::Namespace, "b", None)));
        let id = j.begin_run(RunKind::Teardown, 0, 1);
        j.record(entry(id, Phase::Teardown, 0, Status::Ok, Effect::Delete, "a"));
        j.end_run(true);
        assert!(j.owned().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn half_written_line_is_skipped_and_time_formats() {
        let dir = tmp("half");
        let mut j = Journal::open_in(&dir, "h");
        j.begin_run(RunKind::Apply, 0, 0);
        j.end_run(true);
        let p = j.path().unwrap().to_path_buf();
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(b"{\"t\":\"entry\",\"run\":1,\"ph").unwrap();
        assert_eq!(Journal::open_in(&dir, "h").runs().len(), 1);
        assert_eq!(fmt_time(0), "1970-01-01 00:00:00");
        assert_eq!(fmt_time(1_796_817_600), "2026-12-09 12:00:00");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab_key_is_stable_and_distinguishes_paths() {
        let a = lab_key(Path::new("/tmp/a/lab.json"));
        assert_eq!(a, lab_key(Path::new("/tmp/a/lab.json")));
        assert_ne!(a, lab_key(Path::new("/tmp/b/lab.json")));
        assert!(a.starts_with("lab-"));
    }
}
