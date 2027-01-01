//! Klassrumsläget: elevens inlämning (`.natsvar`), lärarens rättning av en mapp med
//! inlämningar, egna bedömningar och export. Själva uppdraget och målen ligger i
//! `crate::uppdrag`.
//!
//! **Inlämningar är opålitliga.** De kommer från elevernas datorer: storlek, antal och längd
//! begränsas, ritningen i dem får inte röra datorn (samma regler som uppdragsfiler) och inget
//! i dem körs. Summan (`sha256`) i filen upptäcker ändringar av misstag, men är ingen signatur:
//! den som vill kan räkna om den, och resultaten från det byggda nätet kommer från elevens dator.
//! Ingenting skickas över nätet: allt är filer, och personuppgifterna stannar i dem.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::export::xml_escape as esc;
use crate::i18n::{english, tr, trf, trl};
use crate::model::{DnsRecordKind, NodeKind, ServiceKind, Topology};
use crate::uppdrag::{self, Check, Exercise, Graded, Probe, Protokoll, Task};

pub mod exempel;
pub mod forslag;

pub const VERSION: u32 = 1;
/// Filändelsen för en inlämning, utan punkt.
pub const EXTENSION: &str = "natsvar";
/// Lärarens egna kommentarer och justeringar, i mappen med inlämningarna.
pub const ASSESSMENT_FILE: &str = "klassrum-bedomning.json";
pub const MAX_BYTES: usize = 4 << 20;
pub const MAX_FILES: usize = 200;
pub const MAX_TOTAL: u64 = 100 << 20;
/// Flest prov i det byggda nätet per uppgift.
pub const MAX_PROBES: usize = 600;
const MAX_OUTPUT: usize = 64 * 1024;
pub const MAX_NAME: usize = 100;
pub const MAX_COMMENT: usize = 2000;
pub const MAX_ADJUST: i32 = 10_000;

/// Utdata per prov i det byggda nätet. `None` = kommandot misslyckades.
pub type Evidence = BTreeMap<String, Option<String>>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn sha256(data: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}

/// Summan av uppdraget som eleven får. Lärarfilen och elevfilen ger samma.
pub fn assignment_hash(e: &Exercise) -> String {
    let v = serde_json::to_value(e.student_version()).unwrap_or_default();
    sha256(v.to_string().as_bytes())
}

/// Vilket uppdrag inlämningen gäller.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    #[serde(default)]
    pub id: String,
    pub sha256: String,
    #[serde(default)]
    pub title: String,
}

/// En uppgift i inlämningen.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct TaskAnswer {
    /// Antal ledtrådar som visades.
    #[serde(default)]
    pub hints: u32,
    /// Svaren på frågorna, i ordning.
    #[serde(default)]
    pub answers: Vec<String>,
    /// Elevens ritning.
    pub drawing: Topology,
    /// Resultat från det byggda nätet på elevens dator.
    #[serde(default)]
    pub evidence: Evidence,
    /// Elevens egen rättning, ett värde per mål och fråga. Tom i ett prov.
    #[serde(default)]
    pub results: Vec<bool>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub version: u32,
    pub assignment: Assignment,
    /// Skrivet av eleven. Får vara tomt.
    #[serde(default)]
    pub student: String,
    /// Sekunder sedan 1970.
    pub started: u64,
    pub finished: u64,
    /// Vilket inlämningsförsök det är, från 1.
    pub attempt: u32,
    pub tasks: Vec<TaskAnswer>,
    #[serde(default)]
    pub sha256: String,
}

/// Summan av innehållet utan fältet `sha256`.
fn content_hash(v: &Value) -> String {
    let mut v = v.clone();
    if let Some(o) = v.as_object_mut() {
        o.remove("sha256");
    }
    sha256(v.to_string().as_bytes())
}

/// Inlämningen som lästes, och om innehållet stämmer med summan.
pub struct Loaded {
    pub submission: Submission,
    pub intact: bool,
}

impl Submission {
    fn verify(&self) -> Result<()> {
        if self.version != VERSION {
            bail!(
                "Filen har version {}, men den här versionen av Nätlabb läser version {VERSION}.",
                self.version
            );
        }
        uppdrag::text_ok("Elevens namn", &self.student, MAX_NAME)?;
        if self.student.contains(['\n', '\t']) {
            bail!("Elevens namn innehåller styrtecken.");
        }
        uppdrag::text_ok("Titeln", &self.assignment.title, uppdrag::MAX_TITLE)?;
        uppdrag::text_ok("Uppdragets id", &self.assignment.id, 40)?;
        uppdrag::text_ok("Uppdragets summa", &self.assignment.sha256, 64)?;
        if self.tasks.is_empty() || self.tasks.len() > uppdrag::MAX_TASKS {
            bail!("Inlämningen ska ha 1 till {} uppgifter.", uppdrag::MAX_TASKS);
        }
        for (i, t) in self.tasks.iter().enumerate() {
            let at = || format!("Uppgift {}", i + 1);
            if t.answers.len() > uppdrag::MAX_QUESTIONS
                || t.results.len() > uppdrag::MAX_GOALS + uppdrag::MAX_QUESTIONS
                || t.evidence.len() > MAX_PROBES
            {
                bail!("Uppgift {}: för många svar eller resultat.", i + 1);
            }
            for a in &t.answers {
                uppdrag::text_ok("Ett svar", a, uppdrag::MAX_ANSWER).with_context(at)?;
            }
            if t.evidence
                .iter()
                .any(|(k, v)| k.len() > 64 || v.as_ref().is_some_and(|o| o.len() > MAX_OUTPUT))
            {
                bail!("Uppgift {}: ett resultat är för stort.", i + 1);
            }
            uppdrag::topology_ok(&t.drawing).with_context(at)?;
        }
        Ok(())
    }

    /// Filens text, med summan ifylld.
    pub fn to_json(&self) -> Result<String> {
        let mut s = self.clone();
        for n in s.tasks.iter_mut().flat_map(|t| &mut t.drawing.nodes) {
            for service in &mut n.ns.services {
                service.data_id.clear();
            }
        }
        s.sha256.clear();
        s.verify()?;
        let mut v = serde_json::to_value(&s)?;
        let sum = content_hash(&v);
        v["sha256"] = Value::String(sum);
        let text = serde_json::to_string_pretty(&v)?;
        if text.len() > MAX_BYTES {
            bail!("Inlämningen blir för stor (högst {} MB).", MAX_BYTES >> 20);
        }
        Ok(text + "\n")
    }

    pub fn parse(text: &str) -> Result<Loaded> {
        if text.len() > MAX_BYTES {
            bail!("Inlämningen är för stor (högst {} MB).", MAX_BYTES >> 20);
        }
        let v: Value = serde_json::from_str(text).context("Filen är inte en inlämning")?;
        let submission: Submission =
            serde_json::from_value(v.clone()).context("Filen är inte en inlämning")?;
        submission.verify()?;
        let intact = v["sha256"].as_str() == Some(content_hash(&v).as_str());
        Ok(Loaded { submission, intact })
    }

    pub fn load(path: &Path) -> Result<Loaded> {
        Submission::parse(&read_limited(path, MAX_BYTES)?)
    }

    /// Skriver en ny fil. En befintlig skrivs aldrig över.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = self.to_json()?;
        let secret = self.tasks.iter().any(|t| crate::skydd::has_secrets(&t.drawing));
        crate::skydd::create_new(path, text.as_bytes(), secret)
            .with_context(|| format!("kunde inte skriva {}", path.display()))
    }
}

/// Skriver en ny fil, aldrig över en befintlig.
pub fn write_new(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .with_context(|| format!("kunde inte skriva {}", path.display()))
}

/// En vanlig fil (inte en länk eller ett rör) på högst `max` byte.
fn read_limited(path: &Path, max: usize) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let context = || format!("kunde inte läsa {}", path.display());
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(context)?;
    if !f.metadata()?.is_file() {
        bail!("{} är inte en vanlig fil.", path.display());
    }
    let mut text = String::new();
    f.take(max as u64 + 1)
        .read_to_string(&mut text)
        .with_context(context)?;
    if text.len() > max {
        bail!("{} är för stor.", path.display());
    }
    Ok(text)
}

// ---------------------------------------------------------------- det byggda nätet

/// Nyckeln för ett prov: samma ritning och mål ger samma på elevens och lärarens dator.
pub fn probe_key(p: &Probe) -> String {
    sha256(p.argv.join("\0").as_bytes())
}

/// En allmän uppsättning prov för ritningen, som inte beror på målen: lyssnande portar,
/// routinggrannar, DHCP-lån, namn, HTTPS, ping, portar och vägar mellan enheterna.
pub fn probe_set(t: &Topology) -> Vec<Probe> {
    let hosts: Vec<&str> = t
        .nodes
        .iter()
        .filter(|n| n.netns().is_some() && !matches!(n.kind, NodeKind::Switch))
        .map(|n| n.name.as_str())
        .collect();
    let targets: Vec<&str> = hosts
        .iter()
        .copied()
        .filter(|h| uppdrag::fixed_address(t, h))
        .collect();
    let mut checks: Vec<Check> = Vec::new();
    let mut names = BTreeSet::new();
    let mut https = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for n in &t.nodes {
        for s in &n.ns.services {
            checks.push(Check::Tjanst {
                enhet: n.name.clone(),
                tjanst: s.kind,
            });
            let port = if s.port == 0 { s.kind.port() } else { s.port };
            if port != 0 && s.kind != ServiceKind::Vpn {
                ports.insert((n.name.as_str(), port));
            }
            for z in &s.zones {
                for r in z.records.iter().filter(|r| r.kind == DnsRecordKind::A) {
                    names.insert(match r.name.as_str() {
                        "@" | "" => z.name.clone(),
                        name => format!("{name}.{}", z.name),
                    });
                }
            }
            if crate::webcert::enabled(s) {
                ports.insert((n.name.as_str(), crate::webcert::HTTPS_PORT));
                https.extend(
                    crate::webcert::sans(t, n, s)
                        .split(',')
                        .filter_map(|e| e.split_once(':').map(|(_, v)| v.to_string())),
                );
            }
        }
        for (has, protokoll) in [
            (n.ns.routing.ospf.is_some(), Protokoll::Ospf),
            (n.ns.routing.bgp.is_some(), Protokoll::Bgp),
        ] {
            if has {
                checks.push(Check::Granne {
                    enhet: n.name.clone(),
                    protokoll,
                    granne: n.name.clone(),
                });
            }
        }
        for l in t.links_of(n.id) {
            if let Some((me, _)) = l.ends_for(n.id)
                && me.iface.dhcp
            {
                checks.push(Check::Lan {
                    enhet: n.name.clone(),
                    granssnitt: me.iface.name.clone(),
                    forsta: "0.0.0.0".into(),
                    sista: "255.255.255.255".into(),
                });
            }
        }
    }
    for &fran in &hosts {
        for namn in &names {
            checks.push(Check::Namn {
                fran: fran.into(),
                namn: namn.clone(),
                ip: "0.0.0.0".into(),
            });
        }
        for namn in &https {
            checks.push(Check::Https {
                fran: fran.into(),
                namn: namn.clone(),
            });
        }
    }
    let pairs: Vec<(&str, &str)> = hosts
        .iter()
        .flat_map(|&a| targets.iter().filter(move |&&b| a != b).map(move |&b| (a, b)))
        .collect();
    checks.extend(pairs.iter().map(|(a, b)| Check::reach(a, b)));
    for &(a, b) in &pairs {
        checks.extend(
            ports
                .iter()
                .filter(|(n, _)| *n == b)
                .map(|&(_, port)| Check::Nar {
                    fran: a.into(),
                    till: b.into(),
                    port: Some(port),
                    proto: uppdrag::Proto::Tcp,
                    byte: None,
                    ska: true,
                }),
        );
    }
    checks.extend(pairs.iter().map(|(a, b)| Check::Vag {
        fran: a.to_string(),
        till: b.to_string(),
        genom: b.to_string(),
    }));
    let mut seen = BTreeSet::new();
    checks
        .iter()
        .filter_map(|c| uppdrag::probe(t, c))
        .filter(|p| seen.insert(p.argv.clone()))
        .take(MAX_PROBES)
        .collect()
}

/// Kör proven, några i taget (bara läsande kommandon). HTTPS-proven körs efter de lätta och bara
/// två i taget, så att lasten inte får ett namnuppslag att gå ut på tid. Vägspårningarna körs sist
/// och en i taget: routrarna begränsar hur många ICMP-svar de skickar, så samtidiga spårningar
/// tappar hopp.
pub fn collect(probes: &[Probe], run: &(dyn Fn(&[String]) -> Option<String> + Sync)) -> Evidence {
    let has = |p: &Probe, prog: &str| p.argv.iter().any(|a| a == prog);
    let (paths, others): (Vec<&Probe>, Vec<&Probe>) = probes.iter().partition(|p| has(p, "traceroute"));
    let (https, light): (Vec<&Probe>, Vec<&Probe>) = others.into_iter().partition(|p| has(p, "curl"));
    let out = Mutex::new(Evidence::new());
    let one = |p: &Probe| {
        let result = run(&p.argv);
        // En för stor utdata går inte att tolka hel: hellre ingen uppgift alls.
        if result.as_ref().is_none_or(|o| o.len() <= MAX_OUTPUT)
            && let Ok(mut m) = out.lock()
        {
            m.insert(probe_key(p), result);
        }
    };
    for (list, workers) in [(light, 8), (https, 2), (paths, 1)] {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    while let Some(p) = list.get(next.fetch_add(1, Ordering::Relaxed)) {
                        one(p);
                    }
                });
            }
        });
    }
    out.into_inner().unwrap_or_default()
}

/// Målens resultat i det byggda nätet enligt `evidence`, och hur många mål som skulle gå att
/// pröva där men inte finns med.
pub fn live_results(task: &Task, drawing: &Topology, evidence: &Evidence) -> (BTreeMap<usize, bool>, usize) {
    let mut live = BTreeMap::new();
    let mut unchecked = 0;
    for (i, p) in uppdrag::probes(drawing, task) {
        match evidence.get(&probe_key(&p)) {
            Some(out) => {
                live.insert(i, p.passed(out.as_deref()));
            }
            None => unchecked += 1,
        }
    }
    (live, unchecked)
}

// ---------------------------------------------------------------- rättning

#[derive(Clone, Debug, PartialEq)]
pub struct TaskGrade {
    /// Målen och sedan frågorna.
    pub graded: Vec<Graded>,
    pub score: u32,
    pub max: u32,
    pub hints: u32,
    /// Mål som inte gick att pröva i det byggda nätet (bara ritningen rättades).
    pub unchecked: usize,
}

/// Rättar en uppgift mot lärarens mål.
pub fn grade_task(task: &Task, answer: &TaskAnswer) -> TaskGrade {
    let (live, unchecked) = live_results(task, &answer.drawing, &answer.evidence);
    let graded = uppdrag::grade_all(task, &answer.drawing, &live, &answer.answers);
    let hints = (answer.hints as usize).min(task.hints.len());
    TaskGrade {
        score: task.score(&graded, hints),
        max: task.max_points(),
        hints: hints as u32,
        graded,
        unchecked,
    }
}

/// Rättar hela inlämningen. En uppgift som saknas ger noll.
pub fn grade(e: &Exercise, s: &Submission) -> Vec<TaskGrade> {
    e.tasks
        .iter()
        .enumerate()
        .map(|(i, task)| match s.tasks.get(i) {
            Some(a) => grade_task(task, a),
            None => TaskGrade {
                graded: uppdrag::grade_all(task, &Topology::default(), &BTreeMap::new(), &[])
                    .into_iter()
                    .map(|g| Graded {
                        ok: false,
                        why: "Uppgiften lämnades inte in.".into(),
                        ..g
                    })
                    .collect(),
                score: 0,
                max: task.max_points(),
                hints: 0,
                unchecked: 0,
            },
        })
        .collect()
}

// ---------------------------------------------------------------- lärarens översikt

/// Lärarens egen bedömning av en inlämning.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    /// Poäng att lägga till (eller dra av).
    #[serde(default)]
    pub adjust: i32,
    #[serde(default)]
    pub comment: String,
}

/// Bedömningarna, per filnamn.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Assessments {
    #[serde(default)]
    pub students: BTreeMap<String, Assessment>,
}

impl Assessments {
    fn verify(&self) -> Result<()> {
        if self.students.len() > MAX_FILES {
            bail!("För många bedömningar.");
        }
        for (name, a) in &self.students {
            uppdrag::text_ok("Filnamnet", name, 255)?;
            uppdrag::text_ok("Kommentaren", &a.comment, MAX_COMMENT)?;
            if a.adjust.abs() > MAX_ADJUST {
                bail!("Justeringen är för stor.");
            }
        }
        Ok(())
    }

    /// Saknas filen är den tom.
    pub fn load(dir: &Path) -> Result<Assessments> {
        let path = dir.join(ASSESSMENT_FILE);
        if !path.exists() {
            return Ok(Assessments::default());
        }
        let a: Assessments = serde_json::from_str(&read_limited(&path, MAX_BYTES)?)
            .context("bedömningsfilen går inte att läsa")?;
        a.verify()?;
        Ok(a)
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        self.verify()?;
        let path = dir.join(ASSESSMENT_FILE);
        let tmp = dir.join(format!(".{ASSESSMENT_FILE}.{}", std::process::id()));
        write_new(&tmp, &(serde_json::to_string_pretty(self)? + "\n"))?;
        std::fs::rename(&tmp, &path).with_context(|| format!("kunde inte skriva {}", path.display()))
    }
}

/// En elevs rad.
#[derive(Clone, Debug, Serialize)]
pub struct Row {
    pub file: String,
    /// Elevens namn, annars filnamnet.
    pub student: String,
    /// Poäng efter rättningen, före justeringen.
    pub points: u32,
    pub adjust: i32,
    pub total: u32,
    pub max: u32,
    pub seconds: u64,
    pub attempt: u32,
    pub hints: u32,
    /// Ett värde per mål och fråga, i samma ordning som `Overview::goals`.
    pub passed: Vec<bool>,
    pub comment: String,
    pub warnings: Vec<String>,
    #[serde(skip)]
    pub submission: Submission,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Mistake {
    pub goal: String,
    pub failed: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Overview {
    pub title: String,
    /// Målen och frågorna, `uppgift.nummer` följt av texten.
    pub goals: Vec<String>,
    pub students: Vec<Row>,
    /// Filer som inte gick att läsa: (filnamn, varför).
    pub errors: Vec<(String, String)>,
    /// Vanligaste felen först.
    pub mistakes: Vec<Mistake>,
}

/// Inlämningarna i mappen, sorterade efter namn.
fn files(dir: &Path, errors: &mut Vec<(String, String)>) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("kunde inte läsa {}", dir.display()))? {
        let path = entry?.path();
        if path.extension().is_some_and(|x| x == EXTENSION) {
            out.push(path);
        }
    }
    out.sort();
    if out.len() > MAX_FILES {
        errors.push((
            String::new(),
            format!("Bara de {MAX_FILES} första inlämningarna läses."),
        ));
        out.truncate(MAX_FILES);
    }
    Ok(out)
}

fn goal_labels(e: &Exercise) -> Vec<String> {
    e.tasks
        .iter()
        .enumerate()
        .flat_map(|(i, t)| {
            t.goals
                .iter()
                .map(Check::text)
                .chain(t.questions.iter().map(|q| q.text.clone()))
                .enumerate()
                .map(move |(j, text)| format!("{}.{} {text}", i + 1, j + 1))
        })
        .collect()
}

/// Läser mappen och rättar om varje inlämning på ritningen mot `e` (lärarfilen).
pub fn overview(e: &Exercise, dir: &Path) -> Result<Overview> {
    if e.closed {
        bail!("Det här är elevfilen till ett prov. Öppna lärarfilen, som har målen och svaren.");
    }
    let mut errors = Vec::new();
    let paths = files(dir, &mut errors)?;
    let assessments = Assessments::load(dir)?;
    let hash = assignment_hash(e);
    let mut students = Vec::new();
    let mut total = 0;
    for path in paths {
        let file = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        total += std::fs::symlink_metadata(&path).map_or(0, |m| m.len());
        if total > MAX_TOTAL {
            errors.push((file, "Mappen är för stor: resten läses inte.".into()));
            break;
        }
        let loaded = match Submission::load(&path) {
            Ok(l) => l,
            Err(err) => {
                errors.push((file, format!("{err:#}")));
                continue;
            }
        };
        let s = loaded.submission;
        let grades = grade(e, &s);
        let mut warnings = Vec::new();
        if !loaded.intact {
            warnings.push("Filen har ändrats efter inlämningen.".to_string());
        }
        if s.assignment.sha256 != hash {
            warnings.push("Inlämningen gäller en annan uppdragsfil.".into());
        }
        let seconds = s.finished.saturating_sub(s.started);
        if e.minutes.is_some_and(|m| seconds > u64::from(m) * 60 + 60) {
            warnings.push("Tidsgränsen överskreds.".into());
        }
        if e.attempts.is_some_and(|a| s.attempt > a) {
            warnings.push("Fler försök än tillåtet.".into());
        }
        let unchecked: usize = grades.iter().map(|g| g.unchecked).sum();
        if unchecked > 0 {
            warnings.push(format!(
                "{unchecked} mål prövades bara mot ritningen, inte i det byggda nätet."
            ));
        }
        let a = assessments.students.get(&file).cloned().unwrap_or_default();
        let points: u32 = grades.iter().map(|g| g.score).sum();
        let student = if s.student.trim().is_empty() {
            file.clone()
        } else {
            s.student.trim().to_string()
        };
        students.push(Row {
            student,
            points,
            adjust: a.adjust,
            total: u32::try_from((i64::from(points) + i64::from(a.adjust)).max(0)).unwrap_or(0),
            max: grades.iter().map(|g| g.max).sum(),
            seconds,
            attempt: s.attempt,
            hints: grades.iter().map(|g| g.hints).sum(),
            passed: grades
                .iter()
                .flat_map(|g| g.graded.iter().map(|x| x.ok))
                .collect(),
            comment: a.comment,
            warnings,
            submission: s,
            file,
        });
    }
    let goals = goal_labels(e);
    let mut mistakes: Vec<Mistake> = goals
        .iter()
        .enumerate()
        .map(|(i, goal)| Mistake {
            goal: goal.clone(),
            failed: students
                .iter()
                .filter(|s| s.passed.get(i) == Some(&false))
                .count(),
        })
        .filter(|m| m.failed > 0)
        .collect();
    mistakes.sort_by_key(|m| std::cmp::Reverse(m.failed));
    Ok(Overview {
        title: e.title.clone(),
        goals,
        students,
        errors,
        mistakes,
    })
}

// ---------------------------------------------------------------- export

/// Ett fält i CSV. Text som ett kalkylprogram skulle tolka som en formel får en apostrof först.
fn csv_field(s: &str) -> String {
    let formula = s
        .trim_start_matches([' ', '\u{a0}'])
        .starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠']);
    let guard = if formula { "'" } else { "" };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

/// Översikten som CSV (semikolon, UTF-8 med BOM).
pub fn csv(o: &Overview) -> String {
    let mut out = String::from("\u{feff}");
    let mut head: Vec<String> = [
        "Elev",
        "Fil",
        "Poäng",
        "Justering",
        "Summa",
        "Max",
        "Sekunder",
        "Försök",
        "Ledtrådar",
    ]
    .iter()
    .map(|h| csv_field(tr(h)))
    .collect();
    head.extend(o.goals.iter().map(|g| csv_field(&trl(g))));
    head.extend([csv_field(tr("Kommentar")), csv_field(tr("Varningar"))]);
    let _ = write!(out, "{}\r\n", head.join(";"));
    for s in &o.students {
        let mut row = vec![csv_field(&s.student), csv_field(&s.file)];
        row.extend(
            [
                i64::from(s.points),
                i64::from(s.adjust),
                i64::from(s.total),
                i64::from(s.max),
                i64::try_from(s.seconds).unwrap_or(i64::MAX),
                i64::from(s.attempt),
                i64::from(s.hints),
            ]
            .map(|n| n.to_string()),
        );
        row.extend(
            s.passed
                .iter()
                .map(|ok| csv_field(tr(if *ok { "ja" } else { "nej" }))),
        );
        row.push(csv_field(&s.comment));
        let warnings: Vec<_> = s.warnings.iter().map(|w| trl(w).into_owned()).collect();
        row.push(csv_field(&warnings.join(" ")));
        let _ = write!(out, "{}\r\n", row.join(";"));
    }
    out
}

/// Översikten som en fristående HTML-sida (skriv ut till PDF från webbläsaren).
pub fn html(o: &Overview, created: &str) -> String {
    let mut out = format!(
        "<!DOCTYPE html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n\
         <style>\n{}</style>\n</head>\n<body>\n<h1>{}</h1>\n<p class=\"muted\">{}</p>\n",
        if english() { "en" } else { "sv" },
        esc(&o.title),
        crate::report::STYLE,
        esc(&o.title),
        esc(&trf(format!(
            "Klassrumsrapport från Nätlabb, skapad {created}. Inlämningarna är inte signerade, \
             och resultat från det byggda nätet kommer från elevernas datorer."
        ))),
    );
    let _ = writeln!(out, "<h2>{}</h2>", esc(tr("Resultat")));
    let rows: Vec<Vec<String>> = o
        .students
        .iter()
        .map(|s| {
            vec![
                s.student.clone(),
                trf(format!("{} av {}", s.total, s.max)),
                crate::exam::clock(s.seconds),
                s.attempt.to_string(),
                s.hints.to_string(),
                s.comment.clone(),
                s.warnings
                    .iter()
                    .map(|w| trl(w).into_owned())
                    .collect::<Vec<_>>()
                    .join(" "),
            ]
        })
        .collect();
    crate::report::table(
        &mut out,
        &[
            tr("Elev"),
            tr("Poäng"),
            tr("Tid"),
            tr("Försök"),
            tr("Ledtrådar"),
            tr("Kommentar"),
            tr("Varningar"),
        ],
        &rows,
    );
    if !o.mistakes.is_empty() {
        let _ = writeln!(out, "<h2>{}</h2>", esc(tr("Vanligaste felen")));
        let rows: Vec<Vec<String>> = o
            .mistakes
            .iter()
            .map(|m| vec![trl(&m.goal).into_owned(), m.failed.to_string()])
            .collect();
        crate::report::table(&mut out, &[tr("Mål"), tr("Antal som missade")], &rows);
    }
    let _ = writeln!(out, "<h2>{}</h2>", esc(tr("Per mål")));
    let mut head = vec![tr("Elev").to_string()];
    head.extend(o.goals.iter().map(|g| trl(g).into_owned()));
    let head: Vec<&str> = head.iter().map(String::as_str).collect();
    let rows: Vec<Vec<String>> = o
        .students
        .iter()
        .map(|s| {
            std::iter::once(s.student.clone())
                .chain(
                    s.passed
                        .iter()
                        .map(|ok| tr(if *ok { "ja" } else { "nej" }).to_string()),
                )
                .collect()
        })
        .collect();
    crate::report::table(&mut out, &head, &rows);
    out.push_str("</body>\n</html>\n");
    out
}

#[cfg(test)]
#[path = "klassrum/tests.rs"]
mod tests;
