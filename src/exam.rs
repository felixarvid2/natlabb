//! Provläget i Academy: flera felsökningsuppdrag i följd med tidsgräns, utan ledtrådar och
//! lösning, som rättas automatiskt och ger poäng.
//!
//! Allt här är utan gränssnitt. Tiden skickas alltid in som `now` (sekunder sedan 1970) och
//! valet av uppdrag styrs av ett frö, så att ett prov kan återskapas och testas.
//!
//! Regler:
//! - Klockan startar när första uppdraget ligger i ritningen (`Exam::shown`), inte när provet
//!   skapas, så att frågan om att ersätta ritningen inte räknas.
//! - Ett löst uppdrag ger svårighet × 10 poäng, plus halva poängen om det löstes inom halva sin
//!   andel av provtiden. Överhoppade, avbrutna och de som tiden tog ifrån ger 0.
//! - `Exam::result` går att anropa när som helst: det som inte är klart räknas som avbrutet.
//!   Fönstret sparar den bilden efter varje förändring, så att ett prov som avbryts av att
//!   programmet stängs finns kvar i historiken.

use serde::{Deserialize, Serialize};

use crate::model::Topology;
use crate::scenario::{self, FaultKind, Rng, Scenario};
use crate::templates;

pub const MAX_TASKS: usize = 10;
pub const MIN_MINUTES: u32 = 1;
pub const MAX_MINUTES: u32 = 180;
/// Så många försök sparas i historiken.
pub const HISTORY: usize = 50;

/// Valen innan provet.
#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    /// Feltyper som får förekomma.
    pub topics: Vec<FaultKind>,
    pub tasks: usize,
    pub minutes: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            topics: FaultKind::ALL.to_vec(),
            tasks: 5,
            minutes: 20,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Outcome {
    Solved,
    Skipped,
    TimedOut,
    #[default]
    Aborted,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Solved => "löst",
            Outcome::Skipped => "överhoppat",
            Outcome::TimedOut => "tiden tog slut",
            Outcome::Aborted => "avbrutet",
        }
    }
}

/// Ett uppdrags resultat. Alla fält har standardvärden, så att gamla sparningar läses.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct TaskResult {
    /// Feltypen som text (`FaultKind::label`), så att en okänd typ aldrig stoppar inläsningen.
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub outcome: Outcome,
    #[serde(default)]
    pub points: u32,
    #[serde(default)]
    pub max: u32,
    #[serde(default)]
    pub secs: u64,
}

/// Ett sparat provförsök.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct ExamResult {
    /// Fröet: skiljer försöken åt.
    #[serde(default)]
    pub id: u64,
    /// När klockan startade, sekunder sedan 1970.
    #[serde(default)]
    pub started: u64,
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub minutes: u32,
    /// Använd tid i sekunder.
    #[serde(default)]
    pub secs: u64,
    #[serde(default)]
    pub tasks: Vec<TaskResult>,
}

impl ExamResult {
    pub fn score(&self) -> u32 {
        self.tasks.iter().map(|t| t.points).sum()
    }

    pub fn max(&self) -> u32 {
        self.tasks.iter().map(|t| t.max).sum()
    }

    pub fn percent(&self) -> u32 {
        (self.score() * 100 + self.max() / 2)
            .checked_div(self.max())
            .unwrap_or(0)
    }

    pub fn solved(&self) -> usize {
        self.tasks.iter().filter(|t| t.outcome == Outcome::Solved).count()
    }

    pub fn aborted(&self) -> bool {
        self.tasks.iter().any(|t| t.outcome == Outcome::Aborted)
    }
}

/// Lägger in (eller ersätter) försöket i historiken; de äldsta faller bort.
pub fn record(history: &mut Vec<ExamResult>, r: ExamResult) {
    match history.iter_mut().find(|x| x.id == r.id) {
        Some(x) => *x = r,
        None => history.push(r),
    }
    if history.len() > HISTORY {
        history.drain(..history.len() - HISTORY);
    }
}

/// Ett uppdrag i provet.
#[derive(Clone, Debug)]
pub struct Question {
    pub template: String,
    pub scenario: Scenario,
}

/// Ett pågående (eller avslutat) prov.
#[derive(Clone, Debug)]
pub struct Exam {
    pub config: Config,
    pub seed: u64,
    pub questions: Vec<Question>,
    results: Vec<TaskResult>,
    started: Option<u64>,
    /// När det aktuella uppdraget lades i ritningen.
    shown_at: Option<u64>,
    finished_at: Option<u64>,
}

fn base_points(difficulty: u8) -> u32 {
    u32::from(difficulty) * 10
}

fn max_points(difficulty: u8) -> u32 {
    base_points(difficulty) * 3 / 2
}

impl Exam {
    /// Väljer uppdrag: ämnena i blandad ordning, turvis, och för vart och ett den första mallen
    /// (i blandad ordning) som felet går att stoppa in i.
    pub fn generate(config: Config, seed: u64) -> anyhow::Result<Exam> {
        if config.topics.is_empty() {
            anyhow::bail!("Välj minst ett ämne.");
        }
        let config = Config {
            tasks: config.tasks.clamp(1, MAX_TASKS),
            minutes: config.minutes.clamp(MIN_MINUTES, MAX_MINUTES),
            topics: config.topics,
        };
        let mut rng = Rng(seed);
        let mut topics = config.topics.clone();
        rng.shuffle(&mut topics);
        let mut tpls = templates::all();
        let mut questions: Vec<Question> = Vec::new();
        let mut dry = 0;
        let mut i = 0;
        while questions.len() < config.tasks && dry < topics.len() {
            let kind = topics[i % topics.len()];
            i += 1;
            rng.shuffle(&mut tpls);
            // Helst en mall som inte redan har använts för samma feltyp.
            let used = |id: &str| {
                questions
                    .iter()
                    .any(|q| q.template == id && q.scenario.fault == kind)
            };
            tpls.sort_by_key(|t| used(t.id));
            let found = tpls.iter().find_map(|t| {
                // Utan slumpade mappnamn, så att samma frö ger samma prov.
                let mut base = (t.build)();
                for s in base.nodes.iter_mut().flat_map(|n| &mut n.ns.services) {
                    s.data_id.clear();
                }
                let mut s = scenario::generate(&base, Some(kind), rng.next_u64()).ok()?;
                // Mallens namn och anteckningar beskriver det fungerande nätet: de följer inte med.
                s.broken.name = "Provuppdrag".into();
                s.broken.notes.clear();
                Some(Question {
                    template: t.id.to_string(),
                    scenario: s,
                })
            });
            match found {
                Some(q) => {
                    questions.push(q);
                    dry = 0;
                }
                None => dry += 1,
            }
        }
        if questions.len() < config.tasks {
            anyhow::bail!("Det går inte att skapa uppdrag för de valda ämnena.");
        }
        Ok(Exam {
            config,
            seed,
            questions,
            results: Vec::new(),
            started: None,
            shown_at: None,
            finished_at: None,
        })
    }

    /// Det aktuella uppdragets nummer (från 0).
    pub fn index(&self) -> usize {
        self.results.len()
    }

    pub fn current(&self) -> Option<&Question> {
        if self.finished() {
            return None;
        }
        self.questions.get(self.results.len())
    }

    pub fn results(&self) -> &[TaskResult] {
        &self.results
    }

    pub fn started(&self) -> bool {
        self.started.is_some()
    }

    pub fn finished(&self) -> bool {
        self.finished_at.is_some()
    }

    /// Ligger det aktuella uppdraget i ritningen?
    pub fn is_shown(&self) -> bool {
        self.shown_at.is_some()
    }

    /// Det aktuella uppdraget ligger nu i ritningen.
    pub fn shown(&mut self, now: u64) {
        if !self.finished() && self.shown_at.is_none() && !self.tick(now) {
            self.started.get_or_insert(now);
            self.shown_at = Some(now);
        }
    }

    /// Sekunder kvar.
    pub fn remaining(&self, now: u64) -> u64 {
        let total = u64::from(self.config.minutes) * 60;
        match self.started {
            Some(s) => total.saturating_sub(now.saturating_sub(s)),
            None => total,
        }
    }

    fn outcome_for(&self, q: &Question, outcome: Outcome, secs: u64) -> TaskResult {
        let d = q.scenario.fault.difficulty();
        let budget = u64::from(self.config.minutes) * 60 / self.config.tasks as u64;
        let points = match outcome {
            Outcome::Solved if secs <= budget / 2 => max_points(d),
            Outcome::Solved => base_points(d),
            _ => 0,
        };
        TaskResult {
            kind: q.scenario.fault.label().to_string(),
            template: q.template.clone(),
            outcome,
            points,
            max: max_points(d),
            secs,
        }
    }

    fn push(&mut self, outcome: Outcome, now: u64) {
        let Some(q) = self.questions.get(self.results.len()) else {
            return;
        };
        let secs = self.shown_at.map_or(0, |s| now.saturating_sub(s));
        let r = self.outcome_for(q, outcome, secs);
        self.results.push(r);
        self.shown_at = None;
        if self.results.len() == self.questions.len() {
            self.finished_at = Some(now);
        }
    }

    fn end(&mut self, outcome: Outcome, now: u64) {
        while !self.finished() {
            self.push(outcome, now);
        }
    }

    /// Avslutar provet om tiden är ute. Sant = det hände nu.
    pub fn tick(&mut self, now: u64) -> bool {
        if self.finished() || self.started.is_none() || self.remaining(now) > 0 {
            return false;
        }
        // Tiden räknas till gränsen, inte till när programmet upptäckte den.
        let deadline = self.started.unwrap_or(now) + u64::from(self.config.minutes) * 60;
        self.end(Outcome::TimedOut, deadline);
        true
    }

    /// Rättar det aktuella uppdraget mot ritningen. Sant = löst nu (nästa står på tur).
    pub fn check(&mut self, now: u64, topo: &Topology) -> bool {
        if self.tick(now) || !self.is_shown() {
            return false;
        }
        let Some(q) = self.current() else { return false };
        if !scenario::check_solved(&q.scenario, topo).solved {
            return false;
        }
        self.push(Outcome::Solved, now);
        true
    }

    /// Hoppar över det aktuella uppdraget (0 poäng).
    pub fn skip(&mut self, now: u64) {
        if !self.tick(now) && !self.finished() {
            self.push(Outcome::Skipped, now);
        }
    }

    /// Avbryter provet: resten räknas som avbrutet.
    pub fn abort(&mut self, now: u64) {
        if !self.tick(now) {
            self.end(Outcome::Aborted, now);
        }
    }

    /// Försöket som det ser ut just nu; det som inte är klart räknas som avbrutet.
    pub fn result(&self, now: u64) -> ExamResult {
        let mut tasks = self.results.clone();
        for q in self.questions.iter().skip(tasks.len()) {
            tasks.push(self.outcome_for(q, Outcome::Aborted, 0));
        }
        let started = self.started.unwrap_or(now);
        let end = self.finished_at.unwrap_or(now);
        ExamResult {
            id: self.seed,
            started,
            topics: self.config.topics.iter().map(|k| k.label().to_string()).collect(),
            minutes: self.config.minutes,
            secs: end
                .saturating_sub(started)
                .min(u64::from(self.config.minutes) * 60),
            tasks,
        }
    }
}

/// `m:ss`.
pub fn clock(secs: u64) -> String {
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// `2026-12-23 14:05` i datorns tidszon.
pub fn local_time(secs: u64) -> String {
    let t = secs as libc::time_t;
    // SAFETY: `tm` är nollställd och båda pekarna är giltiga under anropet.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(tasks: usize, minutes: u32) -> Config {
        Config {
            topics: FaultKind::ALL.to_vec(),
            tasks,
            minutes,
        }
    }

    fn solve(e: &mut Exam, now: u64) -> bool {
        let base = e.current().unwrap().scenario.base.clone();
        e.check(now, &base)
    }

    #[test]
    fn same_seed_same_exam_and_every_topic_works() {
        let a = Exam::generate(cfg(10, 20), 7).unwrap();
        let b = Exam::generate(cfg(10, 20), 7).unwrap();
        assert_eq!(a.questions.len(), 10);
        for (x, y) in a.questions.iter().zip(&b.questions) {
            assert_eq!((&x.template, &x.scenario), (&y.template, &y.scenario));
        }
        // Även med e-post- och filservrar, som annars får slumpade mappnamn.
        for seed in 0..40 {
            let make = || {
                Exam::generate(cfg(1, 20), seed).unwrap().questions[0]
                    .scenario
                    .clone()
            };
            let s = make();
            if s.base
                .nodes
                .iter()
                .any(|n| n.ns.services.iter().any(|x| crate::svcdata::kind(x).is_some()))
            {
                assert_eq!(s, make(), "frö {seed}");
                break;
            }
        }
        // Alla ämnen går att välja ensamma, och uppdraget är inte löst från början.
        for k in FaultKind::ALL {
            let c = Config {
                topics: vec![k],
                tasks: 3,
                minutes: 10,
            };
            let e = Exam::generate(c, 1).unwrap_or_else(|x| panic!("{}: {x}", k.label()));
            for q in &e.questions {
                assert_eq!(q.scenario.fault, k);
                assert!(q.scenario.broken.notes.is_empty());
                assert!(!scenario::check_solved(&q.scenario, &q.scenario.broken).solved);
                assert!(scenario::check_solved(&q.scenario, &q.scenario.base).solved);
            }
        }
        let none = Config {
            topics: vec![],
            tasks: 3,
            minutes: 10,
        };
        assert!(Exam::generate(none, 1).is_err());
        let big = Exam::generate(cfg(999, 0), 1).unwrap();
        assert_eq!((big.config.tasks, big.config.minutes), (MAX_TASKS, MIN_MINUTES));
    }

    #[test]
    fn clock_starts_when_the_first_task_is_shown() {
        let mut e = Exam::generate(cfg(2, 10), 3).unwrap();
        assert!(!e.started() && !e.tick(1_000_000));
        assert_eq!(e.remaining(5000), 600);
        // Inget räknas innan uppdraget ligger i ritningen.
        let base = e.current().unwrap().scenario.base.clone();
        assert!(!e.check(100, &base));
        e.shown(1000);
        assert_eq!(e.remaining(1100), 500);
        e.shown(1200);
        assert_eq!(e.remaining(1200), 400, "klockan startar bara en gång");
    }

    #[test]
    fn score_has_difficulty_and_time_bonus() {
        // 2 uppdrag på 10 minuter: bonus inom 150 s.
        let mut e = Exam::generate(cfg(2, 10), 3).unwrap();
        let d: Vec<u32> = e
            .questions
            .iter()
            .map(|q| u32::from(q.scenario.fault.difficulty()))
            .collect();
        e.shown(1000);
        let broken = e.current().unwrap().scenario.broken.clone();
        assert!(!e.check(1001, &broken));
        assert!(solve(&mut e, 1150));
        assert!(!e.is_shown() && e.index() == 1);
        // Nästa rättas inte förrän det ligger i ritningen.
        assert!(!solve(&mut e, 1151));
        e.shown(1200);
        assert!(solve(&mut e, 1351));
        assert!(e.finished() && e.current().is_none());
        let r = e.result(9999);
        assert_eq!(r.tasks[0].points, d[0] * 15);
        assert_eq!(r.tasks[1].points, d[1] * 10);
        assert_eq!(r.score(), d[0] * 15 + d[1] * 10);
        assert_eq!(r.max(), (d[0] + d[1]) * 15);
        assert_eq!(
            (r.solved(), r.secs, r.tasks[1].secs, r.aborted()),
            (2, 351, 151, false)
        );
    }

    #[test]
    fn skip_timeout_and_abort_score_zero() {
        let mut e = Exam::generate(cfg(3, 1), 11).unwrap();
        e.shown(100);
        e.skip(110);
        assert_eq!(e.results()[0].outcome, Outcome::Skipped);
        e.shown(111);
        // Löst efter tiden räknas inte.
        assert!(!solve(&mut e, 160));
        assert!(e.finished());
        let r = e.result(500);
        assert_eq!(r.score(), 0);
        assert!(r.tasks[1..].iter().all(|t| t.outcome == Outcome::TimedOut));
        assert_eq!(r.secs, 60);

        let mut e = Exam::generate(cfg(3, 5), 11).unwrap();
        e.shown(100);
        assert!(solve(&mut e, 120));
        // Sparat mitt i provet: det som inte är klart är avbrutet.
        let mid = e.result(130);
        assert!(mid.aborted() && mid.solved() == 1 && mid.tasks.len() == 3);
        e.abort(140);
        assert!(e.finished());
        let end = e.result(999);
        assert_eq!(end.score(), mid.score());
        assert_eq!(end.secs, 40);
    }

    #[test]
    fn history_upserts_and_tolerates_old_files() {
        let mut e = Exam::generate(cfg(1, 5), 5).unwrap();
        e.shown(10);
        let mut h = Vec::new();
        record(&mut h, e.result(20));
        assert!(solve(&mut e, 30));
        record(&mut h, e.result(30));
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].solved(), 1);
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<Vec<ExamResult>>(&json).unwrap(), h);
        let old: ExamResult = serde_json::from_str(r#"{"tasks":[{}],"nytt":1}"#).unwrap();
        assert_eq!((old.score(), old.percent()), (0, 0));
        for i in 0..2 * HISTORY as u64 {
            record(
                &mut h,
                ExamResult {
                    id: 1000 + i,
                    ..Default::default()
                },
            );
        }
        assert_eq!(h.len(), HISTORY);
    }

    #[test]
    fn formats() {
        assert_eq!(clock(605), "10:05");
        assert_eq!(local_time(0).len(), 16);
    }
}
