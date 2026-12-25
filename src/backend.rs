//! Baksidan som bygger nätet: samma plan körs av `LinuxBackend` (på riktigt),
//! `DryRunBackend` (ingenting körs, allt noteras) och `TestBackend` (skriptade
//! svar och fel för automatiska tester). Det grafiska programmet och CLI:t
//! behöver inte känna till några Linuxkommandon: de ber om en plan
//! (`plan::build_plan`, `plan::diff_plan`, `preview::preview`) och lämnar den hit.
//!
//! # Transaktioner
//!
//! `apply` kör planens kommandon i ordning och för journal (`crate::journal`).
//! Går ett kommando fel avgör `ApplyMode` vad som händer:
//!
//! - `StopAndRollback`: stanna och ångra det som redan gjorts (bakvänt, med
//!   `Cmd::undo`). Vid en misslyckad uppdatering (`diff_plan`) återskapas
//!   också det som diffen tog bort (`Plan::restore`), så att nätet står som förut.
//! - `StopAndKeep`: stanna och låt det som byggts ligga kvar; `resume` kan sedan
//!   försöka igen från kommandot som misslyckades (när orsaken är åtgärdad).
//! - `ContinueOnError`: fortsätt och samla alla fel.
//!
//! # Märken och nedrivning
//!
//! `teardown` läser av vad som finns (`Owners`) och river bara det Nätlabb
//! själv skapat: länkar och bryggor med märket `natlabb` (ifalias /
//! `external_ids`), namnrymder med märke på `lo` eller i journalen. Allt annat
//! lämnas kvar med en förklaring i `TeardownResult::skipped`. `force` river
//! ändå (för labb byggda av 0.4.0, som saknar märken).

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::annotate::is_marked;
use crate::exec::Output;
use crate::inspect::{self, LiveState};
use crate::journal::{self, Entry, Journal, Phase, RunKind, Status};
use crate::model::Topology;
use crate::plan::{self, Cmd, Effect, Plan, ResKind, Resource, Step};

/// Kör ett kommando som root och ger utdata. Tråd-säker så att en bakgrundstråd kan äga den.
pub type Runner = Arc<dyn Fn(&Cmd) -> Result<Output> + Send + Sync>;

/// Kör kommandon som den här processen (som måste vara root) efter kontroll mot tillåtelselistan.
pub fn local_runner() -> Runner {
    Arc::new(|c: &Cmd| {
        let Some((prog, args)) = c.argv.split_first() else {
            return Ok(Output::default());
        };
        if let Err(e) = crate::allow::check(&c.argv) {
            return Ok(Output {
                code: Some(126),
                stdout: String::new(),
                stderr: format!("Nekad av säkerhetsregel: {e}"),
            });
        }
        match std::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(o) => Ok(Output {
                code: o.status.code(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }),
            Err(e) => Ok(Output {
                code: None,
                stdout: String::new(),
                stderr: format!("{prog}: {e}"),
            }),
        }
    })
}

/// Plats i en plan: steg och kommando i steget (båda från 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Pos {
    pub step: usize,
    pub cmd: usize,
}

/// Vad som ska hända när ett kommando misslyckas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    /// Stanna och ångra det som redan gjorts (standard).
    StopAndRollback,
    /// Stanna och låt det som byggts ligga kvar (för `resume`).
    StopAndKeep,
    /// Fortsätt med resten och samla felen.
    ContinueOnError,
}

/// Ett utfört kommando.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdRecord {
    pub pos: Pos,
    pub argv: Vec<String>,
    /// Datorn kommandot kördes på, se `Cmd::machine`.
    pub machine: Option<u32>,
    pub res: Option<Resource>,
    /// Fler resurser kommandot skapade (andra änden av ett veth-par).
    pub also: Vec<Resource>,
    pub effect: Effect,
    pub undo: Option<Vec<String>>,
    /// Utdata (stdout och stderr) om det fanns någon.
    pub output: String,
}

/// Ett kommando som misslyckades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub pos: Pos,
    /// Rubriken på steget ("Gränssnitt").
    pub step_title: String,
    pub argv: Vec<String>,
    pub res: Option<Resource>,
    pub stderr: String,
}

#[derive(Clone, Debug, Default)]
pub struct ApplyResult {
    /// Gick allt bra?
    pub ok: bool,
    /// Första felet: (steg, kommando, felutdata).
    pub failed_at: Option<(usize, usize, String)>,
    /// Alla fel (fler än ett bara med `ContinueOnError`).
    pub failures: Vec<Failure>,
    /// Kommandon som lyckades, i ordning. Vid `resume` ingår också de före startpunkten.
    pub done: Vec<CmdRecord>,
    /// Kommandon som ångrats (originalen), i den ordning de ångrades.
    pub rolled_back: Vec<CmdRecord>,
    /// Ångra-kommandon som misslyckades (resursen ligger kvar).
    pub rollback_failed: Vec<Failure>,
    /// Kördes `Plan::restore` (det gamla tillståndet återskapades efter en misslyckad uppdatering)?
    pub restored: bool,
    /// Sökväg till journalen, om den skrivs till disk.
    pub journal_path: Option<PathBuf>,
    pub run_id: Option<u64>,
    /// Kopia av planens återställningssteg, för `rollback`.
    pub restore: Vec<Step>,
    /// Rubrikerna på planens steg.
    pub titles: Vec<String>,
    /// Kom något `Delete`-kommando i planen att köras (då behövs `restore`)?
    ran_delete: bool,
}

impl ApplyResult {
    /// Resurserna som skapats och finns kvar (skapade och inte ångrade; det som låg i en
    /// ångrad namnrymd räknas som borta).
    pub fn created(&self) -> Vec<Resource> {
        let undone: HashSet<Pos> = self.rolled_back.iter().map(|r| r.pos).collect();
        let gone_ns: HashSet<&str> = self
            .rolled_back
            .iter()
            .filter_map(|r| r.res.as_ref())
            .filter(|r| r.kind == ResKind::Namespace)
            .map(|r| r.name.as_str())
            .collect();
        self.done
            .iter()
            .filter(|d| d.effect == Effect::Create && !undone.contains(&d.pos))
            .filter(|d| {
                !d.res
                    .iter()
                    .chain(d.also.iter())
                    .any(|r| r.ns.as_deref().is_some_and(|n| gone_ns.contains(n)))
            })
            .filter_map(|d| d.res.clone())
            .collect()
    }

    /// Rubriken på steg `i`.
    pub fn title(&self, i: usize) -> &str {
        self.titles.get(i).map(String::as_str).unwrap_or("?")
    }

    /// Rapport på svenska: vilket steg som föll, vad som skapades, vad som ångrades.
    pub fn report(&self) -> String {
        let mut s = String::new();
        if self.ok {
            s.push_str(&format!("Klart: {} kommandon utförda.\n", self.done.len()));
            return s;
        }
        for f in &self.failures {
            s.push_str(&format!(
                "Steg {} \"{}\", kommando {} misslyckades:\n  $ {}\n  {}\n",
                f.pos.step + 1,
                f.step_title,
                f.pos.cmd + 1,
                plan::cmd_line(&f.argv),
                if f.stderr.is_empty() {
                    "(inget felmeddelande)"
                } else {
                    &f.stderr
                }
            ));
        }
        let created: Vec<String> = self
            .done
            .iter()
            .filter(|d| d.effect == Effect::Create)
            .filter_map(|d| d.res.as_ref().map(|r| r.label()))
            .collect();
        if !created.is_empty() {
            s.push_str(&format!("Skapades före felet ({}):\n", created.len()));
            for c in &created {
                s.push_str(&format!("  - {c}\n"));
            }
        }
        if !self.rolled_back.is_empty() || self.restored {
            s.push_str(&format!("Ångrat: {} kommandon", self.rolled_back.len()));
            if self.restored {
                s.push_str("; det gamla tillståndet återskapades");
            }
            s.push('\n');
        }
        for f in &self.rollback_failed {
            s.push_str(&format!(
                "Kunde inte ångra: {} ({})\n",
                plan::cmd_line(&f.argv),
                f.stderr
            ));
        }
        let left = self.created().len();
        if left > 0 {
            s.push_str(&format!(
                "Kvar efter felet: {left} resurser (försök igen eller riv nätet).\n"
            ));
        }
        s
    }
}

/// Händelser under körningen, för ett grafiskt framstegsfält.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Kommando nummer `index` (från 0, över hela planen) av `total` startar.
    Start {
        pos: Pos,
        index: usize,
        total: usize,
        line: String,
    },
    Done {
        pos: Pos,
        ok: bool,
        /// Misslyckades men felet ska ignoreras.
        ignored: bool,
        output: String,
    },
    /// Ett ångra-kommando startar.
    UndoStart {
        pos: Pos,
        line: String,
    },
    UndoDone {
        pos: Pos,
        ok: bool,
        output: String,
    },
    Note(String),
}

pub type ProgressFn = Box<dyn FnMut(&Progress) + Send>;

/// Vem som äger vad på datorn, avläst från märken (se modulens inledning).
#[derive(Clone, Debug, Default)]
pub struct Owners {
    /// Namnrymder som finns: märkt (på `lo`)? `None` = kunde inte läsas.
    pub namespaces: Option<BTreeMap<String, bool>>,
    /// Gränssnitt i datorns namnrymd: märkt (ifalias)?
    pub host_links: Option<BTreeMap<String, bool>>,
    pub ovs_bridges: Option<BTreeMap<String, bool>>,
    pub ovs_ports: Option<BTreeMap<String, bool>>,
    /// Det journalen säger att Nätlabb skapat.
    pub journal: HashSet<Resource>,
}

/// Vem en resurs tillhör just nu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ownership {
    /// Finns och är Nätlabbs.
    Ours,
    /// Finns men är inte Nätlabbs.
    Foreign,
    /// Finns inte.
    Missing,
    /// Kunde inte avgöras.
    Unknown,
}

fn lookup(m: &Option<BTreeMap<String, bool>>, name: &str) -> Ownership {
    match m {
        None => Ownership::Unknown,
        Some(m) => match m.get(name) {
            Some(true) => Ownership::Ours,
            Some(false) => Ownership::Foreign,
            None => Ownership::Missing,
        },
    }
}

impl Owners {
    /// Äger Nätlabb `res` just nu? Bara resurser i datorns namnrymd och namnrymderna själva
    /// avgörs; sådant i en namnrymd följer namnrymden (`Ours` om den är vår).
    pub fn ownership(&self, res: &Resource) -> Ownership {
        if let Some(ns) = &res.ns {
            return self.namespace(ns);
        }
        match res.kind {
            ResKind::Namespace => self.namespace(&res.name),
            ResKind::Link | ResKind::Bridge | ResKind::Tap => lookup(&self.host_links, &res.name),
            ResKind::OvsBridge => lookup(&self.ovs_bridges, &res.name),
            ResKind::OvsPort => match lookup(&self.ovs_ports, &res.name) {
                Ownership::Missing => Ownership::Missing,
                o => o,
            },
            _ => Ownership::Ours,
        }
    }

    /// En namnrymd är vår om den är märkt eller finns i journalen.
    pub fn namespace(&self, name: &str) -> Ownership {
        match lookup(&self.namespaces, name) {
            Ownership::Foreign
                if self
                    .journal
                    .contains(&Resource::new(ResKind::Namespace, name, None)) =>
            {
                Ownership::Ours
            }
            o => o,
        }
    }
}

/// Tolkar `ip -j link show`: gränssnitt -> har märket?
pub fn parse_link_marks(json: &str) -> Option<BTreeMap<String, bool>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut m = BTreeMap::new();
    for e in v.as_array()? {
        let Some(name) = e.get("ifname").and_then(|x| x.as_str()) else {
            continue;
        };
        let alias = e.get("ifalias").and_then(|x| x.as_str()).unwrap_or("");
        m.insert(name.to_string(), is_marked(alias));
    }
    Some(m)
}

/// Tolkar `ovs-vsctl --format=json --columns=name,external_ids list bridge|port`.
pub fn parse_ovs_marks(json: &str) -> Option<BTreeMap<String, bool>> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let mut m = BTreeMap::new();
    for row in v.get("data")?.as_array()? {
        let row = row.as_array()?;
        let name = row.first()?.as_str()?.to_string();
        let mut marked = false;
        // external_ids är ["map", [[nyckel, värde], ...]]
        if let Some(pairs) = row
            .get(1)
            .and_then(|x| x.as_array())
            .and_then(|x| x.get(1))
            .and_then(|x| x.as_array())
        {
            marked = pairs
                .iter()
                .any(|p| p.get(0).and_then(|k| k.as_str()) == Some("natlabb"));
        }
        m.insert(name, marked);
    }
    Some(m)
}

/// Namnrymderna nätet `t` skapar.
fn netns_of(t: &Topology) -> Vec<String> {
    t.nodes
        .iter()
        .filter(|n| n.creates_netns())
        .map(|n| n.name.clone())
        .collect()
}

/// Läser av märkena på datorn. `ns` är namnrymderna som är intressanta.
pub fn collect_owners(
    run: &dyn Fn(&Cmd) -> Result<Output>,
    ns: &[String],
    journal: HashSet<Resource>,
) -> Owners {
    let read = |argv: &[&str]| -> Option<String> {
        let c = Cmd::read(argv.iter().map(|s| s.to_string()).collect());
        match run(&c) {
            Ok(o) if o.ok() => Some(o.stdout),
            _ => None,
        }
    };
    let existing: Option<Vec<String>> = read(&["ip", "netns", "list"]).map(|o| {
        o.lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(String::from)
            .collect()
    });
    let namespaces = existing.map(|have| {
        let mut m = BTreeMap::new();
        for n in ns.iter().filter(|n| have.contains(n)) {
            let out = read(&["ip", "netns", "exec", n, "ip", "-j", "link", "show", "lo"]);
            let marked = out
                .and_then(|o| parse_link_marks(&o))
                .and_then(|m| m.get("lo").copied())
                .unwrap_or(false);
            m.insert(n.clone(), marked);
        }
        m
    });
    let host_links = read(&["ip", "-j", "link", "show"]).and_then(|o| parse_link_marks(&o));
    // Utan Open vSwitch finns inga bryggor: tomt, inte okänt.
    let ovs = |table: &str| -> Option<BTreeMap<String, bool>> {
        match read(&[
            "ovs-vsctl",
            "--format=json",
            "--columns=name,external_ids",
            "list",
            table,
        ]) {
            Some(o) => parse_ovs_marks(&o),
            None => Some(BTreeMap::new()),
        }
    };
    Owners {
        namespaces,
        host_links,
        ovs_bridges: ovs("bridge"),
        ovs_ports: ovs("port"),
        journal,
    }
}

/// Ett kommando som nedrivningen hoppade över.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub res: Option<Resource>,
    pub argv: Vec<String>,
    /// Förklaring på svenska ("br0 finns men skapades inte av Nätlabb – lämnas kvar").
    pub reason: String,
}

/// Tar bort ur en nedrivningsplan det som inte är Nätlabbs (rent: bara plan och avläsning in).
/// `force` river allt.
pub fn filter_teardown(plan: &Plan, owners: &Owners, force: bool) -> (Plan, Vec<Skipped>) {
    let mut skipped: Vec<Skipped> = Vec::new();
    // Namnrymder som lämnas kvar: allt inuti dem lämnas också.
    let mut kept_ns: HashSet<String> = HashSet::new();
    if !force {
        for c in plan.cmds() {
            if let Some(r) = &c.res
                && r.kind == ResKind::Namespace
                && c.effect == Effect::Delete
                && matches!(owners.namespace(&r.name), Ownership::Foreign | Ownership::Unknown)
            {
                kept_ns.insert(r.name.clone());
            }
        }
    }
    let mut out = Plan::default();
    for st in &plan.steps {
        let mut cmds = Vec::new();
        for c in &st.cmds {
            match skip_reason(c, owners, force, &kept_ns) {
                Some(reason) => skipped.push(Skipped {
                    res: c.res.clone(),
                    argv: c.argv.clone(),
                    reason,
                }),
                None => cmds.push(c.clone()),
            }
        }
        if !cmds.is_empty() {
            out.steps.push(Step {
                title: st.title.clone(),
                cmds,
            });
        }
    }
    (out, skipped)
}

fn skip_reason(c: &Cmd, owners: &Owners, force: bool, kept_ns: &HashSet<String>) -> Option<String> {
    if force {
        return None;
    }
    let r = c.res.as_ref()?;
    if let Some(ns) = &r.ns {
        return kept_ns.contains(ns).then(|| {
            format!(
                "namnrymden {ns} skapades inte av Nätlabb – {} lämnas kvar",
                r.name
            )
        });
    }
    if c.effect != Effect::Delete {
        return None;
    }
    let (what, name) = (r.kind.label(), &r.name);
    let foreign = format!("{what} {name} finns men skapades inte av Nätlabb – lämnas kvar");
    let unknown = format!("{what} {name}: kunde inte avgöra om Nätlabb skapade den – lämnas kvar");
    match r.kind {
        ResKind::Namespace => match owners.namespace(name) {
            Ownership::Foreign => Some(foreign),
            Ownership::Unknown => Some(unknown),
            _ => None,
        },
        ResKind::Link | ResKind::Bridge | ResKind::Tap | ResKind::OvsBridge => match owners.ownership(r) {
            Ownership::Foreign => Some(foreign),
            Ownership::Unknown => Some(unknown),
            _ => None,
        },
        ResKind::OvsPort => {
            // Porten är vår om den eller dess brygga är märkt.
            let bridge = c
                .argv
                .iter()
                .rev()
                .nth(1)
                .filter(|b| !b.starts_with("--") && *b != "del-port")
                .map(String::as_str);
            let port = owners.ownership(r);
            let br = bridge
                .map(|b| owners.ownership(&Resource::new(ResKind::OvsBridge, b, None)))
                .unwrap_or(Ownership::Missing);
            match (port, br) {
                (Ownership::Ours, _) | (_, Ownership::Ours) | (Ownership::Missing, Ownership::Missing) => {
                    None
                }
                (Ownership::Unknown, _) | (_, Ownership::Unknown) => Some(unknown),
                _ => Some(foreign),
            }
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub struct TeardownResult {
    pub ok: bool,
    /// Antal kommandon som kördes.
    pub executed: usize,
    /// Kommandon som misslyckades men ignorerades (nedrivning är tolerant).
    pub ignored: usize,
    /// Det som lämnades kvar och varför.
    pub skipped: Vec<Skipped>,
    pub failures: Vec<Failure>,
    pub journal_path: Option<PathBuf>,
    /// Datorer som inte gick att nå: deras delar ligger kvar.
    pub unreachable: Vec<String>,
}

impl TeardownResult {
    pub fn report(&self) -> String {
        let mut s = format!("Nedrivning: {} kommandon utförda", self.executed);
        if self.ignored > 0 {
            s.push_str(&format!(" ({} fel ignorerades)", self.ignored));
        }
        s.push_str(".\n");
        for k in &self.skipped {
            s.push_str(&format!("  Lämnas kvar: {}\n", k.reason));
        }
        for f in &self.failures {
            s.push_str(&format!(
                "  Misslyckades: {} ({})\n",
                plan::cmd_line(&f.argv),
                f.stderr
            ));
        }
        s
    }
}

/// Det som det grafiska programmet och CLI:t använder.
pub trait NetworkBackend: Send {
    /// Namn för användaren: "Linux", "torrkörning", "test".
    fn name(&self) -> &'static str;

    /// Tar emot framsteg medan något körs (anropas från körande tråd).
    fn set_progress(&mut self, f: Option<ProgressFn>);

    /// Kör planen. Fel i kommandon ger `ApplyResult` med `ok == false`, inte ett `Err`.
    fn apply(&mut self, plan: &Plan, mode: ApplyMode) -> ApplyResult;

    /// Försöker igen från kommandot `from` (det som misslyckade). Det som kommer före räknas som gjort.
    fn resume(&mut self, plan: &Plan, from: Pos, mode: ApplyMode) -> ApplyResult;

    /// Ångrar det som `result` säger är gjort (och återskapar det gamla tillståndet efter en diff).
    fn rollback(&mut self, result: &mut ApplyResult);

    /// Läser av nätet som det är nu.
    fn inspect(&self, t: &Topology) -> LiveState;

    /// Läser av märken och ägare (för förhandsgranskning och nedrivning).
    fn owners(&self, t: &Topology) -> Owners;

    /// River nätet `t`, men bara det Nätlabb äger om inte `force`.
    fn teardown(&mut self, t: &Topology, force: bool) -> TeardownResult;
}

// ----------------------------------------------------- bakgrundsjobb (GUI)

enum JobMsg<T> {
    Progress(Progress),
    Done(Box<dyn NetworkBackend>, T),
}

/// Ett jobb som körs i en egen tråd med en `NetworkBackend`. Det grafiska programmet
/// anropar `poll` varje bildruta och `take_result` när `finished()`.
pub struct BackgroundJob<T> {
    rx: std::sync::mpsc::Receiver<JobMsg<T>>,
    result: Option<(Box<dyn NetworkBackend>, T)>,
}

impl<T> BackgroundJob<T> {
    /// Framsteg sedan förra anropet (blockerar inte).
    pub fn poll(&mut self) -> Vec<Progress> {
        let mut v = Vec::new();
        while let Ok(m) = self.rx.try_recv() {
            match m {
                JobMsg::Progress(p) => v.push(p),
                JobMsg::Done(b, t) => self.result = Some((b, t)),
            }
        }
        v
    }

    /// Är jobbet klart (efter ett `poll`)?
    pub fn finished(&self) -> bool {
        self.result.is_some()
    }

    /// Ger backend och resultat när jobbet är klart (efter ett `poll`).
    pub fn take_result(&mut self) -> Option<(Box<dyn NetworkBackend>, T)> {
        self.result.take()
    }
}

/// Kör `f` med `backend` i en ny tråd. Backend lämnas tillbaka med resultatet.
pub fn spawn_job<T: Send + 'static>(
    mut backend: Box<dyn NetworkBackend>,
    f: impl FnOnce(&mut dyn NetworkBackend) -> T + Send + 'static,
) -> BackgroundJob<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    let ptx = tx.clone();
    std::thread::spawn(move || {
        backend.set_progress(Some(Box::new(move |p| {
            let _ = ptx.send(JobMsg::Progress(p.clone()));
        })));
        let t = f(backend.as_mut());
        backend.set_progress(None);
        let _ = tx.send(JobMsg::Done(backend, t));
    });
    BackgroundJob { rx, result: None }
}

/// `apply` i en bakgrundstråd.
pub fn spawn_apply(
    backend: Box<dyn NetworkBackend>,
    plan: Plan,
    mode: ApplyMode,
) -> BackgroundJob<ApplyResult> {
    spawn_job(backend, move |b| b.apply(&plan, mode))
}

/// `resume` i en bakgrundstråd.
pub fn spawn_resume(
    backend: Box<dyn NetworkBackend>,
    plan: Plan,
    from: Pos,
    mode: ApplyMode,
) -> BackgroundJob<ApplyResult> {
    spawn_job(backend, move |b| b.resume(&plan, from, mode))
}

/// `teardown` i en bakgrundstråd.
pub fn spawn_teardown(
    backend: Box<dyn NetworkBackend>,
    t: Topology,
    force: bool,
) -> BackgroundJob<TeardownResult> {
    spawn_job(backend, move |b| b.teardown(&t, force))
}

// ------------------------------------------------------------------ motorn

/// Gemensam körning för alla baksidor; bara körarens `Runner` skiljer.
struct Engine {
    runner: Runner,
    journal: Option<Journal>,
    progress: Option<ProgressFn>,
}

impl Engine {
    fn emit(&mut self, p: Progress) {
        if let Some(f) = &mut self.progress {
            f(&p);
        }
    }

    /// (lyckades, text att visa).
    fn exec(&self, c: &Cmd) -> (bool, String) {
        Self::judge((self.runner)(c))
    }

    fn judge(result: Result<Output>) -> (bool, String) {
        match result {
            Ok(o) => {
                let mut text = o.stderr.trim().to_string();
                if text.is_empty() {
                    text = o.stdout.trim().to_string();
                } else if !o.stdout.trim().is_empty() {
                    text = format!("{}\n{}", o.stdout.trim(), text);
                }
                if !o.ok() && text.is_empty() {
                    text = match o.code {
                        Some(c) => format!("avslutades med kod {c}"),
                        None => "kunde inte köras".to_string(),
                    };
                }
                (o.ok(), text)
            }
            Err(e) => (false, e.to_string()),
        }
    }

    fn log(&mut self, run: u64, phase: Phase, pos: Pos, c: &Cmd, argv: &[String], status: Status) {
        if let Some(j) = &mut self.journal {
            j.record(Entry {
                run,
                phase,
                step: pos.step,
                cmd: pos.cmd,
                argv: argv.to_vec(),
                res: c.res.clone(),
                also: c.also.clone(),
                effect: c.effect,
                status,
                time: journal::now(),
            });
        }
    }

    fn apply(&mut self, plan: &Plan, from: Pos, mode: ApplyMode, kind: RunKind) -> ApplyResult {
        let total = plan.cmds().count();
        let kind = if kind == RunKind::Apply && !plan.restore.is_empty() {
            RunKind::Diff
        } else {
            kind
        };
        let mut r = ApplyResult {
            restore: plan.restore.clone(),
            titles: plan.steps.iter().map(|s| s.title.clone()).collect(),
            ..Default::default()
        };
        let run = self
            .journal
            .as_mut()
            .map(|j| j.begin_run(kind, journal::plan_hash(plan), total))
            .unwrap_or(0);
        r.run_id = self.journal.as_ref().map(|_| run);
        r.journal_path = self
            .journal
            .as_ref()
            .and_then(|j| j.path().map(|p| p.to_path_buf()));
        let mut index = 0;
        // Svarar inte någon av de andra datorerna ändras ingenting.
        if let Err(((si, ci), e)) = crate::machines::preflight(&self.runner, plan) {
            let c = &plan.steps[si].cmds[ci];
            r.failed_at = Some((si, ci, e.clone()));
            r.failures.push(Failure {
                pos: Pos { step: si, cmd: ci },
                step_title: plan.steps[si].title.clone(),
                argv: c.argv.clone(),
                res: c.res.clone(),
                stderr: e,
            });
            if let Some(j) = &mut self.journal {
                j.end_run(false);
            }
            return r;
        }
        'outer: for (si, step) in plan.steps.iter().enumerate() {
            // Datorerna arbetar samtidigt med det som inte beror på varandra.
            let stop = mode != ApplyMode::ContinueOnError;
            let mut early = (Pos { step: si, cmd: 0 } >= from)
                .then(|| crate::machines::parallel(&self.runner, step, stop))
                .flatten();
            let mut failed = false;
            for (ci, c) in step.cmds.iter().enumerate() {
                let pos = Pos { step: si, cmd: ci };
                index += 1;
                let rec = |output: String| CmdRecord {
                    pos,
                    argv: c.argv.clone(),
                    machine: c.machine,
                    res: c.res.clone(),
                    also: c.also.clone(),
                    effect: c.effect,
                    undo: c.undo.clone(),
                    output,
                };
                if pos < from {
                    r.done.push(rec(String::new()));
                    r.ran_delete |= c.effect == Effect::Delete;
                    continue;
                }
                self.emit(Progress::Start {
                    pos,
                    index: index - 1,
                    total,
                    line: plan::cmd_line(&c.argv),
                });
                let (ok, text) = match &mut early {
                    Some(done) => match done[ci].take() {
                        Some(result) => Self::judge(result),
                        // Ett tidigare kommando på samma dator misslyckades.
                        None => continue,
                    },
                    None => self.exec(c),
                };
                r.ran_delete |= c.effect == Effect::Delete;
                if ok {
                    self.log(run, Phase::Apply, pos, c, &c.argv, Status::Ok);
                    self.emit(Progress::Done {
                        pos,
                        ok: true,
                        ignored: false,
                        output: text.clone(),
                    });
                    r.done.push(rec(text));
                } else if c.ignore_error {
                    self.log(
                        run,
                        Phase::Apply,
                        pos,
                        c,
                        &c.argv,
                        Status::Skipped(format!("fel ignorerades: {text}")),
                    );
                    self.emit(Progress::Done {
                        pos,
                        ok: false,
                        ignored: true,
                        output: text,
                    });
                } else {
                    self.log(run, Phase::Apply, pos, c, &c.argv, Status::Failed(text.clone()));
                    self.emit(Progress::Done {
                        pos,
                        ok: false,
                        ignored: false,
                        output: text.clone(),
                    });
                    if r.failed_at.is_none() {
                        r.failed_at = Some((si, ci, text.clone()));
                    }
                    r.failures.push(Failure {
                        pos,
                        step_title: step.title.clone(),
                        argv: c.argv.clone(),
                        res: c.res.clone(),
                        stderr: text,
                    });
                    if mode != ApplyMode::ContinueOnError {
                        // Det som redan körts samtidigt räknas med, så att det ångras.
                        if early.is_none() {
                            break 'outer;
                        }
                        failed = true;
                    }
                }
            }
            if failed {
                break;
            }
        }
        r.ok = r.failures.is_empty();
        if !r.ok && mode == ApplyMode::StopAndRollback {
            self.rollback_into(&mut r, run);
        }
        if let Some(j) = &mut self.journal {
            j.end_run(r.ok);
        }
        r
    }

    fn rollback_into(&mut self, r: &mut ApplyResult, run: u64) {
        let todo: Vec<CmdRecord> = r
            .done
            .iter()
            .rev()
            .filter(|d| d.undo.is_some())
            .cloned()
            .collect();
        self.emit(Progress::Note(format!("Ångrar {} kommandon …", todo.len())));
        for d in todo {
            let argv = d.undo.clone().unwrap();
            let uc = Cmd {
                machine: d.machine,
                res: d.res.clone(),
                also: d.also.clone(),
                effect: d.effect,
                ..Cmd::new(argv.clone())
            };
            self.emit(Progress::UndoStart {
                pos: d.pos,
                line: plan::cmd_line(&argv),
            });
            let (ok, text) = self.exec(&uc);
            self.emit(Progress::UndoDone {
                pos: d.pos,
                ok,
                output: text.clone(),
            });
            if ok {
                self.log(run, Phase::Undo, d.pos, &uc, &argv, Status::Undone);
                r.rolled_back.push(d);
            } else {
                self.log(
                    run,
                    Phase::Undo,
                    d.pos,
                    &uc,
                    &argv,
                    Status::UndoFailed(text.clone()),
                );
                r.rollback_failed.push(Failure {
                    pos: d.pos,
                    step_title: r.titles.get(d.pos.step).cloned().unwrap_or_default(),
                    argv,
                    res: d.res.clone(),
                    stderr: text,
                });
            }
        }
        if !r.restore.is_empty() && r.ran_delete {
            self.emit(Progress::Note("Återskapar det gamla tillståndet …".into()));
            let steps = r.restore.clone();
            for (si, st) in steps.iter().enumerate() {
                for (ci, c) in st.cmds.iter().enumerate() {
                    let pos = Pos { step: si, cmd: ci };
                    let (ok, text) = self.exec(c);
                    // Det som redan finns (en orörd del) ger fel och är inte ett problem.
                    let status = if ok { Status::Ok } else { Status::Skipped(text) };
                    self.log(run, Phase::Restore, pos, c, &c.argv, status);
                }
            }
            r.restored = true;
        }
    }

    fn read(&self, argv: Vec<String>) -> Result<String> {
        let o = (self.runner)(&Cmd::read(argv))?;
        if o.ok() {
            Ok(o.stdout)
        } else {
            anyhow::bail!("{}", o.stderr.trim())
        }
    }

    fn owners(&self, t: &Topology) -> Owners {
        let owned = self.journal.as_ref().map(|j| j.owned()).unwrap_or_default();
        if crate::machines::used(t) {
            return crate::machines::owners(&self.runner, t, owned);
        }
        collect_owners(&*self.runner, &netns_of(t), owned)
    }

    fn teardown(&mut self, t: &Topology, force: bool) -> TeardownResult {
        let full = plan::teardown_plan(t);
        let (plan, skipped, unreachable) = if crate::machines::used(t) {
            let owned = self.journal.as_ref().map(|j| j.owned()).unwrap_or_default();
            crate::machines::filter(&self.runner, &full, t, &owned, force)
        } else {
            let (plan, skipped) = filter_teardown(&full, &self.owners(t), force);
            (plan, skipped, Vec::new())
        };
        let mut res = TeardownResult {
            skipped,
            unreachable,
            journal_path: self
                .journal
                .as_ref()
                .and_then(|j| j.path().map(|p| p.to_path_buf())),
            ..Default::default()
        };
        let run = self
            .journal
            .as_mut()
            .map(|j| j.begin_run(RunKind::Teardown, journal::plan_hash(&plan), plan.cmds().count()))
            .unwrap_or(0);
        // Det som hoppades över journalförs också.
        for k in res.skipped.clone() {
            let c = Cmd {
                res: k.res.clone(),
                effect: Effect::Delete,
                ..Cmd::new(k.argv.clone())
            };
            self.log(
                run,
                Phase::Teardown,
                Pos::default(),
                &c,
                &k.argv,
                Status::Skipped(k.reason.clone()),
            );
        }
        let total = plan.cmds().count();
        let mut index = 0;
        for (si, st) in plan.steps.iter().enumerate() {
            for (ci, c) in st.cmds.iter().enumerate() {
                let pos = Pos { step: si, cmd: ci };
                self.emit(Progress::Start {
                    pos,
                    index,
                    total,
                    line: plan::cmd_line(&c.argv),
                });
                index += 1;
                let (ok, text) = self.exec(c);
                res.executed += 1;
                self.emit(Progress::Done {
                    pos,
                    ok,
                    ignored: !ok && c.ignore_error,
                    output: text.clone(),
                });
                if ok {
                    self.log(run, Phase::Teardown, pos, c, &c.argv, Status::Ok);
                } else if c.ignore_error {
                    res.ignored += 1;
                    self.log(run, Phase::Teardown, pos, c, &c.argv, Status::Skipped(text));
                } else {
                    self.log(
                        run,
                        Phase::Teardown,
                        pos,
                        c,
                        &c.argv,
                        Status::Failed(text.clone()),
                    );
                    res.failures.push(Failure {
                        pos,
                        step_title: st.title.clone(),
                        argv: c.argv.clone(),
                        res: c.res.clone(),
                        stderr: text,
                    });
                }
            }
        }
        res.ok = res.failures.is_empty() && res.unreachable.is_empty();
        if let Some(j) = &mut self.journal {
            j.end_run(res.ok);
        }
        res
    }
}

macro_rules! backend_via_engine {
    ($ty:ty, $name:expr) => {
        impl NetworkBackend for $ty {
            fn name(&self) -> &'static str {
                $name
            }
            fn set_progress(&mut self, f: Option<ProgressFn>) {
                self.eng.progress = f;
            }
            fn apply(&mut self, plan: &Plan, mode: ApplyMode) -> ApplyResult {
                self.eng.apply(plan, Pos::default(), mode, RunKind::Apply)
            }
            fn resume(&mut self, plan: &Plan, from: Pos, mode: ApplyMode) -> ApplyResult {
                self.eng.apply(plan, from, mode, RunKind::Resume)
            }
            fn rollback(&mut self, result: &mut ApplyResult) {
                let run = result.run_id.unwrap_or(0);
                self.eng.rollback_into(result, run);
            }
            fn inspect(&self, t: &Topology) -> LiveState {
                inspect::collect(t, &|argv| self.eng.read(argv.to_vec()))
            }
            fn owners(&self, t: &Topology) -> Owners {
                self.eng.owners(t)
            }
            fn teardown(&mut self, t: &Topology, force: bool) -> TeardownResult {
                self.eng.teardown(t, force)
            }
        }
    };
}

/// Bygger på riktigt med en körare (CLI: `local_runner`; grafiska programmet: rothjälpen).
pub struct LinuxBackend {
    eng: Engine,
}

impl LinuxBackend {
    pub fn new(runner: Runner, journal: Option<Journal>) -> LinuxBackend {
        LinuxBackend {
            eng: Engine {
                runner,
                journal,
                progress: None,
            },
        }
    }

    /// Journalen (för att visa de senaste körningarna).
    pub fn journal(&self) -> Option<&Journal> {
        self.eng.journal.as_ref()
    }
}

backend_via_engine!(LinuxBackend, "Linux");

/// Lyckas alltid och kör ingenting; noterar allt som skulle ha körts.
pub struct DryRunBackend {
    eng: Engine,
    calls: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Default for DryRunBackend {
    fn default() -> Self {
        DryRunBackend::new()
    }
}

impl DryRunBackend {
    pub fn new() -> DryRunBackend {
        let calls: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let c2 = calls.clone();
        let runner: Runner = Arc::new(move |c: &Cmd| {
            if c.effect != Effect::Read {
                c2.lock().unwrap_or_else(|e| e.into_inner()).push(c.argv.clone());
            }
            Ok(Output {
                code: Some(0),
                ..Default::default()
            })
        });
        DryRunBackend {
            eng: Engine {
                runner,
                journal: None,
                progress: None,
            },
            calls,
        }
    }

    /// Kommandona som skulle ha körts (utan avläsningar), i ordning.
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Kommandona som rader att visa.
    pub fn lines(&self) -> Vec<String> {
        self.calls().iter().map(|a| plan::cmd_line(a)).collect()
    }

    /// Nedrivningen vid torrkörning antar att allt är Nätlabbs: ingen avläsning, ingenting hoppas över.
    pub fn would_teardown(&mut self, t: &Topology) -> TeardownResult {
        self.eng.teardown(t, true)
    }
}

backend_via_engine!(DryRunBackend, "torrkörning");

/// Det testerna styr: vilka kommandon som ska misslyckas och vad avläsningar ska svara.
#[derive(Default)]
pub struct TestState {
    /// Alla körda kommandon (inklusive ångra-kommandon och avläsningar), i ordning.
    pub calls: Vec<Vec<String>>,
    /// (mönster, felmeddelande): ett kommando vars rad innehåller mönstret misslyckas.
    fails: Vec<(String, String)>,
    /// (mönster, stdout): svar på kommandon vars rad innehåller mönstret.
    replies: Vec<(String, String)>,
}

/// För automatiska tester: skriptade fel och svar, noterar alla anrop.
pub struct TestBackend {
    eng: Engine,
    pub state: Arc<Mutex<TestState>>,
}

impl Default for TestBackend {
    fn default() -> Self {
        TestBackend::new()
    }
}

impl TestBackend {
    pub fn new() -> TestBackend {
        TestBackend::with_journal(None)
    }

    pub fn with_journal(journal: Option<Journal>) -> TestBackend {
        let state: Arc<Mutex<TestState>> = Arc::default();
        let st = state.clone();
        let runner: Runner = Arc::new(move |c: &Cmd| {
            let mut s = st.lock().unwrap_or_else(|e| e.into_inner());
            s.calls.push(c.argv.clone());
            let line = plan::cmd_line(&c.argv);
            if let Some((_, msg)) = s.fails.iter().find(|(p, _)| line.contains(p.as_str())) {
                return Ok(Output {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: msg.clone(),
                });
            }
            let stdout = s
                .replies
                .iter()
                .find(|(p, _)| line.contains(p.as_str()))
                .map(|(_, o)| o.clone())
                .unwrap_or_default();
            Ok(Output {
                code: Some(0),
                stdout,
                stderr: String::new(),
            })
        });
        TestBackend {
            eng: Engine {
                runner,
                journal,
                progress: None,
            },
            state,
        }
    }

    /// Kommandon vars rad innehåller `pattern` misslyckas med `stderr`.
    pub fn fail_on(&self, pattern: &str, stderr: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fails
            .push((pattern.to_string(), stderr.to_string()));
    }

    /// Slutar låta `pattern` misslyckas (orsaken är åtgärdad).
    pub fn fix(&self, pattern: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fails
            .retain(|(p, _)| p != pattern);
    }

    /// Kommandon vars rad innehåller `pattern` svarar `stdout` (för avläsningar).
    pub fn reply(&self, pattern: &str, stdout: &str) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replies
            .push((pattern.to_string(), stdout.to_string()));
    }

    /// Alla anrop hittills som rader.
    pub fn lines(&self) -> Vec<String> {
        self.calls().iter().map(|a| plan::cmd_line(a)).collect()
    }

    pub fn calls(&self) -> Vec<Vec<String>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).calls.clone()
    }

    pub fn clear_calls(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).calls.clear();
    }
}

backend_via_engine!(TestBackend, "test");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::NodeKind;
    use crate::plan::PlanOptions;

    fn named(t: &mut Topology, k: NodeKind, name: &str) -> crate::model::NodeId {
        let id = t.add_node(k, [0.0, 0.0]);
        t.node_mut(id).unwrap().name = name.into();
        id
    }

    /// pc1 och pc2 på en Linuxswitch.
    fn lab() -> Topology {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::Switch, "sw0");
        let a = named(&mut t, NodeKind::Pc, "pc1");
        let b = named(&mut t, NodeKind::Pc, "pc2");
        let l1 = t.add_link(sw, a);
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.0.0.1/24".into()];
        let l2 = t.add_link(sw, b);
        t.link_mut(l2).unwrap().b.iface.addrs = vec!["10.0.0.2/24".into()];
        t
    }

    fn opts() -> PlanOptions {
        PlanOptions {
            mark: Some("natlabb".into()),
            ..Default::default()
        }
    }

    fn pos_of(lines: &[String], pat: &str) -> usize {
        lines
            .iter()
            .position(|l| l.contains(pat))
            .unwrap_or_else(|| panic!("saknar {pat}: {lines:#?}"))
    }

    #[test]
    fn full_build_succeeds_and_records_everything() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(r.ok && r.failed_at.is_none());
        assert_eq!(r.done.len(), plan.cmds().count());
        assert_eq!(b.calls().len(), plan.cmds().count());
        assert!(r.rolled_back.is_empty());
        assert!(r.report().starts_with("Klart"));
    }

    #[test]
    fn rollback_undoes_only_done_commands_in_reverse() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let b = TestBackend::new();
        // Misslyckas på veth-kabeln till pc2.
        b.fail_on("peer name eth0 netns pc2", "RTNETLINK answers: File exists");
        let mut b = b;
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok);
        let (si, ci, err) = r.failed_at.clone().unwrap();
        assert!(err.contains("File exists"));
        assert_eq!(r.title(si), "Kablar");
        assert_eq!(r.failures[0].pos, Pos { step: si, cmd: ci });
        // Inget efter felet kördes.
        let lines = b.lines();
        assert!(!lines.iter().any(|l| l.contains("ip addr add")), "{lines:#?}");
        // Ångrat: bryggan och båda namnrymderna, bakvänt (bryggan skapades sist av dem).
        let undo: Vec<&String> = lines
            .iter()
            .skip_while(|l| !l.contains("peer name eth0 netns pc2"))
            .skip(1)
            .collect();
        let u = |p: &str| {
            undo.iter()
                .position(|l| l.contains(p))
                .unwrap_or_else(|| panic!("{p}: {undo:#?}"))
        };
        assert!(u("ip link del sw0") < u("ip netns del pc2"));
        assert!(u("ip netns del pc2") < u("ip netns del pc1"));
        // Det första kabelparet (till pc1) ligger i pc1:s namnrymd och ångras av namnrymden: ingen egen rad.
        assert!(!undo.iter().any(|l| l.contains("link del v-pc1")), "{undo:#?}");
        // Ingen rad ångrar `lo up`, adresser eller märken i namnrymderna.
        assert!(!undo.iter().any(|l| l.contains("alias") || l.contains("addr del")));
        assert_eq!(r.rolled_back.len(), undo.len());
        assert!(
            r.created().is_empty(),
            "allt som skapades ångrades: {:?}",
            r.created()
        );
        let rep = r.report();
        assert!(
            rep.contains("Steg") && rep.contains("Kablar") && rep.contains("File exists"),
            "{rep}"
        );
        assert!(rep.contains("Ångrat"), "{rep}");
    }

    #[test]
    fn keep_on_error_leaves_things_and_resume_continues_from_failed_cmd() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        b.fail_on("peer name eth0 netns pc2", "busy");
        let r = b.apply(&plan, ApplyMode::StopAndKeep);
        assert!(!r.ok && r.rolled_back.is_empty());
        let lines = b.lines();
        assert!(!lines.iter().any(|l| l.contains("ip netns del")));
        let (si, ci, _) = r.failed_at.clone().unwrap();
        assert!(!r.created().is_empty());
        // Orsaken åtgärdas; nytt försök från kommandot som föll.
        b.fix("peer name eth0 netns pc2");
        b.clear_calls();
        let r2 = b.resume(&plan, Pos { step: si, cmd: ci }, ApplyMode::StopAndRollback);
        assert!(r2.ok, "{}", r2.report());
        let lines = b.lines();
        // Första kommandot som kördes är det som föll.
        assert!(lines[0].contains("peer name eth0 netns pc2"), "{lines:#?}");
        // Inget före det kördes om.
        assert!(!lines.iter().any(|l| l.contains("ip netns add")));
        // Allt i planen räknas som utfört, så en senare ångring täcker hela bygget.
        assert_eq!(r2.done.len(), plan.cmds().count());
    }

    #[test]
    fn resume_failure_rolls_back_the_earlier_part_too() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        b.fail_on("peer name eth0 netns pc2", "busy");
        let r = b.apply(&plan, ApplyMode::StopAndKeep);
        let (si, ci, _) = r.failed_at.unwrap();
        b.clear_calls();
        let r2 = b.resume(&plan, Pos { step: si, cmd: ci }, ApplyMode::StopAndRollback);
        assert!(!r2.ok);
        let lines = b.lines();
        assert!(
            lines.iter().any(|l| l == "ip netns del pc1") && lines.iter().any(|l| l == "ip netns del pc2")
        );
    }

    #[test]
    fn continue_on_error_collects_all_failures() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        b.fail_on("peer name eth0 netns pc1", "e1");
        b.fail_on("peer name eth0 netns pc2", "e2");
        let r = b.apply(&plan, ApplyMode::ContinueOnError);
        assert!(!r.ok);
        assert_eq!(r.failures.len(), 2);
        assert_eq!(r.failed_at.as_ref().unwrap().2, "e1");
        assert!(r.rolled_back.is_empty());
        // Resten kördes.
        assert_eq!(r.done.len(), plan.cmds().count() - 2);
        assert!(b.lines().iter().any(|l| l.contains("ip addr add 10.0.0.2/24")));
    }

    #[test]
    fn ignored_errors_do_not_stop() {
        let mut t = lab();
        t.nodes[1].ns.disable_ipv6 = true;
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        b.fail_on("disable_ipv6", "saknas");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(r.ok, "{}", r.report());
        assert!(r.done.len() < plan.cmds().count());
    }

    #[test]
    fn failed_diff_restores_the_old_state() {
        // Ny adress på kabeln till pc1: kabeln byggs om i den orörda namnrymden pc1.
        let old = lab();
        let mut new = old.clone();
        let l = new.links[0].id;
        new.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.9/24".into()];
        let plan = plan::diff_plan(&old, &new, &opts());
        assert!(!plan.restore.is_empty());
        assert!(plan.cmds().any(|c| c.effect == Effect::Delete));
        let mut b = TestBackend::new();
        b.fail_on("ip addr add 10.0.0.9/24", "boom");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok && r.restored, "{}", r.report());
        let lines = b.lines();
        let fail = pos_of(&lines, "10.0.0.9/24");
        let after: Vec<&String> = lines.iter().skip(fail + 1).collect();
        // Först ångras den nya kabeln (i den gamla namnrymden: ingen namnrymd skapades), sedan återskapas den gamla.
        let del = after
            .iter()
            .position(|l| l.as_str() == "ip link del v-pc1")
            .expect("ångrar nya kabeln");
        let add = after
            .iter()
            .position(|l| l.starts_with("ip link add name v-pc1"))
            .expect("återskapar gamla kabeln");
        assert!(del < add, "{after:#?}");
        assert!(
            after.iter().any(|l| l.contains("ip addr add 10.0.0.1/24")),
            "{after:#?}"
        );
        assert!(!after.iter().any(|l| l.contains("10.0.0.9")));
        assert!(
            !after.iter().any(|l| l.contains("netns del")),
            "pc1 ska inte röras: {after:#?}"
        );
        assert!(r.report().contains("gamla tillståndet"));
    }

    #[test]
    fn failed_diff_with_rebuilt_namespace_restores_it() {
        let old = lab();
        let mut new = old.clone();
        new.nodes[1].ns.gateway = "10.0.0.254".into();
        let plan = plan::diff_plan(&old, &new, &opts());
        let mut b = TestBackend::new();
        b.fail_on("route add default via 10.0.0.254", "boom");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok && r.restored, "{}", r.report());
        let lines = b.lines();
        let fail = pos_of(&lines, "10.0.0.254");
        let after: Vec<&String> = lines.iter().skip(fail + 1).collect();
        let del = after
            .iter()
            .position(|l| l.as_str() == "ip netns del pc1")
            .expect("ångrar nya pc1");
        let add = after
            .iter()
            .position(|l| l.as_str() == "ip netns add pc1")
            .expect("återskapar gamla pc1");
        assert!(del < add, "{after:#?}");
        assert!(after.iter().any(|l| l.contains("ip addr add 10.0.0.1/24")));
        assert!(!after.iter().any(|l| l.contains("10.0.0.254")));
    }

    #[test]
    fn restore_is_not_run_when_nothing_was_deleted() {
        let old = Topology::default();
        let new = lab();
        let plan = plan::diff_plan(&old, &new, &opts());
        let mut b = TestBackend::new();
        b.fail_on("ip addr add 10.0.0.2/24", "x");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok && !r.restored);
    }

    #[test]
    fn undo_in_existing_namespace_is_explicit() {
        // Diff som lägger en ny dator på en befintlig switch: kabeln till den nya datorn har
        // sin ände i den nya namnrymden, men porten på switchen (host) täcks av veth-paret.
        let old = lab();
        let mut new = old.clone();
        let sw = new.nodes[0].id;
        let c = named(&mut new, NodeKind::Pc, "pc3");
        let l = new.add_link(sw, c);
        new.link_mut(l).unwrap().b.iface.addrs = vec!["10.0.0.3/24".into()];
        let plan = plan::diff_plan(&old, &new, &opts());
        let mut b = TestBackend::new();
        b.fail_on("ip addr add 10.0.0.3/24", "x");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok && !r.restored);
        let lines = b.lines();
        assert!(lines.iter().any(|l| l == "ip netns del pc3"), "{lines:#?}");
        // Orörda pc1 och pc2 rördes inte.
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("netns del pc1") || l.contains("netns del pc2"))
        );
    }

    #[test]
    fn dry_run_records_without_running_and_tears_down_everything() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = DryRunBackend::new();
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(r.ok);
        assert_eq!(b.calls().len(), plan.cmds().count());
        let down = b.would_teardown(&t);
        assert!(down.ok && down.skipped.is_empty());
        assert!(b.lines().iter().any(|l| l == "ip netns del pc1"));
    }

    fn owners_with(links: &[(&str, bool)], ns: &[(&str, bool)], br: &[(&str, bool)]) -> Owners {
        let m = |v: &[(&str, bool)]| {
            Some(
                v.iter()
                    .map(|(n, b)| (n.to_string(), *b))
                    .collect::<BTreeMap<_, _>>(),
            )
        };
        Owners {
            namespaces: m(ns),
            host_links: m(links),
            ovs_bridges: m(br),
            ovs_ports: m(&[]),
            journal: HashSet::new(),
        }
    }

    #[test]
    fn teardown_skips_unmarked_resources() {
        let t = lab();
        let full = plan::teardown_plan(&t);
        // sw0 finns men är främmande, pc1 är märkt, pc2 finns inte.
        let o = owners_with(&[("sw0", false)], &[("pc1", true)], &[]);
        let (p, skipped) = filter_teardown(&full, &o, false);
        let lines: Vec<String> = p.cmds().map(|c| plan::cmd_line(&c.argv)).collect();
        assert!(!lines.iter().any(|l| l == "ip link del sw0"), "{lines:#?}");
        assert!(lines.iter().any(|l| l == "ip netns del pc1"));
        assert!(
            lines.iter().any(|l| l == "ip netns del pc2"),
            "saknade namnrymder är ofarliga"
        );
        assert_eq!(skipped.len(), 1);
        assert_eq!(
            skipped[0].reason,
            "brygga sw0 finns men skapades inte av Nätlabb – lämnas kvar"
        );
        // Med force rivs allt.
        let (p, skipped) = filter_teardown(&full, &o, true);
        assert!(skipped.is_empty());
        assert!(p.cmds().any(|c| c.argv == ["ip", "link", "del", "sw0"]));
    }

    #[test]
    fn teardown_keeps_foreign_namespace_and_everything_in_it() {
        let t = lab();
        let full = plan::teardown_plan(&t);
        let o = owners_with(&[("sw0", true)], &[("pc1", false), ("pc2", true)], &[]);
        let (p, skipped) = filter_teardown(&full, &o, false);
        let lines: Vec<String> = p.cmds().map(|c| plan::cmd_line(&c.argv)).collect();
        assert!(!lines.iter().any(|l| l == "ip netns del pc1"));
        assert!(lines.iter().any(|l| l == "ip netns del pc2"));
        assert!(skipped.iter().any(|k| k.reason.contains("pc1")));
        // Journalen räcker som bevis på äganderätt.
        let mut o2 = o.clone();
        o2.journal.insert(Resource::new(ResKind::Namespace, "pc1", None));
        let (p, _) = filter_teardown(&full, &o2, false);
        assert!(p.cmds().any(|c| c.argv == ["ip", "netns", "del", "pc1"]));
    }

    #[test]
    fn teardown_unknown_state_is_conservative() {
        let t = lab();
        let full = plan::teardown_plan(&t);
        let o = Owners::default();
        let (_, skipped) = filter_teardown(&full, &o, false);
        assert!(skipped.iter().any(|k| k.reason.contains("kunde inte avgöra")));
    }

    #[test]
    fn teardown_ovs_bridge_and_ports() {
        let mut t = Topology::default();
        let sw = named(&mut t, NodeKind::OvsSwitch, "ov0");
        let a = named(&mut t, NodeKind::Pc, "pc1");
        t.add_link(sw, a);
        let full = plan::teardown_plan(&t);
        let o = owners_with(&[], &[("pc1", true)], &[("ov0", false)]);
        let (p, skipped) = filter_teardown(&full, &o, false);
        assert!(!p.cmds().any(|c| c.argv.contains(&"del-br".to_string())));
        assert!(skipped.iter().any(|k| k.reason.contains("OVS-brygga ov0")));
        let o = owners_with(&[], &[("pc1", true)], &[("ov0", true)]);
        let (p, skipped) = filter_teardown(&full, &o, false);
        assert!(skipped.is_empty());
        assert!(p.cmds().any(|c| c.argv.contains(&"del-br".to_string())));
    }

    #[test]
    fn teardown_via_backend_reads_marks_from_the_runner() {
        let t = lab();
        let mut b = TestBackend::new();
        b.reply("netns list", "pc1 (id: 0)\npc2 (id: 1)\n");
        b.reply(
            "netns exec pc1 ip -j link show lo",
            r#"[{"ifname":"lo","ifalias":"natlabb"}]"#,
        );
        b.reply("netns exec pc2 ip -j link show lo", r#"[{"ifname":"lo"}]"#);
        b.reply(
            "ip -j link show",
            r#"[{"ifname":"lo"},{"ifname":"sw0","ifalias":"natlabb:x"}]"#,
        );
        let r = b.teardown(&t, false);
        let lines = b.lines();
        assert!(lines.iter().any(|l| l == "ip netns del pc1"));
        assert!(!lines.iter().any(|l| l == "ip netns del pc2"));
        assert!(lines.iter().any(|l| l == "ip link del sw0"));
        assert_eq!(r.skipped.len(), 1, "{:?}", r.skipped);
        assert!(r.report().contains("Lämnas kvar"));
    }

    #[test]
    fn dhcp_processes_get_pidfile_undo_and_setup_is_a_file() {
        let mut t = lab();
        t.nodes[1].ns.dhcp_servers = vec![crate::model::DhcpServer {
            iface: "eth0".into(),
            pool_start: "10.0.0.100".into(),
            pool_end: "10.0.0.110".into(),
            gateway: String::new(),
            dns: vec![],
            lease_secs: 0,
            pxe: None,
        }];
        let l = t.links[1].id;
        t.link_mut(l).unwrap().b.iface.dhcp = true;
        let plan = plan::build_plan(&t, &opts());
        let setup = plan.cmds().find(|c| c.argv[0] == "sh").unwrap();
        assert_eq!(setup.res.as_ref().unwrap().kind, ResKind::File);
        let dns = plan
            .cmds()
            .find(|c| c.argv.iter().any(|a| a == "dnsmasq"))
            .unwrap();
        assert_eq!(dns.res.as_ref().unwrap().kind, ResKind::Process);
        assert_eq!(
            dns.undo.as_deref(),
            Some(&["pkill", "-F", "/run/natlabb/dhcp/pc1.pid"].map(String::from)[..])
        );
        // Misslyckas klienten efter att dnsmasq startat stoppas processen innan namnrymderna tas bort.
        let mut b = TestBackend::new();
        // Pid-filen heter olika för `dhclient` och de andra klienterna.
        let start = match crate::dhcp::installed_client() {
            None | Some(crate::dhcp::Client::Dhclient) => "pc2.eth0.pid",
            Some(_) => "pc2.eth0.client.pid",
        };
        b.fail_on(start, "x");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok);
        let lines = b.lines();
        let kill = pos_of(&lines, "pkill -F /run/natlabb/dhcp/pc1.pid");
        assert!(kill < pos_of(&lines, "ip netns del pc1"));
    }

    #[test]
    fn parses_marks() {
        let m = parse_link_marks(
            r#"[{"ifname":"a","ifalias":"natlabb"},{"ifname":"b","ifalias":"mitt"},{"ifname":"c"}]"#,
        )
        .unwrap();
        assert!(m["a"]);
        assert!(!m["b"]);
        assert!(!m["c"]);
        let o = parse_ovs_marks(
            r#"{"data":[["br0",["map",[]]],["sw1",["map",[["natlabb","1"]]]]],"headings":["name","external_ids"]}"#,
        )
        .unwrap();
        assert!(!o["br0"]);
        assert!(o["sw1"]);
    }

    #[test]
    fn journal_records_failure_and_undo() {
        let dir = std::env::temp_dir().join(format!("natlabb-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::with_journal(Some(Journal::open_in(&dir, "lab")));
        b.fail_on("peer name eth0 netns pc2", "busy");
        let r = b.apply(&plan, ApplyMode::StopAndRollback);
        assert!(!r.ok);
        let j = Journal::open_in(&dir, "lab");
        let run = j.last_run().unwrap();
        assert_eq!(run.failed_at(), r.failed_at.as_ref().map(|f| (f.0, f.1)));
        assert_eq!(run.undone(), r.rolled_back.len());
        assert!(!run.ok());
        assert!(run.summary().contains("misslyckades"));
        assert!(j.owned().is_empty(), "allt ångrades: {:?}", j.owned());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn progress_is_reported() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let mut b = TestBackend::new();
        let seen: Arc<Mutex<Vec<Progress>>> = Arc::default();
        let s2 = seen.clone();
        b.set_progress(Some(Box::new(move |p| s2.lock().unwrap().push(p.clone()))));
        b.apply(&plan, ApplyMode::StopAndRollback);
        let seen = seen.lock().unwrap();
        let starts = seen
            .iter()
            .filter(|p| matches!(p, Progress::Start { .. }))
            .count();
        assert_eq!(starts, plan.cmds().count());
    }

    #[test]
    fn background_job_reports_progress_and_hands_back_backend() {
        let t = lab();
        let plan = plan::build_plan(&t, &opts());
        let n = plan.cmds().count();
        let mut job = spawn_apply(Box::new(TestBackend::new()), plan, ApplyMode::StopAndRollback);
        let mut seen = 0;
        for _ in 0..500 {
            seen += job
                .poll()
                .iter()
                .filter(|p| matches!(p, Progress::Start { .. }))
                .count();
            if job.finished() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let (b, r) = job.take_result().expect("klart");
        assert!(r.ok);
        assert_eq!(seen, n);
        assert_eq!(b.name(), "test");
    }

    #[test]
    fn backend_is_send() {
        fn is_send<T: Send>() {}
        is_send::<LinuxBackend>();
        is_send::<Box<dyn NetworkBackend>>();
    }
}
