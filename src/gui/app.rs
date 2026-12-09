//! Huvudfönstret.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, Key, Modifiers, RichText, Sense, Vec2};
use serde::{Deserialize, Serialize};

use super::bottom::{self, BottomAction, BottomCtx, BottomState, Capture, LogStatus, Tab};
use super::canvas::{self, CanvasAction, CanvasState, LiveView, Selection, Tool};
use super::inspector::{self, InspectorAction, InspectorInfo};
use super::tutorial::Highlight;
use crate::capture;
use crate::discover::{self, Discovered};
use crate::exec::{Backend, Event, Executor};
use crate::helper::JobId;
use crate::model::{LinkId, NodeId, NodeKind, Topology};
use crate::plan::{self, Plan, PlanOptions, ScriptKind};
use crate::status::{self, StatusMap};
use crate::templates;
use crate::validate::{self, Problem};

#[path = "ai_feat.rs"]
mod ai_feat;
#[path = "azure_feat.rs"]
mod azure_feat;
#[path = "capture_feat.rs"]
mod capture_feat;
#[path = "direct.rs"]
mod direct;
#[path = "features.rs"]
mod features;
#[path = "live_feat.rs"]
mod live_feat;
#[path = "trace_feat.rs"]
mod trace_feat;
#[path = "updater.rs"]
mod updater;

const PREFS_KEY: &str = "natlabb_prefs";
const MAX_UNDO: usize = 100;

/// Hur ritningen blir ett riktigt nät.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum Mode {
    /// Varje ändring byggs direkt på datorn.
    #[default]
    Direct,
    /// Ändra fritt och tryck på Bygg.
    Manual,
}

#[derive(Serialize, Deserialize, Clone)]
struct Prefs {
    #[serde(default)]
    mode: Mode,
    last_file: Option<PathBuf>,
    dark: bool,
    #[serde(default)]
    last_script_dir: Option<PathBuf>,
    #[serde(default = "yes")]
    check_updates: bool,
    #[serde(default)]
    last_update_check: i64,
    #[serde(default)]
    skipped_version: Option<String>,
    #[serde(default)]
    welcome_seen: bool,
    #[serde(default = "yes")]
    auto_address: bool,
    #[serde(default)]
    ai_enabled: bool,
    #[serde(default)]
    ai_auto_apply: bool,
}

fn yes() -> bool {
    true
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            mode: Mode::Direct,
            last_file: None,
            dark: true,
            last_script_dir: None,
            check_updates: true,
            last_update_check: 0,
            skipped_version: None,
            welcome_seen: false,
            auto_address: true,
            ai_enabled: false,
            ai_auto_apply: false,
        }
    }
}

/// Vad som ska göras när en fråga om att spara är besvarad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    New,
    Open,
    Template(usize),
    /// Ta in det inlästa nätet (efter frågan om att spara).
    Adopt,
    /// Starta guiden (efter frågan om att spara).
    Tutorial,
    Quit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Then {
    Nothing,
    Build,
    Teardown,
    RunScript(PathBuf),
    Discover,
    Install(PathBuf),
    StartVm(NodeId, crate::vm::Prepared),
    InstallDeps(Vec<String>),
    InstallAz,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    Open,
    Save,
    Script,
    Export,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Skip {
    None,
    /// Ändringen är redan hanterad (ångra/gör om): markera bara som ändrad.
    NoPush,
    /// Ny topologi (öppna, ny, mall): ingen historik, inte ändrad.
    Reset,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Help {
    About,
    Keys,
    Vm,
}

/// Vart en jobbhändelse ska.
#[derive(Clone, Debug)]
enum Route {
    Console(u64),
    Capture(u64),
    Poll(Option<String>),
    Log(u64),
    Script,
    /// Installation av en ny version (loggpostens nyckel).
    Update(u64),
    /// Installation av paket (loggpostens nyckel).
    Deps(u64),
}

struct RunningPlan {
    id: JobId,
    build: bool,
    /// En ändring i direktläget (`diff_plan`).
    diff: bool,
    label: String,
    done: usize,
    total: usize,
    snapshot: Option<Topology>,
    failed: Option<(String, String)>,
    keys: HashMap<usize, u64>,
}

struct PollRound {
    pending: HashMap<JobId, Option<String>>,
    buf: HashMap<JobId, String>,
    map: StatusMap,
    started: Instant,
}

struct FileDialog {
    purpose: Purpose,
    path: String,
    dir: PathBuf,
    files: Vec<PathBuf>,
    then: Option<After>,
}

struct PingDlg {
    node: NodeId,
    dest: String,
    count: u32,
    size: u32,
    nofrag: bool,
}

pub struct App {
    topo: Topology,
    path: Option<PathBuf>,
    dirty: bool,
    canvas: CanvasState,
    undo: Vec<Topology>,
    redo: Vec<Topology>,
    last_edit: Option<Instant>,
    skip: Skip,
    exec: Option<Executor>,
    backend: Backend,
    applied: Option<Topology>,
    running: Option<RunningPlan>,
    bottom: BottomState,
    problems: Vec<Problem>,
    status: StatusMap,
    activity: HashMap<LinkId, f32>,
    prev_counters: HashMap<LinkId, u64>,
    routes: HashMap<JobId, Route>,
    round: Option<PollRound>,
    last_poll: Option<Instant>,
    prefs: Prefs,
    theme_applied: Option<bool>,
    last_title: String,
    canvas_rect: egui::Rect,
    want_fit: bool,
    // Dialoger.
    messages: VecDeque<(String, String)>,
    toast: Option<(String, Instant)>,
    file_dialog: Option<FileDialog>,
    ask_save: Option<After>,
    quit_ok: bool,
    script: Option<bool>,
    help: Option<Help>,
    ping: Option<PingDlg>,
    /// (vad som ska göras efter anslutningen, antal ritade bilder sedan begäran).
    connect: Option<(Then, u8)>,
    upd: updater::Upd,
    feat: features::Feat,
    az: azure_feat::AzState,
    live: live_feat::Live,
    ai: ai_feat::AiState,
    tr: trace_feat::TraceState,
    cap: capture_feat::CapState,
    mode: Mode,
    /// När ritningens uppbyggnad senast ändrades och ännu inte är byggd.
    pending_since: Option<Instant>,
    last_change: Option<String>,
    confirm_riv: bool,
    confirm_mode: Option<usize>,
    pending_replace: Option<(Topology, Option<PathBuf>)>,
    script_job: Option<JobId>,
    discover_rx: Option<Receiver<anyhow::Result<Discovered>>>,
    pending_discovered: Option<Discovered>,
}

// ---------------------------------------------------------------------------
// Små hjälpare

fn is_root() -> bool {
    // SAFETY: geteuid har inga förutsättningar.
    unsafe { libc::geteuid() == 0 }
}

fn tap_owner() -> Option<u32> {
    if is_root() {
        std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok())
    } else {
        // SAFETY: getuid har inga förutsättningar.
        Some(unsafe { libc::getuid() })
    }
}

fn state_path() -> Option<PathBuf> {
    dirs::state_dir()
        .or_else(dirs::data_local_dir)
        .map(|d| d.join("natlabb").join("applied.json"))
}

fn lab_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("natlabb")
}

fn list_files(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().is_some_and(|x| x == ext)
                        && p.file_name().is_some_and(|n| n != "applied.json")
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Användarnamnet för ett uid, eller `uid N`.
fn user_label(uid: u32) -> String {
    // SAFETY: getpwuid returnerar null eller en pekare till en post som är giltig tills nästa anrop;
    // namnet kopieras direkt.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            format!("uid {uid}")
        } else {
            std::ffi::CStr::from_ptr((*pw).pw_name)
                .to_string_lossy()
                .into_owned()
        }
    }
}

fn expand_home(s: &str) -> PathBuf {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("~/")
        && let Some(h) = dirs::home_dir()
    {
        return h.join(rest);
    }
    PathBuf::from(s)
}

fn green(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(110, 210, 120)
    } else {
        Color32::from_rgb(20, 130, 40)
    }
}

fn amber(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(235, 200, 90)
    } else {
        Color32::from_rgb(160, 110, 0)
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, file: Option<PathBuf>) -> Self {
        let prefs: Prefs = cc
            .storage
            .and_then(|s| eframe::get_value(s, PREFS_KEY))
            .unwrap_or_default();
        let applied = state_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| Topology::from_json(&s).ok());
        let (mut topo, mut path) = (Topology::default(), None);
        let mode = prefs.mode;
        let candidate = file.or_else(|| {
            if mode == Mode::Direct {
                None
            } else {
                prefs.last_file.clone().filter(|p| p.exists())
            }
        });
        let mut want_fit = false;
        // Direktläget utgår från det som är byggt, så att ritningen stämmer med datorn.
        if candidate.is_none()
            && mode == Mode::Direct
            && let Some(a) = &applied
        {
            topo = a.clone();
            want_fit = true;
        }
        if let Some(p) = candidate
            && let Ok(t) = Topology::load(&p)
        {
            topo = t;
            path = Some(p);
            want_fit = true;
        }
        let problems = validate::validate(&topo);
        let pending_since = (mode == Mode::Direct
            && !direct::same_net(&applied.clone().unwrap_or_default(), &topo))
        .then(Instant::now);
        let auto_connect = mode == Mode::Direct && Backend::detect() == Backend::Direct;
        let mut app = App {
            topo,
            path,
            dirty: false,
            canvas: CanvasState::default(),
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: None,
            skip: Skip::None,
            exec: None,
            backend: Backend::detect(),
            applied,
            running: None,
            bottom: BottomState::default(),
            problems,
            status: StatusMap::new(),
            activity: HashMap::new(),
            prev_counters: HashMap::new(),
            routes: HashMap::new(),
            round: None,
            last_poll: None,
            prefs,
            theme_applied: None,
            last_title: String::new(),
            canvas_rect: egui::Rect::NOTHING,
            want_fit,
            messages: VecDeque::new(),
            toast: None,
            file_dialog: None,
            ask_save: None,
            quit_ok: false,
            script: None,
            help: None,
            ping: None,
            connect: None,
            upd: updater::Upd::default(),
            feat: features::Feat::default(),
            az: azure_feat::AzState::default(),
            live: live_feat::Live::default(),
            ai: ai_feat::AiState::default(),
            tr: trace_feat::TraceState::default(),
            cap: capture_feat::CapState::default(),
            mode,
            pending_since,
            last_change: None,
            confirm_riv: false,
            confirm_mode: None,
            pending_replace: None,
            script_job: None,
            discover_rx: None,
            pending_discovered: None,
        };
        if auto_connect {
            app.connect = Some((Then::Nothing, 0));
        }
        app.auto_update_check();
        app.init_features();
        app
    }

    fn message(&mut self, title: &str, text: impl Into<String>) {
        self.messages.push_back((title.to_string(), text.into()));
    }

    fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((text.into(), Instant::now()));
    }

    fn exec_alive(&self) -> bool {
        self.exec.as_ref().is_some_and(|e| e.alive())
    }

    fn live_exec(&self) -> Option<Executor> {
        self.exec.clone().filter(|e| e.alive())
    }

    fn title(&self) -> String {
        let n = if self.topo.name.trim().is_empty() {
            "namnlös"
        } else {
            self.topo.name.trim()
        };
        format!("Nätlabb – {n}{}", if self.dirty { " *" } else { "" })
    }

    // -----------------------------------------------------------------------
    // Filer

    fn save_state(&mut self) {
        let Some(p) = state_path() else { return };
        match &self.applied {
            Some(t) => {
                if let Some(dir) = p.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Ok(s) = t.to_json() {
                    let _ = std::fs::write(&p, s);
                }
            }
            None => {
                let _ = std::fs::remove_file(&p);
            }
        }
    }

    fn save_to(&mut self, path: PathBuf) -> bool {
        let path = if path.extension().is_none() {
            path.with_extension("json")
        } else {
            path
        };
        match self.topo.save(&path) {
            Ok(()) => {
                self.prefs.last_file = Some(path.clone());
                self.path = Some(path);
                self.dirty = false;
                true
            }
            Err(e) => {
                self.message("Kunde inte spara", format!("{e:#}"));
                false
            }
        }
    }

    fn load_from(&mut self, path: PathBuf) {
        match Topology::load(&path) {
            Ok(t) => self.replace_confirm(t, Some(path)),
            Err(e) => self.message("Kunde inte öppna filen", format!("{}\n\n{e:#}", path.display())),
        }
    }

    fn replace_topo(&mut self, t: Topology) {
        self.topo = t;
        self.undo.clear();
        self.redo.clear();
        self.dirty = false;
        self.skip = Skip::Reset;
        self.canvas.selection = Selection::None;
        self.canvas.cable_from = None;
        self.want_fit = true;
        self.problems = validate::validate(&self.topo);
    }

    fn request(&mut self, what: After) {
        if self.dirty {
            self.ask_save = Some(what)
        } else {
            self.perform(what)
        }
    }

    fn perform(&mut self, what: After) {
        match what {
            After::New => self.replace_confirm(Topology::default(), None),
            After::Open => self.open_file_dialog(false, None),
            After::Template(i) => {
                if let Some(t) = templates::all().get(i) {
                    let topo = (t.build)();
                    self.replace_confirm(topo, None);
                }
            }
            After::Adopt => {
                if let Some(d) = self.pending_discovered.take() {
                    self.adopt(d);
                }
            }
            After::Tutorial => {
                self.replace_confirm(Topology::default(), None);
                self.start_tutorial();
            }
            After::Quit => {
                self.quit_ok = true;
            }
        }
    }

    fn open_file_dialog(&mut self, save: bool, then: Option<After>) {
        let dir = lab_dir();
        let path = if save {
            match &self.path {
                Some(p) => p.display().to_string(),
                None => {
                    let n = self.topo.name.trim();
                    dir.join(format!("{}.json", if n.is_empty() { "natverk" } else { n }))
                        .display()
                        .to_string()
                }
            }
        } else {
            dir.display().to_string() + "/"
        };
        let purpose = if save { Purpose::Save } else { Purpose::Open };
        self.file_dialog = Some(FileDialog {
            purpose,
            path,
            files: list_files(&dir, "json"),
            dir,
            then,
        });
    }

    fn script_dir(&self) -> PathBuf {
        self.prefs
            .last_script_dir
            .clone()
            .filter(|d| d.is_dir())
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")))
    }

    fn open_script_dialog(&mut self) {
        let dir = self.script_dir();
        let path = dir.display().to_string() + "/";
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Script,
            path,
            files: list_files(&dir, "sh"),
            dir,
            then: None,
        });
    }

    fn open_export_dialog(&mut self) {
        let dir = self.script_dir();
        let path = dir.display().to_string();
        self.file_dialog = Some(FileDialog {
            purpose: Purpose::Export,
            path,
            files: Vec::new(),
            dir,
            then: None,
        });
    }

    fn export_scripts(&mut self, dir: PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let opts = PlanOptions::detect(tap_owner());
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.message("Kunde inte skapa mappen", format!("{}\n\n{e}", dir.display()));
            return;
        }
        self.prefs.last_script_dir = Some(dir.clone());
        self.bottom.tab = Tab::Log;
        for (name, kind) in [("bygg.sh", ScriptKind::Bygg), ("riv.sh", ScriptKind::Riv)] {
            let text = plan::script(&self.topo, &opts, kind);
            let p = dir.join(name);
            let r = std::fs::write(&p, text)
                .and_then(|_| std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)));
            match r {
                Ok(()) => {
                    self.bottom
                        .push_log(format!("Skrev {}", p.display()), LogStatus::Ok);
                }
                Err(e) => self.message("Kunde inte skriva skriptet", format!("{}\n\n{e}", p.display())),
            }
        }
        self.toast(format!("Exporterade bygg.sh och riv.sh till {}.", dir.display()));
    }

    // -----------------------------------------------------------------------
    // Egna skript och avläsning

    fn run_script(&mut self, path: PathBuf) {
        if self.script_job.is_some() {
            self.message(
                "Ett skript körs redan",
                "Vänta tills det är klart, eller tryck på Avbryt i fliken Skript.",
            );
            return;
        }
        if self.exec_alive() {
            self.run_script_now(path);
        } else {
            self.exec = None;
            self.connect = Some((Then::RunScript(path), 0));
        }
    }

    fn run_script_now(&mut self, path: PathBuf) {
        let Some(exec) = self.live_exec() else { return };
        let job = exec.spawn(vec!["bash".into(), path.display().to_string()]);
        self.routes.insert(job, Route::Script);
        self.script_job = Some(job);
        let b = &mut self.bottom;
        b.script_name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        b.script_lines.clear();
        b.script_lines.push_back(format!("$ bash {}", path.display()));
        b.script_running = true;
        b.script_exit = None;
        b.tab = Tab::Script;
    }

    fn load_from_computer(&mut self) {
        if self.discover_rx.is_some() {
            return;
        }
        if self.exec_alive() {
            self.discover_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Discover, 0));
        }
    }

    fn discover_now(&mut self) {
        let Some(exec) = self.live_exec() else { return };
        let (tx, rx) = channel();
        self.discover_rx = Some(rx);
        std::thread::spawn(move || {
            let r = discover::discover(&|argv: &[String]| {
                exec.run_blocking(argv.to_vec(), Duration::from_secs(10))
            });
            let _ = tx.send(r);
        });
    }

    fn poll_discover(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.discover_rx else { return };
        let res = match rx.try_recv() {
            Ok(r) => r,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(_) => Err(anyhow::anyhow!("avläsningen avbröts oväntat")),
        };
        self.discover_rx = None;
        match res {
            Ok(d) => {
                if self.dirty {
                    self.pending_discovered = Some(d);
                    self.ask_save = Some(After::Adopt);
                } else {
                    self.adopt(d);
                }
            }
            Err(e) => self.message("Kunde inte läsa in nätet", format!("{e:#}")),
        }
    }

    /// Gör det avlästa nätet till den öppna topologin, och till det som är byggt.
    fn adopt(&mut self, d: Discovered) {
        self.applied = Some(d.topo.clone());
        self.replace_topo(d.topo);
        self.dirty = true;
        self.path = None;
        self.save_state();
        self.status.clear();
        self.activity.clear();
        self.prev_counters.clear();
        for n in &d.notes {
            self.bottom.push_log(n.clone(), LogStatus::Info);
        }
        if d.notes.is_empty() {
            self.toast("Nätet lästes in från datorn.");
        } else {
            self.bottom.tab = Tab::Log;
            self.message(
                "Nätet lästes in",
                format!(
                    "Följande kunde inte tolkas eller hoppades över:\n\n{}",
                    d.notes.join("\n")
                ),
            );
        }
    }

    // -----------------------------------------------------------------------
    // Ångra

    fn undo(&mut self) {
        if let Some(prev) = self.undo.pop() {
            self.redo.push(std::mem::replace(&mut self.topo, prev));
            self.after_history();
        }
    }

    fn redo(&mut self) {
        if let Some(next) = self.redo.pop() {
            self.undo.push(std::mem::replace(&mut self.topo, next));
            self.after_history();
        }
    }

    fn after_history(&mut self) {
        self.skip = Skip::NoPush;
        self.last_edit = None;
        self.sanitize_selection();
    }

    fn sanitize_selection(&mut self) {
        let ok = match self.canvas.selection {
            Selection::None => true,
            Selection::Node(n) => self.topo.node(n).is_some(),
            Selection::Link(l) => self.topo.link(l).is_some(),
        };
        if !ok {
            self.canvas.selection = Selection::None;
        }
        if self
            .canvas
            .cable_from
            .is_some_and(|n| self.topo.node(n).is_none())
        {
            self.canvas.cable_from = None;
        }
    }

    fn delete_selected(&mut self) {
        match self.canvas.selection {
            Selection::Node(n) => self.topo.remove_node(n),
            Selection::Link(l) => self.topo.remove_link(l),
            Selection::None => {}
        }
        self.canvas.selection = Selection::None;
    }

    // -----------------------------------------------------------------------
    // Bygga och riva

    fn build(&mut self) {
        if self.mode == Mode::Direct {
            // Bygger direkt: F5 bygger väntande ändringar utan paus.
            if !direct::same_net(&self.applied.clone().unwrap_or_default(), &self.topo) {
                self.pending_since = Some(Instant::now() - Duration::from_secs(1));
            }
            return;
        }
        self.problems = validate::validate(&self.topo);
        if validate::has_errors(&self.problems) {
            self.bottom.tab = Tab::Problems;
            self.message(
                "Nätet kan inte byggas",
                "Det finns fel i topologin. Se fliken Problem längst ner, rätta dem och försök igen.",
            );
            return;
        }
        if self.running.is_some() {
            return;
        }
        if self.exec_alive() {
            self.build_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Build, 0));
        }
    }

    fn teardown(&mut self) {
        if self.applied.is_none() || self.running.is_some() {
            return;
        }
        if self.mode == Mode::Direct {
            self.confirm_riv = true;
        } else {
            self.teardown_real();
        }
    }

    fn teardown_real(&mut self) {
        if self.applied.is_none() || self.running.is_some() {
            return;
        }
        if self.exec_alive() {
            self.teardown_now();
        } else {
            self.exec = None;
            self.connect = Some((Then::Teardown, 0));
        }
    }

    fn do_connect(&mut self, then: Then) {
        match Executor::start(self.backend) {
            Ok(e) => {
                self.exec = Some(e);
                match then {
                    Then::Build => self.build_now(),
                    Then::Teardown => self.teardown_now(),
                    Then::Nothing => self.toast("Ansluten."),
                    Then::RunScript(p) => self.run_script_now(p),
                    Then::Discover => self.discover_now(),
                    Then::Install(p) => self.install_now(p),
                    Then::StartVm(id, p) => self.vm_spawn(id, p),
                    Then::InstallDeps(p) => self.install_deps_now(p),
                    Then::InstallAz => self.az_install_now(),
                }
            }
            Err(e) => self.message(
                "Kunde inte få root-behörighet",
                format!(
                    "{e:#}\n\nStarta programmet med sudo, eller välj pkexec/sudo och se till att du får köra det."
                ),
            ),
        }
    }

    fn build_now(&mut self) {
        let Some(exec) = self.live_exec() else { return };
        let opts = PlanOptions::detect(tap_owner());
        let mut plan = Plan::default();
        if let Some(a) = &self.applied {
            plan.steps.extend(plan::teardown_plan(a).steps);
        }
        plan.steps.extend(plan::build_plan(&self.topo, &opts).steps);
        let total = plan.cmds().count();
        self.kill_jobs();
        self.bottom.push_log("== Bygger nätet ==".into(), LogStatus::Info);
        self.bottom.tab = Tab::Log;
        let id = exec.run_plan(plan);
        self.running = Some(RunningPlan {
            id,
            build: true,
            diff: false,
            label: String::new(),
            done: 0,
            total,
            snapshot: Some(self.topo.clone()),
            failed: None,
            keys: HashMap::new(),
        });
    }

    fn teardown_now(&mut self) {
        let (Some(exec), Some(applied)) = (self.live_exec(), self.applied.clone()) else {
            return;
        };
        let plan = plan::teardown_plan(&applied);
        let total = plan.cmds().count();
        self.kill_jobs();
        self.bottom.push_log("== River nätet ==".into(), LogStatus::Info);
        self.bottom.tab = Tab::Log;
        let id = exec.run_plan(plan);
        self.running = Some(RunningPlan {
            id,
            build: false,
            diff: false,
            label: String::new(),
            done: 0,
            total,
            snapshot: None,
            failed: None,
            keys: HashMap::new(),
        });
    }

    /// Dödar konsolkommandon, fångster och statusfrågor.
    fn kill_jobs(&mut self) {
        let exec = self.exec.clone();
        let mut jobs: Vec<JobId> = Vec::new();
        for c in &mut self.bottom.consoles {
            jobs.extend(c.job.take());
        }
        for c in &mut self.bottom.captures {
            jobs.extend(c.job.take());
        }
        if let Some(r) = self.round.take() {
            jobs.extend(r.pending.keys().copied());
        }
        jobs.extend(self.feat.vm_jobs.drain().map(|(_, j)| j));
        self.feat.vm_queue.clear();
        if let Some(e) = exec {
            for j in jobs {
                e.kill(j);
            }
        }
        self.routes.retain(|j, r| {
            matches!(
                r,
                Route::Log(_) | Route::Script | Route::Update(_) | Route::Deps(_)
            ) || self.feat.vm_jobs.values().any(|v| v == j)
        });
    }

    fn plan_done(&mut self, ok: bool) {
        let Some(run) = self.running.take() else { return };
        self.feat.plan_finished = Some((ok, run.failed.clone()));
        if run.diff {
            self.diff_done(run, ok);
        } else if run.build {
            self.applied = run.snapshot;
            self.save_state();
            self.status.clear();
            self.activity.clear();
            self.prev_counters.clear();
            if ok {
                self.toast("Nätet är byggt.");
            } else {
                let (line, out) = run.failed.unwrap_or_default();
                self.message(
                    "Bygget misslyckades",
                    format!("Kommandot som misslyckades:\n{line}\n\n{out}\n\nDet som hann byggas finns kvar. Riv nätet för att städa."),
                );
            }
        } else if ok {
            self.applied = None;
            self.save_state();
            self.status.clear();
            self.activity.clear();
            self.prev_counters.clear();
            self.toast("Nätet är rivet.");
        } else {
            let (line, out) = run.failed.unwrap_or_default();
            self.message("Nedrivningen misslyckades", format!("{line}\n\n{out}"));
        }
    }

    // -----------------------------------------------------------------------
    // Händelser

    fn handle_events(&mut self) {
        let events = match &self.exec {
            Some(e) => e.poll(),
            None => Vec::new(),
        };
        for ev in events {
            match ev {
                Event::Line { job, text, .. } => self.on_line(job, text),
                Event::Exit { job, code } => self.on_exit(job, code, None),
                Event::Error { job, message } => self.on_exit(job, None, Some(message)),
                Event::PlanCmd {
                    plan,
                    index,
                    total,
                    line,
                } => {
                    if self.running.as_ref().is_some_and(|r| r.id == plan) {
                        let key = self.bottom.push_log(line, LogStatus::Running);
                        if let Some(r) = &mut self.running {
                            r.keys.insert(index, key);
                            r.done = index;
                            r.total = total;
                        }
                    }
                }
                Event::PlanCmdDone {
                    plan,
                    index,
                    code,
                    output,
                    ignored,
                } => {
                    let Some(r) = self.running.as_mut().filter(|r| r.id == plan) else {
                        continue;
                    };
                    r.done = index + 1;
                    let key = r.keys.get(&index).copied();
                    let status = if code == Some(0) {
                        LogStatus::Ok
                    } else if ignored {
                        LogStatus::Ignored
                    } else {
                        LogStatus::Failed
                    };
                    let mut line = String::new();
                    if let Some(k) = key
                        && let Some(e) = self.bottom.log_mut(k)
                    {
                        e.status = status;
                        e.output = output.clone();
                        line = e.line.clone();
                    }
                    if status == LogStatus::Failed
                        && let Some(r) = &mut self.running
                    {
                        r.failed = Some((line, output));
                    }
                }
                Event::PlanDone { plan, ok } => {
                    if self.running.as_ref().is_some_and(|r| r.id == plan) {
                        self.plan_done(ok);
                    }
                }
                Event::HelperDown { message } => {
                    self.exec = None;
                    self.routes.clear();
                    self.round = None;
                    self.install_down();
                    self.script_job = None;
                    self.bottom.script_running = false;
                    for c in &mut self.bottom.consoles {
                        c.job = None;
                    }
                    for c in &mut self.bottom.captures {
                        c.job = None;
                    }
                    self.running = None;
                    self.message(
                        "Hjälpprocessen har stannat",
                        format!("{message}\n\nTryck på Anslut för att starta den igen."),
                    );
                }
            }
        }
    }

    fn on_line(&mut self, job: JobId, text: String) {
        match self.routes.get(&job).cloned() {
            Some(Route::Console(id)) => {
                if let Some(c) = self.bottom.console_mut(id) {
                    c.print(text);
                }
            }
            Some(Route::Capture(id)) => {
                if let Some(c) = self.bottom.capture_mut(id) {
                    c.print(text);
                }
            }
            Some(Route::Deps(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            Some(Route::Poll(_)) => {
                if let Some(r) = &mut self.round {
                    let b = r.buf.entry(job).or_default();
                    b.push_str(&text);
                    b.push('\n');
                }
            }
            Some(Route::Update(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            Some(Route::Script) => {
                self.bottom.script_lines.push_back(text);
                while self.bottom.script_lines.len() > bottom::MAX_LINES {
                    self.bottom.script_lines.pop_front();
                }
            }
            Some(Route::Log(key)) => {
                if let Some(e) = self.bottom.log_mut(key) {
                    e.output.push_str(&text);
                    e.output.push('\n');
                }
            }
            None => {}
        }
    }

    fn on_exit(&mut self, job: JobId, code: Option<i32>, error: Option<String>) {
        let Some(route) = self.routes.remove(&job) else {
            return;
        };
        match route {
            Route::Console(id) => {
                self.vm_job_ended(job);
                if let Some(c) = self.bottom.console_mut(id) {
                    if c.job == Some(job) {
                        c.job = None;
                    }
                    if let Some(m) = error {
                        c.print(format!("Fel: {m}"));
                    } else if code != Some(0) {
                        match code {
                            Some(n) => c.print(format!("[avslutades med kod {n}]")),
                            None => c.print("[avbrutet]"),
                        }
                    }
                }
            }
            Route::Capture(id) => {
                self.capture_ended(id);
                if let Some(c) = self.bottom.capture_mut(id) {
                    if c.job == Some(job) {
                        c.job = None;
                    }
                    match error {
                        Some(m) => c.print(format!("Fel: {m}")),
                        None => c.print("[fångsten avslutades]"),
                    }
                }
            }
            Route::Poll(ns) => {
                let mut done = false;
                if let Some(r) = &mut self.round
                    && r.pending.remove(&job).is_some()
                {
                    let buf = r.buf.remove(&job).unwrap_or_default();
                    if error.is_none() && !buf.trim().is_empty() {
                        status::parse_into(&mut r.map, ns.as_deref(), &buf);
                    }
                    done = r.pending.is_empty();
                }
                if done {
                    self.finish_round();
                }
            }
            Route::Update(key) => self.install_exit(key, code, error),
            Route::Deps(key) => self.deps_exit(key, code, error),
            Route::Script => {
                self.script_job = None;
                let b = &mut self.bottom;
                b.script_running = false;
                match error {
                    Some(m) => {
                        b.script_lines.push_back(format!("Fel: {m}"));
                        b.script_exit = Some(Some(-1));
                    }
                    None => b.script_exit = Some(code),
                }
            }
            Route::Log(key) => {
                self.vm_job_ended(job);
                if let Some(e) = self.bottom.log_mut(key) {
                    if let Some(m) = error {
                        e.output.push_str(&format!("{m}\n"));
                        e.status = LogStatus::Failed;
                    } else if code == Some(0) {
                        e.status = LogStatus::Ok;
                    } else {
                        e.status = LogStatus::Failed;
                    }
                }
            }
        }
    }

    fn finish_round(&mut self) {
        let Some(r) = self.round.take() else { return };
        let status = r.map;
        if let Some(applied) = &self.applied {
            for l in &applied.links {
                let mut sum = 0u64;
                let mut any = false;
                for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                    if let Some(p) = applied.placement(ep, peer)
                        && let Some(s) = status.get(&(p.ns, p.ifname))
                    {
                        sum += s.rx_packets + s.tx_packets;
                        any = true;
                    }
                }
                if any {
                    if self.prev_counters.get(&l.id).is_some_and(|prev| sum > *prev) {
                        self.activity.insert(l.id, 1.0);
                    }
                    self.prev_counters.insert(l.id, sum);
                }
            }
        }
        self.status = status;
    }

    fn poll_status(&mut self, dt: f32) {
        for v in self.activity.values_mut() {
            *v = (*v - dt * 0.7).max(0.0);
        }
        self.activity.retain(|_, v| *v > 0.0);
        let Some(applied) = &self.applied else { return };
        if self.running.is_some() {
            return;
        }
        let Some(exec) = self.live_exec() else { return };
        if let Some(r) = &self.round {
            if r.started.elapsed() > Duration::from_secs(10) {
                let jobs: Vec<JobId> = r.pending.keys().copied().collect();
                for j in jobs {
                    self.routes.remove(&j);
                    exec.kill(j);
                }
                self.round = None;
            } else {
                return;
            }
        }
        if self
            .last_poll
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.last_poll = Some(Instant::now());
        let mut nss: Vec<Option<String>> = vec![None];
        nss.extend(
            applied
                .nodes
                .iter()
                .filter_map(|n| n.netns())
                .map(|n| Some(n.to_string())),
        );
        let mut round = PollRound {
            pending: HashMap::new(),
            buf: HashMap::new(),
            map: StatusMap::new(),
            started: Instant::now(),
        };
        for ns in nss {
            let job = exec.spawn(status::query_argv(ns.as_deref()));
            round.pending.insert(job, ns.clone());
            self.routes.insert(job, Route::Poll(ns));
        }
        self.round = Some(round);
    }

    // -----------------------------------------------------------------------
    // Konsol, fångst, ping, VM, terminal

    fn console_argv(&self, node: NodeId, input: &str) -> Result<Vec<String>, String> {
        let Some(applied) = &self.applied else {
            return Err("Nätet är inte byggt än. Tryck på Bygg (F5) och försök igen.".into());
        };
        if !self.exec_alive() {
            return Err("Inte ansluten. Tryck på Anslut i verktygsfältet.".into());
        }
        if applied.node(node).is_none() {
            return Err("Enheten fanns inte när nätet byggdes. Bygg om nätet.".into());
        }
        let argv = shell_words::split(input).map_err(|e| format!("Fel i kommandot: {e}"))?;
        if argv.is_empty() {
            return Err(String::new());
        }
        let mut full: Vec<String> = Vec::new();
        if let Some(ns) = applied.node_ns(node) {
            full.extend(["ip", "netns", "exec"].map(String::from));
            full.push(ns);
        }
        full.extend(argv);
        Ok(full)
    }

    fn run_console(&mut self, cid: u64, input: String) {
        let Some(node) = self.bottom.console_mut(cid).map(|c| c.node) else {
            return;
        };
        match self.console_argv(node, &input) {
            Err(m) => {
                if !m.is_empty()
                    && let Some(c) = self.bottom.console_mut(cid)
                {
                    c.print(m);
                }
            }
            Ok(argv) => {
                let Some(exec) = self.live_exec() else { return };
                let job = exec.spawn(argv);
                self.routes.insert(job, Route::Console(cid));
                if let Some(c) = self.bottom.console_mut(cid) {
                    c.job = Some(job);
                }
            }
        }
    }

    fn stop_job(&mut self, job: JobId) {
        if let Some(e) = &self.exec {
            e.kill(job);
        }
    }

    fn start_capture(&mut self, id: u64) {
        let (old, argv) = match self.bottom.capture_mut(id) {
            Some(c) => (c.job.take(), c.argv()),
            None => return,
        };
        if let Some(j) = old {
            self.stop_job(j);
            self.routes.remove(&j);
        }
        let exec = self.live_exec();
        let applied = self.applied.is_some();
        let spawned = match (&exec, applied) {
            (Some(e), true) => Some(e.spawn(argv.clone())),
            _ => None,
        };
        if let Some(j) = spawned {
            self.routes.insert(j, Route::Capture(id));
        }
        if let Some(c) = self.bottom.capture_mut(id) {
            c.job = spawned;
            if !applied {
                c.print("Nätet är inte byggt än. Bygg det och tryck på Start.");
            } else if spawned.is_none() {
                c.print("Inte ansluten. Tryck på Anslut i verktygsfältet.");
            } else {
                c.print(format!("$ {}", plan::cmd_line(&argv)));
            }
        }
    }

    fn open_capture(&mut self, link: LinkId, at: NodeId) {
        let Some(l) = self.topo.link(link) else { return };
        let Some((own, peer)) = l.ends_for(at) else { return };
        let single = self.topo.node(at).is_some_and(|n| n.kind.is_single_iface());
        let (e1, e2) = if single { (peer, own) } else { (own, peer) };
        let node = e1.node;
        let Some(p) = self.topo.placement(e1, e2) else {
            self.message("Kan inte fånga här", "Kabelns ände har inget eget gränssnitt.");
            return;
        };
        let name = self.topo.node(node).map(|n| n.name.clone()).unwrap_or_default();
        let title = format!("{name}: {}", p.ifname);
        let id = if let Some(c) = self.bottom.captures.iter().find(|c| c.title == title) {
            c.id
        } else {
            let id = self.bottom.alloc();
            let label = capture::point(&self.topo, link, Some(at))
                .map(|p| p.label)
                .unwrap_or_default();
            self.bottom.captures.push(Capture {
                kind: bottom::CapKind::Text,
                label,
                point: Some((link, Some(at))),
                fifo: None,
                id,
                title,
                ns: p.ns,
                ifname: p.ifname,
                filter: String::new(),
                show_mac: false,
                job: None,
                lines: VecDeque::new(),
            });
            id
        };
        self.bottom.active_capture = Some(id);
        self.bottom.tab = Tab::Capture;
        if self.bottom.capture_mut(id).is_some_and(|c| c.job.is_none()) {
            self.start_capture(id);
        }
    }

    fn run_ping(&mut self, node: NodeId, line: String) {
        let Some(cid) = self.bottom.open_console(&self.topo, node) else {
            return;
        };
        let running = self.bottom.console_mut(cid).is_some_and(|c| c.job.is_some());
        if running {
            if let Some(c) = self.bottom.console_mut(cid) {
                c.print("Ett kommando körs redan. Tryck på Avbryt först.");
            }
            return;
        }
        if let Some(c) = self.bottom.console_mut(cid) {
            let n = c.name.clone();
            c.print(format!("{n}# {line}"));
        }
        self.run_console(cid, line);
    }

    fn open_terminal(&mut self, id: NodeId) {
        if self.applied.is_none() {
            self.message(
                "Nätet är inte byggt",
                "Bygg nätet först, så att namnrymden finns.",
            );
            return;
        }
        let ns = self.applied.as_ref().and_then(|a| a.node_ns(id));
        let root = is_root();
        let mut inner: Vec<String> = Vec::new();
        if !root {
            inner.push("sudo".into());
        }
        match ns {
            Some(ns) => {
                inner.extend(["ip", "netns", "exec"].map(String::from));
                inner.push(ns);
                inner.push("bash".into());
            }
            None => inner.push(if root { "bash".into() } else { "-i".into() }),
        }
        let candidates: [(&str, &str); 7] = [
            ("x-terminal-emulator", "-e"),
            ("gnome-terminal", "--"),
            ("konsole", "-e"),
            ("xfce4-terminal", "-x"),
            ("alacritty", "-e"),
            ("kitty", ""),
            ("xterm", "-e"),
        ];
        for (term, flag) in candidates {
            let mut cmd = Command::new(term);
            if !flag.is_empty() {
                cmd.arg(flag);
            }
            cmd.args(&inner)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Ok(mut child) = cmd.spawn() {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return;
            }
        }
        self.message(
            "Hittade ingen terminal",
            format!(
                "Installera en terminalemulator, eller kör själv:\n{}",
                plan::cmd_line(&inner)
            ),
        );
    }

    // -----------------------------------------------------------------------
    // Åtgärder från paneler

    fn canvas_actions(&mut self, actions: Vec<CanvasAction>) {
        for a in actions {
            match a {
                CanvasAction::Changed => {}
                CanvasAction::OpenConsole(n) => {
                    self.bottom.open_console(&self.topo, n);
                }
                CanvasAction::OpenTerminal(n) => self.open_terminal(n),
                CanvasAction::Capture { link, at } => self.open_capture(link, at),
                CanvasAction::Wireshark { link, at } => self.open_wireshark(link, Some(at)),
                CanvasAction::CapturePcap { link, at } => self.capture_pcap_dialog(link, Some(at)),
                CanvasAction::StartVm(n) => self.vm_start(n, None),
                CanvasAction::FollowPath(n) => self.open_trace_from(n),
                CanvasAction::Ping(n) => {
                    self.ping = Some(PingDlg {
                        node: n,
                        dest: String::new(),
                        count: 4,
                        size: 56,
                        nofrag: false,
                    });
                }
            }
        }
    }

    fn inspector_actions(&mut self, ctx: &egui::Context, actions: Vec<InspectorAction>) {
        for a in actions {
            match a {
                InspectorAction::StartVm(n) => self.vm_start(n, None),
                InspectorAction::DownloadImage(i) => self.start_img_download(&i),
                InspectorAction::StopVm(n) => self.vm_stop(n),
                InspectorAction::ResetDisk(n) => self.feat.confirm_reset = Some(n),
                InspectorAction::Read { key, argv, every_ms } => self.live_want(key, argv, every_ms),
                InspectorAction::OpenWireshark { link, node } => self.open_wireshark(link, node),
                InspectorAction::CapturePcap { link, node } => self.capture_pcap_dialog(link, node),
                InspectorAction::AzureOpenWindow => self.az.win.open = true,
                InspectorAction::AzureRefreshVms => self.az_refresh_vms(),
                InspectorAction::AzureConnect(n) => self.az_connect(n),
                InspectorAction::AzureDisconnect(n) => self.az_disconnect(n),
                InspectorAction::AzureStartVm(n) => self.az_start_vm(n),
                InspectorAction::AzureStopVm(n) => self.az_stop_vm(n),
                InspectorAction::AzureInstallWg => self.az_install_wg(),
                InspectorAction::OpenUrl(u) => ctx.open_url(egui::OpenUrl::new_tab(u)),
                InspectorAction::InstallQemu => {
                    let pk = self.qemu_packages();
                    self.install_deps(pk);
                }
                InspectorAction::RemoveLink(l) => {
                    self.topo.remove_link(l);
                    self.canvas.selection = Selection::None;
                }
                InspectorAction::RemoveNode(n) => {
                    self.topo.remove_node(n);
                    self.canvas.selection = Selection::None;
                }
                InspectorAction::Copy { text, what } => {
                    ctx.copy_text(text);
                    self.toast(format!("Kopierade {what}."));
                }
                InspectorAction::Notice(t) => self.toast(t),
            }
        }
    }

    fn bottom_actions(&mut self, actions: Vec<BottomAction>) {
        for a in actions {
            match a {
                BottomAction::RunConsole { console, input } => self.run_console(console, input),
                BottomAction::CancelConsole(id) => {
                    if let Some(j) = self.bottom.console_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                    }
                }
                BottomAction::CloseConsole(id) => {
                    if let Some(j) = self.bottom.console_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                    }
                    self.bottom.consoles.retain(|c| c.id != id);
                }
                BottomAction::StartCapture(id) => self.start_capture(id),
                BottomAction::OpenWireshark(id) => {
                    let pt = self
                        .bottom
                        .capture_mut(id)
                        .and_then(|c| c.point.map(|p| (p, c.filter.clone())));
                    if let Some(((link, node), f)) = pt {
                        self.open_wireshark_filter(link, node, &f);
                    }
                }
                BottomAction::StopCapture(id) => {
                    if let Some(j) = self.bottom.capture_mut(id).and_then(|c| c.job.take()) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                        if let Some(c) = self.bottom.capture_mut(id) {
                            c.print("[stoppad]");
                        }
                    }
                }
                BottomAction::CloseCapture(id) => {
                    if let Some(j) = self.bottom.capture_mut(id).and_then(|c| c.job) {
                        self.stop_job(j);
                        self.routes.remove(&j);
                    }
                    self.bottom.captures.retain(|c| c.id != id);
                }
                BottomAction::CancelScript => {
                    if let Some(j) = self.script_job {
                        self.stop_job(j);
                    }
                }
                BottomAction::SendInput { console, text } => self.send_input(console, text),
                BottomAction::LoadFromComputer => self.load_from_computer(),
                BottomAction::Select(s) => self.canvas.selection = s,
            }
        }
    }

    // -----------------------------------------------------------------------
    // Ritning

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let typing = ctx.egui_wants_keyboard_input();
        let (mut save, mut new, mut open, mut redo, mut undo, mut f5) =
            (false, false, false, false, false, false);
        ctx.input_mut(|i| {
            save = i.consume_key(Modifiers::COMMAND, Key::S);
            if !typing {
                new = i.consume_key(Modifiers::COMMAND, Key::N);
                open = i.consume_key(Modifiers::COMMAND, Key::O);
                redo = i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::Z)
                    || i.consume_key(Modifiers::COMMAND, Key::Y);
                undo = i.consume_key(Modifiers::COMMAND, Key::Z);
                f5 = i.consume_key(Modifiers::NONE, Key::F5);
            }
        });
        if save {
            self.do_save();
        }
        if new {
            self.request(After::New);
        }
        if open {
            self.request(After::Open);
        }
        if redo {
            self.redo();
        } else if undo {
            self.undo();
        }
        if f5 {
            self.build();
        }
    }

    fn do_save(&mut self) {
        match self.path.clone() {
            Some(p) => {
                self.save_to(p);
            }
            None => self.open_file_dialog(true, None),
        }
    }

    fn menu(&mut self, ui: &mut egui::Ui) {
        egui::MenuBar::new().ui(ui, |ui| {
            ui.menu_button("Arkiv", |ui| {
                if ui.add(egui::Button::new("Ny").shortcut_text("Ctrl+N")).clicked() {
                    self.request(After::New);
                    ui.close();
                }
                if ui
                    .add(egui::Button::new("Öppna…").shortcut_text("Ctrl+O"))
                    .clicked()
                {
                    self.request(After::Open);
                    ui.close();
                }
                if ui
                    .add(egui::Button::new("Spara").shortcut_text("Ctrl+S"))
                    .clicked()
                {
                    self.do_save();
                    ui.close();
                }
                if ui.button("Spara som…").clicked() {
                    self.open_file_dialog(true, None);
                    ui.close();
                }
                ui.menu_button("Mallar", |ui| {
                    for (i, t) in templates::all().iter().enumerate() {
                        if ui.button(t.title).on_hover_text(t.description).clicked() {
                            self.request(After::Template(i));
                            ui.close();
                        }
                    }
                });
                ui.separator();
                if ui.button("Avsluta").clicked() {
                    self.request(After::Quit);
                    ui.close();
                }
            });
            ui.menu_button("Redigera", |ui| {
                if ui
                    .add_enabled(
                        !self.undo.is_empty(),
                        egui::Button::new("Ångra").shortcut_text("Ctrl+Z"),
                    )
                    .clicked()
                {
                    self.undo();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !self.redo.is_empty(),
                        egui::Button::new("Gör om").shortcut_text("Ctrl+Y / Ctrl+Skift+Z"),
                    )
                    .clicked()
                {
                    self.redo();
                    ui.close();
                }
                ui.separator();
                let can_del = self.canvas.selection != Selection::None;
                if ui
                    .add_enabled(
                        can_del,
                        egui::Button::new("Ta bort markerad").shortcut_text("Del"),
                    )
                    .clicked()
                {
                    self.delete_selected();
                    ui.close();
                }
            });
            ui.menu_button("Nät", |ui| {
                if ui.button("Felsök nätet…").clicked() {
                    self.tr.win.open = true;
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.running.is_none(),
                        egui::Button::new("Bygg nätet").shortcut_text("F5"),
                    )
                    .clicked()
                {
                    self.build();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.applied.is_some() && self.running.is_none(),
                        egui::Button::new("Riv nätet"),
                    )
                    .clicked()
                {
                    self.teardown();
                    ui.close();
                }
                ui.separator();
                if ui.button("Visa skript…").clicked() {
                    self.script = Some(false);
                    ui.close();
                }
                if ui.button("Exportera bygg.sh och riv.sh…").clicked() {
                    self.open_export_dialog();
                    ui.close();
                }
                ui.separator();
                if ui
                    .add_enabled(self.script_job.is_none(), egui::Button::new("Kör skript…"))
                    .clicked()
                {
                    self.open_script_dialog();
                    ui.close();
                }
                if ui
                    .add_enabled(
                        self.discover_rx.is_none(),
                        egui::Button::new("Läs in nätet från datorn"),
                    )
                    .on_hover_text(
                        "Läser av namnrymder, bryggor och Open vSwitch som finns nu och ritar upp dem",
                    )
                    .clicked()
                {
                    self.load_from_computer();
                    ui.close();
                }
                ui.separator();
                if ui
                    .button("Ge adresser automatiskt")
                    .on_hover_text("Ger alla datorer, routrar och VM:ar som saknar adress en ledig adress")
                    .clicked()
                {
                    self.auto_address_now();
                    ui.close();
                }
                if ui
                    .button("Azure…")
                    .on_hover_text("Logga in i Azure och koppla in dina VM:ar i nätet")
                    .clicked()
                {
                    self.az.win.open = true;
                    ui.close();
                }
                ui.checkbox(
                    &mut self.prefs.auto_address,
                    "Ge nya datorer adresser automatiskt",
                )
                .on_hover_text("När du drar en kabel till en switch får datorn en adress direkt");
                ui.separator();
                if ui.button("Kontrollera").clicked() {
                    self.problems = validate::validate(&self.topo);
                    self.bottom.tab = Tab::Problems;
                    if self.problems.is_empty() {
                        self.toast("Inga problem hittades.");
                    }
                    ui.close();
                }
            });
            ui.menu_button("Visa", |ui| {
                ui.checkbox(&mut self.canvas.show_labels, "Etiketter på kablar");
                if ui.button("Zooma så allt syns").clicked() {
                    self.want_fit = true;
                    ui.close();
                }
                ui.separator();
                ui.label("Tema");
                ui.selectable_value(&mut self.prefs.dark, true, "Mörkt");
                ui.selectable_value(&mut self.prefs.dark, false, "Ljust");
            });
            ui.menu_button("Hjälp", |ui| {
                if ui.button("Välkommen och guide").clicked() {
                    self.feat.welcome = true;
                    ui.close();
                }
                if ui.button("Så kopplar du in Azure").clicked() {
                    self.az.help = true;
                    ui.close();
                }
                if ui.button("Så kör du en VM").clicked() {
                    self.feat.help_vm = true;
                    ui.close();
                }
                if ui.button("Så fungerar DHCP i Nätlabb").clicked() {
                    self.tr.dhcp_help = true;
                    ui.close();
                }
                if ui.button("Koppla en AI (MCP)…").clicked() {
                    self.feat.ai_win = true;
                    ui.close();
                }
                ui.separator();
                if ui.button("Om Nätlabb").clicked() {
                    self.help = Some(Help::About);
                    ui.close();
                }
                if ui.button("Kortkommandon").clicked() {
                    self.help = Some(Help::Keys);
                    ui.close();
                }
                if ui.button("VM för vana: TAP och egen QEMU").clicked() {
                    self.help = Some(Help::Vm);
                    ui.close();
                }
                ui.separator();
                if ui.button("Sök efter uppdateringar").clicked() {
                    self.start_update_check(true);
                    ui.close();
                }
                ui.checkbox(
                    &mut self.prefs.check_updates,
                    "Sök efter uppdateringar automatiskt",
                );
            });
        });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, changed_since_build: bool) {
        let dark = ui.visuals().dark_mode;
        ui.horizontal(|ui| {
            let idle = self.running.is_none();
            let direct = self.mode == Mode::Direct;
            // Läge.
            let mut want = None;
            let rd = ui
                .selectable_label(direct, "Bygg direkt")
                .on_hover_text("Varje ändring i ritningen byggs på datorn direkt");
            self.feat.rects.retain(|(h, _)| *h != Highlight::BuildButton);
            self.feat.rects.push((Highlight::BuildButton, rd.rect));
            if rd.clicked() {
                want = Some(Mode::Direct);
            }
            if ui
                .selectable_label(!direct, "Bygg med knappen")
                .on_hover_text("Ändra fritt och tryck på Bygg när du är klar")
                .clicked()
            {
                want = Some(Mode::Manual);
            }
            if let Some(m) = want {
                self.request_mode(m);
            }
            ui.separator();
            if !direct {
                let build =
                    egui::Button::new(RichText::new("Bygg").strong()).fill(ui.visuals().selection.bg_fill);
                if ui
                    .add_enabled(idle, build)
                    .on_hover_text("Bygg nätet på riktigt (F5)")
                    .clicked()
                {
                    self.build();
                }
            }
            if ui
                .add_enabled(
                    idle && self.applied.is_some(),
                    egui::Button::new(if direct { "Töm" } else { "Riv" }),
                )
                .on_hover_text("Riv det byggda nätet")
                .clicked()
            {
                self.teardown();
            }
            if ui
                .add_enabled(self.script_job.is_none(), egui::Button::new("Kör skript…"))
                .on_hover_text("Kör ett eget skript (t.ex. bygg.sh) som root")
                .clicked()
            {
                self.open_script_dialog();
            }
            // Läge.
            let direct_chip = self.direct_chip(dark);
            let (text, color) = match (&self.running, &self.applied) {
                _ if direct => direct_chip,
                (Some(r), _) => (
                    format!(
                        "{}… {}/{}",
                        if r.build { "Bygger" } else { "River" },
                        r.done.min(r.total),
                        r.total
                    ),
                    amber(dark),
                ),
                (None, _) if self.script_job.is_some() => {
                    (format!("Skript: {}…", self.bottom.script_name), amber(dark))
                }
                (None, None) => ("Inte byggt".to_string(), ui.visuals().weak_text_color()),
                (None, Some(_)) if changed_since_build => ("Ändrat sedan bygget".to_string(), amber(dark)),
                (None, Some(_)) => ("Byggt".to_string(), green(dark)),
            };
            let (dot, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
            ui.painter().circle_filled(dot.center(), 5.0, color);
            ui.label(RichText::new(text).color(color).strong());
            if let Some(r) = &self.running {
                ui.add(egui::ProgressBar::new(r.done as f32 / r.total.max(1) as f32).desired_width(120.0));
            }
            if direct {
                if let Some(c) = &self.last_change {
                    // Kort, så att resten av verktygsraden får plats.
                    let short: String = if c.chars().count() > 40 {
                        c.chars().take(39).chain(std::iter::once('…')).collect()
                    } else {
                        c.clone()
                    };
                    ui.weak(short).on_hover_text(format!("Senaste ändring: {c}"));
                }
            } else if self.applied.is_some() && self.running.is_none() {
                ui.weak("Nätet finns kvar tills du river det.");
            }
            ui.separator();
            ui.label("Rättigheter:");
            let before = self.backend;
            egui::ComboBox::from_id_salt("backend")
                .selected_text(self.backend.label())
                .show_ui(ui, |ui| {
                    for b in [Backend::Direct, Backend::Sudo, Backend::Pkexec, Backend::DryRun] {
                        ui.selectable_value(&mut self.backend, b, b.label());
                    }
                });
            if before != self.backend {
                self.kill_jobs();
                self.script_job = None;
                self.bottom.script_running = false;
                self.exec = None;
            }
            if self.exec_alive() {
                let who = match (self.backend, self.exec.as_ref().and_then(|e| e.helper_uid())) {
                    (Backend::DryRun, _) => "Ansluten (torrkörning)".to_string(),
                    (_, Some(uid)) => format!("Ansluten som {}", user_label(uid)),
                    (_, None) => "Ansluten".to_string(),
                };
                ui.label(RichText::new(who).color(green(dark)));
            } else {
                ui.label(RichText::new("Inte ansluten").color(ui.visuals().weak_text_color()));
                if ui
                    .add_enabled(self.connect.is_none(), egui::Button::new("Anslut"))
                    .clicked()
                {
                    self.connect = Some((Then::Nothing, 0));
                }
            }
            if ui
                .button(RichText::new("Azure").color(Color32::from_rgb(70, 160, 235)))
                .on_hover_text("Logga in i Azure och koppla in dina VM:ar i nätet")
                .clicked()
            {
                self.az.win.open = true;
            }
            if self.ai_connected() {
                ui.separator();
                ui.label(RichText::new("AI ansluten").color(green(dark)))
                    .on_hover_text("En AI-assistent är kopplad till Nätlabb (Hjälp, Koppla en AI)");
            }
            ui.separator();
            let name = self
                .path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "(namnlös)".into());
            ui.label(format!("{name}{}", if self.dirty { " *" } else { "" }));
        });
    }

    fn tool_button(
        ui: &mut egui::Ui,
        selected: bool,
        label: &str,
        kind: Option<NodeKind>,
        cable: bool,
        sub: &str,
        tip: &str,
    ) -> egui::Response {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 38.0), Sense::click());
        let v = ui.visuals();
        let bg = if selected {
            Some(v.selection.bg_fill)
        } else if resp.hovered() {
            Some(v.widgets.hovered.bg_fill)
        } else {
            None
        };
        let fg = if selected {
            v.selection.stroke.color
        } else {
            v.text_color()
        };
        let strong = v.strong_text_color();
        let v_weak = v.weak_text_color();
        if let Some(bg) = bg {
            ui.painter().rect_filled(rect, 4.0, bg);
        }
        let icon = egui::Rect::from_min_size(rect.min + Vec2::new(4.0, 3.0), Vec2::splat(32.0));
        match kind {
            Some(k) => canvas::paint_icon(ui.painter(), icon, k, if selected { fg } else { strong }),
            None if cable => {
                ui.painter().line_segment(
                    [
                        icon.left_bottom() + Vec2::new(3.0, -6.0),
                        icon.right_top() + Vec2::new(-3.0, 6.0),
                    ],
                    egui::Stroke::new(2.5, fg),
                );
            }
            None => {
                ui.painter().text(
                    icon.center(),
                    Align2::CENTER_CENTER,
                    "^",
                    FontId::proportional(22.0),
                    fg,
                );
            }
        }
        if sub.is_empty() {
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y),
                Align2::LEFT_CENTER,
                label,
                FontId::proportional(14.0),
                fg,
            );
        } else {
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y - 7.0),
                Align2::LEFT_CENTER,
                label,
                FontId::proportional(14.0),
                fg,
            );
            ui.painter().text(
                egui::pos2(icon.right() + 8.0, rect.center().y + 9.0),
                Align2::LEFT_CENTER,
                sub,
                FontId::proportional(10.5),
                v_weak,
            );
        }
        if tip.is_empty() {
            resp
        } else {
            resp.on_hover_text(tip)
        }
    }

    fn tools_panel(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Verktyg").strong());
        if Self::tool_button(
            ui,
            self.canvas.tool == Tool::Select,
            "Markera",
            None,
            false,
            "",
            "Klicka på enheter och kablar för att välja dem och flytta dem",
        )
        .clicked()
        {
            self.canvas.tool = Tool::Select;
            self.canvas.cable_from = None;
        }
        let cable = Self::tool_button(
            ui,
            self.canvas.tool == Tool::Cable,
            "Kabel",
            None,
            true,
            "",
            "Klicka på två enheter för att koppla ihop dem. Du kan också dra från en enhet till en annan",
        );
        self.feat.rects.retain(|(h, _)| *h != Highlight::CableTool);
        self.feat.rects.push((Highlight::CableTool, cable.rect));
        if cable.clicked() {
            self.canvas.tool = Tool::Cable;
            self.canvas.cable_from = None;
        }
        ui.add_space(6.0);
        ui.separator();
        ui.label(RichText::new("Enheter").strong());
        egui::ScrollArea::vertical().id_salt("tools_scroll").show(ui, |ui| {
            for kind in NodeKind::ALL {
                let (sub, tip) = features::kind_help(kind);
                let r = Self::tool_button(
                    ui,
                    self.canvas.tool == Tool::Place(kind),
                    kind.label(),
                    Some(kind),
                    false,
                    sub,
                    tip,
                );
                self.feat.rects.retain(|(h, _)| *h != Highlight::Palette(kind));
                self.feat.rects.push((Highlight::Palette(kind), r.rect));
                if r.clicked() {
                    self.canvas.tool = Tool::Place(kind);
                    self.canvas.cable_from = None;
                }
            }
            ui.add_space(8.0);
            ui.weak(
                "Välj en enhet och klicka i ritytan för att placera den. Välj Kabel och klicka på två enheter. \
                 Dubbelklicka på en enhet för att öppna en konsol, högerklicka för fler val.",
            );
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context) {
        let dark = self.prefs.dark;
        // Meddelande.
        if let Some((title, text)) = self.messages.front().cloned() {
            let mut close = false;
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(480.0);
                    ui.label(text);
                    ui.add_space(8.0);
                    if ui.button("OK").clicked() {
                        close = true;
                    }
                });
            if close {
                self.messages.pop_front();
            }
        }
        // Väntar på lösenord.
        if self.connect.is_some() {
            egui::Window::new("Ansluter")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Väntar på lösenord…");
                    });
                    ui.weak("Skriv lösenordet i det fönster eller den terminal som öppnades.");
                });
        }
        // Spara ändringar?
        if let Some(what) = self.ask_save {
            let mut choice = None;
            egui::Window::new("Spara ändringarna?")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("Det finns osparade ändringar i nätet.");
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Spara").clicked() {
                            choice = Some(0);
                        }
                        if ui.button("Släng").clicked() {
                            choice = Some(1);
                        }
                        if ui.button("Avbryt").clicked() {
                            choice = Some(2);
                        }
                    });
                });
            match choice {
                Some(0) => {
                    self.ask_save = None;
                    match self.path.clone() {
                        Some(p) => {
                            if self.save_to(p) {
                                self.perform(what);
                            }
                        }
                        None => self.open_file_dialog(true, Some(what)),
                    }
                }
                Some(1) => {
                    self.ask_save = None;
                    self.dirty = false;
                    self.perform(what);
                }
                Some(_) => {
                    self.ask_save = None;
                    self.pending_discovered = None;
                }
                None => {}
            }
        }
        // Öppna / Spara som.
        if let Some(mut fd) = self.file_dialog.take() {
            let mut outcome: Option<bool> = None;
            let title = match fd.purpose {
                Purpose::Open => "Öppna",
                Purpose::Save => "Spara som",
                Purpose::Script => "Kör skript",
                Purpose::Export => "Exportera bygg.sh och riv.sh",
            };
            egui::Window::new(title)
                .collapsible(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_min_width(460.0);
                    ui.label(if fd.purpose == Purpose::Export {
                        "Mapp"
                    } else {
                        "Sökväg"
                    });
                    let r = ui.add(egui::TextEdit::singleline(&mut fd.path).desired_width(f32::INFINITY));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                        outcome = Some(true);
                    }
                    ui.add_space(6.0);
                    if fd.purpose != Purpose::Export {
                        ui.label(format!("Filer i {}", fd.dir.display()));
                    } else {
                        ui.weak("Skripten bygg.sh och riv.sh skrivs i mappen (den skapas om den saknas).");
                    }
                    egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                        if fd.files.is_empty() {
                            ui.weak(if fd.purpose == Purpose::Script {
                                "Inga .sh-filer hittades."
                            } else {
                                "Inga .json-filer hittades."
                            });
                        }
                        for f in &fd.files {
                            let n = f
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default();
                            if ui
                                .selectable_label(fd.path == f.display().to_string(), n)
                                .clicked()
                            {
                                fd.path = f.display().to_string();
                            }
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        let ok_label = match fd.purpose {
                            Purpose::Open => "Öppna",
                            Purpose::Save => "Spara",
                            Purpose::Script => "Kör",
                            Purpose::Export => "Exportera",
                        };
                        if ui.button(ok_label).clicked() {
                            outcome = Some(true);
                        }
                        if ui.button("Avbryt").clicked() {
                            outcome = Some(false);
                        }
                    });
                });
            match outcome {
                None => self.file_dialog = Some(fd),
                Some(false) => {}
                Some(true) => {
                    let p = expand_home(&fd.path);
                    if fd.path.trim().is_empty()
                        || (fd.purpose != Purpose::Export && p.is_dir())
                        || (fd.purpose == Purpose::Export && p.is_file())
                    {
                        self.file_dialog = Some(fd);
                    } else {
                        match fd.purpose {
                            Purpose::Save => {
                                if self.save_to(p)
                                    && let Some(t) = fd.then
                                {
                                    self.perform(t);
                                }
                            }
                            Purpose::Open => self.load_from(p),
                            Purpose::Script => {
                                self.prefs.last_script_dir = p.parent().map(Path::to_path_buf);
                                self.run_script(p);
                            }
                            Purpose::Export => self.export_scripts(p),
                        }
                    }
                }
            }
        }
        // Avläsning pågår.
        if self.discover_rx.is_some() {
            egui::Window::new("Läser in nätet")
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Läser av namnrymder, bryggor och Open vSwitch på datorn…");
                    });
                });
        }
        // Skript.
        if let Some(mut teardown) = self.script {
            let mut open = true;
            let src = if teardown {
                self.applied.as_ref().unwrap_or(&self.topo)
            } else {
                &self.topo
            };
            let kind = if teardown {
                ScriptKind::Riv
            } else {
                ScriptKind::Bygg
            };
            let text = plan::script(src, &PlanOptions::detect(tap_owner()), kind);
            egui::Window::new("Skript")
                .open(&mut open)
                .default_size([640.0, 480.0])
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut teardown, false, "Bygg (bygg.sh)");
                        ui.selectable_value(&mut teardown, true, "Riv (riv.sh)");
                        if ui.button("Kopiera").clicked() {
                            ctx.copy_text(text.clone());
                        }
                    });
                    ui.weak("Samma kommandon som programmet kör, som ett skalskript du kan köra själv.");
                    egui::ScrollArea::both()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            let mut t: &str = &text;
                            ui.add(
                                egui::TextEdit::multiline(&mut t)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(f32::INFINITY)
                                    .code_editor(),
                            );
                        });
                });
            self.script = if open { Some(teardown) } else { None };
        }
        // Hjälp.
        if let Some(h) = self.help {
            let mut open = true;
            let title = match h {
                Help::About => "Om Nätlabb",
                Help::Keys => "Kortkommandon",
                Help::Vm => "VM för vana: TAP och egen QEMU",
            };
            egui::Window::new(title).open(&mut open).default_width(520.0).show(ctx, |ui| match h {
                Help::About => {
                    ui.label(RichText::new("Nätlabb").strong().size(18.0));
                    ui.label(format!("Version {}", crate::update::CURRENT));
                    ui.label(
                        "Rita ett nät som i Cisco Packet Tracer, men bygg det på riktigt i Linux: namnrymder \
                         (ip netns), veth-par, Linuxbryggor, Open vSwitch, VXLAN och TAP-gränssnitt för riktiga \
                         virtuella maskiner.",
                    );
                    ui.add_space(6.0);
                    ui.label(
                        "Kommandona körs som root i en hjälpprocess. Ett byggt nät finns kvar i datorn tills du \
                         river det, även om du stänger programmet. Vill du se kommandona väljer du Nät, Visa skript.",
                    );
                }
                Help::Keys => {
                    egui::Grid::new("keys_grid").num_columns(2).spacing([16.0, 4.0]).show(ui, |ui| {
                        for (k, d) in [
                            ("Ctrl+N", "Nytt nät"),
                            ("Ctrl+O", "Öppna"),
                            ("Ctrl+S", "Spara"),
                            ("Ctrl+Z", "Ångra"),
                            ("Ctrl+Y / Ctrl+Skift+Z", "Gör om"),
                            ("F5", "Bygg nätet"),
                            ("Dubbelklick på enhet", "Öppna konsol"),
                            ("Högerklick", "Fler val (terminal, ping, fångst ...)"),
                            ("Upp / Ner i konsolen", "Bläddra i kommandohistoriken"),
                            ("Ctrl+C i konsolen", "Avbryt kommandot"),
                        ] {
                            ui.label(RichText::new(k).monospace());
                            ui.label(d);
                            ui.end_row();
                        }
                    });
                }
                Help::Vm => {
                    ui.label(RichText::new("Virtuell maskin").strong());
                    ui.label(
                        "En enhet av sorten Virtuell maskin skapar ett TAP-gränssnitt när nätet byggs. Dra en kabel \
                         från den till en switch eller en dator. TAP-namnet (t.ex. tap-vm1) ställer du in på kabeln.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("QEMU").strong());
                    ui.label(
                        "Ange en diskavbild och tryck på Starta VM, eller kopiera QEMU-kommandot och kör det själv. \
                         Kommandot använder TAP-gränssnittet med `-netdev tap,ifname=...,script=no`.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("libvirt").strong());
                    ui.label(
                        "Kopiera libvirt-XML:en och klistra in den som ett <interface type='ethernet'>-block i \
                         VM:ens XML (virsh edit). libvirt använder då det färdiga TAP-gränssnittet.",
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new("VirtualBox").strong());
                    ui.label(
                        "Välj Bryggat nätverkskort i VM:ens inställningar och ange TAP-gränssnittet som \
                         \"Namn\". (Eller använd ett Befintligt gränssnitt, se nedan.)",
                    );
                    ui.add_space(6.0);
                    ui.label(RichText::new("Befintligt gränssnitt").strong());
                    ui.label(
                        "En enhet av sorten Befintligt gränssnitt kopplar in ett gränssnitt som redan finns på datorn \
                         i en switch. Skriv dess namn, t.ex. virbr0, vnet0 (libvirt), vboxnet0 (VirtualBox) eller \
                         eth1. Då kan en VM som du startat med libvirt eller VirtualBox delta i nätet du ritat.",
                    );
                }
            });
            if !open {
                self.help = None;
            }
        }
        // Ping.
        if let Some(mut p) = self.ping.take() {
            let mut open = true;
            let mut run = false;
            let nodes: Vec<(NodeId, String)> =
                self.topo.nodes.iter().map(|n| (n.id, n.name.clone())).collect();
            let mut addrs: Vec<(String, String)> = Vec::new();
            for l in &self.topo.links {
                for e in [&l.a, &l.b] {
                    let nn = self.topo.node(e.node).map(|n| n.name.clone()).unwrap_or_default();
                    for a in &e.iface.addrs {
                        let ip = a.split('/').next().unwrap_or(a).to_string();
                        if !ip.is_empty() && !addrs.iter().any(|(x, _)| *x == ip) {
                            addrs.push((ip, nn.clone()));
                        }
                    }
                }
            }
            egui::Window::new("Ping")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    egui::Grid::new("ping_grid")
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Från");
                            let cur = nodes
                                .iter()
                                .find(|(i, _)| *i == p.node)
                                .map(|(_, n)| n.clone())
                                .unwrap_or_default();
                            egui::ComboBox::from_id_salt("ping_src")
                                .selected_text(cur)
                                .show_ui(ui, |ui| {
                                    for (id, n) in &nodes {
                                        ui.selectable_value(&mut p.node, *id, n);
                                    }
                                });
                            ui.end_row();
                            ui.label("Till");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut p.dest)
                                        .desired_width(150.0)
                                        .hint_text("adress eller namn"),
                                );
                                egui::ComboBox::from_id_salt("ping_dst")
                                    .selected_text("...")
                                    .width(40.0)
                                    .show_ui(ui, |ui| {
                                        for (ip, n) in &addrs {
                                            if ui
                                                .selectable_label(p.dest == *ip, format!("{ip}  ({n})"))
                                                .clicked()
                                            {
                                                p.dest = ip.clone();
                                            }
                                        }
                                    });
                            });
                            ui.end_row();
                            ui.label("Antal");
                            ui.add(egui::DragValue::new(&mut p.count).range(1..=1000));
                            ui.end_row();
                            ui.label("Storlek");
                            ui.add(egui::DragValue::new(&mut p.size).range(0..=65000).suffix(" byte"));
                            ui.end_row();
                        });
                    ui.checkbox(&mut p.nofrag, "Fragmentera inte (-M do)");
                    ui.add_space(6.0);
                    if ui
                        .add_enabled(!p.dest.trim().is_empty(), egui::Button::new("Kör"))
                        .clicked()
                    {
                        run = true;
                    }
                });
            if run {
                let mut line = format!("ping -c {} -s {}", p.count, p.size);
                if p.nofrag {
                    line.push_str(" -M do");
                }
                line.push(' ');
                line.push_str(p.dest.trim());
                self.run_ping(p.node, line);
            }
            if open {
                self.ping = Some(p);
            }
        }
        // Notis.
        if let Some((text, t)) = &self.toast {
            if t.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
                egui::Area::new(egui::Id::unique("toast"))
                    .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-16.0, -16.0))
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style()).show(ui, |ui| {
                            // Utan detta radbryts korta meddelanden mitt i ord.
                            let label = egui::Label::new(RichText::new(text.as_str()).color(green(dark)));
                            if text.chars().count() <= 60 {
                                ui.add(label.wrap_mode(egui::TextWrapMode::Extend));
                            } else {
                                ui.set_width(380.0);
                                ui.add(label.wrap());
                            }
                        });
                    });
            }
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let dt = ctx.input(|i| i.stable_dt).min(0.5);
        let before = self.topo.clone();

        if self.theme_applied != Some(self.prefs.dark) {
            ctx.set_theme(if self.prefs.dark {
                egui::Theme::Dark
            } else {
                egui::Theme::Light
            });
            self.theme_applied = Some(self.prefs.dark);
        }
        // Anslutning: först efter en ritad bild med texten "Väntar på lösenord…".
        match self.connect.take() {
            Some((then, 1)) => self.do_connect(then),
            Some((then, _)) => {
                self.connect = Some((then, 1));
                ctx.request_repaint();
            }
            None => {}
        }
        self.handle_events();
        self.poll_discover(&ctx);
        self.poll_status(dt);
        self.shortcuts(&ctx);

        // Stäng fönstret.
        if ctx.input(|i| i.viewport().close_requested()) && self.dirty && !self.quit_ok {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.ask_save = Some(After::Quit);
        }
        if self.quit_ok {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        let changed_since_build = self
            .applied
            .as_ref()
            .is_some_and(|a| !direct::same_net(a, &self.topo));

        egui::Panel::top("menu").show(ui, |ui| self.menu(ui));
        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.add_space(2.0);
            self.toolbar(ui, changed_since_build);
            ui.add_space(2.0);
        });
        self.update_banner(ui);
        egui::Panel::left("tools")
            .resizable(false)
            .exact_size(200.0)
            .show(ui, |ui| self.tools_panel(ui));
        let mut ins_actions = Vec::new();
        let missing_wg = self.wg_missing();
        egui::Panel::right("inspector")
            .resizable(true)
            .default_size(320.0)
            .min_size(240.0)
            .show(ui, |ui| {
                self.feat.rects.retain(|(h, _)| *h != Highlight::Inspector);
                self.feat.rects.push((Highlight::Inspector, ui.max_rect()));
                let info = InspectorInfo {
                    applied: self.applied.is_some(),
                    status: &self.status,
                    problems: &self.problems,
                    reads: &self.live.out,
                    az: azure_feat::az_ui(&self.az, missing_wg, self.mode == Mode::Manual),
                    vm: inspector::VmUi {
                        downloads: &self.feat.dl_view,
                        running: &self.feat.run_set,
                        starting: &self.feat.start_set,
                        missing_qemu: self.feat.qemu_missing,
                    },
                };
                ins_actions = inspector::show(ui, &mut self.topo, self.canvas.selection, &info);
            });
        let mut bottom_actions = Vec::new();
        egui::Panel::bottom("bottom")
            .resizable(true)
            .default_size(240.0)
            .min_size(90.0)
            .show(ui, |ui| {
                let cx = BottomCtx {
                    topo: &self.topo,
                    problems: &self.problems,
                };
                bottom_actions = bottom::show(ui, &mut self.bottom, &cx);
            });
        let mut canvas_actions = Vec::new();
        egui::CentralPanel::default()
            .frame(egui::Frame::new())
            .show(ui, |ui| {
                self.canvas_rect = ui.available_rect_before_wrap();
                if self.want_fit {
                    self.want_fit = false;
                    canvas::zoom_to_fit(&mut self.canvas, &self.topo, self.canvas_rect);
                }
                let dhcp_servers: std::collections::HashSet<NodeId> = self
                    .topo
                    .nodes
                    .iter()
                    .filter(|n| !n.ns.dhcp_servers.is_empty())
                    .map(|n| n.id)
                    .collect();
                let live = LiveView {
                    applied: self.applied.is_some(),
                    status: &self.status,
                    activity: &self.activity,
                    problems: &self.problems,
                    running_vms: &self.feat.run_set,
                    azure: &self.az.badge,
                    trace: self.tr.highlight.as_ref(),
                    dhcp_servers: &dhcp_servers,
                };
                canvas_actions = canvas::show(ui, &mut self.topo, &mut self.canvas, &live);
                self.connect_banner(&ctx, self.canvas_rect);
                self.paint_hint(ui, self.canvas_rect);
            });

        self.canvas_actions(canvas_actions);
        self.inspector_actions(&ctx, ins_actions);
        self.bottom_actions(bottom_actions);
        self.dialogs(&ctx);
        self.direct_dialogs(&ctx);
        self.update_windows(&ctx);
        self.poll_update(&ctx);
        if let Some(r) = self.bottom.console_tab_rect {
            self.feat.rects.retain(|(h, _)| *h != Highlight::ConsoleTab);
            self.feat.rects.push((Highlight::ConsoleTab, r));
        }
        if !self.bottom.consoles.is_empty() {
            self.feat.tut_console = true;
        }
        self.feat_tick(&ctx);
        self.az_tick(&ctx);
        self.live_tick(&ctx);
        self.capture_windows(&ctx);
        self.ai_windows(&ctx);
        self.trace_windows(&ctx);
        self.az_help_window(&ctx);
        self.az_window(&ctx);
        self.feat_windows(&ctx);

        // Ändringar: ångra-steg, smutsflagga, kontroller.
        if self.topo != before {
            if std::mem::take(&mut self.feat.from_ai) {
                // AI-ändringar får inga automatiska adresser.
            } else if self.skip == Skip::None {
                self.note_changes(&before);
            }
            if !direct::same_net(&before, &self.topo) {
                self.pending_since = Some(Instant::now());
            }
            self.sanitize_selection();
            match std::mem::replace(&mut self.skip, Skip::None) {
                Skip::Reset => {}
                Skip::NoPush => self.dirty = true,
                Skip::None => {
                    if self
                        .last_edit
                        .is_none_or(|t| t.elapsed() > Duration::from_millis(800))
                    {
                        self.undo.push(before);
                        if self.undo.len() > MAX_UNDO {
                            self.undo.remove(0);
                        }
                    }
                    self.last_edit = Some(Instant::now());
                    self.redo.clear();
                    self.dirty = true;
                }
            }
            self.problems = validate::validate(&self.topo);
        } else {
            self.skip = Skip::None;
        }

        self.direct_tick(&ctx);
        let title = self.title();
        if title != self.last_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.last_title = title;
        }
        if self.applied.is_some() || self.running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, PREFS_KEY, &self.prefs);
    }
}
