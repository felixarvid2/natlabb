//! Programmets tillstånd: `App` och dess delstrukturer, enumerna som styr köade åtgärder
//! (`After`, `Then`, `Route` ...) samt konstruktorn. Här finns inget ritande och ingen logik
//! utöver små åtkomstfunktioner; övrig kod bor i syskonmodulerna.

use super::*;
use super::{inspelning_feat, interop, palette, samtid_feat, snapshots};
use crate::gui::machines_win;
use std::collections::BTreeMap;

pub(super) const MAX_UNDO: usize = 100;

/// Hur ritningen blir ett riktigt nät.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum Mode {
    /// Varje ändring byggs direkt på datorn.
    #[default]
    Direct,
    /// Ändra fritt och tryck på Bygg.
    Manual,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum After {
    New,
    Open,
    Template(usize),
    /// Ta in det inlästa nätet (efter frågan om att spara).
    Adopt,
    /// Ta in en importerad fil (efter frågan om att spara).
    Import,
    /// Starta guiden (efter frågan om att spara).
    Tutorial,
    Quit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Then {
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
pub(super) enum Purpose {
    Open,
    Save,
    Script,
    Export,
    Audio,
    /// Spara utan hemligheter.
    Stripped,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Skip {
    None,
    /// Ändringen är redan hanterad (ångra/gör om): markera bara som ändrad.
    NoPush,
    /// Ny topologi (öppna, ny, mall): ingen historik, inte ändrad.
    Reset,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Help {
    About,
    Keys,
    Vm,
}

/// Vart en jobbhändelse ska.
#[derive(Clone, Debug)]
pub(super) enum Route {
    Console(u64),
    Capture(u64),
    Poll(Option<String>),
    /// Spanning tree-läget: `None` = kärnans bryggor, annars en Open vSwitch.
    Stp(Option<String>),
    Log(u64),
    Script,
    /// Grafanas vidarekoppling på 127.0.0.1.
    Grafana,
    /// Installation av en ny version (loggpostens nyckel).
    Update(u64),
    /// Installation av paket (loggpostens nyckel).
    Deps(u64),
}

pub(super) struct RunningPlan {
    pub(super) build: bool,
    pub(super) label: String,
    pub(super) done: usize,
    pub(super) total: usize,
    pub(super) failed: Option<(String, String)>,
    /// Loggpostens nyckel per kommando (och per ångra-kommando).
    pub(super) keys: HashMap<crate::backend::Pos, u64>,
    pub(super) undo_keys: HashMap<crate::backend::Pos, u64>,
}

pub(super) struct PollRound {
    pub(super) pending: HashMap<JobId, Option<String>>,
    pub(super) buf: HashMap<JobId, String>,
    pub(super) map: StatusMap,
    pub(super) stp: BTreeMap<String, crate::stp::Bridge>,
    pub(super) started: Instant,
}

pub(super) struct FileDialog {
    pub(super) purpose: Purpose,
    pub(super) path: String,
    pub(super) dir: PathBuf,
    pub(super) files: Vec<PathBuf>,
    pub(super) then: Option<After>,
}

pub(super) struct PingDlg {
    pub(super) node: NodeId,
    pub(super) dest: String,
    pub(super) count: u32,
    pub(super) size: u32,
    pub(super) nofrag: bool,
}

pub struct App {
    pub(super) topo: Topology,
    pub(super) path: Option<PathBuf>,
    pub(super) dirty: bool,
    pub(super) canvas: CanvasState,
    pub(super) tool_search: String,
    pub(super) undo: Vec<Topology>,
    pub(super) redo: Vec<Topology>,
    pub(super) last_edit: Option<Instant>,
    pub(super) skip: Skip,
    pub(super) exec: Option<Executor>,
    pub(super) backend: Backend,
    pub(super) applied: Option<Topology>,
    /// Det verkliga bygget medan `applied` används för en torrkörning.
    pub(super) before_dry_run: Option<Topology>,
    pub(super) running: Option<RunningPlan>,
    pub(super) bottom: BottomState,
    pub(super) problems: Vec<Problem>,
    /// Larmen från övervakningen i det byggda nätet (`alarms.rs`).
    pub(super) alarms: Vec<Problem>,
    pub(super) status: StatusMap,
    /// Rot och porttillstånd per switch med spanning tree.
    pub(super) stp: BTreeMap<String, crate::stp::Bridge>,
    pub(super) activity: HashMap<LinkId, f32>,
    pub(super) prev_counters: HashMap<LinkId, u64>,
    pub(super) routes: HashMap<JobId, Route>,
    pub(super) round: Option<PollRound>,
    pub(super) last_poll: Option<Instant>,
    pub(super) prefs: Prefs,
    /// Språket i fönstret, sparat i en egen fil som kommandoraden också läser.
    pub(super) language: Language,
    pub(super) theme_applied: Option<Theme>,
    pub(super) last_title: String,
    pub(super) canvas_rect: egui::Rect,
    pub(super) want_fit: bool,
    // Dialoger.
    pub(super) messages: VecDeque<(String, String)>,
    pub(super) toast: Option<(String, Instant)>,
    pub(super) file_dialog: Option<FileDialog>,
    pub(super) ask_save: Option<After>,
    pub(super) quit_ok: bool,
    /// Skyddade labbfiler (lösenord, dialoger).
    pub(super) skydd: skydd_feat::SkyddState,
    /// Dialogen Exportera rapport: sökvägen.
    pub(super) report_path: Option<String>,
    /// Valbara avsnitt i rapporten.
    pub(super) report_extra: crate::report::Extra,
    pub(super) script: Option<bool>,
    pub(super) help: Option<Help>,
    pub(super) ping: Option<PingDlg>,
    /// (vad som ska göras efter anslutningen, antal ritade bilder sedan begäran).
    pub(super) connect: Option<(Then, u8)>,
    pub(super) upd: updater::Upd,
    pub(super) feat: features::Feat,
    pub(super) az: azure_feat::AzState,
    pub(super) aw: aws_feat::AwsState,
    pub(super) live: live_feat::Live,
    pub(super) ct: container_feat::CtState,
    pub(super) k8s: k8s_feat::K8sState,
    pub(super) sdwan: sdwan_feat::SdwanState,
    pub(super) portal: portal_feat::PortalState,
    pub(super) ai: ai_feat::AiState,
    pub(super) tr: trace_feat::TraceState,
    pub(super) speed: speedtest_feat::SpeedState,
    pub(super) traffic: trafik_feat::TrafficState,
    pub(super) flows: flode_feat::FlowState,
    pub(super) voip: voip_feat::VoipState,
    pub(super) zt: zt_feat::ZtState,
    pub(super) waf: waf_feat::WafState,
    pub(super) siem: siem_feat::SiemState,
    pub(super) lab: labbtest_feat::LabState,
    pub(super) netbox: netbox_feat::NetboxState,
    pub(super) matt: matvarden_feat::MetricsState,
    /// Sidan som ska öppnas i webbläsaren när nästa bild ritas.
    pub(super) open_grafana_url: Option<String>,
    pub(super) iot: iot_feat::IotState,
    pub(super) modbus: modbus_feat::ModbusState,
    pub(super) term: kommandorad_feat::TermState,
    pub(super) ssh: ssh_feat::SshState,
    pub(super) mcast: mcast_win::McastState,
    pub(super) cap: capture_feat::CapState,
    pub(super) mode: Mode,
    /// När ritningens uppbyggnad senast ändrades och ännu inte är byggd.
    pub(super) pending_since: Option<Instant>,
    pub(super) last_change: Option<String>,
    pub(super) confirm_riv: bool,
    pub(super) confirm_mode: Option<usize>,
    pub(super) pending_replace: Option<(Topology, Option<PathBuf>)>,
    pub(super) script_job: Option<JobId>,
    pub(super) discover_rx: Option<Receiver<anyhow::Result<Discovered>>>,
    pub(super) pending_discovered: Option<Discovered>,
    pub(super) pf: PacketFlowState,
    pub(super) acad: AcademyState,
    /// Ritningen som ersätts av en lektion: blir ett ångra-steg när ersättningen är gjord.
    pub(super) keep_undo: Option<Topology>,
    /// Förhandsgranskning, körning via backend, fel och bygglogg (se `transaction.rs`).
    pub(super) tx: TxState,
    /// Nätverksöversikten, temat och exporten av bild.
    pub(super) ov: overview::OvState,
    /// Den inbyggda AI-assistenten (se `assistant.rs`).
    pub(super) asst: assistant::AssistantState,
    /// Kommandopaletten (se `palette.rs`).
    pub(super) palette: palette::PaletteState,
    /// Import och export (se `interop.rs`).
    pub(super) interop: interop::InteropState,
    /// Inspelning och uppspelning (se `inspelning_feat.rs`).
    pub(super) rec: inspelning_feat::RecState,
    /// Ögonblicksbilderna (se `snapshots.rs`).
    pub(super) snap: snapshots::SnapState,
    /// Fönstret "Datorer".
    pub(super) machines: machines_win::MachinesWindow,
    /// Flera i samma ritning (se `samtid_feat.rs`).
    pub(super) samtid: samtid_feat::SamtidState,
    /// Feltest med ett klick (se `faulttest.rs`).
    pub(super) ft: crate::gui::faulttest_win::FaulttestWindow,
    /// Fönstret "Adressplanerare".
    pub(super) addrplan: crate::gui::adressplan_win::AdressplanWindow,
    /// Fönstret "Vad händer om?".
    pub(super) whatif: crate::gui::vadhanderom_win::VadhanderomWindow,
}

/// Språket när programmet startar. Ett nytt program följer systemet; den som
/// redan har använt det behåller svenskan.
fn first_language(used_before: bool) -> Language {
    if let Some(l) = i18n::saved() {
        return l;
    }
    let l = if used_before {
        Language::Svenska
    } else {
        Language::System
    };
    if !cfg!(test) {
        let _ = i18n::save(l);
    }
    l
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, file: Option<PathBuf>) -> Self {
        let prefs: Prefs = cc
            .storage
            .and_then(|s| eframe::get_value(s, PREFS_KEY))
            .unwrap_or_default();
        let language = first_language(cc.storage.is_some_and(|s| s.get_string(PREFS_KEY).is_some()));
        if !cfg!(test) {
            i18n::set(i18n::from_env(Some(language)));
        }
        let backend = Backend::detect();
        let (mut applied, gone) = match state_path(backend).and_then(|p| load_state(&p)) {
            Some((t, gone)) => (Some(t), gone),
            None => (None, false),
        };
        let locked_state = skydd_feat::locked_state(state_path(backend));
        let (mut topo, mut path) = (Topology::default(), None);
        let mut locked_file = None;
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
        // Efter en omstart av datorn finns inget kvar av det byggda.
        if gone {
            applied = None;
        }
        if let Some(p) = candidate {
            match Topology::load(&p) {
                Ok(t) => {
                    topo = t;
                    path = Some(p);
                    want_fit = true;
                }
                // Skyddad med lösenord: frågan kommer när fönstret är uppe.
                Err(_) if crate::skydd::file_is_protected(&p) => locked_file = Some(p),
                Err(_) => {}
            }
        }
        let problems = validate::validate(&topo);
        let pending_since = (mode == Mode::Direct
            && !direct::same_net(&applied.clone().unwrap_or_default(), &topo))
        .then(Instant::now);
        let auto_connect = mode == Mode::Direct && backend == Backend::Direct;
        let mut app = App {
            topo,
            path,
            dirty: false,
            canvas: CanvasState::default(),
            tool_search: String::new(),
            undo: Vec::new(),
            redo: Vec::new(),
            last_edit: None,
            skip: Skip::None,
            exec: None,
            backend,
            applied,
            before_dry_run: None,
            running: None,
            bottom: BottomState::default(),
            problems,
            alarms: Vec::new(),
            status: StatusMap::new(),
            stp: BTreeMap::new(),
            activity: HashMap::new(),
            prev_counters: HashMap::new(),
            routes: HashMap::new(),
            round: None,
            last_poll: None,
            prefs,
            language,
            theme_applied: None,
            last_title: String::new(),
            canvas_rect: egui::Rect::NOTHING,
            want_fit,
            messages: VecDeque::new(),
            toast: None,
            file_dialog: None,
            ask_save: None,
            quit_ok: false,
            report_path: None,
            skydd: skydd_feat::SkyddState::new(locked_state),
            report_extra: Default::default(),
            script: None,
            help: None,
            ping: None,
            connect: None,
            upd: updater::Upd::default(),
            feat: features::Feat::default(),
            az: azure_feat::AzState::default(),
            aw: aws_feat::AwsState::default(),
            live: live_feat::Live::default(),
            ct: container_feat::CtState::default(),
            k8s: k8s_feat::K8sState::default(),
            sdwan: sdwan_feat::SdwanState::default(),
            portal: portal_feat::PortalState::default(),
            ai: ai_feat::AiState::default(),
            tr: trace_feat::TraceState::default(),
            speed: Default::default(),
            traffic: Default::default(),
            flows: Default::default(),
            voip: Default::default(),
            zt: Default::default(),
            waf: Default::default(),
            siem: Default::default(),
            lab: Default::default(),
            netbox: Default::default(),
            matt: Default::default(),
            open_grafana_url: None,
            iot: Default::default(),
            modbus: Default::default(),
            term: Default::default(),
            ssh: Default::default(),
            mcast: Default::default(),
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
            pf: PacketFlowState::default(),
            acad: AcademyState::default(),
            keep_undo: None,
            tx: TxState::default(),
            ov: overview::OvState::default(),
            asst: assistant::AssistantState::default(),
            snap: snapshots::SnapState::default(),
            rec: Default::default(),
            machines: Default::default(),
            samtid: Default::default(),
            interop: interop::InteropState::default(),
            palette: Default::default(),
            ft: Default::default(),
            addrplan: Default::default(),
            whatif: Default::default(),
        };
        if !app.state_is_locked()
            && let Some(p) = locked_file
        {
            app.ask_unlock(p);
        }
        if gone {
            app.bottom.push_log(
                tr("Datorn har startats om sedan nätet byggdes, så det finns inte kvar. Bygg det igen.")
                    .into(),
                LogStatus::Info,
            );
            app.toast(tr("Datorn har startats om, så nätet behöver byggas igen."));
        }
        if auto_connect {
            app.connect = Some((Then::Nothing, 0));
        }
        // Testerna ska varken nå nätet eller ta styrsocketen.
        if !cfg!(test) {
            app.auto_update_check();
            app.init_features();
        }
        app
    }

    pub(super) fn message(&mut self, title: &str, text: impl Into<String>) {
        self.messages
            .push_back((trl(title).into_owned(), trl(&text.into()).into_owned()));
    }

    pub(super) fn toast(&mut self, text: impl Into<String>) {
        self.toast = Some((trl(&text.into()).into_owned(), Instant::now()));
    }

    pub(super) fn exec_alive(&self) -> bool {
        self.exec.as_ref().is_some_and(|e| e.alive())
    }

    pub(super) fn live_exec(&self) -> Option<Executor> {
        self.exec.clone().filter(|e| e.alive())
    }

    pub(super) fn title(&self) -> String {
        let n = if self.topo.name.trim().is_empty() {
            tr("namnlös")
        } else {
            self.topo.name.trim()
        };
        trf(format!("Nätlabb – {n}{}", if self.dirty { " *" } else { "" }))
    }
}
