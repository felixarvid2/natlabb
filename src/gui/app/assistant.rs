//! AI-assistenten i programmet: motorn, verktygen mot ritningen och nätet,
//! frågorna och panelen (`assistant_panel.rs`). De externa AI-klienterna (MCP
//! över socketen, `features.rs`) och deras inställningar berörs inte.

use std::sync::mpsc::{RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};

use super::super::assistant_panel::{self, Gate, PanelAction, PanelState, View};
use super::*;
use crate::assistant::keys::Keys;
use crate::assistant::providers::Provider;
use crate::assistant::settings::{EngineKind, Settings};
use crate::assistant::tools::{Host, ToolReply, Tools};
use crate::assistant::tutor;
use crate::assistant::{Engine, EngineSpec, Event as EngineEvent, QuestionKind, api, endpoint, keys, mask};
use crate::control::{self, Edit, Origin, Pending, Request, Response};

/// Från motorns och bakgrundstrådarnas sida till gränssnittet. Numret säger
/// vilken motor (eller vilket formulär) svaret hör till.
enum Msg {
    Engine(u64, EngineEvent),
    Request(u64, Pending),
    Models(u64, Result<Vec<String>, String>),
    Tested(u64, Result<String, String>),
}

/// Vem som väntar på svaret på en fråga i panelen.
enum Waiting {
    Edits {
        pending: Pending,
        edits: Vec<Edit>,
        reason: String,
    },
    /// Tom = erbjudandet att bygga i läget Bygg direkt.
    Build(Vec<Pending>),
    Action(Pending),
}

pub(super) struct AssistantState {
    pub(super) panel: PanelState,
    engine: Option<Engine>,
    generation: u64,
    form_generation: u64,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    waiting: HashMap<u64, Waiting>,
    /// Ritningen före och efter varje ändring, för Ångra.
    snapshots: HashMap<u64, (Topology, Topology)>,
    /// Bygg inte den här bildens ändring av sig självt (läget Bygg direkt).
    pub(super) hold_build: bool,
    /// Erbjud ett bygge när svaret är slut, om assistenten inte bett om det själv.
    offer_build: bool,
    /// Ritningen som godkändes för bygge i panelen: den granskas bara om det finns risker.
    pub(super) approved_build: Option<Topology>,
    /// Inställningarna som gäller för motorn, för att märka ändringar.
    saved: Option<Settings>,
}

impl Default for AssistantState {
    fn default() -> Self {
        let (tx, rx) = channel();
        AssistantState {
            panel: PanelState::default(),
            engine: None,
            generation: 0,
            form_generation: 0,
            tx,
            rx,
            waiting: HashMap::new(),
            snapshots: HashMap::new(),
            hold_build: false,
            offer_build: false,
            approved_build: None,
            saved: None,
        }
    }
}

fn answer(ok: bool, message: impl Into<String>) -> Response {
    Response {
        ok,
        message: message.into(),
        data: serde_json::Value::Null,
    }
}

/// Annars provar modellen gärna det gamla nätet, särskilt i läget Bygg direkt.
const NOT_BUILT: &str = "Ändringen finns bara i ritningen: nätet byggs inte förrän du anropar natlabb_build \
och användaren säger ja. Gör det innan du provar något i nätet, om användaren vill ha det byggt.";
const CANCELLED: &str = "Avbrutet av användaren.";

/// Verktygen för en motor: varje förfrågan går till gränssnittet och väntar.
fn host(tx: Sender<Msg>, generation: u64, ctx: egui::Context) -> Host {
    Arc::new(move |request| {
        let slot = Arc::new(Mutex::new(Vec::new()));
        let (pending, reply) = Pending::new(request, Origin::Assistant(slot.clone()));
        let sent = tx.send(Msg::Request(generation, pending)).is_ok();
        ctx.request_repaint();
        let response = sent
            .then(|| reply.recv().ok())
            .flatten()
            .unwrap_or_else(|| answer(false, CANCELLED));
        let secrets = slot.lock().unwrap_or_else(|e| e.into_inner()).clone();
        ToolReply { response, secrets }
    })
}

/// Provar systemagenten: ansluter och öppnar ett samtal, utan att fråga något.
fn try_system_agent(ctx: egui::Context) -> Result<String, String> {
    let (tx, rx) = channel();
    let refuse: Host = Arc::new(|_| ToolReply {
        response: answer(false, tr("Bara ett anslutningsprov.")),
        secrets: Vec::new(),
    });
    let _engine = Engine::start(EngineSpec::System, Arc::new(Tools::new(refuse)), move |e| {
        let _ = tx.send(e);
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(EngineEvent::SessionStarted { .. }) => {
                ctx.request_repaint();
                return Ok(tr("Anslutningen till systemagenten fungerar.").into());
            }
            Ok(EngineEvent::Disconnected(reason)) => return Err(reason),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => return Err(tr("Systemagenten svarar inte.").into()),
            Err(RecvTimeoutError::Disconnected) => return Err(tr("Anslutningen bröts.").into()),
        }
    }
}

impl App {
    /// Läser inställningarna och ser vad som finns på datorn.
    fn asst_load(&mut self) {
        if self.asst.saved.is_some() {
            return;
        }
        let settings = Settings::load();
        let panel = &mut self.asst.panel;
        panel.settings = settings.clone();
        panel.form.system_present = endpoint::present();
        panel.form.local_port = endpoint::local_port();
        match Keys::load() {
            Ok(k) => panel.form.keys = k,
            Err(e) => panel.form.status = Some(Err(e)),
        }
        // Första gången, utan systemagent: börja med inställningarna.
        panel.show_settings = settings.effective().is_none();
        self.asst.saved = Some(settings);
    }

    pub(super) fn asst_toggle(&mut self) {
        if !self.prefs.ai_panel && !self.acad.win.aids().ai {
            self.toast(tr("Assistenten är avstängd för det här uppdraget."));
            return;
        }
        self.prefs.ai_panel = !self.prefs.ai_panel;
        self.asst.panel.focus = self.prefs.ai_panel;
    }

    /// "Fråga AI:n": fyller i textfältet. Inget skickas förrän användaren trycker.
    pub(super) fn ask_ai(&mut self, text: &str) {
        if !self.acad.win.aids().ai {
            self.toast(tr("Assistenten är avstängd för det här uppdraget."));
            return;
        }
        self.asst_load();
        self.prefs.ai_panel = true;
        let secrets = self.asst_secrets();
        let text = match endpoint::redactor() {
            Ok(r) => mask::text(text, &secrets, &r),
            // Utan sekretessregler fylls ingenting i.
            Err(e) => {
                self.toast(trf(format!("Sekretessreglerna går inte att läsa: {e}")));
                return;
            }
        };
        self.asst.panel.input = text;
        self.asst.panel.focus = true;
        if self.asst.panel.settings.effective().is_some() {
            self.asst.panel.show_settings = false;
        }
    }

    pub(super) fn asst_secrets(&self) -> Vec<String> {
        let mut v = mask::secrets(&self.topo);
        if let Some(a) = &self.applied {
            v.extend(mask::secrets(a));
        }
        v
    }

    fn asst_built(&self) -> bool {
        self.applied
            .as_ref()
            .is_some_and(|a| direct::same_net(a, &self.topo))
    }

    /// Ritar panelen (till höger om inspektören) och utför det som klickades.
    pub(super) fn assistant_panel(&mut self, ui: &mut egui::Ui, frame: egui::Frame) {
        if !self.prefs.ai_panel {
            return;
        }
        self.asst_load();
        let max = (ui.available_width() - 270.0 - 200.0).max(300.0);
        let mut actions = Vec::new();
        let exam = !self.acad.win.aids().ai;
        self.asst.panel.tutor = self.prefs.assistant_tutor;
        let shown = egui::Panel::right("assistant")
            .resizable(true)
            .frame(frame.inner_margin(egui::Margin::symmetric(12, 8)))
            .default_size(self.prefs.ai_panel_width)
            .min_size(280.0)
            .max_size(max)
            .show(ui, |ui| {
                actions = assistant_panel::show(
                    ui,
                    &mut self.asst.panel,
                    View {
                        topo: &self.topo,
                        mode: &mut self.prefs.assistant_mode,
                        exam,
                    },
                );
            });
        // Ett smalt fönster ska inte skriva över den bredd användaren valt.
        let width = shown.response.rect.width();
        if width < max - 1.0 {
            self.prefs.ai_panel_width = width;
        }
        for a in actions {
            self.asst_action(ui.ctx(), a);
        }
    }

    fn asst_action(&mut self, ctx: &egui::Context, action: PanelAction) {
        match action {
            PanelAction::Send(text) => self.asst_send(ctx, &text),
            PanelAction::Stop => {
                if let Some(c) = self.asst.panel.conv.stop()
                    && let Some(e) = &self.asst.engine
                {
                    e.send(c);
                }
                self.asst_reconcile();
            }
            PanelAction::NewConversation => self.asst_reset(),
            PanelAction::Permission { id, choice } => {
                if let Some(c) = self.asst.panel.conv.answer_permission(id, choice)
                    && let Some(e) = &self.asst.engine
                {
                    e.send(c);
                }
            }
            PanelAction::Decide { id, yes } => self.asst_decide(id, yes),
            PanelAction::Undo(id) => self.asst_undo(id),
            PanelAction::Close => self.prefs.ai_panel = false,
            PanelAction::SettingsChanged => self.asst_settings_changed(),
            PanelAction::OpenSettings => {
                let panel = &mut self.asst.panel;
                panel.show_settings = true;
                panel.form.status = None;
                if let Ok(k) = Keys::load() {
                    panel.form.keys = k;
                }
            }
            PanelAction::SaveKey => self.asst_key(true),
            PanelAction::RemoveKey => self.asst_key(false),
            PanelAction::ListModels => self.asst_models(ctx),
            PanelAction::Test => self.asst_test(ctx),
            PanelAction::Tutor(on) => self.asst_set_tutor(on),
            PanelAction::Hint => {
                let level = (self.asst.panel.hint_level + 1).min(3);
                if !self.asst.panel.conv.busy() {
                    self.asst.panel.hint_level = level;
                    self.asst_send_as(ctx, tr("Ge mig en ledtråd"), &tutor::hint_prompt(level));
                }
            }
            PanelAction::Grade => self.asst_send_as(ctx, tr("Rätta min lösning"), tutor::GRADE_PROMPT),
        }
    }

    /// Släpper motorn; den som väntar på ett svar får ett.
    /// Ritningen byts till någon annans: inget av det pågående får fortsätta i den.
    pub(super) fn asst_abort(&mut self) {
        self.asst_drop_engine();
        self.asst.offer_build = false;
        self.asst.approved_build = None;
    }

    fn asst_drop_engine(&mut self) {
        self.asst.engine = None;
        self.asst.generation += 1;
        if let Some(c) = self.asst.panel.conv.stop() {
            drop(c);
        }
        self.asst_reconcile();
        self.asst.panel.conv.status = crate::assistant::Status::Off;
    }

    /// Verktyg och instruktion sätts när motorn startar, så bytet börjar ett
    /// nytt samtal: det gamla kan redan ha sagt svaren.
    pub(super) fn asst_set_tutor(&mut self, on: bool) {
        if self.prefs.assistant_tutor != on {
            self.prefs.assistant_tutor = on;
            self.asst.panel.tutor = on;
            self.asst_reset();
        }
    }

    pub(super) fn asst_reset(&mut self) {
        self.asst_drop_engine();
        self.asst.panel.conv.clear();
        self.asst.panel.build_no_ask = false;
        self.asst.panel.hint_level = 0;
        self.asst.snapshots.clear();
    }

    fn asst_settings_changed(&mut self) {
        let settings = self.asst.panel.settings.clone();
        if self.asst.saved.as_ref() == Some(&settings) {
            return;
        }
        if let Err(e) = settings.save() {
            self.asst.panel.form.status = Some(Err(e));
        }
        self.asst.saved = Some(settings);
        self.asst.form_generation += 1;
        self.asst.panel.form.busy = false;
        if self.asst.engine.is_some() {
            self.asst_drop_engine();
            if !self.asst.panel.conv.entries.is_empty() {
                self.asst.panel.conv.entries.push(crate::assistant::Entry::Note(
                    tr("Ny AI: den minns inte det som står ovanför.").into(),
                ));
            }
        }
    }

    fn asst_provider(&mut self) -> Option<Provider> {
        match self.asst.panel.settings.provider() {
            Ok(p) => Some(p),
            Err(e) => {
                self.asst.panel.form.status = Some(Err(e));
                None
            }
        }
    }

    fn asst_key(&mut self, save: bool) {
        let Some(provider) = self.asst_provider() else {
            return;
        };
        let form = &mut self.asst.panel.form;
        // Läses om: `natlabb ai key` kan ha ändrat filen.
        let done = Keys::load().and_then(|mut k| {
            if save {
                k.insert(&provider.id, &form.key)?;
            } else {
                k.remove(&provider.id);
            }
            k.save_to(&keys::path())?;
            Ok(k)
        });
        match done {
            Ok(k) => {
                form.keys = k;
                form.key.clear();
                form.status = Some(Ok(if save {
                    tr("Nyckeln är sparad.").into()
                } else {
                    tr("Nyckeln är borttagen.").into()
                }));
                self.asst_drop_engine();
            }
            Err(e) => form.status = Some(Err(e)),
        }
    }

    fn asst_models(&mut self, ctx: &egui::Context) {
        let Some(provider) = self.asst_provider() else {
            return;
        };
        let key = self.asst.panel.form.keys.get(&provider);
        self.asst.form_generation += 1;
        let generation = self.asst.form_generation;
        self.asst.panel.form.busy = true;
        self.asst.panel.form.status = None;
        let (tx, ctx) = (self.asst.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = api::models(&provider, key.as_deref());
            let _ = tx.send(Msg::Models(generation, r));
            ctx.request_repaint();
        });
    }

    fn asst_test(&mut self, ctx: &egui::Context) {
        let system = self.asst.panel.settings.effective() == Some(EngineKind::System);
        let direct = if system {
            None
        } else {
            let Some(provider) = self.asst_provider() else {
                return;
            };
            let key = self.asst.panel.form.keys.get(&provider);
            Some((provider, key))
        };
        self.asst.form_generation += 1;
        let generation = self.asst.form_generation;
        self.asst.panel.form.busy = true;
        self.asst.panel.form.status = None;
        let (tx, ctx) = (self.asst.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let r = match direct {
                None => try_system_agent(ctx.clone()),
                Some((p, key)) => api::models(&p, key.as_deref()).map(|m| {
                    trf(format!(
                        "Anslutningen fungerar. Tjänsten har {} modeller.",
                        m.len()
                    ))
                }),
            };
            let _ = tx.send(Msg::Tested(generation, r));
            ctx.request_repaint();
        });
    }

    fn asst_send(&mut self, ctx: &egui::Context, text: &str) {
        self.asst_send_as(ctx, text, text);
    }

    /// `shown` visas i samtalet, `text` skickas.
    fn asst_send_as(&mut self, ctx: &egui::Context, shown: &str, text: &str) {
        self.asst_load();
        if !self.acad.win.aids().ai || self.asst.panel.conv.busy() {
            return;
        }
        if self.asst.engine.is_none() {
            let settings = self.asst.panel.settings.clone();
            let keys = Keys::load().unwrap_or_default();
            let spec = match EngineSpec::from_settings(&settings, &keys) {
                Ok(s) => s,
                Err(e) => {
                    self.asst.panel.show_settings = true;
                    self.asst.panel.form.status = Some(Err(e));
                    self.asst.panel.input = shown.to_string();
                    return;
                }
            };
            self.asst.generation += 1;
            let generation = self.asst.generation;
            let tools = Tools::new(host(self.asst.tx.clone(), generation, ctx.clone()));
            let tools = Arc::new(tools.tutor(self.prefs.assistant_tutor));
            let (tx, repaint) = (self.asst.tx.clone(), ctx.clone());
            self.asst.engine = Some(Engine::start(spec, tools, move |e| {
                let _ = tx.send(Msg::Engine(generation, e));
                repaint.request_repaint();
            }));
            self.asst.panel.conv.connecting();
        }
        let selected: Vec<String> = match self.canvas.selection {
            Selection::Node(n) => self.topo.node(n).map(|n| n.name.clone()).into_iter().collect(),
            _ => Vec::new(),
        };
        let mut context = assistant_panel::context_line(
            &self.topo,
            self.asst_built(),
            self.mode == Mode::Direct,
            if self.prefs.assistant_tutor {
                assistant_panel::EditMode::Read
            } else {
                self.prefs.assistant_mode
            },
            &selected,
        );
        if self.prefs.assistant_tutor {
            context.push_str(" [Handledarläge]");
        }
        let secrets = self.asst_secrets();
        let command = self.asst.panel.conv.ask(
            shown,
            &format!("{context}\n{text}"),
            &secrets,
            endpoint::redactor(),
        );
        if let Some(c) = command
            && let Some(e) = &self.asst.engine
        {
            e.send(c);
        }
        if self.asst.panel.input.trim() == shown {
            self.asst.panel.input.clear();
        }
    }

    /// Anropas varje bild: tar emot från motorn och bakgrundstrådarna. Högst en
    /// verktygsförfrågan per bild, så att varje ändring blir sitt eget ångra-steg.
    pub(super) fn assistant_tick(&mut self, ctx: &egui::Context) {
        if !self.acad.win.aids().ai && self.asst.engine.is_some() {
            self.asst_reset();
        }
        while let Ok(msg) = self.asst.rx.try_recv() {
            match msg {
                Msg::Engine(g, event) if g == self.asst.generation => {
                    if let Some(c) = self.asst.panel.conv.on_event(event)
                        && let Some(e) = &self.asst.engine
                    {
                        e.send(c);
                    }
                    // Handledaren får inget utanför Nätlabbs läsande verktyg.
                    if self.prefs.assistant_tutor
                        && let Some(q) = self.asst.panel.conv.open_question()
                        && matches!(q.kind, QuestionKind::Permission { .. })
                    {
                        let id = q.id;
                        if let Some(c) = self
                            .asst
                            .panel
                            .conv
                            .answer_permission(id, crate::assistant::Choice::Deny)
                            && let Some(e) = &self.asst.engine
                        {
                            e.send(c);
                        }
                    }
                    if self.asst.panel.conv.open_question().is_some() {
                        self.prefs.ai_panel = true;
                    }
                    self.asst_reconcile();
                }
                Msg::Engine(..) => {}
                Msg::Request(g, pending) => {
                    if g == self.asst.generation {
                        self.asst_request(pending);
                    } else {
                        pending.reply(answer(false, CANCELLED));
                    }
                    ctx.request_repaint();
                    break;
                }
                Msg::Models(g, r) if g == self.asst.form_generation => {
                    let form = &mut self.asst.panel.form;
                    form.busy = false;
                    match r {
                        Ok(m) => form.models = m,
                        Err(e) => form.status = Some(Err(e)),
                    }
                }
                Msg::Tested(g, r) if g == self.asst.form_generation => {
                    self.asst.panel.form.busy = false;
                    self.asst.panel.form.status = Some(r);
                }
                Msg::Models(..) | Msg::Tested(..) => {}
            }
        }
        if self.asst.offer_build && !self.asst.panel.conv.busy() {
            self.asst.offer_build = false;
            if self.mode == Mode::Direct && !self.asst_built() {
                self.asst_offer_build();
            }
        }
        if self.asst.panel.conv.busy() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    /// Den som väntar på en fråga som stängts (stopp, fel, svaret slut) får nej.
    fn asst_reconcile(&mut self) {
        let closed: Vec<u64> = self
            .asst
            .waiting
            .keys()
            .copied()
            .filter(|id| !self.asst_is_open(*id))
            .collect();
        for id in closed {
            match self.asst.waiting.remove(&id) {
                Some(Waiting::Edits { pending, .. } | Waiting::Action(pending)) => {
                    pending.reply(answer(false, CANCELLED));
                }
                Some(Waiting::Build(list)) => {
                    for p in list {
                        p.reply(answer(false, CANCELLED));
                    }
                }
                None => {}
            }
        }
    }

    fn asst_is_open(&self, id: u64) -> bool {
        self.asst
            .panel
            .conv
            .entries
            .iter()
            .any(|e| matches!(e, crate::assistant::Entry::Question(q) if q.id == id && q.answer.is_none()))
    }

    /// En verktygsförfrågan från assistenten.
    pub(super) fn asst_request(&mut self, mut pending: Pending) {
        // Ändringar görs här utan `serve_request`, så gästläget prövas även här.
        if self.samtid_guest() {
            return self.serve_request(pending);
        }
        if let Origin::Assistant(slot) = &pending.origin {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = self.asst_secrets();
        }
        if self.prefs.assistant_tutor && !tutor::allows(&pending.request) {
            return pending.reply(answer(false, tutor::REFUSED));
        }
        if let Request::Edit { edits } | Request::ProposeEdits { edits, .. } = &mut pending.request {
            mask::keep_passwords(&self.topo, edits);
        }
        let unasked = self.samtid_ai_unasked();
        let mode = match self.prefs.assistant_mode {
            assistant_panel::EditMode::Direct if !unasked => assistant_panel::EditMode::Ask,
            m => m,
        };
        let gate = assistant_panel::gate(
            &pending.request,
            mode,
            !self.acad.win.aids().ai,
            self.asst.panel.build_no_ask && unasked,
        );
        match gate {
            Gate::Pass => {
                if matches!(pending.request, Request::Build) {
                    self.asst.approved_build = Some(self.topo.clone());
                }
                self.serve_request(pending)
            }
            Gate::Refuse(why) => pending.reply(answer(false, why)),
            Gate::Apply | Gate::AskEdits => {
                let (edits, reason) = match pending.request.clone() {
                    Request::Edit { edits } => (edits, String::new()),
                    Request::ProposeEdits { edits, reason } => (edits, reason),
                    _ => return pending.reply(answer(false, tr("Okänd förfrågan."))),
                };
                if gate == Gate::Apply {
                    return self.asst_apply(pending, &edits, &reason);
                }
                // Prova på en kopia: ger beskrivningarna och fångar fel innan frågan.
                match try_edits(&self.topo, &edits) {
                    Ok((_, mut lines)) => {
                        if !reason.is_empty() {
                            lines.insert(0, trf(format!("Därför: {reason}")));
                        }
                        let id = self.asst.panel.conv.push_question(
                            tr("Göra de här ändringarna?").into(),
                            lines,
                            QuestionKind::Edits,
                        );
                        self.asst.waiting.insert(
                            id,
                            Waiting::Edits {
                                pending,
                                edits,
                                reason,
                            },
                        );
                        self.prefs.ai_panel = true;
                    }
                    Err(e) => pending.reply(answer(false, e)),
                }
            }
            Gate::Confirm { kind, title } => self.asst_confirm(pending, kind, title),
        }
    }

    fn asst_confirm(&mut self, pending: Pending, kind: QuestionKind, title: String) {
        let build = kind == QuestionKind::Build;
        if build && self.asst_built() {
            return pending.reply(answer(true, tr("Redan byggt.")));
        }
        if build {
            let open = self.asst.waiting.iter_mut().find_map(|(id, w)| match w {
                Waiting::Build(list) => Some((*id, list)),
                _ => None,
            });
            match open {
                // Redan en byggfråga: samma svar gäller båda.
                Some((_, list)) if !list.is_empty() => return list.push(pending),
                // Erbjudandet ersätts av den här frågan.
                Some((id, _)) => {
                    self.asst.panel.conv.close_question(id, assistant_panel::REPLACED);
                    self.asst.waiting.remove(&id);
                }
                None => {}
            }
        }
        let mut detail = Vec::new();
        match &pending.request {
            Request::Build => detail.push(trf(format!(
                "{} enheter och {} kablar. Riskfyllda ändringar granskas som vanligt innan de körs.",
                self.topo.nodes.len(),
                self.topo.links.len()
            ))),
            Request::Teardown => detail.push(tr("Allt som byggts tas bort. Ritningen finns kvar.").into()),
            Request::FaultTest { mellan, sekunder, .. } => detail.push(trf(format!(
                "Felet är kvar i {} s medan {} mäts, och återställs sedan.",
                sekunder.unwrap_or(crate::faulttest::DEFAULT_SECS),
                mellan.join(" och ")
            ))),
            _ => {}
        }
        if self.backend == Backend::DryRun {
            detail.push(tr("Torrkörning: datorns nätverk påverkas inte.").into());
        }
        let id = self.asst.panel.conv.push_question(title, detail, kind);
        let waiting = if build {
            Waiting::Build(vec![pending])
        } else {
            Waiting::Action(pending)
        };
        self.asst.waiting.insert(id, waiting);
        self.prefs.ai_panel = true;
    }

    fn asst_apply(&mut self, pending: Pending, edits: &[Edit], reason: &str) {
        let (topo, lines) = match try_edits(&self.topo, edits) {
            Ok(x) => x,
            Err(e) => return pending.reply(answer(false, e)),
        };
        let before = std::mem::replace(&mut self.topo, topo);
        // Ett eget ångra-steg, och inga automatiska adresser på AI:ns ritning.
        self.feat.from_ai = true;
        self.last_edit = None;
        self.want_fit = true;
        if !reason.is_empty() {
            self.bottom
                .push_log(trf(format!("AI: {reason}")), LogStatus::Info);
        }
        for l in &lines {
            self.bottom.push_log(trf(format!("AI: {l}")), LogStatus::Info);
        }
        let id = self.asst.panel.conv.push_changes(lines.clone());
        let changes_net = !direct::same_net(&before, &self.topo);
        self.asst.snapshots.insert(id, (before, self.topo.clone()));
        let note = if self.mode != Mode::Direct {
            NOT_BUILT
        } else if self.asst.panel.build_no_ask && self.samtid_ai_unasked() {
            tr("Ritningen byggs automatiskt.")
        } else if changes_net {
            self.asst.hold_build = true;
            self.asst.offer_build = true;
            NOT_BUILT
        } else {
            ""
        };
        pending.reply(answer(true, format!("{} {note}", lines.join("; "))));
    }

    fn asst_offer_build(&mut self) {
        if self.asst.waiting.values().any(|w| matches!(w, Waiting::Build(_))) {
            return;
        }
        let id = self.asst.panel.conv.push_question(
            tr("Bygga ändringarna?").into(),
            vec![tr("Läget Bygg direkt är på, men assistenten bygger aldrig utan att fråga.").into()],
            QuestionKind::Offer,
        );
        self.asst.waiting.insert(id, Waiting::Build(Vec::new()));
    }

    fn asst_decide(&mut self, id: u64, yes: bool) {
        let word = if yes { tr("Ja") } else { tr("Nej") };
        if self.asst.panel.conv.close_question(id, word).is_none() {
            return;
        }
        match self.asst.waiting.remove(&id) {
            Some(Waiting::Edits {
                pending,
                edits,
                reason,
            }) => {
                if yes {
                    self.asst_apply(pending, &edits, &reason);
                } else {
                    pending.reply(answer(false, tr("Användaren sa nej.")));
                }
            }
            Some(Waiting::Build(list)) => {
                if !yes {
                    self.asst.panel.build_no_ask = false;
                    for p in list {
                        p.reply(answer(false, tr("Användaren sa nej.")));
                    }
                    return;
                }
                self.asst.approved_build = Some(self.topo.clone());
                if list.is_empty() {
                    if self.mode == Mode::Direct {
                        self.pending_since = Some(Instant::now() - Duration::from_secs(1));
                    } else {
                        self.build();
                    }
                } else {
                    for p in list {
                        self.serve_request(p);
                    }
                }
            }
            Some(Waiting::Action(pending)) => {
                if yes {
                    self.serve_request(pending);
                } else {
                    pending.reply(answer(false, tr("Användaren sa nej.")));
                }
            }
            None => {}
        }
    }

    /// Ångrar ett kort med ändringar, om inget har hänt med ritningen sedan dess.
    fn asst_undo(&mut self, id: u64) {
        let Some((before, after)) = self.asst.snapshots.get(&id) else {
            return;
        };
        if self.topo != *after || self.undo.last() != Some(before) {
            self.toast(tr(
                "Ritningen har ändrats sedan dess. Ångra steg för steg med Ctrl+Z.",
            ));
            return;
        }
        let built = |t: &Topology| direct::same_net(&self.applied.clone().unwrap_or_default(), t);
        // Var ändringen aldrig byggd ska inte heller ångrandet bygga något.
        let unbuilt = !built(after);
        let back_to_built = built(before);
        self.asst.snapshots.remove(&id);
        self.undo();
        if unbuilt {
            self.asst.hold_build = true;
            if back_to_built {
                self.asst_close_offer();
            }
        }
        for e in &mut self.asst.panel.conv.entries {
            if let crate::assistant::Entry::Changes { id: i, undone, .. } = e
                && *i == id
            {
                *undone = true;
            }
        }
    }

    fn asst_close_offer(&mut self) {
        let offer = self
            .asst
            .waiting
            .iter()
            .find_map(|(id, w)| matches!(w, Waiting::Build(list) if list.is_empty()).then_some(*id));
        if let Some(id) = offer {
            self.asst.panel.conv.close_question(id, tr("Ändringen ångrades"));
            self.asst.waiting.remove(&id);
        }
    }
}

/// Alla ändringarna på en kopia, eller ingen.
fn try_edits(topo: &Topology, edits: &[Edit]) -> Result<(Topology, Vec<String>), String> {
    let mut t = topo.clone();
    let mut lines = Vec::new();
    for (i, e) in edits.iter().enumerate() {
        lines.push(
            control::apply_edit(&mut t, e)
                .map_err(|er| trf(format!("Ändring {} misslyckades: {er:#}. Inget ändrades.", i + 1)))?,
        );
    }
    Ok((t, lines))
}

#[cfg(test)]
#[path = "assistant_tests.rs"]
mod tests;
