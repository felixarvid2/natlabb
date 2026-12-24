//! AI-assistenten i programmet: samtalet, motorerna och verktygen. Inget här
//! beror på gränssnittet, så att `natlabb ai` kan använda samma sak.
//!
//! En motor är en tråd som tar `Command` och ger `Event`. Det finns två:
//! systemets agent (`acp`, goose) och den direkta mot en språkmodell (`api`).
//! Båda använder verktygen i `tools`, samma som `natlabb mcp`.

pub mod acp;
pub mod api;
pub mod cli;
pub mod endpoint;
pub mod file_host;
pub mod keys;
pub mod mask;
pub mod mcp_http;
pub mod providers;
pub mod redact;
pub mod settings;
pub mod tools;
pub mod tutor;

#[cfg(test)]
mod external_tests;
#[cfg(test)]
mod tests_engine;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};

use serde_json::Value;

use redact::Redactor;
use settings::{EngineKind, Settings};
use tools::Tools;

/// Från motorn till den som visar samtalet.
#[derive(Debug, Clone)]
pub enum Event {
    /// Motorn är redo (efter anslutning).
    SessionStarted {
        reconnected: bool,
    },
    Disconnected(String),
    Text(String),
    ToolCall {
        id: String,
        title: String,
    },
    ToolDone {
        id: String,
        ok: bool,
    },
    /// Systemagenten vill köra ett annat verktyg än våra.
    Permission(PermissionRequest),
    Note(String),
    /// Svaret på en fråga är färdigt.
    TurnEnded,
    PromptFailed(String),
}

#[derive(Debug, Clone)]
pub struct PermissionRequest {
    /// JSON-RPC-id:t i goose:s förfrågan, som svaret upprepar.
    pub request_id: Value,
    pub title: String,
    pub arguments: String,
    pub allow_once: Option<String>,
    pub allow_always: Option<String>,
    pub reject_once: Option<String>,
}

/// Till motorn.
#[derive(Debug, Clone)]
pub enum Command {
    Prompt(String),
    Cancel,
    /// `option_id` None avbryter förfrågan, vilket goose tar som ett nej.
    Answer {
        request_id: Value,
        option_id: Option<String>,
    },
}

pub enum EngineSpec {
    System,
    Direct(api::Config),
}

impl EngineSpec {
    /// Motorn enligt inställningarna. Fel om inget är valt eller något saknas.
    pub fn from_settings(s: &Settings, keys: &keys::Keys) -> Result<EngineSpec, String> {
        match s.effective() {
            None => Err("Ingen AI är vald än.".into()),
            Some(EngineKind::System) => Ok(EngineSpec::System),
            Some(kind) => {
                let provider = s.provider()?;
                let key = keys.get(&provider);
                if key.is_none() && !provider.local && !provider.near() {
                    return Err(format!(
                        "Ingen nyckel för {}. Lägg in den under inställningarna.",
                        provider.name
                    ));
                }
                if s.model.is_empty() && kind == EngineKind::Api && !provider.local {
                    return Err("Välj en modell under inställningarna.".into());
                }
                Ok(EngineSpec::Direct(api::Config {
                    provider,
                    model: s.model.clone(),
                    key,
                }))
            }
        }
    }
}

/// En startad motor. Den stannar när den släpps.
pub struct Engine {
    tx: Sender<Command>,
    cancel: Arc<AtomicBool>,
}

impl Engine {
    pub fn start(spec: EngineSpec, tools: Arc<Tools>, out: impl Fn(Event) + Send + 'static) -> Engine {
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        std::thread::Builder::new()
            .name("assistant".into())
            .spawn(move || match spec {
                EngineSpec::System => acp::run(&out, &rx, &tools),
                EngineSpec::Direct(cfg) => api::run(&cfg, &out, &rx, &tools, &c),
            })
            .expect("en tråd för assistenten");
        Engine { tx, cancel }
    }

    pub fn send(&self, command: Command) {
        match command {
            Command::Prompt(_) => self.cancel.store(false, Ordering::SeqCst),
            Command::Cancel => self.cancel.store(true, Ordering::SeqCst),
            Command::Answer { .. } => {}
        }
        let _ = self.tx.send(command);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    /// Inget är anslutet än.
    Off,
    Connecting,
    Disconnected(String),
    Idle,
    Working,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolState {
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub enum QuestionKind {
    /// Systemagentens fråga om ett verktyg som inte är vårt.
    Permission {
        request_id: Value,
        allow_once: Option<String>,
        allow_always: Option<String>,
        reject_once: Option<String>,
    },
    /// Ändringar i ritningen (läget Fråga först).
    Edits,
    /// Bygga nätet.
    Build,
    /// Bygga ändringarna i läget Bygg direkt. Ingen väntar på svaret, så
    /// frågan står kvar när svaret är färdigt.
    Offer,
    /// Riva, starta, Azure, återställa port.
    Action,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub id: u64,
    pub title: String,
    pub detail: Vec<String>,
    pub kind: QuestionKind,
    /// Vad användaren svarade, när det är gjort.
    pub answer: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// `open`: visa det som skickades, inte bara frågan.
    You {
        shown: String,
        sent: String,
        open: bool,
    },
    Agent(String),
    Tool {
        title: String,
        state: ToolState,
    },
    /// Ändringar som gjorts i ritningen, som ett ångra-steg.
    Changes {
        id: u64,
        lines: Vec<String>,
        undone: bool,
    },
    Question(Question),
    Note(String),
    Problem(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Once,
    Always,
    Deny,
}

/// Samtalet som visas. Motorn hör inte hit, så att logiken går att testa.
pub struct Conversation {
    pub status: Status,
    pub entries: Vec<Entry>,
    /// toolCallId -> platsen i `entries`.
    tools: HashMap<String, usize>,
    /// Frågat innan motorn var redo.
    waiting: Option<String>,
    next_id: u64,
}

impl Default for Conversation {
    fn default() -> Self {
        Conversation {
            status: Status::Off,
            entries: Vec::new(),
            tools: HashMap::new(),
            waiting: None,
            next_id: 0,
        }
    }
}

impl Conversation {
    pub fn busy(&self) -> bool {
        self.status == Status::Working || self.waiting.is_some()
    }

    pub fn connecting(&mut self) {
        self.status = Status::Connecting;
    }

    pub fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Lägger till frågan och skickar den, rensad från hemligheter. Kommandon
    /// som ska till motorn returneras.
    pub fn ask(
        &mut self,
        shown: &str,
        sent: &str,
        secrets: &[String],
        redactor: Result<Redactor, String>,
    ) -> Option<Command> {
        if self.busy() {
            return None;
        }
        let redactor = match redactor {
            Ok(r) => r,
            Err(e) => {
                self.entries.push(Entry::Problem(format!(
                    "Inget skickades: sekretessreglerna går inte att läsa. {e}"
                )));
                return None;
            }
        };
        let shown = mask::text(shown, secrets, &redactor);
        let sent = mask::text(sent, secrets, &redactor);
        self.entries.push(Entry::You {
            shown,
            sent: sent.clone(),
            open: false,
        });
        match &self.status {
            Status::Idle => {
                self.status = Status::Working;
                Some(Command::Prompt(sent))
            }
            Status::Disconnected(reason) => {
                self.entries.push(Entry::Problem(reason.clone()));
                None
            }
            _ => {
                self.waiting = Some(sent);
                None
            }
        }
    }

    /// Visa eller dölj det som skickades.
    pub fn toggle(&mut self, entry: usize) {
        if let Some(Entry::You { open, .. }) = self.entries.get_mut(entry) {
            *open = !*open;
        }
    }

    pub fn stop(&mut self) -> Option<Command> {
        self.close_questions("Avbrutet");
        for e in &mut self.entries {
            if let Entry::Tool { state, .. } = e
                && *state == ToolState::Running
            {
                *state = ToolState::Failed;
            }
        }
        if self.waiting.take().is_some() {
            self.entries.push(Entry::Note("Avbrutet.".into()));
            return None;
        }
        (self.status == Status::Working).then_some(Command::Cancel)
    }

    pub fn clear(&mut self) {
        *self = Conversation {
            next_id: self.next_id,
            ..Conversation::default()
        };
    }

    pub fn push_changes(&mut self, lines: Vec<String>) -> u64 {
        let id = self.id();
        self.entries.push(Entry::Changes {
            id,
            lines,
            undone: false,
        });
        id
    }

    pub fn push_question(&mut self, title: String, detail: Vec<String>, kind: QuestionKind) -> u64 {
        let id = self.id();
        self.entries.push(Entry::Question(Question {
            id,
            title,
            detail,
            kind,
            answer: None,
        }));
        id
    }

    /// Stänger frågan om den är öppen.
    pub fn close_question(&mut self, id: u64, answer: &str) -> Option<Question> {
        self.entries.iter_mut().find_map(|e| match e {
            Entry::Question(q) if q.id == id && q.answer.is_none() => {
                q.answer = Some(answer.into());
                Some(q.clone())
            }
            _ => None,
        })
    }

    fn close_questions(&mut self, answer: &str) {
        for e in &mut self.entries {
            if let Entry::Question(q) = e
                && q.answer.is_none()
            {
                q.answer = Some(answer.into());
            }
        }
    }

    pub fn open_question(&self) -> Option<&Question> {
        self.entries.iter().rev().find_map(|e| match e {
            Entry::Question(q) if q.answer.is_none() => Some(q),
            _ => None,
        })
    }

    /// Svarar på systemagentens fråga om ett verktyg.
    pub fn answer_permission(&mut self, id: u64, choice: Choice) -> Option<Command> {
        let word = match choice {
            Choice::Once => "Tillåtet en gång",
            Choice::Always => "Alltid tillåtet",
            Choice::Deny => "Nekat",
        };
        let q = self.close_question(id, word)?;
        let QuestionKind::Permission {
            request_id,
            allow_once,
            allow_always,
            reject_once,
        } = q.kind
        else {
            return None;
        };
        let option_id = match choice {
            Choice::Always => allow_always.or(allow_once),
            Choice::Once => allow_once,
            Choice::Deny => reject_once,
        };
        Some(Command::Answer {
            request_id,
            option_id,
        })
    }

    pub fn on_event(&mut self, event: Event) -> Option<Command> {
        match event {
            Event::SessionStarted { reconnected } => {
                if reconnected && !self.entries.is_empty() {
                    self.entries.push(Entry::Note(
                        "Ansluten igen, i ett nytt samtal: agenten minns inte det som står ovanför.".into(),
                    ));
                }
                match self.waiting.take() {
                    Some(prompt) => {
                        self.status = Status::Working;
                        return Some(Command::Prompt(prompt));
                    }
                    None => self.status = Status::Idle,
                }
            }
            Event::Disconnected(reason) => {
                let asked = self.busy() || self.open_question().is_some();
                self.waiting = None;
                self.close_questions("Avbrutet");
                if asked {
                    self.entries.push(Entry::Problem(reason.clone()));
                }
                self.status = Status::Disconnected(reason);
            }
            Event::Text(chunk) => match self.entries.last_mut() {
                Some(Entry::Agent(text)) => text.push_str(&chunk),
                _ => self.entries.push(Entry::Agent(chunk)),
            },
            Event::ToolCall { id, title } => {
                self.tools.insert(id, self.entries.len());
                self.entries.push(Entry::Tool {
                    title,
                    state: ToolState::Running,
                });
            }
            Event::ToolDone { id, ok } => {
                if let Some(Entry::Tool { state, .. }) =
                    self.tools.get(&id).and_then(|&i| self.entries.get_mut(i))
                {
                    *state = if ok { ToolState::Done } else { ToolState::Failed };
                }
            }
            Event::Permission(p) => {
                // Bara en sådan fråga åt gången: en äldre nekas.
                let older = self
                    .open_question()
                    .and_then(|q| matches!(q.kind, QuestionKind::Permission { .. }).then_some(q.id));
                let refuse = older.and_then(|id| self.answer_permission(id, Choice::Deny));
                let detail = (!p.arguments.is_empty())
                    .then(|| p.arguments.clone())
                    .into_iter()
                    .collect();
                self.push_question(
                    format!("Agenten vill köra: {}", p.title),
                    detail,
                    QuestionKind::Permission {
                        request_id: p.request_id,
                        allow_once: p.allow_once,
                        allow_always: p.allow_always,
                        reject_once: p.reject_once,
                    },
                );
                return refuse;
            }
            Event::Note(n) => self.entries.push(Entry::Note(n)),
            Event::TurnEnded => self.turn_ended(),
            Event::PromptFailed(e) => {
                self.entries.push(Entry::Problem(e));
                self.turn_ended();
            }
        }
        None
    }

    fn turn_ended(&mut self) {
        for e in &mut self.entries {
            if let Entry::Question(q) = e
                && q.answer.is_none()
                && q.kind != QuestionKind::Offer
            {
                q.answer = Some("Avbrutet".into());
            }
        }
        for e in &mut self.entries {
            if let Entry::Tool { state, .. } = e
                && *state == ToolState::Running
            {
                *state = ToolState::Done;
            }
        }
        if self.status == Status::Working {
            self.status = Status::Idle;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn red() -> Result<Redactor, String> {
        Redactor::new(&[], &[])
    }

    fn permission(id: u64) -> Event {
        Event::Permission(PermissionRequest {
            request_id: id.into(),
            title: "actions: restart service".into(),
            arguments: String::new(),
            allow_once: Some("y".into()),
            allow_always: None,
            reject_once: Some("n".into()),
        })
    }

    #[test]
    fn fragan_vantar_pa_motorn_och_rensas() {
        let mut c = Conversation::default();
        c.connecting();
        let secrets = vec!["HEMLIG01x".to_string()];
        assert!(
            c.ask(
                "varför? password=hunter2 HEMLIG01x",
                "varför? password=hunter2 HEMLIG01x",
                &secrets,
                red()
            )
            .is_none()
        );
        let cmd = c.on_event(Event::SessionStarted { reconnected: false });
        assert!(matches!(cmd, Some(Command::Prompt(p)) if p == "varför? password=[REDACTED] [dold]"));
        assert!(matches!(&c.entries[0], Entry::You { shown, .. } if !shown.contains("hunter2")));
        assert!(c.ask("en till", "en till", &[], red()).is_none());
        c.on_event(Event::Text("Där".into()));
        c.on_event(Event::Text("för".into()));
        c.on_event(Event::ToolCall {
            id: "1".into(),
            title: "Ritar".into(),
        });
        c.on_event(Event::ToolDone {
            id: "1".into(),
            ok: false,
        });
        c.on_event(Event::TurnEnded);
        assert!(matches!(&c.entries[1], Entry::Agent(t) if t == "Därför"));
        assert!(matches!(
            &c.entries[2],
            Entry::Tool {
                state: ToolState::Failed,
                ..
            }
        ));
        assert_eq!(c.status, Status::Idle);
    }

    #[test]
    fn inget_skickas_utan_regler() {
        let mut c = Conversation::default();
        c.on_event(Event::SessionStarted { reconnected: false });
        assert!(c.ask("x", "x", &[], Err("trasig".into())).is_none());
        assert!(matches!(&c.entries[..], [Entry::Problem(p)] if p.contains("trasig")));
    }

    #[test]
    fn obesvarade_fragor_nekas() {
        let mut c = Conversation::default();
        assert!(c.on_event(permission(1)).is_none());
        let older = c.on_event(permission(2));
        assert!(
            matches!(older, Some(Command::Answer { request_id, option_id }) if request_id == 1 && option_id.as_deref() == Some("n"))
        );
        let id = c.open_question().unwrap().id;
        // "Alltid" utan ett sådant val tillåter en gång.
        let a = c.answer_permission(id, Choice::Always);
        assert!(matches!(a, Some(Command::Answer { option_id, .. }) if option_id.as_deref() == Some("y")));
        assert!(c.answer_permission(id, Choice::Once).is_none());
    }

    #[test]
    fn tappad_kontakt_skickar_inget_gammalt() {
        let mut c = Conversation::default();
        c.connecting();
        c.ask("hej", "hej", &[], red());
        c.on_event(Event::Disconnected("nere".into()));
        assert!(c.on_event(Event::SessionStarted { reconnected: true }).is_none());
        assert!(matches!(&c.entries[1], Entry::Problem(p) if p == "nere"));
        assert_eq!(c.status, Status::Idle);
    }

    #[test]
    fn stopp_avbryter_fragor_och_verktyg() {
        let mut c = Conversation::default();
        c.on_event(Event::SessionStarted { reconnected: false });
        c.ask("x", "x", &[], red());
        let q = c.push_question("Bygga?".into(), vec![], QuestionKind::Build);
        c.on_event(Event::ToolCall {
            id: "1".into(),
            title: "Bygger".into(),
        });
        assert!(matches!(c.stop(), Some(Command::Cancel)));
        assert!(c.close_question(q, "Bygg").is_none());
    }

    #[test]
    fn erbjudandet_om_att_bygga_star_kvar() {
        let mut c = Conversation {
            status: Status::Working,
            ..Conversation::default()
        };
        let other = c.push_question("Riva?".into(), Vec::new(), QuestionKind::Action);
        let offer = c.push_question("Bygga?".into(), Vec::new(), QuestionKind::Offer);
        c.on_event(Event::TurnEnded);
        assert!(c.close_question(other, "Nej").is_none());
        assert!(c.close_question(offer, "Ja").is_some());
    }
}
