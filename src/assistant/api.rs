//! Den direkta motorn: OpenAI:s chattprotokoll (`/chat/completions`) med
//! strömmat svar och verktygsanrop i en slinga över samma verktyg som MCP.
//! Fungerar mot lokala modeller (llama-server, Ollama, LM Studio) och
//! tjänster med egen nyckel. Nyckeln skickas bara i Authorization-huvudet och
//! stryks ur alla fel.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use serde_json::{Map, Value, json};

use super::providers::Provider;
use super::tools::{self, APP_INSTRUCTIONS, Tools};
use super::{Command, Event};

/// Säkerhetsstopp: så många verktygsrundor per fråga.
pub const MAX_ROUNDS: usize = 60;
/// Så mycket av ett verktygssvar skickas vidare.
const MAX_RESULT: usize = 60_000;
const OLD_NETWORK: &str = "(En tidigare avläsning av ritningen; den nyaste finns längre ner.)";

pub struct Config {
    pub provider: Provider,
    pub model: String,
    pub key: Option<String>,
}

/// Systeminstruktionen. När programmet är på engelska ska även svaren vara det.
fn system_prompt(tools: &Tools) -> String {
    let base = base_prompt(tools);
    if crate::i18n::english() {
        format!("{base}\n\n{ENGLISH}")
    } else {
        base
    }
}

const ENGLISH: &str = "The program is set to English. Reply in English unless the user writes in another \
language, and use the English names of buttons and menus. This replaces what is said above about Swedish. \
Values such as tillåt, neka and avvisa keep their Swedish spelling in tool arguments.";

fn base_prompt(tools: &Tools) -> String {
    if tools.is_tutor() {
        return super::tutor::INSTRUCTIONS.into();
    }
    format!("{}\n\n{APP_INSTRUCTIONS}", crate::mcp::INSTRUCTIONS)
}

fn tool_specs(tools: &Tools) -> Value {
    tools
        .list()
        .into_iter()
        .map(|t| {
            json!({"type": "function", "function": {"name": t["name"],
                "description": t["description"], "parameters": t["inputSchema"]}})
        })
        .collect()
}

pub(super) fn run(
    cfg: &Config,
    out: &dyn Fn(Event),
    rx: &Receiver<Command>,
    tools: &Arc<Tools>,
    cancel: &Arc<AtomicBool>,
) {
    let mut history: Vec<Value> = Vec::new();
    out(Event::SessionStarted { reconnected: false });
    while let Ok(command) = rx.recv() {
        if let Command::Prompt(text) = command {
            turn(cfg, out, tools, cancel, &mut history, text);
        }
    }
}

fn turn(
    cfg: &Config,
    out: &dyn Fn(Event),
    tools: &Arc<Tools>,
    cancel: &Arc<AtomicBool>,
    history: &mut Vec<Value>,
    prompt: String,
) {
    let start = history.len();
    history.push(json!({"role": "user", "content": prompt}));
    let cancelled = || cancel.load(Ordering::SeqCst);
    for round in 0.. {
        if cancelled() {
            break;
        }
        if round == MAX_ROUNDS {
            out(Event::Note(format!(
                "Jag har gjort {MAX_ROUNDS} omgångar med verktyg och stannar här. Skriv \"fortsätt\" så fortsätter jag."
            )));
            break;
        }
        forget_old_networks(history);
        let mut messages = vec![json!({"role": "system", "content": system_prompt(tools)})];
        messages.extend(history.iter().cloned());
        let model = if cfg.model.is_empty() {
            "default"
        } else {
            &cfg.model
        };
        let body = json!({"model": model, "messages": messages, "tools": tool_specs(tools), "stream": true});
        let answer = match ask_again(cfg, &body.to_string(), out, cancel) {
            Ok(Some(a)) => a,
            Ok(None) => break,
            Err(e) => {
                // Utan svar finns inget att komma ihåg av den här frågan.
                if round == 0 {
                    history.truncate(start);
                }
                out(Event::PromptFailed(e));
                return;
            }
        };
        let calls = !answer.calls.is_empty();
        history.push(answer.message(cfg));
        if !calls {
            break;
        }
        for call in answer.calls.values() {
            let args: Result<Value, _> = if call.args.trim().is_empty() {
                Ok(json!({}))
            } else {
                serde_json::from_str::<Value>(&call.args)
            };
            let (mut text, failed) = if cancelled() {
                ("Avbrutet av användaren.".to_string(), true)
            } else {
                let shown = tools::label(&call.name, args.as_ref().unwrap_or(&Value::Null));
                out(Event::ToolCall {
                    id: call.id.clone(),
                    title: shown,
                });
                let r = match args {
                    Ok(args) if args.is_object() => tools.run(&call.name, &args),
                    _ => ("Argumenten var inte ett JSON-objekt.".to_string(), true),
                };
                out(Event::ToolDone {
                    id: call.id.clone(),
                    ok: !r.1,
                });
                r
            };
            if let Some((i, _)) = text.char_indices().nth(MAX_RESULT) {
                text.truncate(i);
                text.push_str("\n(avkortat)");
            }
            if failed {
                text = format!("Fel: {text}");
            }
            history.push(json!({"role": "tool", "tool_call_id": call.id, "content": text}));
        }
    }
    out(Event::TurnEnded);
}

/// Bara den nyaste avläsningen av ritningen ligger kvar i sin helhet.
fn forget_old_networks(history: &mut [Value]) {
    let ids: Vec<String> = history
        .iter()
        .flat_map(|m| m["tool_calls"].as_array().into_iter().flatten())
        .filter(|c| c["function"]["name"] == "natlabb_get_network")
        .filter_map(|c| c["id"].as_str().map(str::to_string))
        .collect();
    let mut old: Vec<&String> = history
        .iter()
        .filter_map(|m| m["tool_call_id"].as_str())
        .filter_map(|id| ids.iter().find(|i| *i == id))
        .collect();
    old.pop();
    let old: Vec<String> = old.into_iter().cloned().collect();
    for m in history.iter_mut() {
        if m["tool_call_id"]
            .as_str()
            .is_some_and(|id| old.iter().any(|o| o == id))
        {
            m["content"] = json!(OLD_NETWORK);
        }
    }
}

#[derive(Default)]
struct Call {
    id: String,
    name: String,
    args: String,
    /// Gemini bakom det här protokollet vill ha tillbaka den.
    extra: Option<Value>,
}

#[derive(Default)]
struct Answer {
    text: String,
    thinking: String,
    field: Option<&'static str>,
    calls: BTreeMap<u64, Call>,
    finished: bool,
}

impl Answer {
    /// Ett strömmat stycke eller ett helt svar.
    fn event(&mut self, e: &Value, out: &dyn Fn(Event)) -> Result<(), String> {
        if let Some(err) = e.get("error").filter(|e| !e.is_null()) {
            let said = err["message"]
                .as_str()
                .or_else(|| err.as_str())
                .unwrap_or("okänt fel");
            return Err(format!("Tjänsten svarade med ett fel: {said}"));
        }
        let Some(choice) = e.pointer("/choices/0") else {
            return Ok(());
        };
        let delta = choice
            .get("delta")
            .or_else(|| choice.get("message"))
            .unwrap_or(&Value::Null);
        for field in ["reasoning_content", "reasoning"] {
            if let Some(t) = delta[field].as_str().filter(|t| !t.is_empty())
                && self.field.is_none_or(|f| f == field)
            {
                self.field = Some(field);
                self.thinking.push_str(t);
            }
        }
        // Vissa skickar texten som en lista med delar.
        let parts = delta["content"].as_array();
        let texts = delta["content"]
            .as_str()
            .into_iter()
            .chain(parts.into_iter().flatten().filter_map(|p| p["text"].as_str()));
        for t in texts.filter(|t| !t.is_empty()) {
            self.text.push_str(t);
            out(Event::Text(t.to_string()));
        }
        for (n, c) in delta["tool_calls"].as_array().into_iter().flatten().enumerate() {
            let index = c["index"].as_u64().unwrap_or(n as u64);
            let call = self.calls.entry(index).or_default();
            if let Some(id) = c["id"].as_str().filter(|s| !s.is_empty()) {
                call.id = id.into();
            }
            let f = &c["function"];
            if let Some(name) = f["name"].as_str().filter(|s| !s.is_empty())
                && call.name.is_empty()
            {
                call.name = name.into();
            }
            match &f["arguments"] {
                Value::String(s) => call.args.push_str(s),
                v @ Value::Object(_) => call.args = v.to_string(),
                _ => {}
            }
            if let Some(x) = c.get("extra_content").filter(|x| x.is_object()) {
                call.extra = Some(x.clone());
            }
        }
        match choice["finish_reason"].as_str() {
            Some("error") => return Err("Tjänsten avbröt svaret med ett fel.".into()),
            Some("length") => {
                out(Event::Note("Svaret blev för långt och kapades.".into()));
                self.finished = true;
            }
            Some("") | None => {}
            Some(_) => self.finished = true,
        }
        Ok(())
    }

    fn complete(mut self) -> Result<Answer, String> {
        if !self.finished {
            return Err("Svaret bröts av innan det var klart.".into());
        }
        self.calls.retain(|_, c| !c.name.is_empty());
        for (i, c) in self.calls.iter_mut() {
            if c.id.is_empty() {
                c.id = format!("call_{i}_{}", self.text.len() + self.thinking.len());
            }
        }
        Ok(self)
    }

    /// Som det läggs i historiken.
    fn message(&self, cfg: &Config) -> Value {
        let mut m = Map::new();
        m.insert("role".into(), json!("assistant"));
        let empty = if self.calls.is_empty() {
            json!("")
        } else {
            Value::Null
        };
        m.insert(
            "content".into(),
            if self.text.is_empty() {
                empty
            } else {
                json!(self.text)
            },
        );
        if self.calls.is_empty() {
            return Value::Object(m);
        }
        // DeepSeek och Kimi nekar ett anrop utan tankarna före det.
        let name = cfg.model.to_lowercase();
        let wants = ["deepseek", "moonshot"].contains(&cfg.provider.id.as_str())
            || name.contains("deepseek")
            || name.contains("kimi");
        if let Some(f) = self.field {
            m.insert(f.into(), json!(self.thinking));
        } else if wants {
            let t = if self.text.is_empty() {
                "(no thoughts)"
            } else {
                &self.text
            };
            m.insert("reasoning_content".into(), json!(t));
        }
        let calls: Vec<Value> = self
            .calls
            .values()
            .map(|c| {
                let args = if c.args.trim().is_empty() { "{}" } else { &c.args };
                let mut v = json!({"id": c.id, "type": "function",
                    "function": {"name": c.name, "arguments": args}});
                if let Some(x) = &c.extra {
                    v["extra_content"] = x.clone();
                }
                v
            })
            .collect();
        m.insert("tool_calls".into(), json!(calls));
        Value::Object(m)
    }
}

/// Från tråden som sköter anslutningen.
enum Part {
    Head { status: u16, stream: bool },
    Data(Vec<u8>),
    End,
    Fail(String),
}

pub(crate) fn agent(provider: &Provider) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        // Datorns certifikat (och SSL_CERT_FILE), inte en inbyggd lista.
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let mut config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        // Nyckeln får inte följa med till en annan adress.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .tls_config(tls)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_recv_response(Some(Duration::from_secs(600)))
        .timeout_recv_body(Some(Duration::from_secs(1800)));
    if provider.near() {
        config = config.proxy(None);
    }
    config.build().into()
}

fn scrub(text: &str, key: Option<&str>) -> String {
    match key.filter(|k| !k.is_empty()) {
        Some(k) => text.replace(k, "[nyckel]"),
        None => text.to_string(),
    }
}

fn transport_error(e: &ureq::Error, p: &Provider) -> String {
    format!(
        "Kunde inte nå {} ({e}). Kontrollera nätet och adressen{}.",
        p.base,
        if p.near() {
            " och att modellservern är igång"
        } else {
            ""
        }
    )
}

/// Ett nekande svar på vanlig svenska.
pub(crate) fn refusal(status: u16, body: &[u8]) -> String {
    let v = serde_json::from_slice::<Value>(body)
        .ok()
        .map(|v| v.get(0).cloned().unwrap_or(v));
    let said = v.as_ref().and_then(|v| {
        ["/error/message", "/message", "/detail", "/error", "/error_msg"]
            .iter()
            .find_map(|p| v.pointer(p)?.as_str().map(str::to_string))
    });
    let said = said.unwrap_or_else(|| {
        let t = String::from_utf8_lossy(body);
        // En webbsida säger inget att läsa.
        if t.trim_start().starts_with('<') {
            String::new()
        } else {
            t.trim().to_string()
        }
    });
    let low = said.to_lowercase();
    let no_tools = (low.contains("tool") || low.contains("function"))
        && (low.contains("support") || low.contains("not enabled"));
    let why = match status {
        _ if no_tools => "Modellen kan inte använda verktyg. Välj en annan modell",
        401 => "Nyckeln godtogs inte. Kontrollera den under inställningarna",
        402 => "Kontot hos tjänsten är tomt",
        403 => "Inte tillåtet med den här nyckeln",
        404 => "Modellen eller adressen finns inte",
        413 => "Samtalet är för stort. Börja ett nytt samtal",
        429 => "För många frågor, eller så är kvoten slut. Vänta en stund",
        300..=399 => "Adressen skickar vidare till en annan; skriv den rätta adressen",
        500..=599 => "Tjänsten har problem just nu",
        _ => "Tjänsten sa nej",
    };
    let said: String = said.chars().take(400).collect();
    if said.is_empty() {
        format!("{why} ({status}).")
    } else {
        format!("{why} ({status}): {said}")
    }
}

/// Väntan före varje nytt försök när tjänsten är överbelastad.
const RETRIES: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(6)];

/// Som `ask`, men försöker igen när tjänsten säger 429 eller 5xx. Då har inget
/// av svaret kommit än, så inget visas två gånger.
fn ask_again(
    cfg: &Config,
    body: &str,
    out: &dyn Fn(Event),
    cancel: &Arc<AtomicBool>,
) -> Result<Option<Answer>, String> {
    let mut waits = RETRIES.iter();
    loop {
        match ask(cfg, body.to_string(), out, cancel) {
            Err(Fault { text, busy }) => match waits.next().filter(|_| busy) {
                None => return Err(text),
                Some(wait) => {
                    let until = std::time::Instant::now() + *wait;
                    while std::time::Instant::now() < until {
                        if cancel.load(Ordering::SeqCst) {
                            return Ok(None);
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            },
            Ok(a) => return Ok(a),
        }
    }
}

/// Ett fel, och om tjänsten bara är upptagen för stunden.
struct Fault {
    text: String,
    busy: bool,
}

impl From<String> for Fault {
    fn from(text: String) -> Self {
        Fault { text, busy: false }
    }
}

/// Skickar frågan och läser svaret. `Ok(None)`: avbruten.
fn ask(
    cfg: &Config,
    body: String,
    out: &dyn Fn(Event),
    cancel: &Arc<AtomicBool>,
) -> Result<Option<Answer>, Fault> {
    cfg.provider.check()?;
    let url = format!("{}/chat/completions", cfg.provider.base);
    let agent = agent(&cfg.provider);
    let key = cfg.key.clone();
    let provider = cfg.provider.clone();
    let (tx, rx) = mpsc::sync_channel::<Part>(64);
    // Läsningen blockerar, så den får en egen tråd och Stopp verkar direkt.
    std::thread::spawn(move || {
        let mut req = agent
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "text/event-stream");
        if let Some(k) = &key {
            req = req.header("Authorization", &format!("Bearer {k}"));
        }
        let response = match req.send(body) {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(Part::Fail(scrub(&transport_error(&e, &provider), key.as_deref())));
                return;
            }
        };
        let status = response.status().as_u16();
        let stream = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("event-stream"));
        if tx.send(Part::Head { status, stream }).is_err() {
            return;
        }
        let mut reader = response.into_body().into_reader();
        let mut buf = [0; 4096];
        loop {
            let part = match reader.read(&mut buf) {
                Ok(0) => Part::End,
                Ok(n) => Part::Data(buf[..n].to_vec()),
                Err(e) => Part::Fail(scrub(&format!("Anslutningen bröts: {e}"), key.as_deref())),
            };
            let last = !matches!(part, Part::Data(_));
            if tx.send(part).is_err() || last {
                return;
            }
        }
    });
    let key = cfg.key.as_deref();
    let answer = read_answer(&rx, out, cancel).map_err(|e| Fault {
        text: scrub(&e.text, key),
        ..e
    })?;
    Ok(answer)
}

fn read_answer(
    rx: &Receiver<Part>,
    out: &dyn Fn(Event),
    cancel: &AtomicBool,
) -> Result<Option<Answer>, Fault> {
    let mut answer = Answer::default();
    let mut lines = Lines::default();
    let mut whole = Vec::new();
    let mut head = (0u16, false);
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(None);
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Part::Head { status, stream }) => head = (status, stream),
            Ok(Part::Data(d)) => {
                if head.0 == 200 && head.1 {
                    for data in lines.push(&d) {
                        if let Ok(v) = serde_json::from_str::<Value>(&data) {
                            answer.event(&v, out)?;
                        }
                    }
                } else if whole.len() < 4 * 1024 * 1024 {
                    whole.extend_from_slice(&d);
                }
            }
            Ok(Part::End) => break,
            Ok(Part::Fail(e)) => return Err(e.into()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("Anslutningen bröts.".to_string().into()),
        }
    }
    if head.0 != 200 {
        return Err(Fault {
            text: refusal(head.0, &whole),
            busy: head.0 == 429 || (500..=599).contains(&head.0),
        });
    }
    if !head.1 {
        let v: Value = serde_json::from_slice(&whole)
            .map_err(|_| "Svaret gick inte att läsa. Är adressen rätt?".to_string())?;
        answer.event(&v, out)?;
    }
    Ok(Some(answer.complete()?))
}

/// Delar en bytström i datafälten av server-sent events. Ett stycke kan sluta
/// var som helst, även mitt i ett tecken.
#[derive(Default)]
struct Lines {
    rest: Vec<u8>,
}

impl Lines {
    fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.rest.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(n) = self.rest[from..].iter().position(|b| *b == b'\n') {
            let line = String::from_utf8_lossy(&self.rest[from..from + n]);
            if let Some(data) = line.trim_end_matches('\r').strip_prefix("data:") {
                let data = data.trim_start();
                if data != "[DONE]" {
                    out.push(data.to_string());
                }
            }
            from += n + 1;
        }
        self.rest.drain(..from);
        out
    }
}

/// Modellerna tjänsten har, för listan i inställningarna.
pub fn models(provider: &Provider, key: Option<&str>) -> Result<Vec<String>, String> {
    provider.check()?;
    let mut req = agent(provider)
        .get(format!("{}/models", provider.base))
        .config()
        .timeout_global(Some(Duration::from_secs(20)))
        .build();
    if let Some(k) = key {
        req = req.header("Authorization", &format!("Bearer {k}"));
    }
    if provider.id == "anthropic" {
        req = req.header("anthropic-version", "2023-06-01");
    }
    let mut response = req
        .call()
        .map_err(|e| scrub(&transport_error(&e, provider), key))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(8 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| scrub(&format!("{e}"), key))?;
    if status != 200 {
        return Err(scrub(&refusal(status, &body), key));
    }
    let v: Value = serde_json::from_slice(&body)
        .map_err(|_| "Svaret gick inte att läsa. Är adressen rätt?".to_string())?;
    Ok(model_ids(&v))
}

fn model_ids(v: &Value) -> Vec<String> {
    let list = v["data"]
        .as_array()
        .or_else(|| v.as_array())
        .or_else(|| v["models"].as_array());
    let mut ids: Vec<String> = list
        .into_iter()
        .flatten()
        .filter_map(|m| m["id"].as_str().or_else(|| m["name"].as_str()))
        .map(|s| s.strip_prefix("models/").unwrap_or(s).to_string())
        .filter(|s| {
            let s = s.to_lowercase();
            ![
                "embed",
                "whisper",
                "tts",
                "dall-e",
                "moderation",
                "rerank",
                "transcribe",
                "realtime",
                "-image",
                "image-",
            ]
            .iter()
            .any(|w| s.contains(w))
        })
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delar_kan_sluta_var_som_helst() {
        let mut l = Lines::default();
        let data = "data: {\"a\":\"å\"}\r\n\r\ndata: [DONE]\n";
        let bytes = data.as_bytes();
        let mut got = Vec::new();
        for c in bytes.chunks(1) {
            got.extend(l.push(c));
        }
        assert_eq!(got, ["{\"a\":\"å\"}"]);
    }

    #[test]
    fn fel_pa_vanlig_svenska() {
        let e = refusal(401, br#"{"error":{"message":"bad key"}}"#);
        assert!(e.contains("Nyckeln") && e.contains("bad key"), "{e}");
        assert!(refusal(402, b"").contains("tomt"));
        assert!(refusal(429, b"<html>").contains("kvoten"));
        let e = refusal(400, br#"{"error":{"message":"llama2 does not support tools"}}"#);
        assert!(e.contains("kan inte använda verktyg"), "{e}");
    }

    #[test]
    fn gamla_avlasningar_blir_en_rad() {
        let call = |id: &str| json!({"role": "assistant", "tool_calls": [{"id": id, "function": {"name": "natlabb_get_network"}}]});
        let result = |id: &str| json!({"role": "tool", "tool_call_id": id, "content": "stor"});
        let mut h = vec![call("a"), result("a"), call("b"), result("b")];
        forget_old_networks(&mut h);
        assert_eq!(h[1]["content"], OLD_NETWORK);
        assert_eq!(h[3]["content"], "stor");
    }

    #[test]
    fn modellistor() {
        let v = json!({"data": [{"id": "b"}, {"id": "a"}, {"id": "text-embedding-3"}, {"id": "models/gemini-x"}]});
        assert_eq!(model_ids(&v), ["a", "b", "gemini-x"]);
    }
}
