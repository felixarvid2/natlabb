//! ACP-klienten (Agent Client Protocol) mot `goose serve`: JSON-RPC 2.0 över en
//! WebSocket på `ws://host:port/acp` med hemligheten i X-Secret-Key. Samma
//! protokoll och beteende som i terminalen i LFS-bygget (MIT, samma ägare),
//! men på en tråd utan tokio.
//!
//!   Nätlabb -> goose  initialize, session/new, session/prompt (förfrågningar),
//!                     session/cancel (notis)
//!   goose -> Nätlabb  session/update (notis), session/request_permission
//!
//! Vid anslutning startas MCP-servern (`mcp_http`) och ges till goose i
//! `session/new`, så att agenten får samma verktyg som `natlabb mcp`.

use std::collections::HashMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::{Error as WsError, HandshakeError, Message, WebSocket};

use super::endpoint;
use super::mcp_http::McpHttp;
use super::tools::{self, Tools};
use super::{Command, Event, PermissionRequest};

const PROTOCOL_VERSION: u64 = 1;
/// goose:s arbetskatalog för samtalen: agentens eget hem.
const AGENT_CWD: &str = "/var/lib/ai";
const MAX_ARGS_SHOWN: usize = 600;
/// Så länge får ett verktygsanrop ta (användaren kan behöva tid att svara).
const TOOL_TIMEOUT_S: u64 = 1800;
const POLL: Duration = Duration::from_millis(50);

pub(super) type Out<'a> = &'a dyn Fn(Event);

/// Anslutningen. Slutar när avsändaren av kommandon försvinner.
pub(super) fn run(out: Out<'_>, rx: &Receiver<Command>, tools: &Arc<Tools>) {
    let mut delay = 1u64;
    let mut was_connected = false;
    loop {
        let mut opened = false;
        let Err(reason) = talk(out, rx, tools, was_connected, &mut opened) else {
            return;
        };
        was_connected |= opened;
        if opened {
            delay = 1;
        }
        out(Event::Disconnected(reason));
        // Vänta innan nästa försök; frågor under tiden besvaras direkt.
        let until = Instant::now() + Duration::from_secs(delay);
        loop {
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Command::Prompt(_)) => out(Event::PromptFailed("ingen kontakt med agenten".into())),
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
        delay = (delay * 2).min(30);
    }
}

fn connect(ep: &endpoint::Endpoint) -> Result<WebSocket<TcpStream>, String> {
    let unreachable =
        |e: &dyn std::fmt::Display| format!("Når inte goose på {} ({e}). Körs ai-goose.service?", ep.url);
    let mut req = ep
        .url
        .as_str()
        .into_client_request()
        .map_err(|e| unreachable(&e))?;
    let mut secret = HeaderValue::from_str(&ep.secret)
        .map_err(|_| "ACP-hemligheten går inte att skicka i ett HTTP-huvud".to_string())?;
    secret.set_sensitive(true);
    req.headers_mut().insert("X-Secret-Key", secret);
    let uri = req.uri();
    let host = uri
        .host()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let addr = (host, uri.port_u16().unwrap_or(80))
        .to_socket_addrs()
        .map_err(|e| unreachable(&e))?
        .find(|a| a.ip().is_loopback())
        .ok_or_else(|| unreachable(&"inte den här datorn"))?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| unreachable(&e))?;
    let io = |e: std::io::Error| unreachable(&e);
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(io)?;
    match tungstenite::client(req, stream) {
        Ok((ws, _)) => {
            ws.get_ref().set_read_timeout(Some(POLL)).map_err(io)?;
            Ok(ws)
        }
        Err(HandshakeError::Failure(WsError::Http(r))) if r.status().as_u16() == 401 => {
            Err("goose godtog inte ACP-hemligheten (401). Kör system/install-agent.sh igen.".into())
        }
        Err(e) => Err(unreachable(&e)),
    }
}

#[derive(Clone, Copy)]
enum Pending {
    Initialize,
    NewSession,
    Prompt,
}

/// Det vi vet om ett verktygsanrop ur `tool_call`.
#[derive(Default, Clone)]
struct Call {
    title: String,
    /// Verktyget, om det är vårt (ur goose:s `_meta`).
    ours: Option<String>,
}

#[derive(Default)]
struct Conn {
    next_id: u64,
    pending: HashMap<u64, Pending>,
    session: Option<String>,
    prompting: bool,
    calls: HashMap<String, Call>,
}

impl Conn {
    fn request(&mut self, kind: Pending, method: &str, params: Value) -> Value {
        self.next_id += 1;
        self.pending.insert(self.next_id, kind);
        json!({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
    }

    fn new_session(&mut self, mcp: &McpHttp) -> Value {
        // Listan läggs till tilläggen i goose:s egen inställning.
        let params = json!({"cwd": AGENT_CWD, "mcpServers": [{
            "type": "http",
            "name": "natlabb",
            "url": mcp.url(),
            "headers": [{"name": "Authorization", "value": mcp.authorization()}],
            "_meta": {"timeout": TOOL_TIMEOUT_S},
        }]});
        self.request(Pending::NewSession, "session/new", params)
    }

    fn cancel(&self) -> Option<Value> {
        let sid = self.session.as_ref().filter(|_| self.prompting)?;
        Some(json!({"jsonrpc": "2.0", "method": "session/cancel", "params": {"sessionId": sid}}))
    }
}

/// Ok: programmet stänger. Err: varför anslutningen bröts.
fn talk(
    out: Out<'_>,
    rx: &Receiver<Command>,
    tools: &Arc<Tools>,
    reconnecting: bool,
    opened: &mut bool,
) -> Result<(), String> {
    let ep = endpoint::endpoint()?;
    let mut ws = connect(&ep)?;
    // MCP-servern lever bara så länge anslutningen gör det.
    let mcp = McpHttp::start(tools.clone()).map_err(|e| format!("Kunde inte starta verktygsservern: {e}"))?;
    let lost = |e: WsError| format!("Kontakten med goose bröts: {e}");
    let mut conn = Conn::default();

    let init = conn.request(
        Pending::Initialize,
        "initialize",
        json!({
            "protocolVersion": PROTOCOL_VERSION,
            // Agenten får inga filer eller terminaler genom oss.
            "clientCapabilities": {"fs": {"readTextFile": false, "writeTextFile": false},
                                   "terminal": false},
            "clientInfo": {"name": "natlabb", "version": env!("CARGO_PKG_VERSION")},
        }),
    );
    ws.send(text(&init)).map_err(lost)?;

    let connected_at = Instant::now();
    loop {
        let mut send: Vec<Value> = Vec::new();
        loop {
            match rx.try_recv() {
                Ok(Command::Prompt(prompt)) => match (&conn.session, conn.prompting) {
                    (None, _) => out(Event::PromptFailed("samtalet är inte öppet än".into())),
                    (Some(_), true) => out(Event::PromptFailed("agenten svarar fortfarande".into())),
                    (Some(sid), false) => {
                        let params = json!({"sessionId": sid, "prompt": [{"type": "text", "text": prompt}]});
                        send.push(conn.request(Pending::Prompt, "session/prompt", params));
                        conn.prompting = true;
                    }
                },
                Ok(Command::Cancel) => send.extend(conn.cancel()),
                Ok(Command::Answer {
                    request_id,
                    option_id,
                }) => send.push(answer(request_id, option_id)),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if let Some(c) = conn.cancel() {
                        let _ = ws.send(text(&c));
                    }
                    let _ = ws.close(None);
                    return Ok(());
                }
            }
        }
        for msg in send.drain(..) {
            ws.send(text(&msg)).map_err(lost)?;
        }
        if conn.session.is_none() && connected_at.elapsed() > Duration::from_secs(60) {
            return Err("goose svarade inte".into());
        }
        let raw = match ws.read() {
            Ok(Message::Text(t)) => t,
            Ok(Message::Close(_)) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                return Err("goose stängde anslutningen".into());
            }
            Ok(_) => continue, // ping/pong sköts av tungstenite
            Err(WsError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(lost(e)),
        };
        let Ok(msg) = serde_json::from_str::<Value>(raw.as_str()) else {
            continue;
        };
        match classify(&msg) {
            Incoming::Response { id, result } => match (conn.pending.remove(&id), result) {
                (Some(Pending::Initialize), Ok(r)) => {
                    if r.pointer("/agentCapabilities/mcpCapabilities/http") != Some(&json!(true)) {
                        return Err("goose kan inte använda verktyg över HTTP (för gammal version)".into());
                    }
                    send.push(conn.new_session(&mcp));
                }
                (Some(Pending::NewSession), Ok(result)) => {
                    let sid = result
                        .get("sessionId")
                        .and_then(Value::as_str)
                        .ok_or("goose skickade inget samtals-id")?;
                    conn.session = Some(sid.to_string());
                    *opened = true;
                    out(Event::SessionStarted {
                        reconnected: reconnecting,
                    });
                }
                (Some(Pending::Prompt), result) => {
                    conn.prompting = false;
                    out(match result {
                        Ok(_) => Event::TurnEnded,
                        Err(e) => Event::PromptFailed(e),
                    });
                }
                (Some(Pending::Initialize | Pending::NewSession), Err(e)) => {
                    return Err(format!("goose: {e}"));
                }
                (None, _) => {}
            },
            Incoming::Request { id, method, params } => {
                if method == "session/request_permission" {
                    let p = permission(id, &params, &conn.calls);
                    match &p {
                        // Våra egna verktyg: Nätlabb frågar själv.
                        (p, true) if p.allow_once.is_some() => {
                            send.push(answer(p.request_id.clone(), p.allow_once.clone()));
                        }
                        (p, _) => out(Event::Permission(p.clone())),
                    }
                } else {
                    // fs/*, terminal/*: vi har inte lovat något sådant.
                    send.push(json!({"jsonrpc": "2.0", "id": id, "error": {
                        "code": -32601, "message": format!("method not supported: {method}")}}));
                }
            }
            // Ord från ett stängt samtal hör inte hit.
            Incoming::Update { session, update } => {
                if session.is_none() || session == conn.session {
                    update_event(&update, &mut conn.calls).into_iter().for_each(out);
                }
            }
            Incoming::Other => {}
        }
        for msg in send {
            ws.send(text(&msg)).map_err(lost)?;
        }
    }
}

fn text(v: &Value) -> Message {
    Message::Text(v.to_string().into())
}

#[derive(Debug, PartialEq)]
enum Incoming {
    Response {
        id: u64,
        result: Result<Value, String>,
    },
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Update {
        session: Option<String>,
        update: Value,
    },
    Other,
}

fn classify(msg: &Value) -> Incoming {
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    match (msg.get("method").and_then(Value::as_str), msg.get("id")) {
        (None, Some(id)) => {
            let Some(id) = id.as_u64() else {
                return Incoming::Other;
            };
            let result = match msg.get("error") {
                Some(e) => {
                    let mut text = e
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("fel")
                        .to_string();
                    if let Some(data) = e.get("data").filter(|d| !d.is_null()) {
                        let data = data
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| data.to_string());
                        text = format!("{text}: {data}");
                    }
                    Err(text)
                }
                None => Ok(msg.get("result").cloned().unwrap_or(Value::Null)),
            };
            Incoming::Response { id, result }
        }
        (Some(method), Some(id)) => Incoming::Request {
            id: id.clone(),
            method: method.to_string(),
            params,
        },
        (Some("session/update"), None) => Incoming::Update {
            session: params
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_string),
            update: params.get("update").cloned().unwrap_or(Value::Null),
        },
        _ => Incoming::Other,
    }
}

/// Verktyget i vårt tillägg, om titeln säger det: `natlabb: natlabb edit · x`.
fn own_tool_in_title(title: &str) -> Option<String> {
    let rest = title.strip_prefix("natlabb: ")?;
    let name = rest.split(" · ").next().unwrap_or(rest).replace(' ', "_");
    known_tool(&name)
}

fn known_tool(name: &str) -> Option<String> {
    (name == super::tutor::GRADE_TOOL || crate::mcp::tools().iter().any(|t| t["name"] == name))
        .then(|| name.to_string())
}

fn update_event(update: &Value, calls: &mut HashMap<String, Call>) -> Option<Event> {
    let s = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    match update.get("sessionUpdate").and_then(Value::as_str)? {
        "agent_message_chunk" => {
            let content = update.get("content")?;
            (s(content, "type")? == "text").then(|| Event::Text(s(content, "text").unwrap_or_default()))
        }
        "tool_call" => {
            let id = s(update, "toolCallId").unwrap_or_default();
            let title = s(update, "title").unwrap_or_else(|| "verktyg".into());
            let meta = update.pointer("/_meta/goose/toolCall");
            let ext = meta.and_then(|m| m.get("extensionName")).and_then(Value::as_str);
            let ours = meta
                .and_then(|m| m.get("toolName"))
                .and_then(Value::as_str)
                .filter(|_| ext == Some("natlabb"))
                .and_then(|n| known_tool(tools::short_name(n)))
                .or_else(|| own_tool_in_title(&title));
            let shown = match &ours {
                Some(n) => tools::label(n, update.get("rawInput").unwrap_or(&Value::Null)),
                None => title.clone(),
            };
            calls.insert(id.clone(), Call { title, ours });
            Some(Event::ToolCall { id, title: shown })
        }
        "tool_call_update" => {
            let ok = match s(update, "status").as_deref() {
                Some("failed") => false,
                Some("completed") => true,
                _ => return None,
            };
            Some(Event::ToolDone {
                id: s(update, "toolCallId").unwrap_or_default(),
                ok,
            })
        }
        _ => None,
    }
}

/// Frågan, och om den gäller ett av våra egna verktyg.
fn permission(request_id: Value, params: &Value, calls: &HashMap<String, Call>) -> (PermissionRequest, bool) {
    let call = params.get("toolCall").cloned().unwrap_or(Value::Null);
    let known = call
        .get("toolCallId")
        .and_then(Value::as_str)
        .and_then(|id| calls.get(id));
    let own_title = call.get("title").and_then(Value::as_str);
    let title = own_title
        .map(str::to_string)
        .or_else(|| known.map(|c| c.title.clone()))
        .unwrap_or_else(|| "verktyg".into());
    // Titeln i frågan gäller om den finns: den beskriver det som ska köras.
    let ours = match own_title {
        Some(t) => own_tool_in_title(t).is_some(),
        None => known.is_some_and(|c| c.ours.is_some()),
    };
    let arguments = match call.get("rawInput") {
        None | Some(Value::Null) => String::new(),
        Some(Value::Object(m)) if m.is_empty() => String::new(),
        Some(Value::String(s)) => short(s),
        Some(v) => short(&v.to_string()),
    };
    let options = params
        .get("options")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let option = |kind: &str| {
        options
            .iter()
            .find(|o| o.get("kind").and_then(Value::as_str) == Some(kind))
            .and_then(|o| o.get("optionId").and_then(Value::as_str))
            .map(str::to_string)
    };
    (
        PermissionRequest {
            request_id,
            title,
            arguments,
            allow_once: option("allow_once"),
            allow_always: option("allow_always"),
            reject_once: option("reject_once"),
        },
        ours,
    )
}

fn short(text: &str) -> String {
    match text.char_indices().nth(MAX_ARGS_SHOWN) {
        Some((i, _)) => format!("{}...", &text[..i]),
        None => text.to_string(),
    }
}

fn answer(request_id: Value, option_id: Option<String>) -> Value {
    let outcome = match option_id {
        Some(id) => json!({"outcome": "selected", "optionId": id}),
        None => json!({"outcome": "cancelled"}),
    };
    json!({"jsonrpc": "2.0", "id": request_id, "result": {"outcome": outcome}})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meddelanden_sorteras() {
        assert_eq!(
            classify(&json!({"jsonrpc": "2.0", "id": 3, "result": {"sessionId": "s"}})),
            Incoming::Response {
                id: 3,
                result: Ok(json!({"sessionId": "s"}))
            }
        );
        assert_eq!(
            classify(&json!({"id": 4, "error": {"code": -1, "message": "Fel", "data": "cwd"}})),
            Incoming::Response {
                id: 4,
                result: Err("Fel: cwd".into())
            }
        );
    }

    #[test]
    fn bara_vara_egna_verktyg_godkanns_utan_fraga() {
        let mut calls = HashMap::new();
        let call = json!({"sessionUpdate": "tool_call", "toolCallId": "t1",
            "title": "natlabb: natlabb routes", "rawInput": {"device": "r1"},
            "_meta": {"goose": {"toolCall": {"toolName": "natlabb__natlabb_routes", "extensionName": "natlabb"}}}});
        let e = update_event(&call, &mut calls);
        assert!(matches!(e, Some(Event::ToolCall { title, .. }) if title == "Läser routingtabellen i r1"));
        let options =
            json!([{"optionId": "a1", "kind": "allow_once"}, {"optionId": "r", "kind": "reject_once"}]);
        let ask = |tool: Value| permission(json!(1), &json!({"toolCall": tool, "options": options}), &calls);
        for title in ["natlabb: natlabb edit", "natlabb: natlabb diagnose · ping -c 1 x"] {
            assert!(ask(json!({"toolCallId": "x", "title": title})).1, "{title}");
        }
        assert!(ask(json!({"toolCallId": "t1"})).1);
        for title in [
            "developer: shell · natlabb",
            "shell",
            "natlabbish: natlabb edit",
            "natlabb: delete everything",
            "actions: restart service · natlabb: natlabb edit",
        ] {
            assert!(!ask(json!({"toolCallId": "x", "title": title})).1, "{title}");
        }
        // Titeln i frågan väger tyngre än det tidigare anropet.
        assert!(!ask(json!({"toolCallId": "t1", "title": "developer: shell"})).1);
    }

    #[test]
    fn langa_argument_klipps() {
        assert_eq!(short(&"å".repeat(700)).chars().count(), MAX_ARGS_SHOWN + 3);
    }
}
