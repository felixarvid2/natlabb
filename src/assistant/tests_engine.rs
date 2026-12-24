//! Hela samtal mot en påhittad språkmodell (OpenAI-protokollet) och en
//! påhittad goose (WebSocket), utan nät utanför datorn.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tungstenite::Message;
use tungstenite::handshake::server::{Request as WsRequest, Response as WsResponse};

use super::file_host::{self, Lab};
use super::mask::tests::lab_with_secrets;
use super::providers;
use super::tools::Tools;
use super::{Command, Engine, EngineSpec, Event, api};

/// Ett svar från den falska modellen.
enum Reply {
    Stream(Vec<String>),
    /// Skickar det första och tiger sedan.
    Stall(String),
    Status(u16, String),
}

/// En förfrågan som den falska modellen fick.
struct Seen {
    authorization: Option<String>,
    body: Value,
}

fn http_request(stream: &TcpStream) -> Option<(Vec<String>, Vec<u8>)> {
    let mut r = BufReader::new(stream);
    let mut head = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" {
            break;
        }
        head.push(line.trim_end().to_string());
    }
    let len = head
        .iter()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some((head, body))
}

fn fake_model(script: impl Fn(usize) -> Reply + Send + 'static) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(mut stream) = stream else { continue };
            let Some((head, body)) = http_request(&stream) else {
                continue;
            };
            let authorization = head
                .iter()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .map(|l| l["authorization:".len()..].trim().to_string());
            log.lock().unwrap().push(Seen {
                authorization,
                body: serde_json::from_slice(&body).unwrap_or_default(),
            });
            match script(n) {
                Reply::Stream(chunks) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                    );
                    for c in chunks {
                        let _ = write!(stream, "data: {c}\n\n");
                    }
                    let _ = write!(stream, "data: [DONE]\n\n");
                }
                Reply::Stall(first) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {first}\n\n"
                    );
                    let _ = stream.flush();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(20));
                        drop(stream);
                    });
                }
                Reply::Status(code, text) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                }
            }
        }
    });
    (url, seen)
}

fn text_chunk(s: &str) -> String {
    json!({"choices": [{"index": 0, "delta": {"content": s}}]}).to_string()
}

fn done_chunk(reason: &str) -> String {
    json!({"choices": [{"index": 0, "delta": {}, "finish_reason": reason}]}).to_string()
}

/// Ett verktygsanrop delat i två stycken, som riktiga tjänster gör.
fn call_chunks(id: &str, name: &str, args: &Value) -> Vec<String> {
    let args = args.to_string();
    let (a, b) = args.split_at(args.len() / 2);
    vec![
        json!({"choices": [{"delta": {"reasoning_content": "tänker", "tool_calls":
            [{"index": 0, "id": id, "function": {"name": name, "arguments": a}}]}}]})
        .to_string(),
        json!({"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"arguments": b}}]}}]})
            .to_string(),
        done_chunk("tool_calls"),
    ]
}

fn direct(url: &str, key: Option<&str>) -> EngineSpec {
    let mut provider = providers::custom(url);
    provider.id = "deepseek".into();
    EngineSpec::Direct(api::Config {
        provider,
        model: "deepseek-chat".into(),
        key: key.map(str::to_string),
    })
}

fn start(spec: EngineSpec, lab: Arc<Mutex<Lab>>) -> (Engine, Receiver<Event>) {
    let tools = Arc::new(Tools::new(file_host::host(lab)));
    let (tx, rx) = channel();
    let engine = Engine::start(spec, tools, move |e| {
        let _ = tx.send(e);
    });
    (engine, rx)
}

/// Händelser tills svaret är slut.
fn until_end(rx: &Receiver<Event>) -> Vec<Event> {
    let mut out = Vec::new();
    loop {
        let e = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("ett svar från motorn");
        let last = matches!(e, Event::TurnEnded | Event::PromptFailed(_));
        out.push(e);
        if last {
            return out;
        }
    }
}

fn answer_text(events: &[Event]) -> String {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn en_upptagen_tjanst_far_ett_nytt_forsok() {
    let (url, seen) = fake_model(|n| match n {
        0 => Reply::Status(429, r#"{"error":{"message":"slow down"}}"#.into()),
        1 => Reply::Stream(vec![text_chunk("Hej."), done_chunk("stop")]),
        _ => Reply::Status(401, r#"{"error":{"message":"bad key"}}"#.into()),
    });
    let (engine, rx) = start(direct(&url, None), Arc::new(Mutex::new(Lab::default())));
    engine.send(Command::Prompt("hej".into()));
    assert_eq!(answer_text(&until_end(&rx)), "Hej.");
    // Ett nej som inte går över upprepas inte.
    engine.send(Command::Prompt("igen".into()));
    assert!(matches!(until_end(&rx).last(), Some(Event::PromptFailed(e)) if e.contains("401")));
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[test]
fn ett_helt_samtal_andrar_ritningen_utan_att_lacka_hemligheter() {
    let (url, seen) = fake_model(|n| match n {
        0 => Reply::Stream(call_chunks("c1", "natlabb_get_network", &json!({}))),
        1 => Reply::Stream(call_chunks(
            "c2",
            "natlabb_edit",
            &json!({"edits": [{"op": "add_device", "kind": "Pc", "name": "nypc"}]}),
        )),
        _ => Reply::Stream(vec![
            text_chunk("Klart, "),
            text_chunk("nypc finns."),
            done_chunk("stop"),
        ]),
    });
    let (t, planted) = lab_with_secrets();
    let lab = Arc::new(Mutex::new(Lab {
        topo: t,
        ..Lab::default()
    }));
    let (engine, rx) = start(direct(&url, Some("sk-testnyckel")), lab.clone());
    assert!(matches!(rx.recv().unwrap(), Event::SessionStarted { .. }));
    engine.send(Command::Prompt("lägg till en dator".into()));
    let events = until_end(&rx);
    assert_eq!(answer_text(&events), "Klart, nypc finns.");
    let titles: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            Event::ToolCall { title, .. } => Some(title.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(titles, ["Läser ritningen", "Ritar"]);
    assert!(lab.lock().unwrap().topo.nodes.iter().any(|n| n.name == "nypc"));

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    for s in seen.iter() {
        assert_eq!(s.authorization.as_deref(), Some("Bearer sk-testnyckel"));
        assert!(s.body.get("max_tokens").is_none());
        let text = s.body.to_string();
        assert!(!text.contains("sk-testnyckel"));
        for p in &planted {
            assert!(!text.contains(p.as_str()), "{p} skickades");
        }
    }
    // Tankarna följer med anropet i historiken, och svaren hör till sina anrop.
    let messages = seen[2].body["messages"].as_array().unwrap();
    assert_eq!(messages[0]["role"], "system");
    assert_eq!(messages[2]["reasoning_content"], "tänker");
    assert_eq!(messages[3]["tool_call_id"], "c1");
    assert!(messages[3]["content"].as_str().unwrap().contains("[dold]"));
    let tools = seen[0].body["tools"].as_array().unwrap();
    assert_eq!(tools.len(), crate::mcp::tools().len());
}

#[test]
fn stopp_verkar_mitt_i_svaret() {
    let (url, _) = fake_model(|_| Reply::Stall(text_chunk("Jag börjar")));
    let (engine, rx) = start(direct(&url, None), Arc::new(Mutex::new(Lab::default())));
    rx.recv().unwrap();
    engine.send(Command::Prompt("hej".into()));
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(10)),
        Ok(Event::Text(_))
    ));
    let since = Instant::now();
    engine.send(Command::Cancel);
    until_end(&rx);
    assert!(since.elapsed() < Duration::from_secs(3));
}

#[test]
fn fel_fran_tjansten_visar_aldrig_nyckeln() {
    let (url, _) = fake_model(|_| {
        Reply::Status(
            401,
            r#"{"error":{"message":"Incorrect key sk-hemlig123"}}"#.into(),
        )
    });
    let (engine, rx) = start(
        direct(&url, Some("sk-hemlig123")),
        Arc::new(Mutex::new(Lab::default())),
    );
    rx.recv().unwrap();
    engine.send(Command::Prompt("hej".into()));
    let events = until_end(&rx);
    let Some(Event::PromptFailed(e)) = events.last() else {
        panic!("{events:?}");
    };
    assert!(e.contains("Nyckeln") && !e.contains("sk-hemlig123"), "{e}");
}

#[test]
fn sakerhetsstopp_efter_sextio_omgangar() {
    let (url, seen) =
        fake_model(|n| Reply::Stream(call_chunks(&format!("c{n}"), "natlabb_check", &json!({}))));
    let (engine, rx) = start(direct(&url, None), Arc::new(Mutex::new(Lab::default())));
    rx.recv().unwrap();
    engine.send(Command::Prompt("kör".into()));
    let events = until_end(&rx);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Note(n) if n.contains("fortsätt")))
    );
    assert_eq!(seen.lock().unwrap().len(), api::MAX_ROUNDS);
}

// ---------------------------------------------------------------- goose

/// En MCP-förfrågan från den falska goose till vår server.
fn mcp_call(url: &str, authorization: &str, name: &str, args: Value) -> String {
    let (host, path) = url.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": name, "arguments": args}})
    .to_string();
    let mut s = TcpStream::connect(host).unwrap();
    write!(
        s,
        "POST /{path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {authorization}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[derive(Default)]
struct GooseLog {
    sessions: usize,
    answers: Vec<Value>,
    mcp: Vec<String>,
}

type Ws = tungstenite::WebSocket<TcpStream>;

fn send(ws: &mut Ws, v: Value) {
    let _ = ws.send(Message::Text(v.to_string().into()));
}

fn read(ws: &mut Ws) -> Option<Value> {
    loop {
        match ws.read().ok()? {
            Message::Text(t) => return serde_json::from_str(&t).ok(),
            Message::Close(_) => return None,
            _ => {}
        }
    }
}

#[allow(clippy::result_large_err)]
fn fake_goose(secret: &'static str) -> (u16, Arc<Mutex<GooseLog>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(GooseLog::default()));
    let l = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let check = |req: &WsRequest, resp: WsResponse| {
                if req.headers().get("X-Secret-Key").is_some_and(|v| v == secret) {
                    Ok(resp)
                } else {
                    let mut r = tungstenite::http::Response::new(None);
                    *r.status_mut() = tungstenite::http::StatusCode::UNAUTHORIZED;
                    Err(r)
                }
            };
            let Ok(mut ws) = tungstenite::accept_hdr(stream, check) else {
                continue;
            };
            let mut mcp: Option<(String, String)> = None;
            while let Some(msg) = read(&mut ws) {
                let id = msg["id"].clone();
                let reply = |result: Value| json!({"jsonrpc": "2.0", "id": id, "result": result});
                match msg["method"].as_str() {
                    Some("initialize") => send(
                        &mut ws,
                        reply(json!({"protocolVersion": 1,
                            "agentCapabilities": {"mcpCapabilities": {"http": true}}})),
                    ),
                    Some("session/new") => {
                        let s = &msg["params"]["mcpServers"][0];
                        assert_eq!(s["type"], "http");
                        assert_eq!(s["name"], "natlabb");
                        mcp = Some((
                            s["url"].as_str().unwrap().into(),
                            s["headers"][0]["value"].as_str().unwrap().into(),
                        ));
                        let n = {
                            let mut log = l.lock().unwrap();
                            log.sessions += 1;
                            log.sessions
                        };
                        send(&mut ws, reply(json!({"sessionId": format!("s{n}")})));
                    }
                    Some("session/prompt") => {
                        let sid = msg["params"]["sessionId"].clone();
                        let update = |u: Value| {
                            json!({"jsonrpc": "2.0", "method": "session/update",
                                "params": {"sessionId": sid, "update": u}})
                        };
                        send(
                            &mut ws,
                            update(json!({"sessionUpdate": "tool_call", "toolCallId": "t1",
                            "title": "natlabb: natlabb edit",
                            "_meta": {"goose": {"toolCall": {"toolName": "natlabb__natlabb_edit", "extensionName": "natlabb"}}}})),
                        );
                        let options = json!([{"optionId": "allow_once", "kind": "allow_once"},
                            {"optionId": "reject_once", "kind": "reject_once"}]);
                        for (i, title) in ["natlabb: natlabb edit", "developer: shell · rm"]
                            .iter()
                            .enumerate()
                        {
                            send(
                                &mut ws,
                                json!({"jsonrpc": "2.0", "id": 100 + i,
                                "method": "session/request_permission",
                                "params": {"sessionId": sid,
                                    "toolCall": {"toolCallId": format!("p{i}"), "title": title},
                                    "options": options}}),
                            );
                            if let Some(a) = read(&mut ws) {
                                l.lock().unwrap().answers.push(a);
                            }
                        }
                        let (url, auth) = mcp.clone().unwrap();
                        let out = mcp_call(
                            &url,
                            &auth,
                            "natlabb_edit",
                            json!({"edits": [{"op": "add_device", "kind": "Router", "name": "r9"}]}),
                        );
                        let wrong = mcp_call(&url, "Bearer nej", "natlabb_check", json!({}));
                        l.lock().unwrap().mcp = vec![out, wrong];
                        send(
                            &mut ws,
                            update(json!({"sessionUpdate": "tool_call_update",
                            "toolCallId": "t1", "status": "completed"})),
                        );
                        send(
                            &mut ws,
                            update(json!({"sessionUpdate": "agent_message_chunk",
                            "content": {"type": "text", "text": "Routern finns."}})),
                        );
                        send(&mut ws, reply(json!({"stopReason": "end_turn"})));
                        // Sedan startar goose om: klienten ska ansluta igen.
                        let _ = ws.close(None);
                        let _ = ws.flush();
                        break;
                    }
                    _ => {}
                }
            }
        }
    });
    (port, log)
}

#[test]
fn goose_far_verktygen_och_ansluter_igen() {
    let _env = crate::control::test_env_lock();
    let (port, log) = fake_goose("hemligheten");
    let dir = std::env::temp_dir().join(format!("natlabb-acp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("agent.toml");
    std::fs::write(&config, format!("[goose]\nport = {port}\n")).unwrap();
    // SAFETY: testerna som ändrar miljön håller test_env_lock.
    unsafe {
        std::env::set_var("AI_AGENT_CONFIG", &config);
        std::env::set_var("AI_ACP_SECRET", "hemligheten");
    }
    let lab = Arc::new(Mutex::new(Lab::default()));
    let (engine, rx) = start(EngineSpec::System, lab.clone());
    let next = || rx.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(matches!(next(), Event::SessionStarted { reconnected: false }));
    engine.send(Command::Prompt("lägg till en router".into()));
    let mut asked = Vec::new();
    let mut events = Vec::new();
    loop {
        let e = next();
        if let Event::Permission(p) = &e {
            asked.push(p.title.clone());
            engine.send(Command::Answer {
                request_id: p.request_id.clone(),
                option_id: p.reject_once.clone(),
            });
        }
        let end = matches!(e, Event::TurnEnded | Event::PromptFailed(_));
        events.push(e);
        if end {
            break;
        }
    }
    // Bara den främmande frågan visades; vår egen godkändes direkt.
    assert_eq!(asked, ["developer: shell · rm"]);
    assert_eq!(answer_text(&events), "Routern finns.");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::ToolCall { title, .. } if title == "Ritar"))
    );
    assert!(lab.lock().unwrap().topo.nodes.iter().any(|n| n.name == "r9"));
    // Anslutningen bröts: ett nytt samtal öppnas av sig självt.
    while !matches!(next(), Event::SessionStarted { reconnected: true }) {}
    drop(engine);
    {
        let log = log.lock().unwrap();
        assert_eq!(log.sessions, 2);
        assert_eq!(log.answers[0]["result"]["outcome"]["optionId"], "allow_once");
        assert_eq!(log.answers[1]["result"]["outcome"]["optionId"], "reject_once");
        assert!(
            log.mcp[0].contains("200 OK") && log.mcp[0].contains("r9"),
            "{}",
            log.mcp[0]
        );
        assert!(log.mcp[1].starts_with("HTTP/1.1 401"), "{}", log.mcp[1]);
    }
    // SAFETY: som ovan.
    unsafe {
        std::env::remove_var("AI_AGENT_CONFIG");
        std::env::remove_var("AI_ACP_SECRET");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn handledaren_far_egen_instruktion_och_kan_inte_andra() {
    let (url, seen) = fake_model(|n| {
        Reply::Stream(match n {
            0 => call_chunks(
                "c1",
                "natlabb_edit",
                &json!({"edits": [{"op": "add_device", "kind": "pc", "name": "nypc"}]}),
            ),
            1 => call_chunks("c2", "natlabb_grade", &json!({})),
            _ => vec![text_chunk("Vad ser du?"), done_chunk("stop")],
        })
    });
    let lab = Arc::new(Mutex::new(Lab::default()));
    let tools = Arc::new(Tools::new(file_host::host(lab.clone())).tutor(true));
    let (tx, rx) = channel();
    let engine = Engine::start(direct(&url, None), tools, move |e| {
        let _ = tx.send(e);
    });
    rx.recv().unwrap();
    engine.send(Command::Prompt(super::tutor::GRADE_PROMPT.into()));
    loop {
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            Event::TurnEnded => break,
            Event::PromptFailed(e) => panic!("{e}"),
            _ => {}
        }
    }
    assert!(lab.lock().unwrap().topo.nodes.is_empty());
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].body["messages"][0]["content"], super::tutor::INSTRUCTIONS);
    let names: Vec<&str> = seen[0].body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"natlabb_grade") && !names.contains(&"natlabb_edit"));
    assert!(!names.contains(&"natlabb_build") && !names.contains(&"natlabb_troubleshoot"));
    let messages = seen[2].body["messages"].as_array().unwrap();
    assert!(messages[3]["content"].as_str().unwrap().starts_with("Fel:"));
    assert!(messages[5]["content"].as_str().unwrap().contains("kriterier"));
}
