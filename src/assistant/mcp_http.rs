//! En liten MCP-server över HTTP (Streamable HTTP) så att systemagenten, som
//! kör som en annan användare och därför inte når Nätlabbs unix-socket, kan
//! använda verktygen. Den lyssnar bara på 127.0.0.1 på en ledig port, kräver
//! en slumpad nyckel och lever bara så länge agenten är ansluten.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::tools::{APP_INSTRUCTIONS, Tools};

const MAX_CONNECTIONS: usize = 8;
const MAX_HEADER: usize = 16 * 1024;
const MAX_BODY: usize = 1024 * 1024;
/// Längsta tystnad mellan förfrågningar, och för en förfrågan som läses.
const IDLE: Duration = Duration::from_secs(30);
/// Så länge läses resten av en nekad förfrågan innan anslutningen stängs.
const LINGER: Duration = Duration::from_secs(2);

pub struct McpHttp {
    port: u16,
    token: String,
    stop: Arc<AtomicBool>,
}

/// 32 slumpade byte från kärnan, som hex.
fn random_token() -> std::io::Result<String> {
    let mut buf = [0u8; 32];
    let mut got = 0;
    while got < buf.len() {
        // SAFETY: pekaren och längden hör till samma buffert.
        let n = unsafe { libc::getrandom(buf[got..].as_mut_ptr().cast(), buf.len() - got, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        got += n as usize;
    }
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// Jämförelse vars tid inte beror på var strängarna skiljer sig.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y))) == 0
}

impl McpHttp {
    pub fn start(tools: Arc<Tools>) -> std::io::Result<McpHttp> {
        let token = random_token()?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, t2) = (stop.clone(), token.clone());
        let open = Arc::new(AtomicUsize::new(0));
        std::thread::Builder::new()
            .name("mcp-http".into())
            .spawn(move || {
                for conn in listener.incoming() {
                    if s2.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = conn else { continue };
                    if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        open.fetch_sub(1, Ordering::SeqCst);
                        let mut stream = stream;
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                        respond(&mut stream, "503 Service Unavailable", None, true);
                        continue;
                    }
                    let (tools, token, open, stop) = (tools.clone(), t2.clone(), open.clone(), s2.clone());
                    std::thread::spawn(move || {
                        serve(stream, port, &token, &tools, &stop);
                        open.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            })?;
        Ok(McpHttp { port, token, stop })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.port)
    }

    /// Värdet för Authorization-huvudet. Loggas aldrig.
    pub fn authorization(&self) -> String {
        format!("Bearer {}", self.token)
    }
}

impl Drop for McpHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Väck accept-tråden.
        let _ = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)));
    }
}

struct Head {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl Head {
    fn get(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Värdet om huvudet förekommer exakt en gång.
    fn one(&self, name: &str) -> Option<&str> {
        let mut it = self.get(name);
        let v = it.next()?;
        it.next().is_none().then_some(v)
    }
}

/// Läser en rad av högst `max` byte, före `deadline`.
fn line(r: &mut BufReader<TcpStream>, max: usize, deadline: Instant) -> Option<String> {
    let mut buf = Vec::new();
    loop {
        if Instant::now() > deadline {
            return None;
        }
        let chunk = r.fill_buf().ok()?;
        if chunk.is_empty() {
            return None;
        }
        let end = chunk.iter().position(|b| *b == b'\n');
        let n = end.map_or(chunk.len(), |i| i + 1);
        buf.extend_from_slice(&chunk[..n]);
        r.consume(n);
        if buf.len() > max {
            return None;
        }
        if end.is_some() {
            return String::from_utf8(buf)
                .ok()
                .map(|s| s.trim_end_matches(['\r', '\n']).to_string());
        }
    }
}

fn read_head(r: &mut BufReader<TcpStream>) -> Option<Head> {
    let deadline = Instant::now() + IDLE;
    let mut left = MAX_HEADER;
    let first = line(r, left, deadline)?;
    left = left.saturating_sub(first.len());
    let mut parts = first.split(' ');
    let (method, path, version) = (parts.next()?, parts.next()?, parts.next()?);
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    loop {
        let l = line(r, left, deadline)?;
        if l.is_empty() {
            break;
        }
        left = left.saturating_sub(l.len() + 2);
        let (k, v) = l.split_once(':')?;
        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
    }
    Some(Head {
        method: method.into(),
        path: path.into(),
        headers,
    })
}

fn respond(out: &mut TcpStream, status: &str, body: Option<&Value>, close: bool) -> bool {
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    if status.starts_with("405") {
        head.push_str("Allow: POST\r\n");
    }
    if close {
        head.push_str("Connection: close\r\n");
    }
    head.push_str("\r\n");
    out.write_all(head.as_bytes())
        .and_then(|()| out.write_all(body.as_bytes()))
        .and_then(|()| out.flush())
        .is_ok()
}

/// Kontrollerna av en förfrågan innan kroppen läses: status vid avslag.
fn refuse(head: &Head, port: u16, token: &str) -> Option<&'static str> {
    // Skydd mot DNS-ombindning och webbsidor: rätt värd och aldrig Origin.
    if head.one("host") != Some(format!("127.0.0.1:{port}").as_str()) {
        return Some("403 Forbidden");
    }
    if head.get("origin").next().is_some() {
        return Some("403 Forbidden");
    }
    let given = head.one("authorization").unwrap_or("");
    let given = given.strip_prefix("Bearer ").unwrap_or("");
    if !same(given.as_bytes(), token.as_bytes()) {
        return Some("401 Unauthorized");
    }
    if head.path != "/mcp" {
        return Some("404 Not Found");
    }
    if head.method != "POST" {
        return Some("405 Method Not Allowed");
    }
    None
}

/// Nekar en förfrågan och stänger. Resten av förfrågan läses och kastas först:
/// stängs en anslutning med oläst data skickar kärnan RST, och då kan klienten
/// få "Connection reset" i stället för svaret.
fn reject(reader: &mut BufReader<TcpStream>, out: &mut TcpStream, status: &str) {
    if !respond(out, status, None, true) || out.shutdown(std::net::Shutdown::Write).is_err() {
        return;
    }
    let deadline = Instant::now() + LINGER;
    let mut left = MAX_BODY;
    let mut buf = [0; 4096];
    loop {
        let wait = deadline.saturating_duration_since(Instant::now());
        if wait.is_zero() || out.set_read_timeout(Some(wait)).is_err() {
            return;
        }
        match reader.read(&mut buf) {
            Ok(n) if n > 0 && n <= left => left -= n,
            _ => return,
        }
    }
}

fn serve(stream: TcpStream, port: u16, token: &str, tools: &Tools, stop: &AtomicBool) {
    let _ = stream.set_read_timeout(Some(IDLE));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut out) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    while !stop.load(Ordering::SeqCst) {
        let Some(head) = read_head(&mut reader) else {
            return;
        };
        if let Some(status) = refuse(&head, port, token) {
            reject(&mut reader, &mut out, status);
            return;
        }
        if head.get("transfer-encoding").next().is_some() {
            reject(&mut reader, &mut out, "411 Length Required");
            return;
        }
        let Some(len) = head.one("content-length").and_then(|v| v.parse::<usize>().ok()) else {
            reject(&mut reader, &mut out, "411 Length Required");
            return;
        };
        if len > MAX_BODY {
            reject(&mut reader, &mut out, "413 Content Too Large");
            return;
        }
        let mut body = vec![0; len];
        let deadline = Instant::now() + IDLE;
        let mut got = 0;
        while got < len {
            if Instant::now() > deadline {
                return;
            }
            match reader.read(&mut body[got..]) {
                Ok(0) | Err(_) => return,
                Ok(n) => got += n,
            }
        }
        let ok = match serde_json::from_slice::<Value>(&body) {
            Err(_) => respond(&mut out, "400 Bad Request", None, false),
            Ok(Value::Array(_)) => respond(&mut out, "400 Bad Request", None, false),
            Ok(msg) => match tools.handle(&msg) {
                None => respond(&mut out, "202 Accepted", None, false),
                Some(mut reply) => {
                    add_instructions(&mut reply, tools.is_tutor());
                    respond(&mut out, "200 OK", Some(&reply), false)
                }
            },
        };
        if !ok {
            return;
        }
    }
}

/// Svaret på `initialize` får även instruktionerna för assistenten i appen,
/// eller bara handledarens.
fn add_instructions(reply: &mut Value, tutor: bool) {
    if let Some(i) = reply.pointer_mut("/result/instructions")
        && let Some(s) = i.as_str()
    {
        *i = if tutor {
            json!(super::tutor::INSTRUCTIONS)
        } else {
            json!(format!("{s}\n\n{APP_INSTRUCTIONS}"))
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assistant::tools::Host;
    use crate::assistant::tools::ToolReply;
    use crate::control::Response;

    fn server() -> McpHttp {
        let host: Host = Arc::new(|_| ToolReply {
            response: Response {
                ok: true,
                message: "2 enheter".into(),
                data: Value::Null,
            },
            secrets: Vec::new(),
        });
        McpHttp::start(Arc::new(Tools::new(host))).unwrap()
    }

    fn raw(s: &McpHttp, request: &str) -> String {
        let mut c = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        c.write_all(request.as_bytes()).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        out
    }

    fn post(s: &McpHttp, host: &str, auth: &str, extra: &str, body: &str) -> String {
        raw(
            s,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
    }

    #[test]
    fn nyckel_varde_och_ursprung_kravs() {
        let s = server();
        let host = format!("127.0.0.1:{}", s.port);
        let auth = s.authorization();
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"natlabb_check","arguments":{}}}"#;
        let ok = post(&s, &host, &auth, "", call);
        assert!(ok.starts_with("HTTP/1.1 200") && ok.contains("2 enheter"), "{ok}");
        for wrong in [
            "Bearer 0000",
            &auth[..auth.len() - 1],
            &format!("{auth}0"),
            "Basic abc",
            "",
        ] {
            assert!(
                post(&s, &host, wrong, "", call).starts_with("HTTP/1.1 401"),
                "{wrong}"
            );
        }
        let h = format!("localhost:{}", s.port);
        assert!(post(&s, &h, &auth, "", call).starts_with("HTTP/1.1 403"));
        assert!(post(&s, "evil.example", &auth, "", call).starts_with("HTTP/1.1 403"));
        let o = post(&s, &host, &auth, "Origin: http://evil.example\r\n", call);
        assert!(o.starts_with("HTTP/1.1 403"), "{o}");
        let get = raw(
            &s,
            &format!("GET /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\n\r\n"),
        );
        assert!(get.starts_with("HTTP/1.1 405"), "{get}");
        let note = post(
            &s,
            &host,
            &auth,
            "",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(note.starts_with("HTTP/1.1 202"), "{note}");
        let huge = raw(
            &s,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\nContent-Length: 9999999\r\n\r\n"
            ),
        );
        assert!(huge.starts_with("HTTP/1.1 413"), "{huge}");
    }

    #[test]
    fn nekad_forfragan_far_sitt_svar_aven_om_kroppen_kommer_senare() {
        let s = server();
        let mut c = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        let head = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer nej\r\nContent-Length: 20\r\n\r\n",
            s.port
        );
        c.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        c.write_all(&[b'x'; 10]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        c.write_all(&[b'x'; 10]).unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 401"), "{out}");
    }

    #[test]
    fn samma_anslutning_tar_flera_forfragningar() {
        let s = server();
        let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let one = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: {}\r\nContent-Length: {}\r\n\r\n{init}",
            s.port,
            s.authorization(),
            init.len()
        );
        let out = raw(&s, &one.repeat(2));
        assert_eq!(out.matches("HTTP/1.1 200").count(), 2, "{out}");
        assert!(out.contains("inbyggda assistenten"));
    }

    #[test]
    fn nycklarna_ar_olika_och_porten_stangs() {
        let a = server();
        let b = server();
        assert_ne!(a.token, b.token);
        assert_eq!(a.token.len(), 64);
        let port = a.port;
        drop(a);
        std::thread::sleep(Duration::from_millis(100));
        // Lyssnaren är borta: antingen nekad anslutning eller direkt stängd.
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) {
            c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = c.write_all(b"GET / HTTP/1.1\r\n\r\n");
            assert_eq!(c.read(&mut [0; 10]).unwrap_or(0), 0);
        }
    }
}
