//! Portalens webbsida: en liten HTTP-server som körs utan rättigheter (se
//! `super::server`). Allt den läser kommer från gästerna och är opålitligt:
//! gränser för huvud, kropp, tid och antal förbindelser, fördröjning och tak
//! för felaktiga koder, en token i varje formulär och all text escapad.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use super::server::{local_time, note, now};
use super::{Config, Method, PORT, Portal, normalize_code};

const HEAD_MAX: usize = 8 * 1024;
const BODY_MAX: usize = 4 * 1024;
const URL_MAX: usize = 1000;
/// Hela förfrågan ska vara framme inom den här tiden.
const DEADLINE: Duration = Duration::from_secs(10);
const CONNECTIONS_MAX: usize = 64;
const PER_HOST_MAX: usize = 8;
/// Så många fel får en dator göra under `WINDOW`.
pub const TRIES: usize = 5;
/// Så många fel får alla datorer tillsammans göra under `WINDOW`.
const TRIES_ALL: usize = 100;
pub const WINDOW: Duration = Duration::from_secs(300);
/// Väntan efter ett fel.
const DELAY: Duration = Duration::from_secs(1);

/// Förälderns enda tre ärenden (se `super::server`).
pub trait Gate: Send + Sync {
    fn ask(&self, line: &str) -> String;
}

struct Pipe(Mutex<(BufReader<UnixStream>, UnixStream)>);

impl Gate for Pipe {
    fn ask(&self, line: &str) -> String {
        let mut p = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut reply = String::new();
        if writeln!(p.1, "{line}").is_err() || p.0.read_line(&mut reply).is_err() {
            return "fel".into();
        }
        reply.trim_end().to_string()
    }
}

/// Räknar felaktiga försök.
#[derive(Default)]
pub struct Limiter {
    by_key: HashMap<String, VecDeque<Instant>>,
    all: VecDeque<Instant>,
}

impl Limiter {
    fn prune(q: &mut VecDeque<Instant>, now: Instant) {
        while q.front().is_some_and(|t| now.duration_since(*t) >= WINDOW) {
            q.pop_front();
        }
    }

    /// Får datorn försöka?
    pub fn allowed(&mut self, key: &str, now: Instant) -> bool {
        Self::prune(&mut self.all, now);
        if self.all.len() >= TRIES_ALL {
            return false;
        }
        match self.by_key.get_mut(key) {
            Some(q) => {
                Self::prune(q, now);
                q.len() < TRIES
            }
            None => true,
        }
    }

    pub fn fail(&mut self, key: &str, now: Instant) {
        if self.by_key.len() >= 4096 {
            self.by_key.retain(|_, q| {
                Self::prune(q, now);
                !q.is_empty()
            });
        }
        self.all.push_back(now);
        self.by_key.entry(key.to_string()).or_default().push_back(now);
    }
}

/// Förbrukade engångskoder, och filen de sparas i.
pub struct State {
    pub used: HashSet<String>,
    file: Option<File>,
}

impl State {
    pub fn new(text: &str, file: Option<File>) -> State {
        State {
            used: text
                .lines()
                .filter_map(|l| l.strip_prefix("k\t"))
                .map(String::from)
                .collect(),
            file,
        }
    }

    /// En förbrukad kod skrivs alltid: annars gällde den igen efter en
    /// omstart. De är högst lika många som koderna i ritningen.
    fn save_used(&mut self, code: &str) {
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "k\t{code}");
        }
    }

    /// Sessionsraderna får inte växa utan gräns.
    fn save_session(&mut self, line: &str) {
        if let Some(f) = &mut self.file
            && f.metadata().is_ok_and(|m| m.len() < 1024 * 1024)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub struct App {
    pub cfg: Config,
    pub gate: Box<dyn Gate>,
    key: hmac::Key,
    pub limits: Mutex<Limiter>,
    pub state: Mutex<State>,
    pub delay: Duration,
}

impl App {
    pub fn new(cfg: Config, gate: Box<dyn Gate>, state: State, delay: Duration) -> App {
        let mut secret = [0u8; 32];
        // Utan slumptal ingen token, och utan token ingen portal.
        SystemRandom::new()
            .fill(&mut secret)
            .expect("kärnan ger inga slumptal");
        App {
            cfg,
            gate,
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            limits: Mutex::default(),
            state: Mutex::new(state),
            delay,
        }
    }

    /// Formulärets token: bunden till datorns adress och gränssnittet.
    pub fn token(&self, idx: usize, ip: Ipv4Addr) -> String {
        let tag = hmac::sign(&self.key, format!("{idx} {ip}").as_bytes());
        tag.as_ref().iter().take(16).map(|b| format!("{b:02x}")).collect()
    }

    fn token_ok(&self, idx: usize, ip: Ipv4Addr, t: &str) -> bool {
        same(t.as_bytes(), self.token(idx, ip).as_bytes())
    }
}

/// Jämför utan att tiden avslöjar var det skiljer.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |x, (a, b)| x | (a ^ b)) == 0
}

/// En förfrågan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: String,
    pub language: String,
    pub body: String,
}

/// Tolkar huvudet (utan den tomma raden). Ger också kroppens längd.
pub fn parse_head(head: &str) -> Option<(Request, usize)> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target, version) = (first.next()?, first.next()?, first.next()?);
    if first.next().is_some() || !version.starts_with("HTTP/1.") || target.len() > 2048 {
        return None;
    }
    // En proxyförfrågan har hela adressen som mål.
    let target = match target.strip_prefix("http://") {
        Some(t) => t.find('/').map_or("/", |i| &t[i..]),
        None => target,
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut r = Request {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        ..Request::default()
    };
    let mut length = 0usize;
    for l in lines {
        let (name, value) = l.split_once(':')?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => r.host = value.into(),
            "accept-language" => r.language = value.into(),
            "content-length" => length = value.parse().ok()?,
            "transfer-encoding" => return None,
            _ => {}
        }
    }
    (length <= BODY_MAX).then_some((r, length))
}

/// `a=1&b=2` med `+` och `%XX`.
pub fn form(text: &str) -> HashMap<String, String> {
    fn decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            match b[i] {
                b'+' => out.push(b' '),
                b'%' if i + 2 < b.len() => match (hex(b[i + 1]), hex(b[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 2;
                    }
                    _ => out.push(b'%'),
                },
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    text.split('&')
        .take(16)
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Sidan gästen var på väg till, om det är en vanlig http-adress.
pub fn onward(url: &str) -> Option<&str> {
    let ok = url.len() <= URL_MAX
        && url
            .strip_prefix("http://")
            .is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        && url
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '<' | '>' | '\\'));
    ok.then_some(url)
}

/// Engelska om webbläsaren frågar efter engelska före svenska.
pub fn english(accept: &str) -> bool {
    accept
        .split(',')
        .find_map(|l| {
            let l = l.trim().to_ascii_lowercase();
            let code = l.split([';', '-']).next().unwrap_or("").to_string();
            match code.as_str() {
                "en" => Some(true),
                "sv" => Some(false),
                _ => None,
            }
        })
        .unwrap_or(false)
}

/// Texterna på sidan, på gästens språk.
struct Lang(bool);

impl Lang {
    fn say(&self, s: &'static str) -> String {
        if self.0 {
            escape(&crate::i18n::to_english(s))
        } else {
            escape(s)
        }
    }
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub body: String,
}

fn status_text(s: u16) -> &'static str {
    match s {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

const STYLE: &str = "body{font-family:system-ui,sans-serif;margin:0;background:#f4f4f5;color:#18181b;line-height:1.5}\
main{max-width:26rem;margin:0 auto;padding:1.25rem}\
h1{font-size:1.5rem}\
.terms{white-space:pre-wrap;background:#fff;border:1px solid #71717a;border-radius:.4rem;padding:.75rem;max-height:14rem;overflow:auto}\
label{display:block;margin:.75rem 0 .25rem;font-weight:600}\
.check{display:flex;gap:.5rem;align-items:flex-start;font-weight:400}\
.check input{width:1.25rem;height:1.25rem;margin-top:.15rem}\
input[type=text],input[type=password]{box-sizing:border-box;width:100%;font-size:1.1rem;padding:.6rem;border:1px solid #52525b;border-radius:.4rem;background:#fff;color:#18181b}\
button{font-size:1.1rem;width:100%;padding:.7rem;margin-top:1rem;border:0;border-radius:.4rem;background:#1d4ed8;color:#fff;font-weight:600}\
.plain{background:#3f3f46}\
a{color:#1d4ed8}\
.error{border:2px solid #b91c1c;color:#7f1d1d;background:#fef2f2;border-radius:.4rem;padding:.6rem}";

fn page(l: &Lang, title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{title}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n{body}</main>\n</body>\n</html>\n",
        lang = if l.0 { "en" } else { "sv" },
    )
}

fn title(l: &Lang, p: &Portal) -> String {
    if p.title.trim().is_empty() {
        l.say("Gästnätet")
    } else {
        escape(p.title.trim())
    }
}

/// Inloggningssidan.
fn login_page(l: &Lang, p: &Portal, token: &str, url: &str, error: Option<String>) -> String {
    let mut b = String::new();
    if let Some(e) = error {
        b.push_str(&format!("<p class=\"error\" role=\"alert\">{e}</p>\n"));
    }
    let terms = if p.terms.trim().is_empty() {
        l.say("Använd nätet med omdöme. Anslutningar kan loggas.")
    } else {
        escape(p.terms.trim())
    };
    b.push_str(&format!(
        "<p>{}</p>\n<div class=\"terms\" tabindex=\"0\">{terms}</div>\n\
         <form method=\"post\" action=\"/login\">\n\
         <input type=\"hidden\" name=\"token\" value=\"{token}\">\n\
         <input type=\"hidden\" name=\"url\" value=\"{}\">\n",
        l.say("Villkor för gästnätet:"),
        escape(url),
    ));
    match p.method {
        Method::Terms => b.push_str(&format!(
            "<label class=\"check\"><input type=\"checkbox\" name=\"accept\" value=\"ja\" required>\
             <span>{}</span></label>\n",
            l.say("Jag godkänner villkoren")
        )),
        Method::Code => b.push_str(&format!(
            "<label for=\"code\">{}</label>\n<input type=\"text\" id=\"code\" name=\"code\" \
             autocomplete=\"one-time-code\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"40\" required>\n",
            l.say("Besökskod")
        )),
        Method::Account => b.push_str(&format!(
            "<label for=\"user\">{}</label>\n<input type=\"text\" id=\"user\" name=\"user\" \
             autocomplete=\"username\" autocapitalize=\"none\" maxlength=\"20\" required>\n\
             <label for=\"password\">{}</label>\n<input type=\"password\" id=\"password\" name=\"password\" \
             autocomplete=\"current-password\" maxlength=\"64\" required>\n",
            l.say("Användarnamn"),
            l.say("Lösenord"),
        )),
    }
    b.push_str(&format!(
        "<button type=\"submit\">{}</button>\n</form>\n",
        l.say("Anslut")
    ));
    page(l, &title(l, p), &b)
}

fn connected_page(l: &Lang, p: &Portal, token: &str, url: &str, secs: u64) -> String {
    let (_, time) = local_time(now() + secs);
    let mut b = format!(
        "<p role=\"status\"><strong>{} {}</strong></p>\n",
        l.say("Du är ansluten till klockan"),
        &time[..5]
    );
    if let Some(u) = onward(url) {
        b.push_str(&format!(
            "<p><a href=\"{}\">{}</a></p>\n",
            escape(u),
            l.say("Fortsätt till sidan du var på väg till")
        ));
    }
    b.push_str(&format!(
        "<form method=\"post\" action=\"/logout\">\n<input type=\"hidden\" name=\"token\" value=\"{token}\">\n\
         <button class=\"plain\" type=\"submit\">{}</button>\n</form>\n",
        l.say("Logga ut")
    ));
    page(l, &title(l, p), &b)
}

fn message(l: &Lang, p: &Portal, status: u16, text: &'static str) -> Response {
    let body = format!(
        "<p class=\"error\" role=\"alert\">{}</p>\n<p><a href=\"/\">{}</a></p>\n",
        l.say(text),
        l.say("Tillbaka")
    );
    Response {
        status,
        location: None,
        body: page(l, &title(l, p), &body),
    }
}

fn ok(body: String) -> Response {
    Response {
        status: 200,
        location: None,
        body,
    }
}

/// Svarar på en förfrågan från `ip` till portalens adress `local` på portal
/// nummer `idx`.
pub fn handle(app: &App, idx: usize, ip: Ipv4Addr, local: Ipv4Addr, r: &Request) -> Response {
    let p = &app.cfg.portals[idx];
    let l = Lang(english(&r.language));
    let me = format!("{local}:{PORT}");
    if r.host != me {
        // HTTP som styrts hit: skicka till portalens egen adress.
        let mut to = format!("http://{me}/");
        let was = format!(
            "http://{}{}{}{}",
            r.host,
            r.path,
            if r.query.is_empty() { "" } else { "?" },
            r.query
        );
        if (r.method == "GET" || r.method == "HEAD") && !r.host.is_empty() && onward(&was).is_some() {
            to.push_str(&format!("?url={}", percent(&was)));
        }
        let body = format!(
            "<p><a href=\"{}\">{}</a></p>\n",
            escape(&to),
            l.say("Logga in på gästnätet")
        );
        return Response {
            status: 302,
            location: Some(to),
            body: page(&l, &title(&l, p), &body),
        };
    }
    let token = app.token(idx, ip);
    // Vem datorn är: (sekunder kvar, MAC).
    let who = || -> Option<(u64, String)> {
        let reply = app.gate.ask(&format!("who {idx} {ip}"));
        let (secs, mac) = reply.strip_prefix("ja ")?.split_once(' ')?;
        Some((secs.parse().ok()?, mac.to_string()))
    };
    match (r.method.as_str(), r.path.as_str()) {
        ("GET" | "HEAD", "/") => {
            let url = form(&r.query).remove("url").unwrap_or_default();
            let url = onward(&url).unwrap_or("");
            match who() {
                Some((secs, _)) => ok(connected_page(&l, p, &token, url, secs)),
                None => ok(login_page(&l, p, &token, url, None)),
            }
        }
        ("POST", "/login" | "/logout") => {
            let f = form(&r.body);
            let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
            if !app.token_ok(idx, ip, get("token")) {
                return message(&l, p, 403, "Sidan var för gammal. Försök igen.");
            }
            if r.path == "/logout" {
                let reply = app.gate.ask(&format!("ut {idx} {ip}"));
                let Some(mac) = reply.strip_prefix("ok ") else {
                    return message(&l, p, 503, "Det gick inte just nu. Försök igen om en stund.");
                };
                note(&format!("frånkopplad ip={ip} mac={mac} port={} av=gäst", p.iface));
                return message(&l, p, 200, "Du är frånkopplad.");
            }
            login(app, idx, ip, &l, &token, &f)
        }
        ("GET" | "HEAD", _) => message(&l, p, 404, "Sidan finns inte."),
        _ => message(&l, p, 400, "Förfrågan går inte att tolka."),
    }
}

fn login(
    app: &App,
    idx: usize,
    ip: Ipv4Addr,
    l: &Lang,
    token: &str,
    f: &HashMap<String, String>,
) -> Response {
    let p = &app.cfg.portals[idx];
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    let url = onward(get("url")).unwrap_or("");
    let again = |status: u16, text: &'static str| Response {
        status,
        location: None,
        body: login_page(l, p, token, url, Some(l.say(text))),
    };
    // Gissningar räknas per dator: MAC-adressen när den är känd (den är
    // svårare att byta än adressen).
    let key = std::fs::read_to_string("/proc/net/arp")
        .ok()
        .and_then(|a| super::server::mac_of(&a, &p.iface, ip))
        .unwrap_or_else(|| ip.to_string());
    let lock = || app.limits.lock().unwrap_or_else(|e| e.into_inner());
    if p.method != Method::Terms && !lock().allowed(&key, Instant::now()) {
        return again(429, "För många försök. Vänta några minuter.");
    }
    let fail = |text: &'static str, what: &str| {
        let locked = {
            let mut lim = lock();
            let now = Instant::now();
            lim.fail(&key, now);
            !lim.allowed(&key, now)
        };
        note(&format!("nekad {what} ip={ip} port={}", p.iface));
        if locked {
            note(&format!("spärrad för för många försök ip={ip} port={}", p.iface));
        }
        std::thread::sleep(app.delay);
        again(403, text)
    };
    // Låset hålls tills koden är förbrukad, så att en engångskod inte kan
    // användas av två samtidigt.
    let mut state = app.state.lock().unwrap_or_else(|e| e.into_inner());
    let mut used_code = None;
    let mut user = String::new();
    match p.method {
        Method::Terms => {
            if get("accept") != "ja" {
                return again(403, "Du behöver godkänna villkoren.");
            }
        }
        Method::Code => {
            let code = normalize_code(get("code"));
            let today = local_time(now()).0;
            // Alla koder jämförs, så att tiden inte säger vilken som nästan stämde.
            let mut found = None;
            for c in &p.codes {
                if same(c.code.as_bytes(), code.as_bytes()) {
                    found = Some(c);
                }
            }
            match found {
                Some(c)
                    if (c.until.is_empty() || c.until >= today)
                        && !(c.single && state.used.contains(&c.code)) =>
                {
                    used_code = c.single.then(|| c.code.clone());
                }
                _ => {
                    drop(state);
                    return fail("Koden stämmer inte eller har slutat gälla.", "fel kod");
                }
            }
        }
        Method::Account => {
            let (name, password) = (get("user"), get("password"));
            let mut found = false;
            for a in &p.accounts {
                found |= a.user == name && same(a.password.as_bytes(), password.as_bytes());
            }
            if !found {
                drop(state);
                return fail("Användarnamnet eller lösenordet stämmer inte.", "fel inloggning");
            }
            user = name.to_string();
        }
    }
    let reply = app.gate.ask(&format!("in {idx} {ip}"));
    let mut w = reply.split(' ');
    let (Some("ok"), Some(secs), Some(mac)) = (w.next(), w.next().and_then(|s| s.parse().ok()), w.next())
    else {
        let (text, what) = if reply == "fullt" {
            (
                "Nätet har redan så många gäster det tar emot. Försök senare.",
                "fullt",
            )
        } else {
            ("Det gick inte just nu. Försök igen om en stund.", "fel")
        };
        note(&format!("nekad {what} ip={ip} port={}", p.iface));
        return again(503, text);
    };
    if let Some(c) = used_code {
        state.save_used(&c);
        state.used.insert(c);
    }
    state.save_session(&format!(
        "s\t{}\t{ip}\t{mac}\t{}\t{user}",
        p.iface,
        p.method.word()
    ));
    let who = if user.is_empty() {
        String::new()
    } else {
        format!(" användare={user}")
    };
    note(&format!(
        "inloggad ip={ip} mac={mac} sätt={}{who} port={}",
        p.method.word(),
        p.iface
    ));
    ok(connected_page(l, p, token, url, secs))
}

/// Skriver svaret.
pub fn render(r: &Response, head: bool) -> Vec<u8> {
    let location = r
        .location
        .as_ref()
        .map(|l| format!("Location: {l}\r\n"))
        .unwrap_or_default();
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n{location}\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n",
        r.status,
        status_text(r.status),
        r.body.len()
    )
    .into_bytes();
    if !head {
        out.extend_from_slice(r.body.as_bytes());
    }
    out
}

/// Läser en förfrågan inom gränserna. `None` = stäng.
pub fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let end = Instant::now() + DEADLINE;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut more = |buf: &mut Vec<u8>| -> Option<()> {
        let left = end.checked_duration_since(Instant::now())?;
        stream
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        let n = stream.read(&mut chunk).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&chunk[..n]);
        Some(())
    };
    let at = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > HEAD_MAX {
            return None;
        }
        more(&mut buf)?;
    };
    if at > HEAD_MAX {
        return None;
    }
    let (mut r, length) = parse_head(std::str::from_utf8(&buf[..at]).ok()?)?;
    let start = at + 4;
    while buf.len() < start + length {
        more(&mut buf)?;
    }
    r.body = String::from_utf8_lossy(&buf[start..start + length]).into_owned();
    Some(r)
}

/// Barnets huvudslinga: en tråd per lyssnande uttag.
pub fn serve(cfg: Config, listeners: Vec<TcpListener>, mut state: File, sock: UnixStream) -> ! {
    let mut text = String::new();
    let _ = state.read_to_string(&mut text);
    let out = sock.try_clone().expect("socketparet");
    let mut hello = sock.try_clone().expect("socketparet");
    let app = Arc::new(App::new(
        cfg,
        Box::new(Pipe(Mutex::new((BufReader::new(sock), out)))),
        State::new(&text, Some(state)),
        DELAY,
    ));
    let open = Arc::new(AtomicUsize::new(0));
    let hosts: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    let mut threads = Vec::new();
    for (idx, l) in listeners.into_iter().enumerate() {
        let (app, open, hosts) = (app.clone(), open.clone(), hosts.clone());
        threads.push(std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(stream) = stream else {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                };
                accept(&app, idx, stream, &open, &hosts);
            }
        }));
    }
    if writeln!(hello, "redo").is_err() {
        std::process::exit(1);
    }
    for t in threads {
        let _ = t.join();
    }
    std::process::exit(1);
}

fn accept(
    app: &Arc<App>,
    idx: usize,
    mut stream: TcpStream,
    open: &Arc<AtomicUsize>,
    hosts: &Arc<Mutex<HashMap<IpAddr, usize>>>,
) {
    let (Ok(peer), Ok(local)) = (stream.peer_addr(), stream.local_addr()) else {
        return;
    };
    let (IpAddr::V4(ip), IpAddr::V4(local)) = (peer.ip(), local.ip()) else {
        return;
    };
    {
        let mut h = hosts.lock().unwrap_or_else(|e| e.into_inner());
        let mine = h.entry(peer.ip()).or_default();
        if *mine >= PER_HOST_MAX || open.load(Ordering::Relaxed) >= CONNECTIONS_MAX {
            return;
        }
        *mine += 1;
        open.fetch_add(1, Ordering::Relaxed);
    }
    let (app, open2, hosts2) = (app.clone(), open.clone(), hosts.clone());
    let done = move || {
        open2.fetch_sub(1, Ordering::Relaxed);
        let mut h = hosts2.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = h.get_mut(&IpAddr::V4(ip)) {
            *n -= 1;
            if *n == 0 {
                h.remove(&IpAddr::V4(ip));
            }
        }
    };
    let spawned = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || {
        let _ = stream.set_write_timeout(Some(DEADLINE));
        if let Some(r) = read_request(&mut stream) {
            let reply = handle(&app, idx, ip, local, &r);
            let _ = stream.write_all(&render(&reply, r.method == "HEAD"));
        }
        done();
    });
    if spawned.is_err() {
        note("fel i portalen: ingen tråd kunde startas");
    }
}
