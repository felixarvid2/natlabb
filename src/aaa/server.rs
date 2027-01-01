//! `natlabb tacacs-server KATALOG`: Nätlabbs TACACS+-server i en nods
//! namnrymd. Läser `tacacs.json` och öppnar port 49 som root, går sedan i
//! bakgrunden som nobody (se `crate::flode::daemon`). Allt från nätet har tak:
//! anslutningar, paketens längd, tid och antal försök.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::tacacs::{self as tac, Header};
use super::{TacacsConfig, TacacsGroup, TacacsUser};
use crate::flode::daemon;

const CONNECTIONS_MAX: usize = 32;
const PER_ADDRESS: usize = 8;
/// Så länge får en förbindelse leva.
const LIFETIME: Duration = Duration::from_secs(15);
/// Felaktiga lösenord per adress och användare innan allt nekas en stund.
const FAILS_MAX: usize = 10;
const FAILS_WINDOW: Duration = Duration::from_secs(60);
const FAILS_KEYS: usize = 1024;
const LOG_MAX: usize = 256 * 1024;

/// En loggfil med tak: när den blir för stor försvinner den äldsta hälften.
pub struct Log {
    file: Option<File>,
    text: String,
}

impl Log {
    pub fn new(file: Option<File>) -> Log {
        Log {
            file,
            text: String::new(),
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn line(&mut self, line: &str) {
        let clean: String = line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(400)
            .collect();
        let at = self.text.len();
        self.text.push_str(&clock());
        self.text.push(' ');
        self.text.push_str(&clean);
        self.text.push('\n');
        if self.text.len() > LOG_MAX {
            let half = self.text.len() - LOG_MAX / 2;
            let cut = self.text.as_bytes()[half..]
                .iter()
                .position(|b| *b == b'\n')
                .map_or(self.text.len(), |i| half + i + 1);
            self.text.drain(..cut);
            if let Some(f) = &self.file {
                daemon::rewrite(f, &self.text);
            }
        } else if let Some(f) = &self.file {
            let _ = f.write_all_at(&self.text.as_bytes()[at..], at as u64);
        }
    }
}

/// `ÅÅÅÅ-MM-DD TT:MM:SS` (UTC).
pub fn clock() -> String {
    crate::ssh::audit::time_text(crate::flode::daemon::now_ms() / 1000)
}

/// Var en förbindelse är i sin fråga.
#[derive(Default)]
pub enum Stage {
    #[default]
    Start,
    WantUser,
    WantPassword(String),
}

#[derive(Default)]
pub struct Exchange {
    pub stage: Stage,
    /// Nästa väntade sekvensnummer (udda, från klienten).
    seq: u8,
    session: u32,
}

pub struct Server {
    config: TacacsConfig,
    pub accounting: Log,
    pub log: Log,
    fails: HashMap<(IpAddr, String), VecDeque<Instant>>,
}

impl Server {
    pub fn new(config: TacacsConfig, accounting: Log, log: Log) -> Server {
        Server {
            config,
            accounting,
            log,
            fails: HashMap::new(),
        }
    }

    fn user(&self, name: &str) -> Option<(&TacacsUser, &TacacsGroup)> {
        let u = self.config.users.iter().find(|u| u.name == name)?;
        let g = self.config.groups.iter().find(|g| g.name == u.group)?;
        Some((u, g))
    }

    fn locked(&mut self, key: &(IpAddr, String), now: Instant) -> bool {
        self.fails.retain(|_, v| {
            v.retain(|t| now.duration_since(*t) < FAILS_WINDOW);
            !v.is_empty()
        });
        self.fails.get(key).is_some_and(|v| v.len() >= FAILS_MAX)
    }

    fn check(&mut self, from: IpAddr, user: &str, password: &str, now: Instant) -> bool {
        let key = (from, tac::cut(user, 64).to_string());
        if self.locked(&key, now) {
            self.log.line(&format!("utelåst nas={from} user={}", name(user)));
            return false;
        }
        let mut ok = false;
        // Alla jämförs, så att tiden inte röjer vem som finns.
        for u in &self.config.users {
            let same_name = crate::ssh::server::same_secret(&u.name, user);
            let same_pass = crate::ssh::server::same_secret(&u.password, password);
            ok |= same_name && same_pass && !u.password.is_empty();
        }
        ok &= self.user(user).is_some();
        if !ok && (self.fails.len() < FAILS_KEYS || self.fails.contains_key(&key)) {
            self.fails.entry(key).or_default().push_back(now);
        }
        let what = if ok { "ok" } else { "nekad" };
        self.log
            .line(&format!("inloggning {what} nas={from} user={}", name(user)));
        ok
    }

    /// Ett paket från klienten. Ger svaret (om något) och om förbindelsen är
    /// klar.
    pub fn handle(
        &mut self,
        ex: &mut Exchange,
        from: IpAddr,
        h: Header,
        body: &[u8],
        now: Instant,
    ) -> (Option<Vec<u8>>, bool) {
        let first = matches!(ex.stage, Stage::Start);
        let expected = if first { 1 } else { ex.seq };
        if h.seq != expected || (!first && (h.session != ex.session || h.kind != tac::AUTHEN)) {
            return (None, true);
        }
        ex.session = h.session;
        let mut body = body.to_vec();
        tac::obfuscate(&mut body, &h, &self.config.key);
        let key = self.config.key.clone();
        let reply = |b: Vec<u8>| {
            Some(tac::packet(
                h.version,
                h.kind,
                h.seq.wrapping_add(1),
                h.session,
                &key,
                &b,
            ))
        };
        match h.kind {
            tac::AUTHEN => self.authen(ex, from, h, &body, now, &reply),
            tac::AUTHOR => match tac::Request::parse_authorization(&body) {
                Some(r) => (reply(self.author(from, &r)), true),
                None => {
                    self.log
                        .line(&format!("obegripligt paket (fel nyckel?) nas={from}"));
                    (reply(tac::author_reply(tac::AUTHOR_ERROR, &[])), true)
                }
            },
            _ => match tac::Request::parse_accounting(&body) {
                Some((flags, r)) => {
                    let what = if flags & tac::ACCT_START != 0 {
                        "start"
                    } else if flags & tac::ACCT_STOP != 0 {
                        "stop"
                    } else {
                        "update"
                    };
                    let mut line = format!(
                        "nas={from} user={} from={} {what}",
                        name(&r.user),
                        name(&r.remote)
                    );
                    if r.arg("cmd").is_some() {
                        line.push_str(" cmd=");
                        line.push_str(&r.command());
                    }
                    self.accounting.line(&line);
                    (reply(tac::acct_reply(tac::ACCT_SUCCESS)), true)
                }
                None => (reply(tac::acct_reply(tac::ACCT_ERROR)), true),
            },
        }
    }

    fn authen(
        &mut self,
        ex: &mut Exchange,
        from: IpAddr,
        h: Header,
        body: &[u8],
        now: Instant,
        reply: &dyn Fn(Vec<u8>) -> Option<Vec<u8>>,
    ) -> (Option<Vec<u8>>, bool) {
        let status = |s: u8| (reply(tac::authen_reply(s, 0, "")), true);
        match std::mem::take(&mut ex.stage) {
            Stage::Start => {
                let Some(start) = tac::AuthenStart::parse(body) else {
                    self.log
                        .line(&format!("obegripligt paket (fel nyckel?) nas={from}"));
                    return status(tac::STATUS_ERROR);
                };
                if start.action != tac::LOGIN {
                    return status(tac::STATUS_ERROR);
                }
                match start.authen_type {
                    tac::TYPE_PAP if h.version == tac::VERSION_PAP => {
                        let password = String::from_utf8_lossy(&start.data).into_owned();
                        let ok = self.check(from, &start.user, &password, now);
                        status(if ok { tac::STATUS_PASS } else { tac::STATUS_FAIL })
                    }
                    tac::TYPE_ASCII => {
                        ex.seq = h.seq.wrapping_add(2);
                        if start.user.is_empty() {
                            ex.stage = Stage::WantUser;
                            (
                                reply(tac::authen_reply(tac::STATUS_GETUSER, 0, "Username: ")),
                                false,
                            )
                        } else {
                            ex.stage = Stage::WantPassword(start.user);
                            (
                                reply(tac::authen_reply(tac::STATUS_GETPASS, tac::NOECHO, "Password: ")),
                                false,
                            )
                        }
                    }
                    _ => status(tac::STATUS_ERROR),
                }
            }
            stage => {
                let Some((message, abort)) = tac::parse_continue(body) else {
                    return status(tac::STATUS_ERROR);
                };
                if abort {
                    return (None, true);
                }
                match stage {
                    Stage::WantUser if !message.is_empty() => {
                        ex.stage = Stage::WantPassword(message);
                        ex.seq = h.seq.wrapping_add(2);
                        (
                            reply(tac::authen_reply(tac::STATUS_GETPASS, tac::NOECHO, "Password: ")),
                            false,
                        )
                    }
                    Stage::WantPassword(user) => {
                        let ok = self.check(from, &user, &message, now);
                        status(if ok { tac::STATUS_PASS } else { tac::STATUS_FAIL })
                    }
                    _ => status(tac::STATUS_ERROR),
                }
            }
        }
    }

    fn author(&mut self, from: IpAddr, r: &tac::Request) -> Vec<u8> {
        let command = r.command();
        let verdict = match self.user(&r.user) {
            Some((_, g)) if r.arg("service") == Some("shell") => {
                if command.is_empty() {
                    Some(vec![format!("priv-lvl={}", g.privilege.min(15))])
                } else {
                    TacacsConfig::permits(g, &command).then(Vec::new)
                }
            }
            _ => None,
        };
        let what = if verdict.is_some() { "tillåtet" } else { "nekat" };
        let asked = if command.is_empty() { "shell" } else { &command };
        self.log.line(&format!(
            "behörighet {what} nas={from} user={} cmd={asked}",
            name(&r.user)
        ));
        match verdict {
            Some(args) => tac::author_reply(tac::AUTHOR_PASS_ADD, &args),
            None => tac::author_reply(tac::AUTHOR_FAIL, &[]),
        }
    }
}

/// Ett namn som det får stå i loggen.
fn name(s: &str) -> String {
    crate::ssh::clean_name(s)
}

struct Connection {
    stream: TcpStream,
    from: IpAddr,
    buffer: Vec<u8>,
    exchange: Exchange,
    opened: Instant,
}

impl Connection {
    /// Läser och svarar. Ger `false` när förbindelsen ska stängas.
    fn serve(&mut self, server: &mut Server) -> bool {
        let mut chunk = [0u8; 2048];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => return false,
                Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
            if self.buffer.len() > tac::HEADER + tac::BODY_MAX {
                return false;
            }
        }
        while let Some((head, _)) = self.buffer.split_first_chunk::<{ tac::HEADER }>() {
            let Some(h) = Header::parse(head) else {
                return false;
            };
            let end = tac::HEADER + h.length as usize;
            if self.buffer.len() < end {
                break;
            }
            let packet: Vec<u8> = self.buffer.drain(..end).collect();
            let (reply, done) = server.handle(
                &mut self.exchange,
                self.from,
                h,
                &packet[tac::HEADER..],
                Instant::now(),
            );
            if let Some(r) = reply
                && self.stream.write_all(&r).is_err()
            {
                return false;
            }
            if done {
                return false;
            }
        }
        true
    }
}

/// Tar emot förbindelser för alltid.
pub fn serve(listener: TcpListener, mut server: Server) -> ! {
    let _ = listener.set_nonblocking(true);
    let mut connections: Vec<Connection> = Vec::new();
    loop {
        let mut fds = vec![listener.as_raw_fd()];
        fds.extend(connections.iter().map(|c| c.stream.as_raw_fd()));
        daemon::wait(&fds, 500);
        while let Ok((stream, from)) = listener.accept() {
            let from = from.ip().to_canonical();
            if connections.len() < CONNECTIONS_MAX
                && connections.iter().filter(|c| c.from == from).count() < PER_ADDRESS
                && stream.set_nonblocking(true).is_ok()
            {
                connections.push(Connection {
                    stream,
                    from,
                    buffer: Vec::new(),
                    exchange: Exchange::default(),
                    opened: Instant::now(),
                });
            }
        }
        connections.retain_mut(|c| c.opened.elapsed() < LIFETIME && c.serve(&mut server));
    }
}

/// `natlabb tacacs-server KATALOG`, redan inne i namnrymden.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let [dir] = args else {
        bail!("{} KATALOG", super::service::COMMAND);
    };
    if !crate::services::dir_ok(dir) {
        bail!("{} KATALOG", super::service::COMMAND);
    }
    daemon::create_dir(dir)?;
    let mut text = String::new();
    File::open(format!("{dir}/{}", super::service::CONFIG_FILE))
        .and_then(|f| f.take(super::service::CONFIG_MAX).read_to_string(&mut text))
        .context("inställningarna går inte att läsa")?;
    let config: TacacsConfig = serde_json::from_str(&text).context("inställningarna går inte att tolka")?;
    if !super::key_ok(&config.key) {
        bail!("servern behöver en delad nyckel");
    }
    let listener = TcpListener::bind(("::", 49))
        .or_else(|_| TcpListener::bind(("0.0.0.0", 49)))
        .context("kunde inte lyssna på port 49")?;
    let accounting = Log::new(Some(daemon::open(dir, "accounting.log")?));
    let log = Log::new(Some(daemon::open(dir, "server.log")?));
    daemon::background(dir)?;
    serve(listener, Server::new(config, accounting, log))
}
